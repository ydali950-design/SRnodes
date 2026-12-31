use std::sync::Arc;

use jz_ssr_cipher::aes128_cbc_decrypt_block_with_salt;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    read_u16, read_u32, AuthError, AuthPrincipal, AuthTime, Context, FrameSizing, PortMode,
    TcpReceive, DATA_UNIT_BYTES, MAX_AUTH_FRAME_BYTES, MAX_DATA_FRAME_BYTES, MAX_INPUT_BYTES,
};

/// Every connection owns separate stream framing and independent direction IDs.
pub struct TcpAuthSession {
    context: Arc<Context>,
    sizing: FrameSizing,
    recv_iv: Vec<u8>,
    buffer: Zeroizing<Vec<u8>>,
    principal: Option<AuthPrincipal>,
    user_key: Option<Zeroizing<Vec<u8>>>,
    client_id: u32,
    recv_id: u32,
    pack_id: u32,
    closed: bool,
    input_finished: bool,
}

impl TcpAuthSession {
    pub(crate) fn new(context: Arc<Context>, recv_iv: Vec<u8>, sizing: FrameSizing) -> Self {
        Self {
            context,
            sizing,
            recv_iv,
            buffer: Zeroizing::new(Vec::new()),
            principal: None,
            user_key: None,
            client_id: 0,
            recv_id: 1,
            pack_id: 1,
            closed: false,
            input_finished: false,
        }
    }

    pub fn generation(&self) -> u64 {
        self.context.generation
    }
    pub fn principal(&self) -> Option<AuthPrincipal> {
        self.principal
    }

    #[cfg(test)]
    pub(crate) fn set_test_sequences(&mut self, receive: u32, send: u32) {
        self.recv_id = receive;
        self.pack_id = send;
    }

    /// Input is cipher plaintext, not raw TCP. Incomplete frames return no
    /// unverified payload. InputTooLarge does not consume input or alter state.
    pub fn decode(&mut self, input: &[u8], now: AuthTime) -> Result<TcpReceive, AuthError> {
        if self.closed || self.input_finished {
            return Err(AuthError::Closed);
        }
        if input.len() > MAX_INPUT_BYTES {
            return Err(AuthError::InputTooLarge);
        }
        // Pending first frame is at most65534 bytes; later frames at most8190.
        if self.buffer.len() + input.len() > MAX_AUTH_FRAME_BYTES + MAX_INPUT_BYTES {
            self.close();
            return Err(AuthError::InputTooLarge);
        }
        self.buffer.extend_from_slice(input);
        match self.decode_buffer(now) {
            Ok(result) => Ok(result),
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    fn decode_buffer(&mut self, now: AuthTime) -> Result<TcpReceive, AuthError> {
        let protocol = self.context.protocol;
        let mut payload = Vec::new();
        let mut send_back = false;
        if self.principal.is_none() {
            let mut header_key = Zeroizing::new(Vec::with_capacity(
                self.recv_iv.len() + self.context.key.as_bytes().len(),
            ));
            header_key.extend_from_slice(&self.recv_iv);
            header_key.extend_from_slice(self.context.key.as_bytes());
            let size = self.buffer.len();
            if size >= 7 || size == 2 || size == 3 {
                let end = size.min(7);
                protocol.verify(&header_key, &self.buffer[..1], &self.buffer[1..end])?;
            }
            if size < 31 {
                return Ok(self.output(payload, send_back));
            }
            protocol.verify(&header_key, &self.buffer[7..27], &self.buffer[27..31])?;
            let uid = read_u32(&self.buffer[7..11]);
            let (principal, user_key) = if let Some(key) = self.context.users.get(&uid) {
                (AuthPrincipal::User(uid), key.clone())
            } else if self.context.mode != PortMode::MultiUserByProtocol {
                (
                    AuthPrincipal::PortKey,
                    Zeroizing::new(self.context.key.as_bytes().to_vec()),
                )
            } else {
                return Err(AuthError::VerificationFailed);
            };
            let encrypted: [u8; 16] = self.buffer[11..27]
                .try_into()
                .map_err(|_| AuthError::InvalidFrame)?;
            let header = Zeroizing::new(
                aes128_cbc_decrypt_block_with_salt(
                    &user_key,
                    &encrypted,
                    protocol.name().as_bytes(),
                )
                .map_err(|_| AuthError::InvalidFrame)?,
            );
            let length = read_u16(&header[12..14]);
            let start = 31 + read_u16(&header[14..16]);
            if length < 35 || start > length - 4 {
                return Err(AuthError::InvalidFrame);
            }
            if size < length {
                return Ok(self.output(payload, send_back));
            }
            protocol.verify(
                &user_key,
                &self.buffer[..length - 4],
                &self.buffer[length - 4..length],
            )?;
            let timestamp = read_u32(&header[..4]);
            let difference = timestamp.wrapping_sub(now.unix_seconds) as i32;
            if difference.unsigned_abs() > 86_400 {
                return Err(AuthError::Timestamp);
            }
            let client_id = read_u32(&header[4..8]);
            let connection_id = read_u32(&header[8..12]);
            self.context.shared.insert(
                principal,
                client_id,
                connection_id,
                now.monotonic_seconds,
            )?;
            self.principal = Some(principal);
            self.user_key = Some(user_key);
            self.client_id = client_id;
            payload.extend_from_slice(&self.buffer[start..length - 4]);
            self.buffer.drain(..length);
            send_back = true;
        }

        let key = self.user_key.as_ref().ok_or(AuthError::StateUnavailable)?;
        let mut consumed = 0;
        while self.buffer.len() - consumed > 4 {
            let bytes = &self.buffer[consumed..];
            let mut packet_key = Zeroizing::new(Vec::with_capacity(key.len() + 4));
            packet_key.extend_from_slice(key);
            packet_key.extend_from_slice(&self.recv_id.to_le_bytes());
            protocol.verify(&packet_key, &bytes[..2], &bytes[2..4])?;
            let length = read_u16(&bytes[..2]);
            if !(9..=MAX_DATA_FRAME_BYTES).contains(&length) {
                return Err(AuthError::InvalidFrame);
            }
            if bytes.len() < length {
                break;
            }
            protocol.verify(
                &packet_key,
                &bytes[..length - 4],
                &bytes[length - 4..length],
            )?;
            let marker = usize::from(bytes[4]);
            let padding_span = if marker == 255 {
                if length < 11 {
                    return Err(AuthError::InvalidFrame);
                }
                let span = read_u16(&bytes[5..7]);
                if span < 3 {
                    return Err(AuthError::InvalidFrame);
                }
                span
            } else {
                if marker == 0 {
                    return Err(AuthError::InvalidFrame);
                }
                marker
            };
            let start = 4 + padding_span;
            if start > length - 4 {
                return Err(AuthError::InvalidFrame);
            }
            payload.extend_from_slice(&bytes[start..length - 4]);
            send_back |= start == length - 4;
            consumed += length;
            self.recv_id = self.recv_id.wrapping_add(1);
        }
        self.buffer.drain(..consumed);
        if !payload.is_empty() {
            self.context.shared.update(
                self.principal.ok_or(AuthError::StateUnavailable)?,
                self.client_id,
                now.monotonic_seconds,
            )?;
        }
        Ok(self.output(payload, send_back))
    }

    fn output(&self, payload: Vec<u8>, send_back: bool) -> TcpReceive {
        TcpReceive {
            generation: self.context.generation,
            principal: self.principal,
            payload,
            send_back,
        }
    }

    /// Empty input encodes the protocol's authenticated empty reply.
    pub fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, AuthError> {
        if self.closed {
            return Err(AuthError::Closed);
        }
        if payload.len() > MAX_INPUT_BYTES {
            return Err(AuthError::InputTooLarge);
        }
        let key = self.user_key.as_ref().ok_or(AuthError::NotAuthenticated)?;
        let mut sequence = self.pack_id;
        let mut output = Vec::new();
        if payload.is_empty() {
            output.extend(self.encode_frame(key, &[], 0, sequence)?);
            sequence = sequence.wrapping_add(1);
        } else {
            for part in payload.chunks(DATA_UNIT_BYTES) {
                output.extend(self.encode_frame(key, part, payload.len(), sequence)?);
                sequence = sequence.wrapping_add(1);
            }
        }
        self.pack_id = sequence;
        Ok(output)
    }

    fn encode_frame(
        &self,
        key: &[u8],
        payload: &[u8],
        full_size: usize,
        sequence: u32,
    ) -> Result<Vec<u8>, AuthError> {
        let random_len = self.padding_len(payload.len(), full_size)?;
        let length = payload.len() + random_len + 9;
        if length > MAX_DATA_FRAME_BYTES {
            return Err(AuthError::InvalidFrame);
        }
        let mut packet_key = Zeroizing::new(Vec::with_capacity(key.len() + 4));
        packet_key.extend_from_slice(key);
        packet_key.extend_from_slice(&sequence.to_le_bytes());
        let size = (length as u16).to_le_bytes();
        let mut output = Vec::with_capacity(length);
        output.extend_from_slice(&size);
        output.extend_from_slice(&self.context.protocol.tag(&packet_key, &size)[..2]);
        if random_len < 128 {
            output.push((random_len + 1) as u8);
            let start = output.len();
            output.resize(start + random_len, 0);
            fill(&mut output[start..])?;
        } else {
            output.push(255);
            output.extend_from_slice(&((random_len + 1) as u16).to_le_bytes());
            let start = output.len();
            output.resize(start + random_len - 2, 0);
            fill(&mut output[start..])?;
        }
        output.extend_from_slice(payload);
        output.extend_from_slice(&self.context.protocol.tag(&packet_key, &output)[..4]);
        Ok(output)
    }

    fn padding_len(&self, payload_size: usize, full_size: usize) -> Result<usize, AuthError> {
        let sizing = self.sizing;
        if full_size >= sizing.buffer_size {
            return Ok(0);
        }
        let remaining = sizing.tcp_mss as isize - payload_size as isize - 9;
        if remaining == 0 {
            return Ok(0);
        }
        if remaining < 0 {
            if remaining > -(sizing.tcp_mss as isize) {
                return trapezoid((remaining + sizing.tcp_mss as isize) as usize);
            }
            let mut byte = [0];
            fill(&mut byte)?;
            return Ok(usize::from(byte[0]) % 32);
        }
        if payload_size > 900 {
            let mut bytes = [0; 2];
            fill(&mut bytes)?;
            return Ok(usize::from(u16::from_be_bytes(bytes)) % remaining as usize);
        }
        trapezoid(remaining as usize)
    }

    /// Check upstream EOF without closing the downstream half. Repeated valid
    /// EOF is harmless; encode remains available until explicit close/drop.
    pub fn finish_input(&mut self) -> Result<(), AuthError> {
        if self.closed {
            return Err(AuthError::Closed);
        }
        if self.principal.is_none() || !self.buffer.is_empty() {
            self.close();
            return Err(AuthError::InvalidFrame);
        }
        self.input_finished = true;
        Ok(())
    }

    /// Terminal close, including cancellation. Does not remove shared replay
    /// entries; their lifetime is the listener state, not this TCP connection.
    pub fn close(&mut self) {
        self.closed = true;
        self.principal = None;
        self.user_key = None;
        self.buffer.zeroize();
        self.buffer.clear();
    }
}

fn fill(bytes: &mut [u8]) -> Result<(), AuthError> {
    getrandom::fill(bytes).map_err(|_| AuthError::RandomFailed)
}

fn trapezoid(maximum: usize) -> Result<usize, AuthError> {
    let mut bytes = [0; 8];
    fill(&mut bytes)?;
    let sample = (u64::from_le_bytes(bytes) >> 11) as f64 / ((1_u64 << 53) as f64);
    let d = -0.3_f64;
    let a = 1.0 - d;
    let fraction = ((a * a + 4.0 * d * sample).sqrt() - a) / (2.0 * d);
    Ok((fraction * maximum as f64) as usize)
}
