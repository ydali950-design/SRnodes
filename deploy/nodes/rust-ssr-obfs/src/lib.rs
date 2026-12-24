// Copyright 2015-2015 breakwa11 (upstream wire format and behavior).
// Copyright 2026 JZ Speed Cloud contributors (Rust implementation).
// SPDX-License-Identifier: Apache-2.0
// See NOTICE.md for the exact pinned source and intentional differences.

//! Server-side `tls1.2_ticket_auth` byte framing. This is not a TLS connection.
//! The caller supplies the already-derived cipher key, wall-clock seconds and
//! encrypted cipher bytes. No cipher, socket, DNS lookup or traffic API runs here.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const METHOD: &str = "tls1.2_ticket_auth";
/// Bound each relay feed/encode call; callers may split larger inputs.
pub const MAX_INPUT_BYTES: usize = 256 * 1024;
/// The upstream record uses a big-endian u16 payload length.
pub const MAX_RECORD_PAYLOAD: usize = u16::MAX as usize;
const REPLAY_TTL: i64 = 300;
const MAX_CACHE_ENTRIES: usize = 65_536;
const MAX_KEY_BYTES: usize = 1024;
const VERSION: [u8; 2] = [3, 3];
const CCS: [u8; 6] = [0x14, 3, 3, 0, 1, 1];

/// No error contains peer input, a hostname, a key or an upstream error string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedMethod,
    InvalidKey,
    InvalidOptions,
    InputTooLarge,
    InvalidRecord,
    InvalidHello,
    AuthenticationFailed,
    TimestampRejected,
    ReplayDetected,
    ReplayCacheFull,
    RandomUnavailable,
    SharedStateUnavailable,
    NotReady,
    TruncatedInput,
    ReceiveClosed,
    Closed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedMethod => "obfs_method_unsupported",
            Self::InvalidKey => "obfs_key_invalid",
            Self::InvalidOptions => "obfs_options_invalid",
            Self::InputTooLarge => "obfs_input_too_large",
            Self::InvalidRecord => "obfs_record_invalid",
            Self::InvalidHello => "obfs_hello_invalid",
            Self::AuthenticationFailed => "obfs_authentication_failed",
            Self::TimestampRejected => "obfs_timestamp_rejected",
            Self::ReplayDetected => "obfs_replay_rejected",
            Self::ReplayCacheFull => "obfs_replay_cache_full",
            Self::RandomUnavailable => "obfs_random_unavailable",
            Self::SharedStateUnavailable => "obfs_shared_state_unavailable",
            Self::NotReady => "obfs_handshake_not_ready",
            Self::TruncatedInput => "obfs_input_truncated",
            Self::ReceiveClosed => "obfs_receive_closed",
            Self::Closed => "obfs_session_closed",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Upstream defaults to 86400 seconds. Zero explicitly disables its two
    /// timestamp checks; replay protection remains enabled.
    pub max_time_difference: u32,
    /// Reject new handshakes when full; never evict a live replay entry.
    pub replay_capacity: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_time_difference: 86_400,
            replay_capacity: 4096,
        }
    }
}

struct Shared {
    key: Zeroizing<Vec<u8>>,
    startup_time: u32,
    options: Options,
    seen: Mutex<HashMap<[u8; 22], u32>>,
}

/// Clone once per listener/session family to share the authentication cache.
/// Deliberately does not implement Debug or Serialize.
#[derive(Clone)]
pub struct Server(Arc<Shared>);

impl Server {
    /// `started_at_unix` is the actual listener startup time, NOT the upstream
    /// pre-adjusted startup_time. The 1800-second offset is applied here once.
    pub fn new(
        method: &str,
        derived_cipher_key: &[u8],
        started_at_unix: u32,
    ) -> Result<Self, Error> {
        Self::with_options(
            method,
            derived_cipher_key,
            started_at_unix,
            Options::default(),
        )
    }

    pub fn with_options(
        method: &str,
        derived_cipher_key: &[u8],
        started_at_unix: u32,
        options: Options,
    ) -> Result<Self, Error> {
        if method != METHOD {
            return Err(Error::UnsupportedMethod);
        }
        if derived_cipher_key.is_empty() || derived_cipher_key.len() > MAX_KEY_BYTES {
            return Err(Error::InvalidKey);
        }
        if options.max_time_difference > i32::MAX as u32
            || options.replay_capacity == 0
            || options.replay_capacity > MAX_CACHE_ENTRIES
        {
            return Err(Error::InvalidOptions);
        }
        Ok(Self(Arc::new(Shared {
            key: Zeroizing::new(derived_cipher_key.to_vec()),
            startup_time: started_at_unix.wrapping_sub(1800),
            options,
            seen: Mutex::new(HashMap::new()),
        })))
    }

    pub fn session(&self) -> Session {
        Session {
            server: self.clone(),
            receive_phase: ReceivePhase::Hello,
            pending: Vec::new(),
            authentication_key: None,
            session_id: None,
            sent_handshake: false,
        }
    }
}

/// Exact, UTF-8-valid bytes from the SNI host_name field, with no case folding.
/// This type intentionally has neither Debug nor Display.
pub struct ServerName(Vec<u8>);

impl ServerName {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `sendback` is already complete wire framing: send it directly to the peer.
/// `ciphertext` goes to the stream-cipher decoder without another obfs pass.
/// Neither these bytes nor server_name should be logged.
#[derive(Default)]
pub struct Received {
    pub ciphertext: Vec<u8>,
    pub sendback: Vec<u8>,
    pub server_name: Option<ServerName>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReceivePhase {
    Hello,
    ChangeCipherSpec,
    Finished,
    Application,
    Ended,
    Failed,
}

/// One TCP connection. Transmit readiness and receive handshake completion are
/// separate: a server may send its flight before receiving client Finished.
pub struct Session {
    server: Server,
    receive_phase: ReceivePhase,
    pending: Vec<u8>,
    authentication_key: Option<Zeroizing<Vec<u8>>>,
    session_id: Option<[u8; 32]>,
    sent_handshake: bool,
}

impl Session {
    /// Accept arbitrary TCP fragments or coalesced records, within the per-call
    /// limit. At most one incomplete record (65540 bytes) is retained.
    /// Any decoding failure is terminal; discard the connection afterward.
    /// ReceiveClosed only rejects input after a successful finish_receive and
    /// preserves the send direction for TCP half-close responses.
    pub fn receive(&mut self, input: &[u8], now_unix: u32) -> Result<Received, Error> {
        if self.receive_phase == ReceivePhase::Failed {
            return Err(Error::Closed);
        }
        if self.receive_phase == ReceivePhase::Ended {
            return Err(Error::ReceiveClosed);
        }
        let result = self.receive_inner(input, now_unix);
        if result.is_err() {
            self.fail();
        }
        result
    }

    /// Validate input EOF after the last bytes have been passed to receive.
    /// Only a completed client handshake with no partial record can end cleanly.
    /// Success is idempotent and preserves encode; subsequent receive rejects
    /// all input. A truncated stream is terminal for both directions.
    pub fn finish_receive(&mut self) -> Result<(), Error> {
        match self.receive_phase {
            ReceivePhase::Failed => Err(Error::Closed),
            ReceivePhase::Ended => Ok(()),
            ReceivePhase::Application if self.pending.is_empty() => {
                self.receive_phase = ReceivePhase::Ended;
                Ok(())
            }
            _ => {
                self.fail();
                Err(Error::TruncatedInput)
            }
        }
    }

    fn receive_inner(&mut self, mut input: &[u8], now_unix: u32) -> Result<Received, Error> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(Error::InputTooLarge);
        }
        let mut result = Received::default();
        loop {
            if self.pending.len() < 5 {
                let take = (5 - self.pending.len()).min(input.len());
                self.pending.extend_from_slice(&input[..take]);
                input = &input[take..];
                if self.pending.len() < 5 {
                    break;
                }
            }
            let length = self.record_length()?;
            let total = 5 + length;
            self.pending.reserve_exact(total - self.pending.len());
            let take = (total - self.pending.len()).min(input.len());
            self.pending.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.pending.len() < total {
                break;
            }
            let record = std::mem::take(&mut self.pending);
            self.process_record(&record, now_unix, &mut result)?;
            if input.is_empty() {
                break;
            }
        }
        Ok(result)
    }

    fn record_length(&self) -> Result<usize, Error> {
        let h = &self.pending[..5];
        let length = u16::from_be_bytes([h[3], h[4]]) as usize;
        let valid = match self.receive_phase {
            ReceivePhase::Hello => h[..3] == [0x16, 3, 1] && length >= 4,
            ReceivePhase::ChangeCipherSpec => h[..3] == [0x14, 3, 3] && length == 1,
            // The upstream parser requires the high length byte to be zero.
            ReceivePhase::Finished => h[..3] == [0x16, 3, 3] && (10..=255).contains(&length),
            ReceivePhase::Application => h[..3] == [0x17, 3, 3],
            ReceivePhase::Ended | ReceivePhase::Failed => false,
        };
        if valid {
            Ok(length)
        } else {
            Err(Error::InvalidRecord)
        }
    }

    fn process_record(
        &mut self,
        record: &[u8],
        now_unix: u32,
        out: &mut Received,
    ) -> Result<(), Error> {
        match self.receive_phase {
            ReceivePhase::Hello => {
                let hello = parse_hello(&record[5..])?;
                let mut key = Zeroizing::new(Vec::with_capacity(
                    self.server.0.key.len() + hello.session_id.len(),
                ));
                key.extend_from_slice(&self.server.0.key);
                key.extend_from_slice(&hello.session_id);
                verify_tag(
                    &key,
                    &[&hello.authentication[..22]],
                    &hello.authentication[22..],
                )?;
                let timestamp = u32::from_be_bytes(
                    hello.authentication[..4]
                        .try_into()
                        .map_err(|_| Error::InvalidHello)?,
                );
                self.check_time(timestamp, now_unix)?;
                self.remember(
                    hello.authentication[..22]
                        .try_into()
                        .map_err(|_| Error::InvalidHello)?,
                    now_unix,
                )?;
                self.authentication_key = Some(key);
                self.session_id = Some(hello.session_id);
                self.receive_phase = ReceivePhase::ChangeCipherSpec;
                out.server_name = hello.server_name;
                out.sendback = self.server_handshake(now_unix)?;
            }
            ReceivePhase::ChangeCipherSpec => {
                if record != CCS {
                    return Err(Error::InvalidRecord);
                }
                self.receive_phase = ReceivePhase::Finished;
            }
            ReceivePhase::Finished => {
                let end = record.len() - 10;
                verify_tag(self.auth_key()?, &[&CCS, &record[..end]], &record[end..])?;
                self.receive_phase = ReceivePhase::Application;
            }
            ReceivePhase::Application => out.ciphertext.extend_from_slice(&record[5..]),
            ReceivePhase::Ended => return Err(Error::ReceiveClosed),
            ReceivePhase::Failed => return Err(Error::Closed),
        }
        Ok(())
    }

    fn check_time(&self, timestamp: u32, now: u32) -> Result<(), Error> {
        let limit = i64::from(self.server.0.options.max_time_difference);
        if limit == 0 {
            return Ok(());
        }
        let difference = signed_difference(now, timestamp);
        let startup_difference = signed_difference(timestamp, self.server.0.startup_time);
        if difference < -limit || difference > limit || startup_difference * 2 < -limit {
            return Err(Error::TimestampRejected);
        }
        Ok(())
    }

    fn remember(&self, id: [u8; 22], now: u32) -> Result<(), Error> {
        let mut seen = self
            .server
            .0
            .seen
            .lock()
            .map_err(|_| Error::SharedStateUnavailable)?;
        // Upstream first looks up (and refreshes) the nonce, then sweeps only
        // for a new nonce. An existing entry is not expired by its own replay.
        if let Some(observed) = seen.get_mut(&id) {
            if signed_difference(now, *observed) >= 0 {
                *observed = now;
            }
            return Err(Error::ReplayDetected);
        }
        // Upstream sweep retains an entry at exactly the timeout boundary.
        // A backwards clock does not expire an entry early.
        seen.retain(|_, observed| signed_difference(now, *observed) <= REPLAY_TTL);
        if seen.len() >= self.server.0.options.replay_capacity {
            return Err(Error::ReplayCacheFull);
        }
        seen.insert(id, now);
        Ok(())
    }

    fn auth_key(&self) -> Result<&[u8], Error> {
        self.authentication_key
            .as_deref()
            .map(Vec::as_slice)
            .ok_or(Error::NotReady)
    }

    fn server_handshake(&mut self, now: u32) -> Result<Vec<u8>, Error> {
        if self.sent_handshake {
            return Ok(Vec::new());
        }
        let session_id = self.session_id.ok_or(Error::NotReady)?;
        let key = self.auth_key()?;
        let mut authentication = Vec::from(now.to_be_bytes());
        authentication.extend_from_slice(&random::<18>()?);
        authentication.extend_from_slice(&tag(key, &[&authentication])?);

        let mut hello = Vec::from(VERSION);
        hello.extend_from_slice(&authentication);
        hello.push(32);
        hello.extend_from_slice(&session_id);
        hello.extend_from_slice(&[0xc0, 0x2f, 0, 0, 5, 0xff, 1, 0, 1, 0]);
        let mut hello_message = vec![2, 0];
        hello_message.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        hello_message.extend_from_slice(&hello);
        let mut flight = Vec::new();
        append_record(&mut flight, 0x16, &hello_message)?;

        if random::<1>()?[0] % 9 == 0 {
            let size = (u16::from_be_bytes(random::<2>()?) as usize % 164) * 2 + 64;
            let mut ticket = vec![4, 0];
            ticket.extend_from_slice(&(size as u16).to_be_bytes());
            let old_len = ticket.len();
            ticket.resize(old_len + size, 0);
            getrandom::getrandom(&mut ticket[old_len..]).map_err(|_| Error::RandomUnavailable)?;
            append_record(&mut flight, 0x16, &ticket)?;
        }
        flight.extend_from_slice(&CCS);
        let finish_len: u16 = if random::<1>()?[0] & 1 == 0 { 32 } else { 40 };
        flight.extend_from_slice(&[0x16, 3, 3]);
        flight.extend_from_slice(&finish_len.to_be_bytes());
        let old_len = flight.len();
        flight.resize(old_len + usize::from(finish_len) - 10, 0);
        getrandom::getrandom(&mut flight[old_len..]).map_err(|_| Error::RandomUnavailable)?;
        flight.extend_from_slice(&tag(key, &[&flight])?);
        self.sent_handshake = true;
        Ok(flight)
    }

    /// Wrap already-encrypted outgoing bytes. Call only after a valid Hello.
    /// Empty input emits no application record. Never wrap Received.sendback.
    pub fn encode(&mut self, mut ciphertext: &[u8], now_unix: u32) -> Result<Vec<u8>, Error> {
        if self.receive_phase == ReceivePhase::Failed {
            return Err(Error::Closed);
        }
        if ciphertext.len() > MAX_INPUT_BYTES {
            return Err(Error::InputTooLarge);
        }
        if self.session_id.is_none() {
            return Err(Error::NotReady);
        }
        let result = (|| {
            let mut output = self.server_handshake(now_unix)?;
            while ciphertext.len() > 2048 {
                let size = (u16::from_be_bytes(random::<2>()?) as usize % 4096 + 100)
                    .min(ciphertext.len());
                append_record(&mut output, 0x17, &ciphertext[..size])?;
                ciphertext = &ciphertext[size..];
            }
            if !ciphertext.is_empty() {
                append_record(&mut output, 0x17, ciphertext)?;
            }
            Ok(output)
        })();
        if result.is_err() {
            self.fail();
        }
        result
    }

    fn fail(&mut self) {
        self.receive_phase = ReceivePhase::Failed;
        self.pending.clear();
        self.authentication_key = None;
        self.session_id = None;
    }
}

fn signed_difference(a: u32, b: u32) -> i64 {
    i64::from(a.wrapping_sub(b) as i32)
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::RandomUnavailable)?;
    Ok(bytes)
}

fn tag(key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 10], Error> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    for chunk in chunks {
        mac.update(chunk);
    }
    let digest = mac.finalize().into_bytes();
    let mut result = [0; 10];
    result.copy_from_slice(&digest[..10]);
    Ok(result)
}

fn verify_tag(key: &[u8], chunks: &[&[u8]], expected: &[u8]) -> Result<(), Error> {
    if bool::from(tag(key, chunks)?.as_slice().ct_eq(expected)) {
        Ok(())
    } else {
        Err(Error::AuthenticationFailed)
    }
}

fn append_record(output: &mut Vec<u8>, kind: u8, payload: &[u8]) -> Result<(), Error> {
    let length = u16::try_from(payload.len()).map_err(|_| Error::InputTooLarge)?;
    output.extend_from_slice(&[kind, 3, 3]);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(())
}

struct Hello {
    authentication: [u8; 32],
    session_id: [u8; 32],
    server_name: Option<ServerName>,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        if length > self.0.len() {
            return Err(Error::InvalidHello);
        }
        let (head, tail) = self.0.split_at(length);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn length(&mut self) -> Result<usize, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
    }

    fn vector(&mut self) -> Result<&'a [u8], Error> {
        let length = self.length()?;
        self.take(length)
    }
}

fn parse_hello(payload: &[u8]) -> Result<Hello, Error> {
    let mut hello = Cursor(payload);
    if hello.take(2)? != [1, 0] {
        return Err(Error::InvalidHello);
    }
    let length = hello.length()?;
    if length != hello.0.len() || hello.take(2)? != VERSION {
        return Err(Error::InvalidHello);
    }
    let authentication = hello
        .take(32)?
        .try_into()
        .map_err(|_| Error::InvalidHello)?;
    // The upstream producer and server response both use exactly 32 bytes.
    if hello.byte()? != 32 {
        return Err(Error::InvalidHello);
    }
    let session_id = hello
        .take(32)?
        .try_into()
        .map_err(|_| Error::InvalidHello)?;
    let ciphers = hello.vector()?;
    if ciphers.is_empty() || ciphers.len() % 2 != 0 {
        return Err(Error::InvalidHello);
    }
    let compression_len = usize::from(hello.byte()?);
    if compression_len == 0 {
        return Err(Error::InvalidHello);
    }
    hello.take(compression_len)?;
    let mut server_name = None;
    let mut seen_sni = false;
    if !hello.0.is_empty() {
        let mut extensions = Cursor(hello.vector()?);
        if !hello.0.is_empty() {
            return Err(Error::InvalidHello);
        }
        while !extensions.0.is_empty() {
            let kind = extensions.length()?;
            let contents = extensions.vector()?;
            if kind == 0 {
                if seen_sni {
                    return Err(Error::InvalidHello);
                }
                seen_sni = true;
                server_name = parse_server_name(contents)?;
            }
        }
    }
    Ok(Hello {
        authentication,
        session_id,
        server_name,
    })
}

fn parse_server_name(contents: &[u8]) -> Result<Option<ServerName>, Error> {
    let mut extension = Cursor(contents);
    let mut list = Cursor(extension.vector()?);
    if !extension.0.is_empty() {
        return Err(Error::InvalidHello);
    }
    let mut seen_host = false;
    let mut result = None;
    while !list.0.is_empty() {
        let kind = list.byte()?;
        let name = list.vector()?;
        if kind == 0 {
            if seen_host {
                return Err(Error::InvalidHello);
            }
            seen_host = true;
            // Upstream decodes this field as UTF-8. Preserve its exact bytes.
            std::str::from_utf8(name).map_err(|_| Error::InvalidHello)?;
            if !name.is_empty() {
                result = Some(ServerName(name.to_vec()));
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
