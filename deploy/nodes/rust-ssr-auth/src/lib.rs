// Copyright 2015 breakwa11; adapted under Apache-2.0. See NOTICE.md.
//! Existing auth_aes128_md5/sha1 framing, separate from relay and accounting.

use std::collections::BTreeMap;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use jz_ssr_cipher::{CipherKey, DecryptedDatagram, MAX_PASSWORD_BYTES, MAX_UDP_PACKET_BYTES};
use md5::{Digest, Md5};
use sha1::Sha1;
use thiserror::Error;
use zeroize::Zeroizing;

mod replay;
mod tcp;
pub use replay::SharedAuthState;
pub use tcp::TcpAuthSession;

pub const MAX_INPUT_BYTES: usize = 65_536;
pub const MAX_AUTH_FRAME_BYTES: usize = 65_535;
pub const MAX_DATA_FRAME_BYTES: usize = 8_191;
pub const DATA_UNIT_BYTES: usize = 8_100;
pub const OVERHEAD_BYTES: usize = 9;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AuthError {
    #[error("ssr_auth_config_invalid")]
    InvalidConfig,
    #[error("ssr_auth_protocol_unsupported")]
    UnsupportedProtocol,
    #[error("ssr_auth_iv_length_invalid")]
    InvalidIvLength,
    #[error("ssr_auth_input_too_large")]
    InputTooLarge,
    #[error("ssr_auth_frame_invalid")]
    InvalidFrame,
    #[error("ssr_auth_verification_failed")]
    VerificationFailed,
    #[error("ssr_auth_timestamp_invalid")]
    Timestamp,
    #[error("ssr_auth_connection_rejected")]
    ConnectionRejected,
    #[error("ssr_auth_client_capacity")]
    ClientCapacity,
    #[error("ssr_auth_principal_capacity")]
    PrincipalCapacity,
    #[error("ssr_auth_generation_mismatch")]
    GenerationMismatch,
    #[error("ssr_auth_state_unavailable")]
    StateUnavailable,
    #[error("ssr_auth_not_authenticated")]
    NotAuthenticated,
    #[error("ssr_auth_session_closed")]
    Closed,
    #[error("ssr_auth_random_failed")]
    RandomFailed,
}

/// Exact pinned protocol names; no normalization or compatibility fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthProtocol {
    Aes128Md5,
    Aes128Sha1,
}

impl AuthProtocol {
    pub fn parse(name: &str) -> Result<Self, AuthError> {
        match name {
            "auth_aes128_md5" => Ok(Self::Aes128Md5),
            "auth_aes128_sha1" => Ok(Self::Aes128Sha1),
            _ => Err(AuthError::UnsupportedProtocol),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Md5 => "auth_aes128_md5",
            Self::Aes128Sha1 => "auth_aes128_sha1",
        }
    }

    fn user_key(self, password: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128Md5 => Md5::digest(password).to_vec(),
            Self::Aes128Sha1 => Sha1::digest(password).to_vec(),
        }
    }

    // Six bytes is the longest on-wire HMAC prefix used by either protocol.
    fn tag(self, key: &[u8], bytes: &[u8]) -> [u8; 6] {
        let mut output = [0; 6];
        match self {
            Self::Aes128Md5 => {
                let mut mac =
                    Hmac::<Md5>::new_from_slice(key).expect("HMAC accepts any key length");
                mac.update(bytes);
                output.copy_from_slice(&mac.finalize().into_bytes()[..6]);
            }
            Self::Aes128Sha1 => {
                let mut mac =
                    Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
                mac.update(bytes);
                output.copy_from_slice(&mac.finalize().into_bytes()[..6]);
            }
        }
        output
    }

    fn verify(self, key: &[u8], bytes: &[u8], expected: &[u8]) -> Result<(), AuthError> {
        match self {
            Self::Aes128Md5 => {
                let mut mac =
                    Hmac::<Md5>::new_from_slice(key).map_err(|_| AuthError::InvalidConfig)?;
                mac.update(bytes);
                mac.verify_truncated_left(expected)
            }
            Self::Aes128Sha1 => {
                let mut mac =
                    Hmac::<Sha1>::new_from_slice(key).map_err(|_| AuthError::InvalidConfig)?;
                mac.update(bytes);
                mac.verify_truncated_left(expected)
            }
        }
        .map_err(|_| AuthError::VerificationFailed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortMode {
    Ordinary,
    MultiUserByObfs,
    MultiUserByProtocol,
}

impl PortMode {
    pub fn from_is_multi_user(value: u8) -> Result<Self, AuthError> {
        match value {
            0 => Ok(Self::Ordinary),
            1 => Ok(Self::MultiUserByObfs),
            2 => Ok(Self::MultiUserByProtocol),
            _ => Err(AuthError::InvalidConfig),
        }
    }
}

/// Protocol identity, NOT an instruction to bill a user or open a destination.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuthPrincipal {
    PortKey,
    User(u32),
}

#[derive(Clone, Copy)]
pub struct AuthTime {
    pub unix_seconds: u32,
    /// One monotonic clock domain shared by all calls using SharedAuthState.
    /// Sampling before the shared lock may reorder calls; the state advances by
    /// max(previous, sampled). The clock adapter must reject a broken clock
    /// domain rather than forwarding unrelated/restarted clock values.
    pub monotonic_seconds: u64,
}

#[derive(Clone, Copy)]
pub struct FrameSizing {
    tcp_mss: usize,
    buffer_size: usize,
}

impl FrameSizing {
    pub fn new(tcp_mss: usize, buffer_size: usize) -> Result<Self, AuthError> {
        if !(501..=1500).contains(&tcp_mss) || !(1..=MAX_INPUT_BYTES).contains(&buffer_size) {
            return Err(AuthError::InvalidConfig);
        }
        Ok(Self {
            tcp_mss,
            buffer_size,
        })
    }
}

impl Default for FrameSizing {
    fn default() -> Self {
        Self {
            tcp_mss: 1460,
            buffer_size: 32 * 1024,
        }
    }
}

/// Stores only the protocol's derived user key. No Debug or Serialize.
pub struct UserCredential {
    id: u32,
    protocol: AuthProtocol,
    key: Zeroizing<Vec<u8>>,
}

impl UserCredential {
    pub fn new(id: u32, password: &str) -> Result<Self, AuthError> {
        Self::for_protocol(id, password, AuthProtocol::Aes128Md5)
    }

    pub fn for_protocol(
        id: u32,
        password: &str,
        protocol: AuthProtocol,
    ) -> Result<Self, AuthError> {
        if id == 0 || id > i32::MAX as u32 || password.len() > MAX_PASSWORD_BYTES {
            return Err(AuthError::InvalidConfig);
        }
        Ok(Self {
            id,
            protocol,
            key: Zeroizing::new(protocol.user_key(password.as_bytes())),
        })
    }
}

struct Context {
    protocol: AuthProtocol,
    generation: u64,
    mode: PortMode,
    key: CipherKey,
    users: BTreeMap<u32, Zeroizing<Vec<u8>>>,
    shared: Arc<SharedAuthState>,
    sizing: FrameSizing,
}

/// Immutable listener snapshot. The relay owns configuration replacement and
/// generation checks before any forwarding/accounting side effect.
#[derive(Clone)]
pub struct AuthServer {
    inner: Arc<Context>,
}

impl AuthServer {
    pub fn new(
        generation: u64,
        mode: PortMode,
        key: CipherKey,
        credentials: Vec<UserCredential>,
        max_users: usize,
        shared: Arc<SharedAuthState>,
        sizing: FrameSizing,
    ) -> Result<Self, AuthError> {
        Self::new_with_protocol(
            AuthProtocol::Aes128Md5,
            generation,
            mode,
            key,
            credentials,
            max_users,
            shared,
            sizing,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_protocol(
        protocol: AuthProtocol,
        generation: u64,
        mode: PortMode,
        key: CipherKey,
        credentials: Vec<UserCredential>,
        max_users: usize,
        shared: Arc<SharedAuthState>,
        sizing: FrameSizing,
    ) -> Result<Self, AuthError> {
        if credentials.len() > max_users || (mode == PortMode::Ordinary && !credentials.is_empty())
        {
            return Err(AuthError::InvalidConfig);
        }
        if generation != shared.generation() {
            return Err(AuthError::GenerationMismatch);
        }
        let mut users = BTreeMap::new();
        for credential in credentials {
            if credential.protocol != protocol {
                return Err(AuthError::InvalidConfig);
            }
            if users.insert(credential.id, credential.key).is_some() {
                return Err(AuthError::InvalidConfig);
            }
        }
        Ok(Self {
            inner: Arc::new(Context {
                protocol,
                generation,
                mode,
                key,
                users,
                shared,
                sizing,
            }),
        })
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    pub fn protocol(&self) -> AuthProtocol {
        self.inner.protocol
    }

    pub fn new_tcp_session(&self, recv_iv: impl AsRef<[u8]>) -> Result<TcpAuthSession, AuthError> {
        self.new_tcp_session_with_sizing(recv_iv, self.inner.sizing)
    }

    /// Runtime should pass the actual connection MSS and remaining read-buffer
    /// size after the active obfs/protocol overhead has been subtracted.
    pub fn new_tcp_session_with_sizing(
        &self,
        recv_iv: impl AsRef<[u8]>,
        sizing: FrameSizing,
    ) -> Result<TcpAuthSession, AuthError> {
        let recv_iv = recv_iv.as_ref();
        if recv_iv.len() != self.inner.key.method().iv_len() {
            return Err(AuthError::InvalidIvLength);
        }
        Ok(TcpAuthSession::new(
            self.inner.clone(),
            recv_iv.to_vec(),
            sizing,
        ))
    }

    pub fn decode_udp(&self, datagram: &DecryptedDatagram) -> Result<AuthenticatedData, AuthError> {
        let iv_len = self.inner.key.method().iv_len();
        if datagram.iv.len() != iv_len {
            return Err(AuthError::InvalidIvLength);
        }
        let bytes = &datagram.payload;
        if bytes.len() > MAX_UDP_PACKET_BYTES - iv_len {
            return Err(AuthError::InputTooLarge);
        }
        if bytes.len() < 8 {
            return Err(AuthError::InvalidFrame);
        }
        let uid = read_u32(&bytes[bytes.len() - 8..bytes.len() - 4]);
        let (principal, key) = if self.inner.mode == PortMode::Ordinary {
            (AuthPrincipal::PortKey, self.inner.key.as_bytes())
        } else {
            let key = self
                .inner
                .users
                .get(&uid)
                .ok_or(AuthError::VerificationFailed)?;
            (AuthPrincipal::User(uid), key.as_slice())
        };
        self.inner
            .protocol
            .verify(key, &bytes[..bytes.len() - 4], &bytes[bytes.len() - 4..])?;
        Ok(AuthenticatedData {
            generation: self.inner.generation,
            principal,
            payload: bytes[..bytes.len() - 8].to_vec(),
        })
    }

    /// Response authentication always uses the port key, including MU mode.
    pub fn encode_udp(&self, payload: &[u8]) -> Result<Vec<u8>, AuthError> {
        if payload.len() > MAX_UDP_PACKET_BYTES - self.inner.key.method().iv_len() - 4 {
            return Err(AuthError::InputTooLarge);
        }
        let mut output = payload.to_vec();
        output.extend_from_slice(&self.inner.protocol.tag(self.inner.key.as_bytes(), payload)[..4]);
        Ok(output)
    }
}

/// Contains plaintext; deliberately no Debug or Serialize implementation.
pub struct AuthenticatedData {
    pub generation: u64,
    pub principal: AuthPrincipal,
    pub payload: Vec<u8>,
}

/// principal=None means a fragmented handshake still needs more data.
pub struct TcpReceive {
    pub generation: u64,
    pub principal: Option<AuthPrincipal>,
    pub payload: Vec<u8>,
    pub send_back: bool,
}

#[cfg(test)]
fn tag(key: &[u8], bytes: &[u8]) -> [u8; 6] {
    AuthProtocol::Aes128Md5.tag(key, bytes)
}

#[cfg(test)]
fn verify(key: &[u8], bytes: &[u8], expected: &[u8]) -> Result<(), AuthError> {
    AuthProtocol::Aes128Md5.verify(key, bytes, expected)
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
fn read_u16(bytes: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod protocol_tests;
