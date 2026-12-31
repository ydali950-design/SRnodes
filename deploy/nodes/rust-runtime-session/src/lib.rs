//! Composition of the verified SSR server codecs. No sockets or accounting.
//! Control replies are separate from target payload in every successful decode.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jz_node_config::{ListenerConfig, ListenerKind, MultiUserMode, UserConfig, MAX_USERS};
use jz_ssr_auth::{
    AuthPrincipal, AuthProtocol, AuthServer, FrameSizing, PortMode, SharedAuthState,
    TcpAuthSession, UserCredential,
};
use jz_ssr_cipher::{CipherKey, StreamMethod, TcpDecryptor, TcpEncryptor};
use thiserror::Error;

pub use jz_ssr_auth::AuthTime;

pub const MAX_WIRE_INPUT: usize = 64 * 1024;
pub const MAX_TARGET_INPUT: usize = 64 * 1024;
pub const MAX_PLAINTEXT_OUTPUT: usize = 128 * 1024;
pub const MAX_CONTROL_OUTPUT: usize = 128 * 1024;
pub const MAX_ENCODED_OUTPUT: usize = 128 * 1024;
/// Original tcprelay buffer minus tls1.2_ticket_auth:5 and either auth_aes128:9.
const AUTH_BUFFER_SIZE: usize = 32_768 - 5 - 9;
/// Empty protocol_param uses 64 in the pinned auth.py:set_server_info.
const MAX_CLIENTS_PER_PRINCIPAL: usize = 64;
const MAX_PRINCIPALS_PER_GENERATION: usize = MAX_USERS + 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("runtime_session_configuration_invalid")]
    Configuration,
    #[error("runtime_session_listener_changed")]
    ListenerChanged,
    #[error("runtime_session_identity_unmapped")]
    Identity,
    #[error("runtime_session_identity_changed")]
    IdentityChanged,
    #[error("runtime_session_generation_mismatch")]
    Generation,
    #[error("runtime_session_limit_exceeded")]
    Limit,
    #[error("runtime_session_not_authenticated")]
    NotAuthenticated,
    #[error("runtime_session_input_finished")]
    InputFinished,
    #[error("runtime_session_closed")]
    Closed,
    #[error("runtime_session_input_truncated")]
    Truncated,
    #[error("runtime_session_obfs:{0}")]
    Obfs(#[from] jz_ssr_obfs::Error),
    #[error("runtime_session_cipher:{0}")]
    Cipher(#[from] jz_ssr_cipher::CipherError),
    #[error("runtime_session_auth:{0}")]
    Auth(#[from] jz_ssr_auth::AuthError),
}

struct IdentityMap {
    ordinary: Option<u32>,
    users: BTreeSet<u32>,
    hosts: BTreeMap<Vec<u8>, u32>,
}

/// Clones share replay state; refresh only replaces the account snapshot.
/// Deliberately no Debug or Serialize for keys or host-to-account mappings.
#[derive(Clone)]
pub struct ListenerSecurity {
    key: CipherKey,
    protocol: AuthProtocol,
    mode: MultiUserMode,
    port: u16,
    source_user_id: Option<u32>,
    generation: u64,
    obfs: jz_ssr_obfs::Server,
    shared_auth: Arc<SharedAuthState>,
    auth: AuthServer,
    identities: Arc<IdentityMap>,
}

impl ListenerSecurity {
    pub fn new(
        listener: &ListenerConfig,
        users: &BTreeMap<u32, UserConfig>,
        generation: u64,
        started_at_unix: u32,
    ) -> Result<Self, SessionError> {
        validate_listener(listener)?;
        let protocol = AuthProtocol::parse(&listener.settings.protocol)?;
        let key = CipherKey::from_password(
            StreamMethod::parse(&listener.settings.method)?,
            listener.password.as_bytes(),
        )?;
        let shared_auth = Arc::new(SharedAuthState::new(
            generation,
            MAX_PRINCIPALS_PER_GENERATION,
            MAX_CLIENTS_PER_PRINCIPAL,
        )?);
        let obfs =
            jz_ssr_obfs::Server::new(&listener.settings.obfs, key.as_bytes(), started_at_unix)?;
        let (auth, identities) = account_snapshot(
            protocol,
            listener.mode,
            listener.source_user_id,
            listener.port,
            &key,
            generation,
            shared_auth.clone(),
            users,
        )?;
        Ok(Self {
            key,
            protocol,
            mode: listener.mode,
            port: listener.port,
            source_user_id: listener.source_user_id,
            generation,
            obfs,
            shared_auth,
            auth,
            identities: Arc::new(identities),
        })
    }

    /// Preserve listener generation and both replay caches. Existing sessions
    /// retain the old immutable account snapshot: the runtime revokes their
    /// AccountMeter before side effects when an account changes or disappears.
    /// An ordinary listener password/method/protocol/port change requires a new listener.
    pub fn refresh_users(&self, users: &BTreeMap<u32, UserConfig>) -> Result<Self, SessionError> {
        let (auth, identities) = account_snapshot(
            self.protocol,
            self.mode,
            self.source_user_id,
            self.port,
            &self.key,
            self.generation,
            self.shared_auth.clone(),
            users,
        )?;
        Ok(Self {
            key: self.key.clone(),
            protocol: self.protocol,
            mode: self.mode,
            port: self.port,
            source_user_id: self.source_user_id,
            generation: self.generation,
            obfs: self.obfs.clone(),
            shared_auth: self.shared_auth.clone(),
            auth,
            identities: Arc::new(identities),
        })
    }

    pub fn new_tcp_session(&self, tcp_mss: usize) -> Result<SessionCodec, SessionError> {
        let sizing = FrameSizing::new(tcp_mss, AUTH_BUFFER_SIZE)?;
        Ok(SessionCodec {
            listener: self.clone(),
            obfs: self.obfs.session(),
            decryptor: TcpDecryptor::new(&self.key),
            encryptor: TcpEncryptor::new(&self.key)?,
            auth: None,
            sizing,
            host_user: None,
            user_id: None,
            input_finished: false,
            failed: false,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn decode_udp(&self, wire: &[u8]) -> Result<DecodedUdp, SessionError> {
        if wire.len() > jz_ssr_cipher::MAX_UDP_PACKET_BYTES {
            return Err(SessionError::Limit);
        }
        let datagram = jz_ssr_cipher::decrypt_udp(&self.key, wire)?;
        let decoded = self.auth.decode_udp(&datagram)?;
        if decoded.generation != self.generation {
            return Err(SessionError::Generation);
        }
        let user_id = match (self.mode, decoded.principal) {
            (MultiUserMode::Ordinary, AuthPrincipal::PortKey) => {
                self.identities.ordinary.ok_or(SessionError::Identity)?
            }
            (MultiUserMode::Host | MultiUserMode::Protocol, AuthPrincipal::User(id))
                if self.identities.users.contains(&id) =>
            {
                id
            }
            _ => return Err(SessionError::Identity),
        };
        Ok(DecodedUdp {
            user_id,
            plaintext: decoded.payload,
        })
    }

    /// Existing SSR UDP responses are authenticated with the port key even for
    /// multi-user listeners. Caller already owns the destination/account lease.
    pub fn encode_udp(&self, payload: &[u8]) -> Result<Vec<u8>, SessionError> {
        let authenticated = self.auth.encode_udp(payload)?;
        Ok(jz_ssr_cipher::encrypt_udp(&self.key, &authenticated)?)
    }
}

fn validate_listener(listener: &ListenerConfig) -> Result<(), SessionError> {
    if listener.kind != ListenerKind::Ssr
        || listener.port == 0
        || listener.password.is_empty()
        || listener.password.len() > 1024
        || AuthProtocol::parse(&listener.settings.protocol).is_err()
        || listener.settings.obfs != jz_ssr_obfs::METHOD
        || !listener.settings.protocol_param.is_empty()
        || !listener.settings.obfs_param.is_empty()
    {
        return Err(SessionError::Configuration);
    }
    StreamMethod::parse(&listener.settings.method)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn account_snapshot(
    protocol: AuthProtocol,
    mode: MultiUserMode,
    source: Option<u32>,
    port: u16,
    key: &CipherKey,
    generation: u64,
    shared: Arc<SharedAuthState>,
    users: &BTreeMap<u32, UserConfig>,
) -> Result<(AuthServer, IdentityMap), SessionError> {
    if users.len() > MAX_USERS {
        return Err(SessionError::Limit);
    }
    let mut identities = IdentityMap {
        ordinary: None,
        users: BTreeSet::new(),
        hosts: BTreeMap::new(),
    };
    let mut credentials = Vec::new();
    if mode == MultiUserMode::Ordinary {
        let id = source.ok_or(SessionError::Identity)?;
        let account = users.get(&id).ok_or(SessionError::Identity)?;
        validate_account(id, account)?;
        if account.port != port
            || account.settings.method != key.method().name()
            || account.settings.protocol != protocol.name()
            || account.settings.obfs != jz_ssr_obfs::METHOD
            || !account.settings.protocol_param.is_empty()
            || !account.settings.obfs_param.is_empty()
            || CipherKey::from_password(key.method(), account.password.as_bytes())?.as_bytes()
                != key.as_bytes()
        {
            return Err(SessionError::ListenerChanged);
        }
        identities.ordinary = Some(id);
        identities.users.insert(id);
    } else {
        credentials.reserve(users.len());
        for (&id, account) in users {
            validate_account(id, account)?;
            credentials.push(UserCredential::for_protocol(
                id,
                &account.password,
                protocol,
            )?);
            identities.users.insert(id);
            if mode == MultiUserMode::Host {
                let host = account.mu_host.as_bytes();
                if host.is_empty()
                    || host.len() > 253
                    || host.contains(&b':')
                    || !host.is_ascii()
                    || host
                        .iter()
                        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
                    || identities.hosts.insert(host.to_vec(), id).is_some()
                {
                    return Err(SessionError::Configuration);
                }
            }
        }
    }
    let auth = AuthServer::new_with_protocol(
        protocol,
        generation,
        PortMode::from_is_multi_user(mode.as_u8())?,
        key.clone(),
        credentials,
        MAX_USERS,
        shared,
        FrameSizing::new(1460, AUTH_BUFFER_SIZE)?,
    )?;
    Ok((auth, identities))
}

fn validate_account(id: u32, account: &UserConfig) -> Result<(), SessionError> {
    if id == 0
        || id > i32::MAX as u32
        || account.id != id
        || account.password.is_empty()
        || account.password.len() > 1024
    {
        return Err(SessionError::Configuration);
    }
    Ok(())
}

/// No payload or account-bearing output implements Debug or Serialize.
pub struct DecodedTcp {
    pub control: Vec<u8>,
    pub plaintext: Vec<u8>,
    pub user_id: Option<u32>,
}

pub struct DecodedUdp {
    pub user_id: u32,
    pub plaintext: Vec<u8>,
}

pub struct SessionCodec {
    listener: ListenerSecurity,
    obfs: jz_ssr_obfs::Session,
    decryptor: TcpDecryptor,
    encryptor: TcpEncryptor,
    auth: Option<TcpAuthSession>,
    sizing: FrameSizing,
    host_user: Option<u32>,
    user_id: Option<u32>,
    input_finished: bool,
    failed: bool,
}

impl SessionCodec {
    pub fn generation(&self) -> u64 {
        self.listener.generation
    }
    pub fn user_id(&self) -> Option<u32> {
        self.user_id
    }

    pub fn receive(&mut self, wire: &[u8], now: AuthTime) -> Result<DecodedTcp, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        if self.input_finished {
            return Err(SessionError::InputFinished);
        }
        let result = self.receive_inner(wire, now);
        if result.is_err() {
            self.fail();
        }
        result
    }

    fn receive_inner(&mut self, wire: &[u8], now: AuthTime) -> Result<DecodedTcp, SessionError> {
        if wire.len() > MAX_WIRE_INPUT {
            return Err(SessionError::Limit);
        }
        let received = self.obfs.receive(wire, now.unix_seconds)?;
        if let Some(host) = received.server_name {
            if self.listener.mode == MultiUserMode::Host {
                let host = host
                    .as_bytes()
                    .split(|byte| *byte == b':')
                    .next()
                    .ok_or(SessionError::Identity)?;
                self.host_user = self.listener.identities.hosts.get(host).copied();
            }
        }
        let mut control = Vec::new();
        let mut plaintext = Vec::new();
        append_bounded(&mut control, &received.sendback, MAX_CONTROL_OUTPUT)?;
        for encrypted in received
            .ciphertext
            .chunks(jz_ssr_cipher::MAX_STREAM_INPUT_BYTES)
        {
            let clear = self.decryptor.decrypt(encrypted)?;
            if self.auth.is_none() {
                let Some(iv) = self.decryptor.recv_iv() else {
                    continue;
                };
                self.auth = Some(
                    self.listener
                        .auth
                        .new_tcp_session_with_sizing(iv, self.sizing)?,
                );
            }
            for part in clear.chunks(jz_ssr_auth::MAX_INPUT_BYTES) {
                let decoded = self
                    .auth
                    .as_mut()
                    .ok_or(SessionError::Truncated)?
                    .decode(part, now)?;
                if decoded.generation != self.generation() {
                    return Err(SessionError::Generation);
                }
                if let Some(principal) = decoded.principal {
                    let id = self.map_principal(principal)?;
                    match self.user_id {
                        Some(previous) if previous != id => {
                            return Err(SessionError::IdentityChanged)
                        }
                        None => self.user_id = Some(id),
                        _ => {}
                    }
                } else if !decoded.payload.is_empty() || decoded.send_back {
                    return Err(SessionError::NotAuthenticated);
                }
                if !decoded.payload.is_empty() && self.user_id.is_none() {
                    return Err(SessionError::NotAuthenticated);
                }
                append_bounded(&mut plaintext, &decoded.payload, MAX_PLAINTEXT_OUTPUT)?;
                // Mapping must succeed before generating authenticated controls.
                if decoded.send_back {
                    if self.user_id.is_none() {
                        return Err(SessionError::NotAuthenticated);
                    }
                    let reply = self.encode_authenticated(&[], now.unix_seconds)?;
                    append_bounded(&mut control, &reply, MAX_CONTROL_OUTPUT)?;
                }
            }
        }
        Ok(DecodedTcp {
            control,
            plaintext,
            user_id: self.user_id,
        })
    }

    fn map_principal(&self, principal: AuthPrincipal) -> Result<u32, SessionError> {
        let identities = &self.listener.identities;
        match (self.listener.mode, principal) {
            (MultiUserMode::Ordinary, AuthPrincipal::PortKey) => {
                identities.ordinary.ok_or(SessionError::Identity)
            }
            (MultiUserMode::Host, AuthPrincipal::PortKey) => {
                self.host_user.ok_or(SessionError::Identity)
            }
            (MultiUserMode::Host, AuthPrincipal::User(id))
                if self.host_user == Some(id) && identities.users.contains(&id) =>
            {
                Ok(id)
            }
            (MultiUserMode::Protocol, AuthPrincipal::User(id))
                if identities.users.contains(&id) =>
            {
                Ok(id)
            }
            _ => Err(SessionError::Identity),
        }
    }

    /// Only target payload belongs here. Empty target payload emits nothing;
    /// authenticated empty replies are generated internally as control output.
    pub fn encode_target(
        &mut self,
        payload: &[u8],
        unix_seconds: u32,
    ) -> Result<Vec<u8>, SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        if self.user_id.is_none() {
            return Err(SessionError::NotAuthenticated);
        }
        if payload.len() > MAX_TARGET_INPUT {
            self.fail();
            return Err(SessionError::Limit);
        }
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        let result = self.encode_authenticated(payload, unix_seconds);
        if result.is_err() {
            self.fail();
        }
        result
    }

    fn encode_authenticated(
        &mut self,
        payload: &[u8],
        unix_seconds: u32,
    ) -> Result<Vec<u8>, SessionError> {
        let authenticated = self
            .auth
            .as_mut()
            .ok_or(SessionError::NotAuthenticated)?
            .encode(payload)?;
        let mut output = Vec::new();
        for part in authenticated.chunks(jz_ssr_cipher::MAX_STREAM_INPUT_BYTES) {
            let encrypted = self.encryptor.encrypt(part)?;
            for part in encrypted.chunks(jz_ssr_obfs::MAX_INPUT_BYTES) {
                append_bounded(
                    &mut output,
                    &self.obfs.encode(part, unix_seconds)?,
                    MAX_ENCODED_OUTPUT,
                )?;
            }
        }
        Ok(output)
    }

    /// Valid upstream half-close is idempotent and preserves downstream encode.
    /// Partial obfs records, IV or auth frames terminate the session instead.
    pub fn finish_input(&mut self) -> Result<(), SessionError> {
        if self.failed {
            return Err(SessionError::Closed);
        }
        if self.input_finished {
            return Ok(());
        }
        let result = (|| {
            self.obfs.finish_receive()?;
            if self.decryptor.recv_iv().is_none() || self.user_id.is_none() {
                return Err(SessionError::Truncated);
            }
            self.auth
                .as_mut()
                .ok_or(SessionError::Truncated)?
                .finish_input()?;
            Ok(())
        })();
        if result.is_err() {
            self.fail();
        } else {
            self.input_finished = true;
        }
        result
    }

    fn fail(&mut self) {
        self.failed = true;
        if let Some(auth) = self.auth.as_mut() {
            auth.close();
        }
    }
}

fn append_bounded(output: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), SessionError> {
    if output
        .len()
        .checked_add(bytes.len())
        .filter(|size| *size <= limit)
        .is_none()
    {
        return Err(SessionError::Limit);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests;
