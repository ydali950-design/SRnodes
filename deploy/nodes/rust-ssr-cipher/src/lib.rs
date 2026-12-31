// Copyright 2012-2015 clowwindy (legacy wire behavior).
// Copyright 2015 breakwa11 (auth_aes128 header behavior).
// Adaptation licensed under Apache-2.0; see NOTICE.md.

//! Bounded adapters for the pinned SSR server's AES-CFB/ChaCha20-IETF transport and
//! auth_aes128 headers. Authentication is performed by the protocol layer;
//! successful decryption alone never authorizes forwarding.

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use base64::Engine;
use chacha20::{cipher::StreamCipher, ChaCha20};
use md5::{Digest, Md5};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Legacy AES-CFB IV length; use StreamMethod::iv_len for transport sizing.
pub const IV_LEN: usize = 16;
pub const CHACHA20_IETF_IV_LEN: usize = 12;
/// Per-call limit, not a connection lifetime limit. Callers split larger reads.
pub const MAX_STREAM_INPUT_BYTES: usize = 64 * 1024;
/// Internal wire-packet bound; the relay must also respect its socket limits.
pub const MAX_UDP_PACKET_BYTES: usize = 65_535;
pub const MAX_PASSWORD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamMethod {
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    ChaCha20Ietf,
}

/// Compatibility alias for existing AES callers. New code uses StreamMethod.
pub type AesCfbMethod = StreamMethod;

impl StreamMethod {
    pub fn parse(name: &str) -> Result<Self, CipherError> {
        match name {
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "aes-192-cfb" => Ok(Self::Aes192Cfb),
            "aes-256-cfb" => Ok(Self::Aes256Cfb),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf),
            _ => Err(CipherError::UnsupportedMethod),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Cfb => "aes-128-cfb",
            Self::Aes192Cfb => "aes-192-cfb",
            Self::Aes256Cfb => "aes-256-cfb",
            Self::ChaCha20Ietf => "chacha20-ietf",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Cfb => 16,
            Self::Aes192Cfb => 24,
            Self::Aes256Cfb | Self::ChaCha20Ietf => 32,
        }
    }

    pub fn iv_len(self) -> usize {
        match self {
            Self::Aes128Cfb | Self::Aes192Cfb | Self::Aes256Cfb => IV_LEN,
            Self::ChaCha20Ietf => CHACHA20_IETF_IV_LEN,
        }
    }
}

/// Fixed categories only: no method input, key, IV, password or payload.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum CipherError {
    #[error("ssr_cipher_method_unsupported")]
    UnsupportedMethod,
    #[error("ssr_cipher_auth_salt_unsupported")]
    UnsupportedAuthSalt,
    #[error("ssr_cipher_key_length_invalid")]
    InvalidKeyLength,
    #[error("ssr_cipher_iv_length_invalid")]
    InvalidIvLength,
    #[error("ssr_cipher_password_too_large")]
    PasswordTooLarge,
    #[error("ssr_cipher_input_too_large")]
    InputTooLarge,
    #[error("ssr_cipher_datagram_truncated")]
    TruncatedDatagram,
    #[error("ssr_cipher_random_failed")]
    RandomFailed,
    #[error("ssr_cipher_block_invalid")]
    InvalidBlock,
    #[error("ssr_cipher_stream_exhausted")]
    StreamExhausted,
}

/// Derived keys have no Debug or Serialize implementation and wipe on drop.
#[derive(Clone)]
pub struct CipherKey {
    method: StreamMethod,
    bytes: Zeroizing<[u8; 32]>,
}

impl CipherKey {
    pub fn from_password(method: StreamMethod, password: &[u8]) -> Result<Self, CipherError> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Err(CipherError::PasswordTooLarge);
        }
        Ok(Self {
            method,
            bytes: legacy_key(password, method.key_len()),
        })
    }

    /// Imports an already-derived key; it never interprets these bytes as a password.
    pub fn from_bytes(method: StreamMethod, bytes: &[u8]) -> Result<Self, CipherError> {
        if bytes.len() != method.key_len() {
            return Err(CipherError::InvalidKeyLength);
        }
        let mut stored = Zeroizing::new([0; 32]);
        stored[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            method,
            bytes: stored,
        })
    }

    pub fn method(&self) -> StreamMethod {
        self.method
    }

    /// Required by the SSR auth/obfs layers. The caller must not log this slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.method.key_len()]
    }
}

// The server consumes only the key prefix of EVP_BytesToKey's output. Its IV
// suffix is discarded in favor of a fresh transport IV or the auth zero IV.
fn legacy_key(password: &[u8], key_len: usize) -> Zeroizing<[u8; 32]> {
    let mut result = Zeroizing::new([0; 32]);
    let mut previous = Zeroizing::new([0; 16]);
    let mut written = 0;
    while written < key_len {
        let mut digest = Md5::new();
        if written != 0 {
            digest.update(previous.as_slice());
        }
        digest.update(password);
        let mut block = digest.finalize();
        previous.copy_from_slice(&block);
        let take = (key_len - written).min(block.len());
        result[written..written + take].copy_from_slice(&block[..take]);
        block.as_mut_slice().zeroize();
        written += take;
    }
    result
}

enum EncryptState {
    Aes128(cfb_mode::BufEncryptor<Aes128>),
    Aes192(cfb_mode::BufEncryptor<Aes192>),
    Aes256(cfb_mode::BufEncryptor<Aes256>),
    ChaCha20(ChaCha20),
}

impl EncryptState {
    fn new(key: &CipherKey, iv: &[u8]) -> Result<Self, CipherError> {
        check_iv(key.method, iv)?;
        let invalid = |_| CipherError::InvalidKeyLength;
        match key.method {
            StreamMethod::Aes128Cfb => cfb_mode::BufEncryptor::new_from_slices(key.as_bytes(), iv)
                .map(Self::Aes128)
                .map_err(invalid),
            StreamMethod::Aes192Cfb => cfb_mode::BufEncryptor::new_from_slices(key.as_bytes(), iv)
                .map(Self::Aes192)
                .map_err(invalid),
            StreamMethod::Aes256Cfb => cfb_mode::BufEncryptor::new_from_slices(key.as_bytes(), iv)
                .map(Self::Aes256)
                .map_err(invalid),
            StreamMethod::ChaCha20Ietf => ChaCha20::new_from_slices(key.as_bytes(), iv)
                .map(Self::ChaCha20)
                .map_err(invalid),
        }
    }

    fn apply(&mut self, bytes: &mut [u8]) -> Result<(), CipherError> {
        match self {
            Self::Aes128(cipher) => cipher.encrypt(bytes),
            Self::Aes192(cipher) => cipher.encrypt(bytes),
            Self::Aes256(cipher) => cipher.encrypt(bytes),
            Self::ChaCha20(cipher) => {
                return cipher
                    .try_apply_keystream(bytes)
                    .map_err(|_| CipherError::StreamExhausted)
            }
        }
        Ok(())
    }
}

enum DecryptState {
    Aes128(cfb_mode::BufDecryptor<Aes128>),
    Aes192(cfb_mode::BufDecryptor<Aes192>),
    Aes256(cfb_mode::BufDecryptor<Aes256>),
    ChaCha20(ChaCha20),
}

impl DecryptState {
    fn new(key: &CipherKey, iv: &[u8]) -> Result<Self, CipherError> {
        check_iv(key.method, iv)?;
        let invalid = |_| CipherError::InvalidKeyLength;
        match key.method {
            StreamMethod::Aes128Cfb => cfb_mode::BufDecryptor::new_from_slices(key.as_bytes(), iv)
                .map(Self::Aes128)
                .map_err(invalid),
            StreamMethod::Aes192Cfb => cfb_mode::BufDecryptor::new_from_slices(key.as_bytes(), iv)
                .map(Self::Aes192)
                .map_err(invalid),
            StreamMethod::Aes256Cfb => cfb_mode::BufDecryptor::new_from_slices(key.as_bytes(), iv)
                .map(Self::Aes256)
                .map_err(invalid),
            StreamMethod::ChaCha20Ietf => ChaCha20::new_from_slices(key.as_bytes(), iv)
                .map(Self::ChaCha20)
                .map_err(invalid),
        }
    }

    fn apply(&mut self, bytes: &mut [u8]) -> Result<(), CipherError> {
        match self {
            Self::Aes128(cipher) => cipher.decrypt(bytes),
            Self::Aes192(cipher) => cipher.decrypt(bytes),
            Self::Aes256(cipher) => cipher.decrypt(bytes),
            Self::ChaCha20(cipher) => {
                return cipher
                    .try_apply_keystream(bytes)
                    .map_err(|_| CipherError::StreamExhausted)
            }
        }
        Ok(())
    }
}

pub struct TcpEncryptor {
    cipher: EncryptState,
    iv: Vec<u8>,
    iv_sent: bool,
}

impl TcpEncryptor {
    pub fn new(key: &CipherKey) -> Result<Self, CipherError> {
        let iv = random_iv(key.method)?;
        Self::with_iv(key, &iv)
    }

    /// Explicit IV for interoperability fixtures. A real connection must use a fresh IV.
    pub fn with_iv(key: &CipherKey, iv: &[u8]) -> Result<Self, CipherError> {
        check_iv(key.method, iv)?;
        let iv = iv.to_vec();
        Ok(Self {
            cipher: EncryptState::new(key, &iv)?,
            iv,
            iv_sent: false,
        })
    }

    pub fn iv(&self) -> &[u8] {
        &self.iv
    }

    pub fn encrypt(&mut self, input: &[u8]) -> Result<Vec<u8>, CipherError> {
        check_stream_size(input)?;
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let prefix = if self.iv_sent { 0 } else { self.iv.len() };
        let mut output = Vec::with_capacity(prefix + input.len());
        if prefix != 0 {
            output.extend_from_slice(&self.iv);
        }
        output.extend_from_slice(input);
        self.cipher.apply(&mut output[prefix..])?;
        self.iv_sent = true;
        Ok(output)
    }
}

pub struct TcpDecryptor {
    key: CipherKey,
    cipher: Option<DecryptState>,
    iv: Vec<u8>,
    iv_filled: usize,
}

impl TcpDecryptor {
    pub fn new(key: &CipherKey) -> Self {
        Self {
            key: key.clone(),
            cipher: None,
            iv: vec![0; key.method.iv_len()],
            iv_filled: 0,
        }
    }

    pub fn recv_iv(&self) -> Option<&[u8]> {
        (self.iv_filled == self.iv.len()).then_some(self.iv.as_slice())
    }

    /// Buffers at most 16 IV bytes. Incomplete IV and empty input produce no data.
    pub fn decrypt(&mut self, mut input: &[u8]) -> Result<Vec<u8>, CipherError> {
        check_stream_size(input)?;
        if input.is_empty() {
            return Ok(Vec::new());
        }
        if self.iv_filled < self.iv.len() {
            let take = (self.iv.len() - self.iv_filled).min(input.len());
            self.iv[self.iv_filled..self.iv_filled + take].copy_from_slice(&input[..take]);
            self.iv_filled += take;
            input = &input[take..];
            if self.iv_filled < self.iv.len() {
                return Ok(Vec::new());
            }
            self.cipher = Some(DecryptState::new(&self.key, &self.iv)?);
        }
        let mut output = input.to_vec();
        self.cipher
            .as_mut()
            .ok_or(CipherError::InvalidKeyLength)?
            .apply(&mut output)?;
        Ok(output)
    }
}

/// Contains plaintext; intentionally no Debug or Serialize implementation.
pub struct DecryptedDatagram {
    pub iv: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Empty datagrams still carry an IV, matching encrypt_all/encrypt_all_m.
pub fn encrypt_udp(key: &CipherKey, payload: &[u8]) -> Result<Vec<u8>, CipherError> {
    let iv_len = key.method.iv_len();
    if payload.len() > MAX_UDP_PACKET_BYTES - iv_len {
        return Err(CipherError::InputTooLarge);
    }
    let iv = random_iv(key.method)?;
    let mut cipher = EncryptState::new(key, &iv)?;
    let mut output = Vec::with_capacity(iv_len + payload.len());
    output.extend_from_slice(&iv);
    output.extend_from_slice(payload);
    cipher.apply(&mut output[iv_len..])?;
    Ok(output)
}

pub fn decrypt_udp(key: &CipherKey, packet: &[u8]) -> Result<DecryptedDatagram, CipherError> {
    let iv_len = key.method.iv_len();
    if packet.len() > MAX_UDP_PACKET_BYTES {
        return Err(CipherError::InputTooLarge);
    }
    if packet.len() < iv_len {
        return Err(CipherError::TruncatedDatagram);
    }
    let iv = packet[..iv_len].to_vec();
    let mut cipher = DecryptState::new(key, &iv)?;
    let mut payload = packet[iv_len..].to_vec();
    cipher.apply(&mut payload)?;
    Ok(DecryptedDatagram { iv, payload })
}

/// auth_aes128_md5 header only: derives from base64(user_key) plus the exact
/// protocol salt, applies an all-zero IV, and emits exactly one unpadded block.
pub fn aes128_cbc_encrypt_block(
    user_key: &[u8],
    block: &[u8; 16],
) -> Result<[u8; 16], CipherError> {
    aes128_cbc_encrypt_block_with_salt(user_key, block, b"auth_aes128_md5")
}

/// Exact auth_aes128_md5/auth_aes128_sha1 salts only. The legacy EVP key
/// derivation remains MD5 for both protocols; only the password suffix differs.
pub fn aes128_cbc_encrypt_block_with_salt(
    user_key: &[u8],
    block: &[u8; 16],
    salt: &[u8],
) -> Result<[u8; 16], CipherError> {
    let key = auth_header_key(user_key, salt)?;
    let mut output = *block;
    cbc::Encryptor::<Aes128>::new_from_slices(&key[..16], &[0; 16])
        .map_err(|_| CipherError::InvalidKeyLength)?
        .encrypt_padded_mut::<NoPadding>(&mut output, 16)
        .map_err(|_| CipherError::InvalidBlock)?;
    Ok(output)
}

pub fn aes128_cbc_decrypt_block(
    user_key: &[u8],
    block: &[u8; 16],
) -> Result<[u8; 16], CipherError> {
    aes128_cbc_decrypt_block_with_salt(user_key, block, b"auth_aes128_md5")
}

pub fn aes128_cbc_decrypt_block_with_salt(
    user_key: &[u8],
    block: &[u8; 16],
    salt: &[u8],
) -> Result<[u8; 16], CipherError> {
    let key = auth_header_key(user_key, salt)?;
    let mut output = *block;
    cbc::Decryptor::<Aes128>::new_from_slices(&key[..16], &[0; 16])
        .map_err(|_| CipherError::InvalidKeyLength)?
        .decrypt_padded_mut::<NoPadding>(&mut output)
        .map_err(|_| CipherError::InvalidBlock)?;
    Ok(output)
}

fn auth_header_key(user_key: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, CipherError> {
    let valid_length = match salt {
        b"auth_aes128_md5" => [16, 24, 32].contains(&user_key.len()),
        b"auth_aes128_sha1" => [16, 20, 24, 32].contains(&user_key.len()),
        _ => return Err(CipherError::UnsupportedAuthSalt),
    };
    if !valid_length {
        return Err(CipherError::InvalidKeyLength);
    }
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(user_key));
    let mut password = Zeroizing::new(Vec::with_capacity(encoded.len() + salt.len()));
    password.extend_from_slice(encoded.as_bytes());
    password.extend_from_slice(salt);
    Ok(legacy_key(&password, 16))
}

fn random_iv(method: StreamMethod) -> Result<Vec<u8>, CipherError> {
    let mut iv = vec![0; method.iv_len()];
    getrandom::fill(&mut iv).map_err(|_| CipherError::RandomFailed)?;
    Ok(iv)
}

fn check_iv(method: StreamMethod, iv: &[u8]) -> Result<(), CipherError> {
    if iv.len() != method.iv_len() {
        Err(CipherError::InvalidIvLength)
    } else {
        Ok(())
    }
}

fn check_stream_size(input: &[u8]) -> Result<(), CipherError> {
    if input.len() > MAX_STREAM_INPUT_BYTES {
        Err(CipherError::InputTooLarge)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
