//! Offline fixture only. The credentials/IV/time below are deliberately fixed
//! synthetic values; this binary accepts no real keys or runtime configuration.
use std::io::{self, Read};
use std::sync::Arc;

use jz_ssr_auth::{
    AuthPrincipal, AuthProtocol, AuthServer, AuthTime, FrameSizing, PortMode, SharedAuthState,
    UserCredential,
};
use jz_ssr_cipher::{
    decrypt_udp, encrypt_udp, CipherKey, DecryptedDatagram, StreamMethod, TcpDecryptor,
    TcpEncryptor, MAX_STREAM_INPUT_BYTES,
};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_CHUNKS: usize = 4096;
const MAX_RESPONSES: usize = 16;
const MAX_TOTAL_INPUT: usize = 131_072;
const MAX_TOTAL_RESPONSE: usize = 65_536;
const NOW: AuthTime = AuthTime {
    unix_seconds: 1_700_000_000,
    monotonic_seconds: 0,
};

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Tcp {
        mode: u8,
        #[serde(default = "default_protocol")]
        protocol: String,
        #[serde(default = "default_method")]
        method: String,
        #[serde(default)]
        wire: bool,
        chunks_hex: Vec<String>,
        responses_hex: Vec<String>,
        finish_input: bool,
    },
    Udp {
        mode: u8,
        #[serde(default = "default_protocol")]
        protocol: String,
        #[serde(default = "default_method")]
        method: String,
        #[serde(default)]
        wire: bool,
        packet_hex: String,
        response_hex: String,
    },
}

fn default_method() -> String {
    "aes-256-cfb".to_owned()
}

fn default_protocol() -> String {
    "auth_aes128_md5".to_owned()
}

fn server(mode: u8, key: &CipherKey, protocol: AuthProtocol) -> Result<AuthServer, ()> {
    let mode = PortMode::from_is_multi_user(mode).map_err(|_| ())?;
    let credentials = if mode == PortMode::Ordinary {
        vec![]
    } else {
        vec![
            UserCredential::for_protocol(901, "fixture-user-password", protocol).map_err(|_| ())?,
            UserCredential::for_protocol(902, "fixture-second-user-password", protocol)
                .map_err(|_| ())?,
        ]
    };
    AuthServer::new_with_protocol(
        protocol,
        7,
        mode,
        key.clone(),
        credentials,
        2,
        Arc::new(SharedAuthState::new(7, 3, 64).map_err(|_| ())?),
        // tcprelay:32768 - tls1.2_ticket_auth:5 - either auth_aes128 protocol:9.
        FrameSizing::new(1460, 32754).map_err(|_| ())?,
    )
    .map_err(|_| ())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2) || value.len() > MAX_TOTAL_INPUT * 2 {
        return Err(());
    }
    fn nibble(value: u8) -> Result<u8, ()> {
        match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            b'A'..=b'F' => Ok(value - b'A' + 10),
            _ => Err(()),
        }
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    output
}

fn principal(value: Option<AuthPrincipal>) -> Value {
    match value {
        None => Value::Null,
        Some(AuthPrincipal::PortKey) => json!({"kind":"port_key"}),
        Some(AuthPrincipal::User(uid)) => json!({"kind":"user","user_id":uid}),
    }
}

fn decode_many(values: Vec<String>, limit: usize, max_bytes: usize) -> Result<Vec<Vec<u8>>, ()> {
    if values.len() > limit {
        return Err(());
    }
    let mut total = 0_usize;
    values
        .into_iter()
        .map(|value| {
            let bytes = decode_hex(&value)?;
            total = total.checked_add(bytes.len()).ok_or(())?;
            if total > max_bytes {
                return Err(());
            }
            Ok(bytes)
        })
        .collect()
}

fn execute(request: Request) -> Result<Value, ()> {
    match request {
        Request::Tcp {
            mode,
            protocol,
            method,
            wire,
            chunks_hex,
            responses_hex,
            finish_input,
        } => {
            let chunks = decode_many(chunks_hex, MAX_CHUNKS, MAX_TOTAL_INPUT)?;
            let responses = decode_many(responses_hex, MAX_RESPONSES, MAX_TOTAL_RESPONSE)?;
            let key = CipherKey::from_password(
                StreamMethod::parse(&method).map_err(|_| ())?,
                b"fixture-port-password",
            )
            .map_err(|_| ())?;
            let server = server(mode, &key, AuthProtocol::parse(&protocol).map_err(|_| ())?)?;
            let mut decryptor = TcpDecryptor::new(&key);
            let mut encryptor = TcpEncryptor::new(&key).map_err(|_| ())?;
            let mut session = if wire {
                None
            } else {
                Some(
                    server
                        .new_tcp_session(vec![7; key.method().iv_len()])
                        .map_err(|_| ())?,
                )
            };
            let mut received = Vec::new();
            let mut encoded = Vec::new();
            let mut error = None;
            for chunk in chunks {
                let clear = if wire {
                    match decryptor.decrypt(&chunk) {
                        Ok(clear) => clear,
                        Err(failure) => {
                            error = Some(failure.to_string());
                            break;
                        }
                    }
                } else {
                    chunk
                };
                if session.is_none() {
                    if let Some(iv) = decryptor.recv_iv() {
                        session = Some(server.new_tcp_session(iv).map_err(|_| ())?);
                    } else {
                        received.push(json!({"generation":7,"principal":null,"payload_hex":"","send_back":false}));
                        continue;
                    }
                }
                match session.as_mut().ok_or(())?.decode(&clear, NOW) {
                    Ok(output) => received.push(json!({
                        "generation":output.generation,
                        "principal":principal(output.principal),
                        "payload_hex":encode_hex(&output.payload),
                        "send_back":output.send_back
                    })),
                    Err(failure) => {
                        error = Some(failure.to_string());
                        break;
                    }
                }
            }
            if error.is_none() && finish_input {
                if let Err(failure) = session.as_mut().ok_or(())?.finish_input() {
                    error = Some(failure.to_string());
                }
            }
            if error.is_none() {
                for response in responses {
                    match session.as_mut().ok_or(())?.encode(&response) {
                        Ok(bytes) => {
                            let bytes = if wire {
                                let mut output = Vec::new();
                                for chunk in bytes.chunks(MAX_STREAM_INPUT_BYTES) {
                                    output.extend(encryptor.encrypt(chunk).map_err(|_| ())?);
                                }
                                output
                            } else {
                                bytes
                            };
                            encoded.push(encode_hex(&bytes));
                        }
                        Err(failure) => {
                            error = Some(failure.to_string());
                            break;
                        }
                    }
                }
            }
            Ok(json!({"received":received,"encoded_hex":encoded,"error":error}))
        }
        Request::Udp {
            mode,
            protocol,
            method,
            wire,
            packet_hex,
            response_hex,
        } => {
            let packet = decode_hex(&packet_hex)?;
            let response = decode_hex(&response_hex)?;
            if response.len() > MAX_TOTAL_RESPONSE {
                return Err(());
            }
            let key = CipherKey::from_password(
                StreamMethod::parse(&method).map_err(|_| ())?,
                b"fixture-port-password",
            )
            .map_err(|_| ())?;
            let server = server(mode, &key, AuthProtocol::parse(&protocol).map_err(|_| ())?)?;
            let datagram = if wire {
                decrypt_udp(&key, &packet).map_err(|_| ())?
            } else {
                DecryptedDatagram {
                    iv: vec![7; key.method().iv_len()],
                    payload: packet,
                }
            };
            match server.decode_udp(&datagram) {
                Ok(output) => match server.encode_udp(&response) {
                    Ok(encoded) => {
                        let encoded = if wire {
                            encrypt_udp(&key, &encoded).map_err(|_| ())?
                        } else {
                            encoded
                        };
                        Ok(json!({
                            "generation":output.generation,
                            "principal":principal(Some(output.principal)),
                            "payload_hex":encode_hex(&output.payload),
                            "encoded_hex":encode_hex(&encoded),
                            "error":null
                        }))
                    }
                    Err(failure) => Ok(json!({"error":failure.to_string()})),
                },
                Err(failure) => Ok(json!({"error":failure.to_string()})),
            }
        }
    }
}

fn run() -> Result<Value, ()> {
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_JSON_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| ())?;
    if input.len() > MAX_JSON_BYTES {
        return Err(());
    }
    let request = serde_json::from_slice(&input).map_err(|_| ())?;
    execute(request)
}

fn main() {
    match run() {
        Ok(output) => println!("{output}"),
        Err(()) => {
            println!("{}", json!({"error":"fixture_request_invalid"}));
            std::process::exit(2);
        }
    }
}
