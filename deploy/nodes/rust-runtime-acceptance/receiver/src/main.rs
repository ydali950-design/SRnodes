//! Offline, synthetic-only receive-chain fixture. No sockets, paths or logs.
use std::collections::BTreeMap;
use std::io::{self, Read};

use jz_node_config::{
    AccessPolicy, ListenerConfig, ListenerKind, MultiUserMode, ProtocolSettings, UserConfig,
};
use jz_runtime_session::{AuthTime, ListenerSecurity};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

const MAX_WIRE: usize = 2 * 1024 * 1024;
const MAX_JSON: usize = 5 * 1024 * 1024;
const MAX_CHUNKS: usize = 4096;
const PATTERN: &[u8] = b"aes256-fixture-payload-";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    password: String,
    port: u16,
    target_port: u16,
    unix_seconds: u32,
    wire_hex: String,
    chunks: Vec<usize>,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
        self.wire_hex.zeroize();
    }
}

fn decode_hex(text: &str) -> Result<Zeroizing<Vec<u8>>, ()> {
    if text.len() > MAX_WIRE * 2 || text.is_empty() || !text.len().is_multiple_of(2) {
        return Err(());
    }
    fn digit(value: u8) -> Result<u8, ()> {
        match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            _ => Err(()),
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for pair in text.as_bytes().chunks_exact(2) {
        bytes.push((digit(pair[0])? << 4) | digit(pair[1])?);
    }
    Ok(bytes)
}

fn receive(request: &Request) -> Result<Value, ()> {
    if request.password.len() != 48
        || !request
            .password
            .bytes()
            .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
        || request.port == 0
        || request.target_port == 0
        || request.unix_seconds == 0
        || request.chunks.is_empty()
        || request.chunks.len() > MAX_CHUNKS
        || request
            .chunks
            .iter()
            .any(|size| !(1..=65_536).contains(size))
    {
        return Err(());
    }
    let wire = decode_hex(&request.wire_hex)?;
    if request.chunks.iter().sum::<usize>() != wire.len() {
        return Err(());
    }
    let settings = ProtocolSettings {
        method: "aes-256-cfb".into(),
        protocol: "auth_aes128_md5".into(),
        protocol_param: String::new(),
        obfs: "tls1.2_ticket_auth".into(),
        obfs_param: String::new(),
    };
    let listener = ListenerConfig {
        source_user_id: Some(1102),
        port: request.port,
        password: request.password.clone(),
        mode: MultiUserMode::Ordinary,
        kind: ListenerKind::Ssr,
        settings: settings.clone(),
        policy: AccessPolicy::default(),
        bytes_per_second: 0.0,
    };
    let users = BTreeMap::from([(
        1102,
        UserConfig {
            id: 1102,
            port: request.port,
            password: request.password.clone(),
            settings,
            policy: AccessPolicy::default(),
            bytes_per_second: 0.0,
            mu_host: "u1102.fixture.test".into(),
        },
    )]);
    let security =
        ListenerSecurity::new(&listener, &users, 1, request.unix_seconds).map_err(|_| ())?;
    let mut codec = security.new_tcp_session(1460).map_err(|_| ())?;
    let now = AuthTime {
        unix_seconds: request.unix_seconds,
        monotonic_seconds: 0,
    };
    let mut expected = vec![1, 127, 0, 0, 1];
    expected.extend_from_slice(&request.target_port.to_be_bytes());
    for _ in 0..8192 {
        expected.extend_from_slice(PATTERN);
    }
    let mut returned = 0usize;
    let mut first_difference = None;
    let mut submitted = 0;
    let mut reason = None;
    let mut failure_kind = "none";
    let mut input_finished = false;
    for &size in &request.chunks {
        let end = submitted + size;
        let result = codec.receive(&wire[submitted..end], now);
        submitted = end;
        match result {
            Ok(mut decoded) => {
                if !decoded.plaintext.is_empty() && decoded.user_id != Some(1102) {
                    reason = Some("receiver_identity_mismatch".to_string());
                    failure_kind = "protocol_rejected";
                    break;
                }
                for (index, byte) in decoded.plaintext.iter().enumerate() {
                    if first_difference.is_none() && expected.get(returned + index) != Some(byte) {
                        first_difference = Some(returned + index);
                    }
                }
                returned += decoded.plaintext.len();
                decoded.plaintext.zeroize();
                decoded.control.zeroize();
                if returned > MAX_WIRE {
                    reason = Some("receiver_output_limit".to_string());
                    failure_kind = "fixture_failed";
                    break;
                }
            }
            Err(error) => {
                reason = Some(error.to_string()); // SessionError has fixed codes only.
                failure_kind = if matches!(
                    reason.as_deref(),
                    Some("runtime_session_obfs:obfs_random_unavailable")
                        | Some("runtime_session_cipher:ssr_cipher_random_failed")
                        | Some("runtime_session_auth:ssr_auth_random_failed")
                        | Some("runtime_session_obfs:obfs_shared_state_unavailable")
                        | Some("runtime_session_auth:ssr_auth_state_unavailable")
                ) {
                    "fixture_failed"
                } else {
                    "protocol_rejected"
                };
                break;
            }
        }
    }
    if reason.is_none() {
        match codec.finish_input() {
            Ok(()) => input_finished = true,
            Err(error) => {
                reason = Some(error.to_string());
                failure_kind = "input_incomplete";
            }
        }
    }
    let matched = first_difference.unwrap_or(returned.min(expected.len()));
    let accepted = reason.is_none() && returned == expected.len() && first_difference.is_none();
    if failure_kind == "none" && !accepted {
        failure_kind = if first_difference.is_some() {
            "content_mismatch"
        } else {
            "content_incomplete"
        };
    }
    Ok(json!({
        "status": if failure_kind == "fixture_failed" { "fixture_failed" } else if accepted { "accepted" } else { "rejected" },
        "failure_kind": failure_kind,
        "reason": reason,
        "wire_bytes": wire.len(),
        "submitted_bytes": submitted,
        "returned_plaintext_bytes": returned,
        "matching_plaintext_bytes": matched,
        "payload_bytes_verified": matched.saturating_sub(7).min(PATTERN.len() * 8192),
        "first_difference": first_difference,
        "first_missing": if returned < expected.len() { Some(returned) } else { None },
        "input_finished": input_finished
    }))
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let result = (|| {
        let mut bytes = Zeroizing::new(Vec::new());
        io::stdin()
            .take(MAX_JSON as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() > MAX_JSON {
            return Err(());
        }
        let request: Request = serde_json::from_slice(&bytes).map_err(|_| ())?;
        receive(&request)
    })();
    match result {
        Ok(result) => println!("{result}"),
        Err(()) => {
            println!(
                "{}",
                json!({"status":"fixture_failed","reason":"receiver_request_invalid","failure_kind":"fixture_failed"})
            );
            std::process::exit(2);
        }
    }
}
