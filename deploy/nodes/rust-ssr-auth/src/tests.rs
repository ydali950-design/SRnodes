use super::*;
use jz_ssr_cipher::{
    aes128_cbc_encrypt_block, decrypt_udp, encrypt_udp, AesCfbMethod, StreamMethod, TcpDecryptor,
    TcpEncryptor,
};

const IV: [u8; 16] = [7; 16];
const UNIX: u32 = 1_700_000_000;
fn now(tick: u64) -> AuthTime {
    AuthTime {
        unix_seconds: UNIX,
        monotonic_seconds: tick,
    }
}
fn port_key() -> CipherKey {
    CipherKey::from_password(AesCfbMethod::Aes256Cfb, b"fixture-port-password").unwrap()
}
fn user_key() -> Vec<u8> {
    Md5::digest(b"fixture-user-password").to_vec()
}

fn server(mode: PortMode, capacity: usize) -> AuthServer {
    server_with_method(mode, capacity, StreamMethod::Aes256Cfb)
}

fn server_with_method(mode: PortMode, capacity: usize, method: StreamMethod) -> AuthServer {
    let users = if mode == PortMode::Ordinary {
        vec![]
    } else {
        vec![
            UserCredential::new(901, "fixture-user-password").unwrap(),
            UserCredential::new(902, "fixture-second-user-password").unwrap(),
        ]
    };
    AuthServer::new(
        7,
        mode,
        CipherKey::from_password(method, b"fixture-port-password").unwrap(),
        users,
        2,
        Arc::new(SharedAuthState::new(7, 3, capacity).unwrap()),
        FrameSizing::default(),
    )
    .unwrap()
}

// Synthetic framing helper, not an independent cryptographic reference.
fn handshake(
    uid: u32,
    key: &[u8],
    timestamp: u32,
    client: u32,
    connection: u32,
    payload: &[u8],
) -> Vec<u8> {
    handshake_for_transport(
        uid,
        key,
        timestamp,
        client,
        connection,
        payload,
        (&port_key(), &IV),
    )
}

fn handshake_for_transport(
    uid: u32,
    key: &[u8],
    timestamp: u32,
    client: u32,
    connection: u32,
    payload: &[u8],
    transport: (&CipherKey, &[u8]),
) -> Vec<u8> {
    let length = 35 + payload.len();
    let mut head = [0; 16];
    head[..4].copy_from_slice(&timestamp.to_le_bytes());
    head[4..8].copy_from_slice(&client.to_le_bytes());
    head[8..12].copy_from_slice(&connection.to_le_bytes());
    head[12..14].copy_from_slice(&(length as u16).to_le_bytes());
    let encrypted = aes128_cbc_encrypt_block(key, &head).unwrap();
    let mut header_key = transport.1.to_vec();
    header_key.extend_from_slice(transport.0.as_bytes());
    let mut bytes = vec![0x5a];
    bytes.extend_from_slice(&tag(&header_key, &bytes)[..6]);
    bytes.extend_from_slice(&uid.to_le_bytes());
    bytes.extend_from_slice(&encrypted);
    bytes.extend_from_slice(&tag(&header_key, &bytes[7..27])[..4]);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&tag(key, &bytes)[..4]);
    bytes
}

fn frame(key: &[u8], sequence: u32, payload: &[u8], extended: bool) -> Vec<u8> {
    let padding = if extended { vec![255, 3, 0] } else { vec![1] };
    let length = (8 + padding.len() + payload.len()) as u16;
    let mut packet_key = key.to_vec();
    packet_key.extend_from_slice(&sequence.to_le_bytes());
    let mut bytes = length.to_le_bytes().to_vec();
    bytes.extend_from_slice(&tag(&packet_key, &bytes)[..2]);
    bytes.extend(padding);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&tag(&packet_key, &bytes)[..4]);
    bytes
}

fn unpack_response(bytes: &[u8], key: &[u8], sequence: &mut u32) -> Vec<u8> {
    let mut position = 0;
    let mut output = Vec::new();
    while position < bytes.len() {
        let bytes = &bytes[position..];
        let length = read_u16(bytes);
        assert!((9..=8191).contains(&length));
        let mut packet_key = key.to_vec();
        packet_key.extend_from_slice(&sequence.to_le_bytes());
        verify(&packet_key, &bytes[..2], &bytes[2..4]).unwrap();
        verify(
            &packet_key,
            &bytes[..length - 4],
            &bytes[length - 4..length],
        )
        .unwrap();
        let span = if bytes[4] == 255 {
            read_u16(&bytes[5..7])
        } else {
            usize::from(bytes[4])
        };
        assert!(4 + span <= length - 4);
        output.extend_from_slice(&bytes[4 + span..length - 4]);
        *sequence = sequence.wrapping_add(1);
        position += length;
    }
    output
}

#[test]
fn fragmented_header_and_frames_preserve_authenticated_output() {
    let key = user_key();
    let mut bytes = handshake(901, &key, UNIX, 11, 22, b"first");
    bytes.extend(frame(&key, 1, b"second", true));
    bytes.extend(frame(&key, 2, b"", false));
    for split in 0..=bytes.len() {
        let mut session = server(PortMode::MultiUserByProtocol, 64)
            .new_tcp_session(IV)
            .unwrap();
        let first = session.decode(&bytes[..split], now(0)).unwrap();
        let second = session.decode(&bytes[split..], now(0)).unwrap();
        assert_eq!([first.payload, second.payload].concat(), b"firstsecond");
        assert!(first.send_back || second.send_back);
        assert_eq!(second.principal, Some(AuthPrincipal::User(901)));
        assert_eq!(second.generation, 7);
        session.finish_input().unwrap();
    }
    let mut session = server(PortMode::MultiUserByProtocol, 64)
        .new_tcp_session(IV)
        .unwrap();
    let mut output = Vec::new();
    for byte in bytes {
        output.extend(session.decode(&[byte], now(0)).unwrap().payload);
    }
    assert_eq!(output, b"firstsecond");
}

#[test]
fn ordinary_and_mode_one_have_separate_protocol_principals() {
    for mode in [PortMode::Ordinary, PortMode::MultiUserByObfs] {
        let mut session = server(mode, 64).new_tcp_session(IV).unwrap();
        let result = session
            .decode(
                &handshake(u32::MAX, port_key().as_bytes(), UNIX, 1, 1, b"data"),
                now(0),
            )
            .unwrap();
        assert_eq!(result.principal, Some(AuthPrincipal::PortKey));
    }
    let mut session = server(PortMode::MultiUserByObfs, 64)
        .new_tcp_session(IV)
        .unwrap();
    assert_eq!(
        session
            .decode(&handshake(901, &user_key(), UNIX, 1, 1, b"data"), now(0))
            .unwrap()
            .principal,
        Some(AuthPrincipal::User(901))
    );
    let mut strict = server(PortMode::MultiUserByProtocol, 64)
        .new_tcp_session(IV)
        .unwrap();
    assert!(matches!(
        strict.decode(
            &handshake(u32::MAX, port_key().as_bytes(), UNIX, 1, 1, b"data"),
            now(0)
        ),
        Err(AuthError::VerificationFailed)
    ));
    assert_eq!(strict.principal(), None);
}

#[test]
fn shared_queue_rejects_duplicates_and_caps_active_clients_per_user() {
    let server = server(PortMode::MultiUserByProtocol, 1);
    let bytes = handshake(901, &user_key(), UNIX, 1, 0, b"data");
    server
        .new_tcp_session(IV)
        .unwrap()
        .decode(&bytes, now(0))
        .unwrap();
    assert!(matches!(
        server.new_tcp_session(IV).unwrap().decode(&bytes, now(1)),
        Err(AuthError::ConnectionRejected)
    ));
    let next_client = handshake(901, &user_key(), UNIX, 2, 0, b"data");
    assert!(matches!(
        server
            .new_tcp_session(IV)
            .unwrap()
            .decode(&next_client, now(2)),
        Err(AuthError::ClientCapacity)
    ));
    // Same client/connection IDs belong to a different per-user queue.
    server
        .new_tcp_session(IV)
        .unwrap()
        .decode(
            &handshake(
                902,
                &Md5::digest(b"fixture-second-user-password"),
                UNIX,
                1,
                0,
                b"data",
            ),
            now(2),
        )
        .unwrap();
    // Duplicate attempts refresh the old queue at tick1; it expires at181.
    server
        .new_tcp_session(IV)
        .unwrap()
        .decode(&next_client, now(181))
        .unwrap();
}

#[test]
fn queue_uses_signed_front_and_does_not_regress_on_old_samples() {
    let shared = SharedAuthState::new(7, 3, 64).unwrap();
    shared.insert(AuthPrincipal::PortKey, 0, 0, 0).unwrap();
    shared.insert(AuthPrincipal::PortKey, 0, 1, 0).unwrap();
    assert_eq!(
        shared.insert(AuthPrincipal::PortKey, 0, 0, 1),
        Err(AuthError::ConnectionRejected)
    );
    shared.insert(AuthPrincipal::PortKey, 0, 2, 0).unwrap();
    assert_eq!(
        shared.insert(AuthPrincipal::PortKey, 0, 0x4000, 2),
        Err(AuthError::ConnectionRejected)
    );
    shared.insert(AuthPrincipal::PortKey, 0, 0, 182).unwrap();
}

#[test]
fn lock_order_does_not_turn_valid_clock_samples_into_failures() {
    let shared = Arc::new(SharedAuthState::new(7, 1, 1).unwrap());
    let (release, wait) = std::sync::mpsc::channel();
    let older = shared.clone();
    let thread = std::thread::spawn(move || {
        let sampled_before_newer_call = 199;
        wait.recv().unwrap();
        older.insert(AuthPrincipal::PortKey, 1, 2, sampled_before_newer_call)
    });
    shared.insert(AuthPrincipal::PortKey, 1, 1, 200).unwrap();
    release.send(()).unwrap();
    thread.join().unwrap().unwrap();
    assert_eq!(
        shared.insert(AuthPrincipal::PortKey, 2, 1, 379),
        Err(AuthError::ClientCapacity)
    );
    shared.insert(AuthPrincipal::PortKey, 2, 1, 380).unwrap();
}

#[test]
fn simultaneous_duplicate_admission_is_atomic() {
    let server = server(PortMode::MultiUserByProtocol, 64);
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|tick| {
            let server = server.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let bytes = handshake(901, &user_key(), UNIX, 5, 6, b"data");
                barrier.wait();
                server
                    .new_tcp_session(IV)
                    .unwrap()
                    .decode(&bytes, now(tick))
                    .map(|_| ())
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(AuthError::ConnectionRejected))
            .count(),
        7
    );
}

#[test]
fn principal_cap_spans_snapshots_without_evicting_existing_queues() {
    let shared = Arc::new(SharedAuthState::new(7, 1, 64).unwrap());
    let make = |uid| {
        AuthServer::new(
            7,
            PortMode::MultiUserByProtocol,
            port_key(),
            vec![UserCredential::new(uid, "fixture-user-password").unwrap()],
            1,
            shared.clone(),
            FrameSizing::default(),
        )
        .unwrap()
    };
    let first = make(901);
    first
        .new_tcp_session(IV)
        .unwrap()
        .decode(&handshake(901, &user_key(), UNIX, 1, 1, b"first"), now(0))
        .unwrap();
    let second = make(902);
    assert!(matches!(
        second
            .new_tcp_session(IV)
            .unwrap()
            .decode(&handshake(902, &user_key(), UNIX, 1, 1, b"new"), now(1)),
        Err(AuthError::PrincipalCapacity)
    ));
    assert!(matches!(
        first.new_tcp_session(IV).unwrap().decode(
            &handshake(901, &user_key(), UNIX, 1, 1, b"duplicate"),
            now(2)
        ),
        Err(AuthError::ConnectionRejected)
    ));
    first
        .new_tcp_session(IV)
        .unwrap()
        .decode(
            &handshake(901, &user_key(), UNIX, 1, 2, b"existing"),
            now(3),
        )
        .unwrap();
}

#[test]
fn time_window_and_verification_commit_no_identity_on_failure() {
    for offset in [-86_400_i64, 86_400] {
        let mut session = server(PortMode::MultiUserByProtocol, 64)
            .new_tcp_session(IV)
            .unwrap();
        session
            .decode(
                &handshake(
                    901,
                    &user_key(),
                    (i64::from(UNIX) + offset) as u32,
                    1,
                    1,
                    b"data",
                ),
                now(0),
            )
            .unwrap();
    }
    let server = server(PortMode::MultiUserByProtocol, 64);
    let mut expired = server.new_tcp_session(IV).unwrap();
    assert!(matches!(
        expired.decode(
            &handshake(901, &user_key(), UNIX - 86_401, 1, 1, b"data"),
            now(0)
        ),
        Err(AuthError::Timestamp)
    ));
    assert_eq!(expired.principal(), None);
    let valid = handshake(901, &user_key(), UNIX, 1, 1, b"data");
    let mut invalid = valid.clone();
    *invalid.last_mut().unwrap() ^= 1;
    let mut session = server.new_tcp_session(IV).unwrap();
    assert!(matches!(
        session.decode(&invalid, now(0)),
        Err(AuthError::VerificationFailed)
    ));
    assert_eq!(session.principal(), None);
    assert!(matches!(
        session.decode(&valid, now(0)),
        Err(AuthError::Closed)
    ));
    server
        .new_tcp_session(IV)
        .unwrap()
        .decode(&valid, now(0))
        .unwrap();
}

#[test]
fn incomplete_or_malformed_frames_fail_without_plaintext_fallback() {
    let mut session = server(PortMode::Ordinary, 64).new_tcp_session(IV).unwrap();
    session.decode(&[0], now(0)).unwrap();
    assert_eq!(session.finish_input(), Err(AuthError::InvalidFrame));
    let mut bytes = handshake(901, &user_key(), UNIX, 1, 1, b"authenticated-first");
    let mut broken = frame(&user_key(), 1, b"bad", false);
    *broken.last_mut().unwrap() ^= 1;
    bytes.extend(broken);
    let mut session = server(PortMode::MultiUserByProtocol, 64)
        .new_tcp_session(IV)
        .unwrap();
    assert!(matches!(
        session.decode(&bytes, now(0)),
        Err(AuthError::VerificationFailed)
    ));
    assert_eq!(session.principal(), None);
    assert_eq!(session.encode(b"no forwarding"), Err(AuthError::Closed));
}

#[test]
fn limits_reject_before_consumption_and_allow_maximum_initial_frame() {
    let mut session = server(PortMode::Ordinary, 64).new_tcp_session(IV).unwrap();
    assert!(matches!(
        session.decode(&vec![0; MAX_INPUT_BYTES + 1], now(0)),
        Err(AuthError::InputTooLarge)
    ));
    let payload = vec![0x55; MAX_AUTH_FRAME_BYTES - 35];
    let bytes = handshake(0, port_key().as_bytes(), UNIX, 1, 1, &payload);
    assert!(session
        .decode(&bytes[..bytes.len() - 1], now(0))
        .unwrap()
        .payload
        .is_empty());
    assert_eq!(
        session
            .decode(&bytes[bytes.len() - 1..], now(0))
            .unwrap()
            .payload,
        payload
    );
    session.finish_input().unwrap();
}

#[test]
fn response_frames_use_separate_sequences_and_include_empty_ack() {
    let mut session = server(PortMode::MultiUserByProtocol, 64)
        .new_tcp_session(IV)
        .unwrap();
    assert_eq!(session.encode(b"before"), Err(AuthError::NotAuthenticated));
    session
        .decode(&handshake(901, &user_key(), UNIX, 1, 1, b"data"), now(0))
        .unwrap();
    let mut sequence = 1;
    assert!(unpack_response(&session.encode(b"").unwrap(), &user_key(), &mut sequence).is_empty());
    assert_eq!(
        session.encode(&vec![0; MAX_INPUT_BYTES + 1]),
        Err(AuthError::InputTooLarge)
    );
    for length in [1, 900, 901, 1451, 8100, 8101, 16_200, MAX_INPUT_BYTES] {
        let payload = vec![0x5a; length];
        assert_eq!(
            unpack_response(
                &session.encode(&payload).unwrap(),
                &user_key(),
                &mut sequence
            ),
            payload
        );
    }
}

#[test]
fn authenticated_sequence_wrap_is_preserved_in_both_directions() {
    let mut session = server(PortMode::MultiUserByProtocol, 64)
        .new_tcp_session(IV)
        .unwrap();
    session
        .decode(&handshake(901, &user_key(), UNIX, 1, 1, b"start"), now(0))
        .unwrap();
    session.set_test_sequences(u32::MAX, u32::MAX);
    let mut bytes = frame(&user_key(), u32::MAX, b"last", false);
    bytes.extend(frame(&user_key(), 0, b"zero", false));
    assert_eq!(session.decode(&bytes, now(1)).unwrap().payload, b"lastzero");
    assert_eq!(
        session
            .decode(&frame(&user_key(), 1, b"one", false), now(1))
            .unwrap()
            .payload,
        b"one"
    );
    let mut sequence = u32::MAX;
    assert_eq!(
        unpack_response(
            &session.encode(b"last").unwrap(),
            &user_key(),
            &mut sequence
        ),
        b"last"
    );
    assert_eq!(sequence, 0);
    assert_eq!(
        unpack_response(
            &session.encode(b"zero").unwrap(),
            &user_key(),
            &mut sequence
        ),
        b"zero"
    );
    assert_eq!(sequence, 1);
}

#[test]
fn clean_upstream_eof_keeps_downstream_available_until_close() {
    let mut session = server(PortMode::MultiUserByProtocol, 64)
        .new_tcp_session(IV)
        .unwrap();
    session
        .decode(&handshake(901, &user_key(), UNIX, 1, 1, b"request"), now(0))
        .unwrap();
    session.finish_input().unwrap();
    session.finish_input().unwrap();
    assert!(matches!(
        session.decode(b"", now(1)),
        Err(AuthError::Closed)
    ));
    assert_eq!(session.principal(), Some(AuthPrincipal::User(901)));
    let mut sequence = 1;
    assert_eq!(
        unpack_response(
            &session.encode(b"response after EOF").unwrap(),
            &user_key(),
            &mut sequence
        ),
        b"response after EOF"
    );
    session.close();
    assert_eq!(session.principal(), None);
    assert_eq!(session.encode(b"closed"), Err(AuthError::Closed));
    assert_eq!(session.finish_input(), Err(AuthError::Closed));
}

#[test]
fn each_connection_uses_its_mss_and_effective_buffer_threshold() {
    let server = server(PortMode::MultiUserByProtocol, 64);
    for (connection, mss) in [(1, 700), (2, 1200)] {
        let mut session = server
            .new_tcp_session_with_sizing(IV, FrameSizing::new(mss, 32754).unwrap())
            .unwrap();
        session
            .decode(
                &handshake(901, &user_key(), UNIX, 1, connection, b"request"),
                now(0),
            )
            .unwrap();
        let mut sequence = 1;
        let payload = vec![0x5a; mss - 9];
        let output = session.encode(&payload).unwrap();
        assert_eq!(output.len(), mss);
        assert_eq!(output[4], 1);
        assert_eq!(
            unpack_response(&output, &user_key(), &mut sequence),
            payload
        );
        for length in [32753, 32754, 32767] {
            let payload = vec![0x5a; length];
            let output = session.encode(&payload).unwrap();
            assert_eq!(
                unpack_response(&output, &user_key(), &mut sequence),
                payload
            );
            if length >= 32754 {
                let mut offset = 0;
                while offset < output.len() {
                    assert_eq!(output[offset + 4], 1);
                    offset += read_u16(&output[offset..]);
                }
                assert_eq!(offset, output.len());
            }
        }
    }
}

#[test]
fn different_user_passwords_cannot_be_interchanged() {
    let second_key = Md5::digest(b"fixture-second-user-password");
    for mode in [PortMode::MultiUserByObfs, PortMode::MultiUserByProtocol] {
        let server = server(mode, 64);
        let mut wrong = server.new_tcp_session(IV).unwrap();
        if let Ok(output) = wrong.decode(&handshake(902, &user_key(), UNIX, 1, 1, b"wrong"), now(0))
        {
            // A different key can decode an incomplete length. It still must
            // publish no identity/data and reject final EOF.
            assert_eq!(output.principal, None);
            assert!(output.payload.is_empty());
        }
        assert_eq!(wrong.principal(), None);
        assert!(wrong.finish_input().is_err());
        assert_eq!(
            server
                .new_tcp_session(IV)
                .unwrap()
                .decode(&handshake(902, &second_key, UNIX, 1, 1, b"right"), now(0))
                .unwrap()
                .principal,
            Some(AuthPrincipal::User(902))
        );
        for (key, valid) in [(user_key(), false), (second_key.to_vec(), true)] {
            let mut packet = b"udp-second".to_vec();
            packet.extend_from_slice(&902_u32.to_le_bytes());
            packet.extend_from_slice(&tag(&key, &packet)[..4]);
            let result = server.decode_udp(&DecryptedDatagram {
                iv: IV.to_vec(),
                payload: packet,
            });
            if valid {
                let result = result.unwrap();
                assert_eq!(result.principal, AuthPrincipal::User(902));
                assert_eq!(result.payload, b"udp-second");
            } else {
                assert!(matches!(result, Err(AuthError::VerificationFailed)));
            }
        }
    }
}

#[test]
fn signed_frames_still_require_valid_padding_offsets() {
    for padding in [
        vec![0],
        vec![2],
        vec![255],
        vec![255, 2, 0],
        vec![255, 4, 0],
    ] {
        let mut session = server(PortMode::MultiUserByProtocol, 64)
            .new_tcp_session(IV)
            .unwrap();
        session
            .decode(&handshake(901, &user_key(), UNIX, 1, 1, b"start"), now(0))
            .unwrap();
        let mut packet_key = user_key();
        packet_key.extend_from_slice(&1_u32.to_le_bytes());
        let length = (8 + padding.len()) as u16;
        let mut bytes = length.to_le_bytes().to_vec();
        bytes.extend_from_slice(&tag(&packet_key, &bytes)[..2]);
        bytes.extend(padding);
        bytes.extend_from_slice(&tag(&packet_key, &bytes)[..4]);
        assert!(matches!(
            session.decode(&bytes, now(0)),
            Err(AuthError::InvalidFrame)
        ));
        assert_eq!(session.principal(), None);
    }
}

#[test]
fn udp_authentication_uses_user_request_key_and_port_response_key() {
    for mode in [
        PortMode::Ordinary,
        PortMode::MultiUserByObfs,
        PortMode::MultiUserByProtocol,
    ] {
        let server = server(mode, 64);
        let key = if mode == PortMode::Ordinary {
            port_key().as_bytes().to_vec()
        } else {
            user_key()
        };
        let mut packet = b"udp-body".to_vec();
        packet.extend_from_slice(&901_u32.to_le_bytes());
        packet.extend_from_slice(&tag(&key, &packet)[..4]);
        let result = server
            .decode_udp(&DecryptedDatagram {
                iv: IV.to_vec(),
                payload: packet.clone(),
            })
            .unwrap();
        assert_eq!(result.payload, b"udp-body");
        assert_eq!(result.generation, 7);
        assert_eq!(
            result.principal,
            if mode == PortMode::Ordinary {
                AuthPrincipal::PortKey
            } else {
                AuthPrincipal::User(901)
            }
        );
        let response = server.encode_udp(b"response").unwrap();
        verify(port_key().as_bytes(), &response[..8], &response[8..]).unwrap();
        *packet.last_mut().unwrap() ^= 1;
        assert!(matches!(
            server.decode_udp(&DecryptedDatagram {
                iv: IV.to_vec(),
                payload: packet
            }),
            Err(AuthError::VerificationFailed)
        ));
        for length in 0..8 {
            assert!(matches!(
                server.decode_udp(&DecryptedDatagram {
                    iv: IV.to_vec(),
                    payload: vec![0; length]
                }),
                Err(AuthError::InvalidFrame)
            ));
        }
    }
}

#[test]
fn udp_unknown_user_and_oversize_are_rejected() {
    let server = server(PortMode::MultiUserByObfs, 64);
    let mut packet = 999_u32.to_le_bytes().to_vec();
    packet.extend_from_slice(&tag(port_key().as_bytes(), &packet)[..4]);
    assert!(matches!(
        server.decode_udp(&DecryptedDatagram {
            iv: IV.to_vec(),
            payload: packet
        }),
        Err(AuthError::VerificationFailed)
    ));
    assert!(matches!(
        server.decode_udp(&DecryptedDatagram {
            iv: IV.to_vec(),
            payload: vec![0; MAX_UDP_PACKET_BYTES]
        }),
        Err(AuthError::InputTooLarge)
    ));
    assert_eq!(
        server.encode_udp(&vec![0; MAX_UDP_PACKET_BYTES - 19]),
        Err(AuthError::InputTooLarge)
    );
}

#[test]
fn configuration_generation_and_secret_errors_are_explicit() {
    assert_eq!(
        PortMode::from_is_multi_user(3),
        Err(AuthError::InvalidConfig)
    );
    assert!(UserCredential::new(0, "private").is_err());
    assert!(UserCredential::new(i32::MAX as u32 + 1, "private").is_err());
    assert!(UserCredential::new(1, &"x".repeat(MAX_PASSWORD_BYTES + 1)).is_err());
    assert!(SharedAuthState::new(1, 1, 0).is_err());
    assert!(SharedAuthState::new(1, 0, 64).is_err());
    let shared = Arc::new(SharedAuthState::new(1, 3, 64).unwrap());
    assert!(matches!(
        AuthServer::new(
            2,
            PortMode::Ordinary,
            port_key(),
            vec![],
            0,
            shared.clone(),
            FrameSizing::default()
        ),
        Err(AuthError::GenerationMismatch)
    ));
    assert!(matches!(
        AuthServer::new(
            1,
            PortMode::Ordinary,
            port_key(),
            vec![UserCredential::new(1, "private").unwrap()],
            1,
            shared.clone(),
            FrameSizing::default()
        ),
        Err(AuthError::InvalidConfig)
    ));
    assert!(matches!(
        AuthServer::new(
            1,
            PortMode::MultiUserByProtocol,
            port_key(),
            vec![
                UserCredential::new(1, "private").unwrap(),
                UserCredential::new(1, "other").unwrap()
            ],
            2,
            shared,
            FrameSizing::default()
        ),
        Err(AuthError::InvalidConfig)
    ));
    assert!(!AuthError::VerificationFailed
        .to_string()
        .contains("private"));
    assert!(FrameSizing::new(500, 32768).is_err());
    assert!(FrameSizing::new(1460, MAX_INPUT_BYTES + 1).is_err());
}

#[test]
fn exact_transport_iv_is_required_for_tcp_and_udp() {
    for method in [StreamMethod::Aes256Cfb, StreamMethod::ChaCha20Ietf] {
        let server = server_with_method(PortMode::Ordinary, 64, method);
        for length in 0..=32 {
            if length == method.iv_len() {
                assert!(server.new_tcp_session(vec![7; length]).is_ok());
                continue;
            }
            assert!(matches!(
                server.new_tcp_session(vec![7; length]),
                Err(AuthError::InvalidIvLength)
            ));
            assert!(matches!(
                server.decode_udp(&DecryptedDatagram {
                    iv: vec![7; length],
                    payload: vec![0; 8]
                }),
                Err(AuthError::InvalidIvLength)
            ));
        }
    }
}

#[test]
fn chacha20_nonce_is_bound_to_auth_in_full_stream_and_datagrams() {
    let method = StreamMethod::ChaCha20Ietf;
    let key = CipherKey::from_password(method, b"fixture-port-password").unwrap();
    let iv = [7; 12];
    for mode in [
        PortMode::Ordinary,
        PortMode::MultiUserByObfs,
        PortMode::MultiUserByProtocol,
    ] {
        let (auth_key, expected) = if mode == PortMode::Ordinary {
            (key.as_bytes().to_vec(), AuthPrincipal::PortKey)
        } else {
            (user_key(), AuthPrincipal::User(901))
        };
        let upload = b"synthetic-stream-payload";
        let mut auth_wire =
            handshake_for_transport(901, &auth_key, UNIX, 1, 1, upload, (&key, &iv));
        auth_wire.extend(frame(&auth_key, 1, b"second", false));
        let wire = TcpEncryptor::with_iv(&key, &iv)
            .unwrap()
            .encrypt(&auth_wire)
            .unwrap();
        for split in 0..=wire.len() {
            let server = server_with_method(mode, 64, method);
            let mut dec = TcpDecryptor::new(&key);
            let mut session = None;
            let mut clear = Vec::new();
            for part in [&wire[..split], &wire[split..]] {
                let plaintext = dec.decrypt(part).unwrap();
                if session.is_none() {
                    if let Some(iv) = dec.recv_iv() {
                        session = Some(server.new_tcp_session(iv).unwrap());
                    }
                }
                if let Some(session) = session.as_mut() {
                    clear.extend(session.decode(&plaintext, now(0)).unwrap().payload);
                } else {
                    assert!(plaintext.is_empty());
                }
            }
            let mut session = session.unwrap();
            assert_eq!(session.principal(), Some(expected));
            assert_eq!(clear, [upload.as_slice(), b"second"].concat());
            session.finish_input().unwrap();
            let response = session.encode(b"response").unwrap();
            let response_wire = TcpEncryptor::new(&key).unwrap().encrypt(&response).unwrap();
            let response_clear = TcpDecryptor::new(&key).decrypt(&response_wire).unwrap();
            assert_eq!(
                unpack_response(&response_clear, &auth_key, &mut 1),
                b"response"
            );
        }
        // Every nonce byte must participate in the original header HMAC input.
        for position in 0..12 {
            let mut wrong_iv = iv;
            wrong_iv[position] ^= 1;
            let server = server_with_method(mode, 64, method);
            let mut session = server.new_tcp_session(wrong_iv).unwrap();
            assert!(matches!(
                session.decode(&auth_wire, now(0)),
                Err(AuthError::VerificationFailed)
            ));
            assert_eq!(session.principal(), None);
        }
        let server = server_with_method(mode, 64, method);
        let mut request = b"udp".to_vec();
        request.extend_from_slice(&901_u32.to_le_bytes());
        request.extend_from_slice(&tag(&auth_key, &request)[..4]);
        let encrypted = encrypt_udp(&key, &request).unwrap();
        let result = server
            .decode_udp(&decrypt_udp(&key, &encrypted).unwrap())
            .unwrap();
        assert_eq!(result.principal, expected);
        assert_eq!(result.payload, b"udp");
        let max_payload = vec![0; MAX_UDP_PACKET_BYTES - 12 - 4];
        let response = server.encode_udp(&max_payload).unwrap();
        assert_eq!(
            encrypt_udp(&key, &response).unwrap().len(),
            MAX_UDP_PACKET_BYTES
        );
        assert_eq!(
            server.encode_udp(&vec![0; max_payload.len() + 1]),
            Err(AuthError::InputTooLarge)
        );
    }
}
