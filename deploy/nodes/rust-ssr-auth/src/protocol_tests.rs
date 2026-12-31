use super::*;
use jz_ssr_cipher::{aes128_cbc_encrypt_block_with_salt, decrypt_udp, encrypt_udp, StreamMethod};

const SHA1: AuthProtocol = AuthProtocol::Aes128Sha1;
const NOW: AuthTime = AuthTime {
    unix_seconds: 1_700_000_000,
    monotonic_seconds: 0,
};

fn server(protocol: AuthProtocol, mode: PortMode, method: StreamMethod) -> AuthServer {
    let credentials = if mode == PortMode::Ordinary {
        vec![]
    } else {
        vec![UserCredential::for_protocol(901, "fixture-user-password", protocol).unwrap()]
    };
    AuthServer::new_with_protocol(
        protocol,
        7,
        mode,
        CipherKey::from_password(method, b"fixture-port-password").unwrap(),
        credentials,
        1,
        Arc::new(SharedAuthState::new(7, 2, 64).unwrap()),
        FrameSizing::new(1460, 32754).unwrap(),
    )
    .unwrap()
}

// Synthetic SHA1-only helpers; the independent reference remains auth.py.
fn sha1_tag(key: &[u8], bytes: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

fn handshake(key: &CipherKey, user_key: &[u8], uid: u32, payload: &[u8]) -> Vec<u8> {
    let length = 35 + payload.len();
    let mut header = [0; 16];
    header[..4].copy_from_slice(&NOW.unix_seconds.to_le_bytes());
    header[4..8].copy_from_slice(&1_u32.to_le_bytes());
    header[8..12].copy_from_slice(&1_u32.to_le_bytes());
    header[12..14].copy_from_slice(&(length as u16).to_le_bytes());
    let encrypted =
        aes128_cbc_encrypt_block_with_salt(user_key, &header, b"auth_aes128_sha1").unwrap();
    let mut header_key = vec![7; key.method().iv_len()];
    header_key.extend_from_slice(key.as_bytes());
    let mut wire = vec![0x5a];
    wire.extend_from_slice(&sha1_tag(&header_key, &wire)[..6]);
    wire.extend_from_slice(&uid.to_le_bytes());
    wire.extend_from_slice(&encrypted);
    wire.extend_from_slice(&sha1_tag(&header_key, &wire[7..27])[..4]);
    wire.extend_from_slice(payload);
    wire.extend_from_slice(&sha1_tag(user_key, &wire)[..4]);
    wire
}

fn data_frame(key: &[u8], sequence: u32, payload: &[u8]) -> Vec<u8> {
    let mut packet_key = key.to_vec();
    packet_key.extend_from_slice(&sequence.to_le_bytes());
    let mut wire = ((payload.len() + 9) as u16).to_le_bytes().to_vec();
    wire.extend_from_slice(&sha1_tag(&packet_key, &wire)[..2]);
    wire.push(1);
    wire.extend_from_slice(payload);
    wire.extend_from_slice(&sha1_tag(&packet_key, &wire)[..4]);
    wire
}

fn response_payload(mut wire: &[u8], key: &[u8], sequence: &mut u32) -> Vec<u8> {
    let mut output = Vec::new();
    while !wire.is_empty() {
        let length = read_u16(&wire[..2]);
        let mut packet_key = key.to_vec();
        packet_key.extend_from_slice(&sequence.to_le_bytes());
        assert_eq!(&sha1_tag(&packet_key, &wire[..2])[..2], &wire[2..4]);
        assert_eq!(
            &sha1_tag(&packet_key, &wire[..length - 4])[..4],
            &wire[length - 4..length]
        );
        let padding = if wire[4] == 255 {
            read_u16(&wire[5..7])
        } else {
            usize::from(wire[4])
        };
        output.extend_from_slice(&wire[4 + padding..length - 4]);
        *sequence = sequence.wrapping_add(1);
        wire = &wire[length..];
    }
    output
}

#[test]
fn protocol_names_and_credentials_are_explicit() {
    for protocol in [AuthProtocol::Aes128Md5, SHA1] {
        assert_eq!(AuthProtocol::parse(protocol.name()), Ok(protocol));
        let listener = server(
            protocol,
            PortMode::MultiUserByProtocol,
            StreamMethod::Aes256Cfb,
        );
        assert_eq!(listener.protocol(), protocol);
        let other = if protocol == SHA1 {
            AuthProtocol::Aes128Md5
        } else {
            SHA1
        };
        assert!(matches!(
            AuthServer::new_with_protocol(
                protocol,
                7,
                PortMode::MultiUserByProtocol,
                listener.inner.key.clone(),
                vec![UserCredential::for_protocol(901, "fixture-user-password", other).unwrap()],
                1,
                Arc::new(SharedAuthState::new(7, 2, 64).unwrap()),
                FrameSizing::default(),
            ),
            Err(AuthError::InvalidConfig)
        ));
    }
    for name in [
        "",
        "AUTH_AES128_SHA1",
        "auth_aes128_sha1 ",
        "auth_aes128_sha1_compatible",
    ] {
        assert_eq!(
            AuthProtocol::parse(name),
            Err(AuthError::UnsupportedProtocol)
        );
    }
    let credential = UserCredential::for_protocol(901, "fixture-user-password", SHA1).unwrap();
    assert_eq!(credential.key.len(), 20);
    assert_eq!(
        credential.key.as_slice(),
        Sha1::digest(b"fixture-user-password").as_slice()
    );
    assert_eq!(
        UserCredential::new(901, "fixture-user-password")
            .unwrap()
            .key
            .len(),
        16
    );
    assert!(UserCredential::for_protocol(0, "fixture-user-password", SHA1).is_err());
}

#[test]
fn sha1_tcp_fragments_modes_transport_keys_and_half_close() {
    for method in [
        StreamMethod::Aes128Cfb,
        StreamMethod::Aes192Cfb,
        StreamMethod::Aes256Cfb,
        StreamMethod::ChaCha20Ietf,
    ] {
        for mode in [
            PortMode::Ordinary,
            PortMode::MultiUserByObfs,
            PortMode::MultiUserByProtocol,
        ] {
            let key = CipherKey::from_password(method, b"fixture-port-password").unwrap();
            let user_key = if mode == PortMode::Ordinary {
                key.as_bytes().to_vec()
            } else {
                Sha1::digest(b"fixture-user-password").to_vec()
            };
            let principal = if mode == PortMode::Ordinary {
                AuthPrincipal::PortKey
            } else {
                AuthPrincipal::User(901)
            };
            let mut wire = handshake(&key, &user_key, 901, b"first");
            wire.extend(data_frame(&user_key, 1, b"second"));
            for split in 0..=wire.len() {
                let listener = server(SHA1, mode, method);
                let mut session = listener.new_tcp_session(vec![7; method.iv_len()]).unwrap();
                let first = session.decode(&wire[..split], NOW).unwrap();
                if first.principal.is_none() {
                    assert!(first.payload.is_empty());
                }
                let second = session.decode(&wire[split..], NOW).unwrap();
                assert_eq!([first.payload, second.payload].concat(), b"firstsecond");
                assert_eq!(session.principal(), Some(principal));
                session.finish_input().unwrap();
                let mut sequence = 1;
                assert!(
                    response_payload(&session.encode(b"").unwrap(), &user_key, &mut sequence)
                        .is_empty()
                );
                assert_eq!(
                    response_payload(&session.encode(b"reply").unwrap(), &user_key, &mut sequence),
                    b"reply"
                );
            }
            let listener = server(SHA1, mode, method);
            let mut session = listener.new_tcp_session(vec![7; method.iv_len()]).unwrap();
            session.decode(&wire, NOW).unwrap();
            session.set_test_sequences(u32::MAX, u32::MAX);
            let frames = [
                data_frame(&user_key, u32::MAX, b"last"),
                data_frame(&user_key, 0, b"zero"),
            ]
            .concat();
            assert_eq!(session.decode(&frames, NOW).unwrap().payload, b"lastzero");
            let mut sequence = u32::MAX;
            assert_eq!(
                response_payload(&session.encode(b"last").unwrap(), &user_key, &mut sequence),
                b"last"
            );
            assert_eq!(
                response_payload(&session.encode(b"zero").unwrap(), &user_key, &mut sequence),
                b"zero"
            );
        }
    }
}

#[test]
fn sha1_udp_request_user_key_response_port_key_and_limits() {
    for method in [
        StreamMethod::Aes128Cfb,
        StreamMethod::Aes192Cfb,
        StreamMethod::Aes256Cfb,
        StreamMethod::ChaCha20Ietf,
    ] {
        for mode in [
            PortMode::Ordinary,
            PortMode::MultiUserByObfs,
            PortMode::MultiUserByProtocol,
        ] {
            let listener = server(SHA1, mode, method);
            let user_key = if mode == PortMode::Ordinary {
                listener.inner.key.as_bytes().to_vec()
            } else {
                Sha1::digest(b"fixture-user-password").to_vec()
            };
            for size in [0, 1, MAX_UDP_PACKET_BYTES - method.iv_len() - 8] {
                let payload = vec![0x53; size];
                let mut request = payload.clone();
                request.extend_from_slice(&901_u32.to_le_bytes());
                request.extend_from_slice(&sha1_tag(&user_key, &request)[..4]);
                let encrypted = encrypt_udp(&listener.inner.key, &request).unwrap();
                let clear = decrypt_udp(&listener.inner.key, &encrypted).unwrap();
                let decoded = listener.decode_udp(&clear).unwrap();
                assert_eq!(decoded.payload, payload);
                let response = listener.encode_udp(&payload).unwrap();
                assert_eq!(&response[..size], payload);
                assert_eq!(
                    &response[size..],
                    &sha1_tag(listener.inner.key.as_bytes(), &payload)[..4]
                );
            }
            let max_response = vec![0; MAX_UDP_PACKET_BYTES - method.iv_len() - 4];
            assert_eq!(
                listener.encode_udp(&max_response).unwrap().len() + method.iv_len(),
                MAX_UDP_PACKET_BYTES
            );
            assert_eq!(
                listener.encode_udp(&vec![0; max_response.len() + 1]),
                Err(AuthError::InputTooLarge)
            );
        }
    }
}

#[test]
fn sha1_wrong_protocol_user_password_and_iv_publish_no_identity() {
    let method = StreamMethod::ChaCha20Ietf;
    let key = CipherKey::from_password(method, b"fixture-port-password").unwrap();
    let user_key = Sha1::digest(b"fixture-user-password").to_vec();
    let wire = handshake(&key, &user_key, 901, b"private-payload");
    let md5 = server(
        AuthProtocol::Aes128Md5,
        PortMode::MultiUserByProtocol,
        method,
    );
    let mut session = md5.new_tcp_session([7; 12]).unwrap();
    assert_eq!(
        session.decode(&wire, NOW).err(),
        Some(AuthError::VerificationFailed)
    );
    assert_eq!(session.principal(), None);
    for position in 0..12 {
        let listener = server(SHA1, PortMode::MultiUserByProtocol, method);
        let mut iv = [7; 12];
        iv[position] ^= 1;
        let mut session = listener.new_tcp_session(iv).unwrap();
        assert_eq!(
            session.decode(&wire, NOW).err(),
            Some(AuthError::VerificationFailed)
        );
        assert_eq!(session.principal(), None);
    }
    for (uid, password) in [
        (903, "fixture-user-password"),
        (901, "fixture-wrong-user-password"),
    ] {
        let listener = server(SHA1, PortMode::MultiUserByProtocol, method);
        let wrong_key = Sha1::digest(password.as_bytes()).to_vec();
        let wire = handshake(&key, &wrong_key, uid, b"private-payload");
        let mut session = listener.new_tcp_session([7; 12]).unwrap();
        if let Ok(output) = session.decode(&wire, NOW) {
            assert!(output.payload.is_empty());
            assert!(output.principal.is_none());
            assert!(session.finish_input().is_err());
        }
        assert_eq!(session.principal(), None);
        let mut packet = b"private-payload".to_vec();
        packet.extend_from_slice(&uid.to_le_bytes());
        packet.extend_from_slice(&sha1_tag(&wrong_key, &packet)[..4]);
        assert_eq!(
            listener
                .decode_udp(&DecryptedDatagram {
                    iv: vec![7; 12],
                    payload: packet
                })
                .err(),
            Some(AuthError::VerificationFailed)
        );
    }
}
