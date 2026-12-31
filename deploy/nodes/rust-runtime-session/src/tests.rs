//! Synthetic composition fixtures adapted from the already verified codec
//! tests. These exercise composition, not an independent crypto implementation.
use super::*;
use hmac::{Hmac, Mac};
use jz_node_config::{AccessPolicy, ProtocolSettings};
use jz_ssr_cipher::aes128_cbc_encrypt_block_with_salt;
use md5::{Digest, Md5};
use sha1::Sha1;

const UNIX: u32 = 1_700_000_000;
const SESSION_ID: [u8; 32] = [0x33; 32];
const CCS: [u8; 6] = [0x14, 3, 3, 0, 1, 1];
const HOST: &[u8] = b"u901.example.test";

fn now() -> AuthTime {
    AuthTime {
        unix_seconds: UNIX,
        monotonic_seconds: 100,
    }
}

fn configuration(mode: MultiUserMode, method: &str) -> (ListenerConfig, BTreeMap<u32, UserConfig>) {
    let settings = ProtocolSettings {
        method: method.into(),
        protocol: "auth_aes128_md5".into(),
        protocol_param: String::new(),
        obfs: "tls1.2_ticket_auth".into(),
        obfs_param: String::new(),
    };
    let listener = ListenerConfig {
        source_user_id: if mode == MultiUserMode::Ordinary {
            Some(901)
        } else {
            None
        },
        port: 29001,
        password: "fixture-port-password".into(),
        mode,
        kind: ListenerKind::Ssr,
        settings: settings.clone(),
        policy: AccessPolicy::default(),
        bytes_per_second: 0.0,
    };
    let mut users = BTreeMap::new();
    for id in [901, 902] {
        users.insert(
            id,
            UserConfig {
                id,
                port: 29001 + (id - 901) as u16,
                password: if mode == MultiUserMode::Ordinary && id == 901 {
                    "fixture-port-password".into()
                } else {
                    format!("fixture-user-{id}-password")
                },
                settings: settings.clone(),
                policy: AccessPolicy::default(),
                bytes_per_second: 0.0,
                mu_host: format!("u{id}.example.test"),
            },
        );
    }
    (listener, users)
}

fn key(listener: &ListenerConfig) -> CipherKey {
    CipherKey::from_password(
        StreamMethod::parse(&listener.settings.method).unwrap(),
        listener.password.as_bytes(),
    )
    .unwrap()
}

fn md5_tag(key: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
    mac.update(bytes);
    mac.finalize().into_bytes().to_vec()
}

fn auth_tag(protocol: AuthProtocol, key: &[u8], bytes: &[u8]) -> Vec<u8> {
    match protocol {
        AuthProtocol::Aes128Md5 => md5_tag(key, bytes),
        AuthProtocol::Aes128Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap();
            mac.update(bytes);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn obfs_tag(key: &CipherKey, bytes: &[u8]) -> Vec<u8> {
    let mut authentication_key = key.as_bytes().to_vec();
    authentication_key.extend_from_slice(&SESSION_ID);
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&authentication_key).unwrap();
    mac.update(bytes);
    mac.finalize().into_bytes()[..10].to_vec()
}

fn vector(bytes: &[u8]) -> Vec<u8> {
    [
        (u16::try_from(bytes.len()).unwrap())
            .to_be_bytes()
            .as_slice(),
        bytes,
    ]
    .concat()
}

fn record(kind: u8, version: [u8; 2], bytes: &[u8]) -> Vec<u8> {
    [vec![kind, version[0], version[1]], vector(bytes)].concat()
}

fn hello(key: &CipherKey, nonce: u8, host: Option<&[u8]>) -> Vec<u8> {
    let mut authentication = UNIX.to_be_bytes().to_vec();
    authentication.extend_from_slice(&[nonce; 18]);
    authentication.extend_from_slice(&obfs_tag(key, &authentication));
    let mut payload = vec![3, 3];
    payload.extend_from_slice(&authentication);
    payload.push(32);
    payload.extend_from_slice(&SESSION_ID);
    payload.extend_from_slice(&[0, 2, 0xc0, 0x2f, 1, 0]);
    let extensions = if let Some(host) = host {
        let entry = [vec![0], vector(host)].concat();
        [vec![0, 0], vector(&vector(&entry))].concat()
    } else {
        Vec::new()
    };
    payload.extend(vector(&extensions));
    record(0x16, [3, 1], &[vec![1, 0], vector(&payload)].concat())
}

fn finished(key: &CipherKey) -> Vec<u8> {
    let mut output = CCS.to_vec();
    output.extend_from_slice(&[0x16, 3, 3, 0, 32]);
    output.extend_from_slice(&[0x55; 22]);
    output.extend_from_slice(&obfs_tag(key, &output));
    output
}

fn auth_handshake(
    key: &CipherKey,
    uid: u32,
    auth_key: &[u8],
    connection: u32,
    payload: &[u8],
) -> Vec<u8> {
    auth_handshake_for_protocol(
        AuthProtocol::Aes128Md5,
        key,
        uid,
        auth_key,
        connection,
        payload,
    )
}

fn auth_handshake_for_protocol(
    protocol: AuthProtocol,
    key: &CipherKey,
    uid: u32,
    auth_key: &[u8],
    connection: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut header = [0; 16];
    header[..4].copy_from_slice(&UNIX.to_le_bytes());
    header[4..8].copy_from_slice(&11u32.to_le_bytes());
    header[8..12].copy_from_slice(&connection.to_le_bytes());
    header[12..14].copy_from_slice(&u16::try_from(35 + payload.len()).unwrap().to_le_bytes());
    let encrypted =
        aes128_cbc_encrypt_block_with_salt(auth_key, &header, protocol.name().as_bytes()).unwrap();
    let mut header_key = vec![7; key.method().iv_len()];
    header_key.extend_from_slice(key.as_bytes());
    let mut output = vec![0x5a];
    output.extend_from_slice(&auth_tag(protocol, &header_key, &output)[..6]);
    output.extend_from_slice(&uid.to_le_bytes());
    output.extend_from_slice(&encrypted);
    output.extend_from_slice(&auth_tag(protocol, &header_key, &output[7..27])[..4]);
    output.extend_from_slice(payload);
    output.extend_from_slice(&auth_tag(protocol, auth_key, &output)[..4]);
    output
}

fn data_frame(auth_key: &[u8], sequence: u32, payload: &[u8]) -> Vec<u8> {
    let mut packet_key = auth_key.to_vec();
    packet_key.extend_from_slice(&sequence.to_le_bytes());
    let mut output = u16::try_from(9 + payload.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    output.extend_from_slice(&md5_tag(&packet_key, &output)[..2]);
    output.push(1);
    output.extend_from_slice(payload);
    output.extend_from_slice(&md5_tag(&packet_key, &output)[..4]);
    output
}

fn cipher_wire(
    listener: &ListenerConfig,
    host: Option<&[u8]>,
    nonce: u8,
    encrypted: &[u8],
) -> Vec<u8> {
    let key = key(listener);
    let mut output = hello(&key, nonce, host);
    output.extend(finished(&key));
    for chunk in encrypted.chunks(jz_ssr_obfs::MAX_RECORD_PAYLOAD) {
        output.extend(record(0x17, [3, 3], chunk));
    }
    output
}

fn clear_wire(listener: &ListenerConfig, host: Option<&[u8]>, nonce: u8, clear: &[u8]) -> Vec<u8> {
    let key = key(listener);
    let mut encryptor = TcpEncryptor::with_iv(&key, &vec![7; key.method().iv_len()]).unwrap();
    let mut encrypted = Vec::new();
    for chunk in clear.chunks(jz_ssr_cipher::MAX_STREAM_INPUT_BYTES) {
        encrypted.extend(encryptor.encrypt(chunk).unwrap());
    }
    cipher_wire(listener, host, nonce, &encrypted)
}

fn client_wire(
    listener: &ListenerConfig,
    host: Option<&[u8]>,
    uid: u32,
    auth_key: &[u8],
    nonce: u8,
    connection: u32,
    payload: &[u8],
) -> Vec<u8> {
    let clear = auth_handshake_for_protocol(
        AuthProtocol::parse(&listener.settings.protocol).unwrap(),
        &key(listener),
        uid,
        auth_key,
        connection,
        payload,
    );
    clear_wire(listener, host, nonce, &clear)
}

fn receive_chunks(session: &mut SessionCodec, wire: &[u8], chunk_size: usize) -> DecodedTcp {
    let mut output = DecodedTcp {
        control: Vec::new(),
        plaintext: Vec::new(),
        user_id: None,
    };
    for chunk in wire.chunks(chunk_size) {
        let received = session.receive(chunk, now()).unwrap();
        if received.user_id.is_none() {
            assert!(received.plaintext.is_empty());
        }
        output.control.extend(received.control);
        output.plaintext.extend(received.plaintext);
        output.user_id = received.user_id;
    }
    output
}

fn application_bytes(mut wire: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    while !wire.is_empty() {
        assert!(wire.len() >= 5);
        let length = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        assert!(wire.len() >= length + 5);
        if wire[0] == 0x17 {
            output.extend_from_slice(&wire[5..5 + length]);
        }
        wire = &wire[5 + length..];
    }
    output
}

fn decode_reply(
    decryptor: &mut TcpDecryptor,
    auth_key: &[u8],
    sequence: &mut u32,
    wire: &[u8],
) -> Vec<u8> {
    decode_reply_for_protocol(AuthProtocol::Aes128Md5, decryptor, auth_key, sequence, wire)
}

fn decode_reply_for_protocol(
    protocol: AuthProtocol,
    decryptor: &mut TcpDecryptor,
    auth_key: &[u8],
    sequence: &mut u32,
    wire: &[u8],
) -> Vec<u8> {
    let mut clear = Vec::new();
    for chunk in application_bytes(wire).chunks(jz_ssr_cipher::MAX_STREAM_INPUT_BYTES) {
        clear.extend(decryptor.decrypt(chunk).unwrap());
    }
    let mut bytes = clear.as_slice();
    let mut payload = Vec::new();
    while !bytes.is_empty() {
        let size = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
        assert!(size >= 9 && size <= bytes.len());
        let mut packet_key = auth_key.to_vec();
        packet_key.extend_from_slice(&sequence.to_le_bytes());
        assert_eq!(
            &auth_tag(protocol, &packet_key, &bytes[..2])[..2],
            &bytes[2..4]
        );
        assert_eq!(
            &auth_tag(protocol, &packet_key, &bytes[..size - 4])[..4],
            &bytes[size - 4..size]
        );
        let padding = if bytes[4] == 255 {
            usize::from(u16::from_le_bytes([bytes[5], bytes[6]]))
        } else {
            usize::from(bytes[4])
        };
        payload.extend_from_slice(&bytes[4 + padding..size - 4]);
        *sequence = sequence.wrapping_add(1);
        bytes = &bytes[size..];
    }
    payload
}

#[test]
fn all_supported_ciphers_compose_and_keep_controls_separate_from_target_data() {
    for method in ["aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "chacha20-ietf"] {
        let (listener, users) = configuration(MultiUserMode::Ordinary, method);
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        let key = key(&listener);
        // Arbitrary wire UID is never the billable UID on an ordinary listener.
        let wire = client_wire(&listener, None, 902, key.as_bytes(), 1, 22, b"upstream");
        let mut session = security.new_tcp_session(1460).unwrap();
        let decoded = receive_chunks(&mut session, &wire, 1);
        assert_eq!(decoded.user_id, Some(901));
        assert_eq!(session.user_id(), Some(901));
        assert_eq!(session.generation(), 7);
        assert_eq!(decoded.plaintext, b"upstream");
        assert!(!decoded.control.is_empty());
        let mut decryptor = TcpDecryptor::new(&key);
        let mut sequence = 1;
        assert!(decode_reply(
            &mut decryptor,
            key.as_bytes(),
            &mut sequence,
            &decoded.control
        )
        .is_empty());
        assert_eq!(sequence, 2);
        let response = session.encode_target(b"downstream", UNIX).unwrap();
        assert_eq!(
            decode_reply(&mut decryptor, key.as_bytes(), &mut sequence, &response),
            b"downstream"
        );
        assert!(session.encode_target(&[], UNIX).unwrap().is_empty());
    }
}

#[test]
fn host_mode_accepts_exact_host_with_port_and_both_authorized_principals() {
    let (listener, users) = configuration(MultiUserMode::Host, "chacha20-ietf");
    for user_principal in [false, true] {
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        let auth_key = if user_principal {
            Md5::digest(users[&901].password.as_bytes()).to_vec()
        } else {
            key(&listener).as_bytes().to_vec()
        };
        let uid = if user_principal { 901 } else { u32::MAX };
        let wire = client_wire(
            &listener,
            Some(b"u901.example.test:443"),
            uid,
            &auth_key,
            1,
            22,
            b"payload",
        );
        let mut session = security.new_tcp_session(1460).unwrap();
        let decoded = session.receive(&wire, now()).unwrap();
        assert_eq!(decoded.user_id, Some(901));
        assert_eq!(decoded.plaintext, b"payload");
    }
}

#[test]
fn host_mode_rejects_missing_wrong_case_or_mismatched_protocol_user() {
    let (listener, users) = configuration(MultiUserMode::Host, "aes-256-cfb");
    for (host, uid) in [
        (None, 901),
        (Some(b"U901.example.test".as_slice()), 901),
        (Some(HOST), 902),
    ] {
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        let auth_key = Md5::digest(users[&uid].password.as_bytes());
        let wire = client_wire(&listener, host, uid, &auth_key, 1, 22, b"must-not-escape");
        let mut session = security.new_tcp_session(1460).unwrap();
        assert_eq!(
            session.receive(&wire, now()).err(),
            Some(SessionError::Identity)
        );
        assert_eq!(session.user_id(), None);
        assert_eq!(
            session.encode_target(b"x", UNIX).err(),
            Some(SessionError::Closed)
        );
    }
}

#[test]
fn protocol_mode_requires_real_user_and_does_not_use_sni_for_billing() {
    let (listener, users) = configuration(MultiUserMode::Protocol, "aes-256-cfb");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let auth_key = Md5::digest(users[&901].password.as_bytes());
    let wire = client_wire(
        &listener,
        Some(b"unrelated.example.test"),
        901,
        &auth_key,
        1,
        22,
        b"payload",
    );
    let mut session = security.new_tcp_session(1460).unwrap();
    assert_eq!(session.receive(&wire, now()).unwrap().user_id, Some(901));
    let invalid = client_wire(
        &listener,
        None,
        u32::MAX,
        key(&listener).as_bytes(),
        2,
        23,
        b"must-not-escape",
    );
    let mut session = security.new_tcp_session(1460).unwrap();
    assert!(matches!(
        session.receive(&invalid, now()),
        Err(SessionError::Auth(_))
    ));
    assert_eq!(session.user_id(), None);
}

#[test]
fn all_two_part_splits_preserve_identity_control_order_and_payload() {
    let (listener, users) = configuration(MultiUserMode::Host, "chacha20-ietf");
    let auth_key = Md5::digest(users[&901].password.as_bytes());
    let wire = client_wire(
        &listener,
        Some(HOST),
        901,
        &auth_key,
        1,
        22,
        b"split-payload",
    );
    for split in 0..=wire.len() {
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        let mut session = security.new_tcp_session(1460).unwrap();
        let first = session.receive(&wire[..split], now()).unwrap();
        if first.user_id.is_none() {
            assert!(first.plaintext.is_empty());
        }
        let second = session.receive(&wire[split..], now()).unwrap();
        assert_eq!(
            [first.plaintext, second.plaintext].concat(),
            b"split-payload"
        );
        assert_eq!(second.user_id, Some(901));
        let control = [first.control, second.control].concat();
        assert_eq!(control[0], 0x16);
        let mut decryptor = TcpDecryptor::new(&key(&listener));
        let mut sequence = 1;
        assert!(decode_reply(&mut decryptor, &auth_key, &mut sequence, &control).is_empty());
    }
}

#[test]
fn obfs_hello_can_reply_before_auth_but_cannot_forward_plaintext() {
    let (listener, users) = configuration(MultiUserMode::Host, "aes-256-cfb");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let hello = hello(&key(&listener), 1, Some(HOST));
    let mut session = security.new_tcp_session(1460).unwrap();
    let decoded = session.receive(&hello, now()).unwrap();
    assert!(!decoded.control.is_empty());
    assert!(decoded.plaintext.is_empty());
    assert_eq!(decoded.user_id, None);
    assert_eq!(
        session.encode_target(b"x", UNIX).err(),
        Some(SessionError::NotAuthenticated)
    );
    let auth_key = Md5::digest(users[&901].password.as_bytes());
    let wire = client_wire(&listener, Some(HOST), 901, &auth_key, 1, 22, b"ok");
    assert_eq!(
        session
            .receive(&wire[hello.len()..], now())
            .unwrap()
            .plaintext,
        b"ok"
    );
}

#[test]
fn clean_upstream_half_close_preserves_downstream_and_rejects_new_input() {
    let (listener, users) = configuration(MultiUserMode::Ordinary, "chacha20-ietf");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let key = key(&listener);
    let wire = client_wire(&listener, None, u32::MAX, key.as_bytes(), 1, 22, b"request");
    let mut session = security.new_tcp_session(1460).unwrap();
    let decoded = session.receive(&wire, now()).unwrap();
    session.finish_input().unwrap();
    session.finish_input().unwrap();
    assert_eq!(
        session.receive(&[], now()).err(),
        Some(SessionError::InputFinished)
    );
    let response = session.encode_target(b"response-after-fin", UNIX).unwrap();
    let mut decryptor = TcpDecryptor::new(&key);
    let mut sequence = 1;
    assert!(decode_reply(
        &mut decryptor,
        key.as_bytes(),
        &mut sequence,
        &decoded.control
    )
    .is_empty());
    assert_eq!(
        decode_reply(&mut decryptor, key.as_bytes(), &mut sequence, &response),
        b"response-after-fin"
    );
}

#[test]
fn truncated_obfs_iv_or_auth_eof_is_terminal() {
    let (listener, users) = configuration(MultiUserMode::Ordinary, "chacha20-ietf");
    let key = key(&listener);
    let auth = auth_handshake(&key, u32::MAX, key.as_bytes(), 22, b"request");
    let inputs = [
        hello(&key, 1, None),
        cipher_wire(&listener, None, 1, &[7; 11]),
        clear_wire(&listener, None, 1, &auth[..auth.len() - 1]),
    ];
    for input in inputs {
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        let mut session = security.new_tcp_session(1460).unwrap();
        session.receive(&input, now()).unwrap();
        assert!(session.finish_input().is_err());
        assert_eq!(
            session.encode_target(b"x", UNIX).err(),
            Some(SessionError::Closed)
        );
    }
    let mut partial = auth;
    partial.extend_from_slice(&data_frame(key.as_bytes(), 1, b"next")[..4]);
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let mut session = security.new_tcp_session(1460).unwrap();
    assert_eq!(
        session
            .receive(&clear_wire(&listener, None, 1, &partial), now())
            .unwrap()
            .user_id,
        Some(901)
    );
    assert!(session.finish_input().is_err());
}

#[test]
fn refresh_preserves_obfs_and_auth_replay_state_and_generation() {
    let (listener, mut users) = configuration(MultiUserMode::Protocol, "aes-256-cfb");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let auth_key = Md5::digest(users[&901].password.as_bytes());
    let wire = client_wire(&listener, None, 901, &auth_key, 1, 22, b"one");
    let mut session = security.new_tcp_session(1460).unwrap();
    session.receive(&wire, now()).unwrap();
    drop(session);
    users.get_mut(&902).unwrap().password = "changed-synthetic-password".into();
    let refreshed = security.refresh_users(&users).unwrap();
    assert_eq!(refreshed.generation(), 7);
    let mut replay = refreshed.new_tcp_session(1460).unwrap();
    assert_eq!(
        replay.receive(&wire, now()).err(),
        Some(SessionError::Obfs(jz_ssr_obfs::Error::ReplayDetected))
    );
    let mut replay = refreshed.new_tcp_session(1460).unwrap();
    let wire = client_wire(&listener, None, 901, &auth_key, 2, 22, b"one");
    assert_eq!(
        replay.receive(&wire, now()).err(),
        Some(SessionError::Auth(
            jz_ssr_auth::AuthError::ConnectionRejected
        ))
    );
    let mut fresh = refreshed.new_tcp_session(1460).unwrap();
    let wire = client_wire(&listener, None, 901, &auth_key, 3, 23, b"new");
    assert_eq!(fresh.receive(&wire, now()).unwrap().plaintext, b"new");
}

#[test]
fn refreshed_snapshot_revokes_new_auth_and_old_sessions_keep_immutable_snapshot() {
    let (listener, mut users) = configuration(MultiUserMode::Protocol, "aes-256-cfb");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let auth_key = Md5::digest(users[&901].password.as_bytes());
    let mut existing = security.new_tcp_session(1460).unwrap();
    users.remove(&901);
    let refreshed = security.refresh_users(&users).unwrap();
    let wire = client_wire(&listener, None, 901, &auth_key, 1, 22, b"old-snapshot");
    assert_eq!(existing.receive(&wire, now()).unwrap().user_id, Some(901));
    // Runtime must revoke the old AccountMeter; this pure codec has no lease.
    let wire = client_wire(&listener, None, 901, &auth_key, 2, 23, b"denied");
    let mut new_session = refreshed.new_tcp_session(1460).unwrap();
    assert!(new_session.receive(&wire, now()).is_err());
    assert_eq!(new_session.user_id(), None);
}

#[test]
fn identity_cannot_be_changed_by_a_second_handshake() {
    let (listener, users) = configuration(MultiUserMode::Host, "aes-256-cfb");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let auth_key = Md5::digest(users[&901].password.as_bytes());
    let wire = client_wire(&listener, Some(HOST), 901, &auth_key, 1, 22, b"first");
    let mut session = security.new_tcp_session(1460).unwrap();
    session.receive(&wire, now()).unwrap();
    assert!(session
        .receive(
            &hello(&key(&listener), 2, Some(b"u902.example.test")),
            now()
        )
        .is_err());
    assert_eq!(session.user_id(), Some(901));
    assert_eq!(
        session.encode_target(b"x", UNIX).err(),
        Some(SessionError::Closed)
    );
}

fn udp_packet(listener: &ListenerConfig, uid: u32, auth_key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut clear = payload.to_vec();
    clear.extend_from_slice(&uid.to_le_bytes());
    clear.extend_from_slice(
        &auth_tag(
            AuthProtocol::parse(&listener.settings.protocol).unwrap(),
            auth_key,
            &clear,
        )[..4],
    );
    jz_ssr_cipher::encrypt_udp(&key(listener), &clear).unwrap()
}

#[test]
fn udp_maps_ordinary_to_port_account_and_multi_user_to_authenticated_uid() {
    for method in ["aes-256-cfb", "chacha20-ietf"] {
        for mode in [
            MultiUserMode::Ordinary,
            MultiUserMode::Host,
            MultiUserMode::Protocol,
        ] {
            let (listener, users) = configuration(mode, method);
            let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
            let key = key(&listener);
            let auth_key = if mode == MultiUserMode::Ordinary {
                key.as_bytes().to_vec()
            } else {
                Md5::digest(users[&901].password.as_bytes()).to_vec()
            };
            let uid = if mode == MultiUserMode::Ordinary {
                u32::MAX
            } else {
                901
            };
            let decoded = security
                .decode_udp(&udp_packet(&listener, uid, &auth_key, b"query"))
                .unwrap();
            assert_eq!(decoded.user_id, 901);
            assert_eq!(decoded.plaintext, b"query");
            let response =
                jz_ssr_cipher::decrypt_udp(&key, &security.encode_udp(b"reply").unwrap())
                    .unwrap()
                    .payload;
            assert_eq!(&response[..5], b"reply");
            assert_eq!(&response[5..], &md5_tag(key.as_bytes(), b"reply")[..4]);
        }
    }
}

#[test]
fn multi_user_udp_never_falls_back_to_port_key_or_an_unknown_uid() {
    for mode in [MultiUserMode::Host, MultiUserMode::Protocol] {
        let (listener, users) = configuration(mode, "chacha20-ietf");
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        for uid in [901, u32::MAX] {
            assert!(security
                .decode_udp(&udp_packet(
                    &listener,
                    uid,
                    key(&listener).as_bytes(),
                    b"denied"
                ))
                .is_err());
        }
    }
}

#[test]
fn ordinary_source_and_refresh_must_match_existing_listener_identity() {
    let (mut listener, mut users) = configuration(MultiUserMode::Ordinary, "aes-256-cfb");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    users.get_mut(&901).unwrap().bytes_per_second = 131072.0;
    assert_eq!(security.refresh_users(&users).unwrap().generation(), 7);
    users.get_mut(&901).unwrap().password = "changed-password".into();
    assert_eq!(
        security.refresh_users(&users).err(),
        Some(SessionError::ListenerChanged)
    );
    users.remove(&901);
    assert_eq!(
        security.refresh_users(&users).err(),
        Some(SessionError::Identity)
    );
    listener.source_user_id = None;
    assert_eq!(
        ListenerSecurity::new(&listener, &users, 7, UNIX).err(),
        Some(SessionError::Identity)
    );
}

#[test]
fn sha1_composes_all_ciphers_and_identity_modes_for_tcp_and_udp() {
    let protocol = AuthProtocol::Aes128Sha1;
    for method in ["aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "chacha20-ietf"] {
        for mode in [
            MultiUserMode::Ordinary,
            MultiUserMode::Host,
            MultiUserMode::Protocol,
        ] {
            let (mut listener, mut users) = configuration(mode, method);
            listener.settings.protocol = protocol.name().into();
            // MU account settings are independent of the carrier protocol.
            if mode == MultiUserMode::Ordinary {
                users.get_mut(&901).unwrap().settings.protocol = protocol.name().into();
            }
            let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
            let key = key(&listener);
            let auth_key = if mode == MultiUserMode::Ordinary {
                key.as_bytes().to_vec()
            } else {
                Sha1::digest(users[&901].password.as_bytes()).to_vec()
            };
            let uid = if mode == MultiUserMode::Ordinary {
                u32::MAX
            } else {
                901
            };
            let host = if mode == MultiUserMode::Host {
                Some(HOST)
            } else {
                None
            };
            let wire = client_wire(&listener, host, uid, &auth_key, 1, 22, b"sha1-upstream");
            let mut session = security.new_tcp_session(1460).unwrap();
            let received = receive_chunks(&mut session, &wire, 1);
            assert_eq!(received.user_id, Some(901));
            assert_eq!(received.plaintext, b"sha1-upstream");
            let mut decryptor = TcpDecryptor::new(&key);
            let mut sequence = 1;
            assert!(decode_reply_for_protocol(
                protocol,
                &mut decryptor,
                &auth_key,
                &mut sequence,
                &received.control
            )
            .is_empty());
            session.finish_input().unwrap();
            let response = session.encode_target(b"sha1-downstream", UNIX).unwrap();
            assert_eq!(
                decode_reply_for_protocol(
                    protocol,
                    &mut decryptor,
                    &auth_key,
                    &mut sequence,
                    &response
                ),
                b"sha1-downstream"
            );
            let datagram = udp_packet(&listener, uid, &auth_key, b"sha1-query");
            let decoded = security.decode_udp(&datagram).unwrap();
            assert_eq!(decoded.user_id, 901);
            assert_eq!(decoded.plaintext, b"sha1-query");
            let response =
                jz_ssr_cipher::decrypt_udp(&key, &security.encode_udp(b"sha1-reply").unwrap())
                    .unwrap()
                    .payload;
            assert_eq!(&response[..10], b"sha1-reply");
            assert_eq!(
                &response[10..],
                &auth_tag(protocol, key.as_bytes(), b"sha1-reply")[..4]
            );
        }
    }
}

#[test]
fn sha1_refresh_preserves_protocol_replay_state_and_revokes_removed_users() {
    let (mut listener, mut users) = configuration(MultiUserMode::Protocol, "chacha20-ietf");
    listener.settings.protocol = "auth_aes128_sha1".into();
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let auth_key = Sha1::digest(users[&901].password.as_bytes());
    let wire = client_wire(&listener, None, 901, &auth_key, 1, 22, b"first");
    let mut session = security.new_tcp_session(1460).unwrap();
    assert_eq!(session.receive(&wire, now()).unwrap().plaintext, b"first");
    let refreshed = security.refresh_users(&users).unwrap();
    assert_eq!(refreshed.protocol, AuthProtocol::Aes128Sha1);
    assert_eq!(refreshed.generation(), 7);
    let mut replay = refreshed.new_tcp_session(1460).unwrap();
    let wire = client_wire(&listener, None, 901, &auth_key, 2, 22, b"replay");
    assert_eq!(
        replay.receive(&wire, now()).err(),
        Some(SessionError::Auth(
            jz_ssr_auth::AuthError::ConnectionRejected
        ))
    );
    let mut fresh = refreshed.new_tcp_session(1460).unwrap();
    let wire = client_wire(&listener, None, 901, &auth_key, 3, 23, b"fresh");
    assert_eq!(fresh.receive(&wire, now()).unwrap().plaintext, b"fresh");
    users.remove(&901);
    let revoked = refreshed.refresh_users(&users).unwrap();
    let mut denied = revoked.new_tcp_session(1460).unwrap();
    let wire = client_wire(&listener, None, 901, &auth_key, 4, 24, b"denied");
    assert!(denied.receive(&wire, now()).is_err());
    assert_eq!(denied.user_id(), None);
    assert!(revoked
        .decode_udp(&udp_packet(&listener, 901, &auth_key, b"denied"))
        .is_err());
}

#[test]
fn ordinary_protocol_changes_require_replacing_the_listener() {
    for (original, replacement) in [
        ("auth_aes128_md5", "auth_aes128_sha1"),
        ("auth_aes128_sha1", "auth_aes128_md5"),
    ] {
        let (mut listener, mut users) = configuration(MultiUserMode::Ordinary, "chacha20-ietf");
        listener.settings.protocol = original.into();
        users.get_mut(&901).unwrap().settings.protocol = original.into();
        let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
        users.get_mut(&901).unwrap().settings.protocol = replacement.into();
        assert_eq!(
            security.refresh_users(&users).err(),
            Some(SessionError::ListenerChanged)
        );
        listener.settings.protocol = replacement.into();
        assert!(ListenerSecurity::new(&listener, &users, 8, UNIX).is_ok());
    }
}

#[test]
fn unsupported_settings_and_duplicate_hosts_are_explicit_errors() {
    let (listener, users) = configuration(MultiUserMode::Host, "aes-256-cfb");
    for parameter in ["protocol_param", "obfs_param"] {
        let mut listener = listener.clone();
        match parameter {
            "protocol_param" => listener.settings.protocol_param = "32".into(),
            _ => listener.settings.obfs_param = "example.test".into(),
        }
        assert_eq!(
            ListenerSecurity::new(&listener, &users, 7, UNIX).err(),
            Some(SessionError::Configuration)
        );
    }
    let mut users = users;
    users.get_mut(&902).unwrap().mu_host = "u901.example.test".into();
    assert_eq!(
        ListenerSecurity::new(&listener, &users, 7, UNIX).err(),
        Some(SessionError::Configuration)
    );
}

#[test]
fn layered_expansion_and_input_limits_remain_bounded() {
    let (listener, users) = configuration(MultiUserMode::Ordinary, "chacha20-ietf");
    let security = ListenerSecurity::new(&listener, &users, 7, UNIX).unwrap();
    let key = key(&listener);
    let mut rejected = security.new_tcp_session(1460).unwrap();
    assert_eq!(
        rejected.receive(&vec![0; MAX_WIRE_INPUT + 1], now()).err(),
        Some(SessionError::Limit)
    );
    let payload = vec![0x42; 65_500];
    let wire = client_wire(&listener, None, u32::MAX, key.as_bytes(), 1, 22, &payload);
    let mut session = security.new_tcp_session(1460).unwrap();
    assert_eq!(
        receive_chunks(&mut session, &wire, MAX_WIRE_INPUT).plaintext,
        payload
    );
    let response = session
        .encode_target(&vec![0x43; MAX_TARGET_INPUT], UNIX)
        .unwrap();
    assert!(response.len() <= MAX_ENCODED_OUTPUT);
    assert_eq!(
        session
            .encode_target(&vec![0; MAX_TARGET_INPUT + 1], UNIX)
            .err(),
        Some(SessionError::Limit)
    );
    assert_eq!(
        session.encode_target(b"x", UNIX).err(),
        Some(SessionError::Closed)
    );
}
