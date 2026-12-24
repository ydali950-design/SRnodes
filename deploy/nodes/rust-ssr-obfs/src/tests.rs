// Synthetic protocol fixtures only. Run on the authorized isolated test host.
use super::*;

const NOW: u32 = 1_700_100_000;
const KEY: [u8; 32] = [0x42; 32];
const SESSION_ID: [u8; 32] = [0x33; 32];

fn server() -> Server {
    Server::new(METHOD, &KEY, NOW).unwrap()
}

fn result_error<T>(result: Result<T, Error>) -> Error {
    match result {
        Err(error) => error,
        Ok(_) => panic!("expected a fixed protocol error"),
    }
}

fn client_mac(bytes: &[u8]) -> Vec<u8> {
    let key = [KEY.as_slice(), SESSION_ID.as_slice()].concat();
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key).unwrap();
    mac.update(bytes);
    mac.finalize().into_bytes()[..10].to_vec()
}

fn vector(bytes: &[u8]) -> Vec<u8> {
    [
        u16::try_from(bytes.len()).unwrap().to_be_bytes().as_slice(),
        bytes,
    ]
    .concat()
}

fn record(kind: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    [vec![kind, version[0], version[1]], vector(payload)].concat()
}

fn hello(timestamp: u32, nonce: u8, host: Option<&[u8]>) -> Vec<u8> {
    hello_with_extensions(timestamp, nonce, &sni_extensions(host))
}

fn sni_extensions(host: Option<&[u8]>) -> Vec<u8> {
    let mut extensions = Vec::new();
    // Unknown extension intentionally shifts SNI away from the old offset 48.
    extensions.extend_from_slice(&[0x12, 0x34, 0, 3, 1, 2, 3]);
    if let Some(host) = host {
        let entry = [vec![0], vector(host)].concat();
        extensions.extend_from_slice(&[0, 0]);
        extensions.extend_from_slice(&vector(&vector(&entry)));
    }
    extensions
}

fn hello_with_extensions(timestamp: u32, nonce: u8, extensions: &[u8]) -> Vec<u8> {
    let mut random = timestamp.to_be_bytes().to_vec();
    random.extend_from_slice(&[nonce; 18]);
    random.extend_from_slice(&client_mac(&random));
    let mut payload = vec![3, 3];
    payload.extend_from_slice(&random);
    payload.push(32);
    payload.extend_from_slice(&SESSION_ID);
    payload.extend_from_slice(&[0, 2, 0xc0, 0x2f, 1, 0]);
    payload.extend_from_slice(&vector(extensions));
    let message = [vec![1, 0], vector(&payload)].concat();
    record(0x16, [3, 1], &message)
}

fn finished() -> Vec<u8> {
    let mut bytes = CCS.to_vec();
    bytes.extend_from_slice(&[0x16, 3, 3, 0, 32]);
    bytes.extend_from_slice(&[0x55; 22]);
    bytes.extend_from_slice(&client_mac(&bytes));
    bytes
}

fn application(bytes: &[u8]) -> Vec<u8> {
    record(0x17, [3, 3], bytes)
}

fn ready_session() -> Session {
    let mut session = server().session();
    session.receive(&hello(NOW, 1, None), NOW).unwrap();
    session.receive(&finished(), NOW).unwrap();
    session
}

fn unwrap_applications(mut bytes: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        assert!(bytes.len() >= 5);
        assert_eq!(&bytes[..3], &[0x17, 3, 3]);
        let length = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        assert!(bytes.len() >= length + 5);
        result.extend_from_slice(&bytes[5..length + 5]);
        bytes = &bytes[length + 5..];
    }
    result
}

#[test]
fn exact_method_and_configuration_bounds() {
    for method in [
        "tls1.2_ticket_auth_compatible",
        "tls1.2_ticket_fastauth",
        "TLS1.2_ticket_auth",
        "plain",
    ] {
        assert_eq!(
            result_error(Server::new(method, &KEY, NOW)),
            Error::UnsupportedMethod
        );
    }
    assert_eq!(
        result_error(Server::new(METHOD, &[], NOW)),
        Error::InvalidKey
    );
    assert_eq!(
        result_error(Server::new(METHOD, &[1; MAX_KEY_BYTES + 1], NOW)),
        Error::InvalidKey
    );
    for options in [
        Options {
            max_time_difference: u32::MAX,
            ..Options::default()
        },
        Options {
            replay_capacity: 0,
            ..Options::default()
        },
        Options {
            replay_capacity: MAX_CACHE_ENTRIES + 1,
            ..Options::default()
        },
    ] {
        assert_eq!(
            result_error(Server::with_options(METHOD, &KEY, NOW, options)),
            Error::InvalidOptions
        );
    }
}

#[test]
fn every_split_of_coalesced_hello_finished_and_application_is_accepted() {
    let wire = [
        hello(NOW, 1, Some(b"MiXeD.synthetic.invalid")),
        finished(),
        application(b"cipher-one"),
        application(b"cipher-two"),
    ]
    .concat();
    for split in 0..=wire.len() {
        let mut session = server().session();
        let first = session.receive(&wire[..split], NOW).unwrap();
        let second = session.receive(&wire[split..], NOW).unwrap();
        assert_eq!(
            [first.ciphertext, second.ciphertext].concat(),
            b"cipher-onecipher-two"
        );
        assert_ne!(first.sendback.is_empty(), second.sendback.is_empty());
        let name = first.server_name.or(second.server_name).unwrap();
        assert_eq!(name.as_bytes(), b"MiXeD.synthetic.invalid");
    }
}

#[test]
fn byte_at_a_time_buffers_all_short_headers_and_finished_prefixes() {
    let wire = [
        hello(NOW, 2, None),
        finished(),
        application(b"cipher"),
        application(b""),
    ]
    .concat();
    let mut session = server().session();
    let mut output = Vec::new();
    let mut sendbacks = 0;
    for byte in wire {
        let received = session.receive(&[byte], NOW).unwrap();
        output.extend_from_slice(&received.ciphertext);
        sendbacks += usize::from(!received.sendback.is_empty());
        assert!(session.pending.len() <= MAX_RECORD_PAYLOAD + 5);
    }
    assert_eq!(output, b"cipher");
    assert_eq!(sendbacks, 1);
    assert!(session.pending.is_empty());
}

#[test]
fn server_flight_has_reference_layout_and_authenticates_whole_flight() {
    let mut session = server().session();
    let out = session
        .receive(&hello(NOW, 3, Some(b"host.invalid")), NOW)
        .unwrap();
    let flight = out.sendback;
    assert_eq!(&flight[..3], &[0x16, 3, 3]);
    assert_eq!(&flight[5..7], &[2, 0]);
    assert_eq!(&flight[9..11], &[3, 3]);
    assert_eq!(&flight[11..15], &NOW.to_be_bytes());
    assert_eq!(&flight[33..43], client_mac(&flight[11..33]));
    assert_eq!(flight[43], 32);
    assert_eq!(&flight[44..76], &SESSION_ID);
    assert_eq!(
        &flight[flight.len() - 10..],
        client_mac(&flight[..flight.len() - 10])
    );
    let mut offset = 0;
    let mut types = Vec::new();
    while offset < flight.len() {
        let kind = flight[offset];
        let len = u16::from_be_bytes([flight[offset + 3], flight[offset + 4]]) as usize;
        assert!(offset + 5 + len <= flight.len());
        types.push(kind);
        if kind == 0x14 {
            assert_eq!(&flight[offset..offset + 5 + len], &CCS);
        }
        offset += 5 + len;
    }
    assert!(types == [0x16, 0x14, 0x16] || types == [0x16, 0x16, 0x14, 0x16]);
    assert_eq!(offset, flight.len());
}

#[test]
fn transmit_is_ready_before_receive_finished_and_never_repeats_handshake() {
    let mut session = server().session();
    assert_eq!(
        result_error(session.encode(b"cipher", NOW)),
        Error::NotReady
    );
    let first = session.receive(&hello(NOW, 4, None), NOW).unwrap();
    assert!(!first.sendback.is_empty());
    assert_eq!(
        unwrap_applications(&session.encode(b"early-cipher", NOW).unwrap()),
        b"early-cipher"
    );
    assert!(session.encode(b"", NOW).unwrap().is_empty());
    assert!(session
        .receive(&finished(), NOW)
        .unwrap()
        .sendback
        .is_empty());
    assert_eq!(
        unwrap_applications(&session.encode(b"late-cipher", NOW).unwrap()),
        b"late-cipher"
    );
}

#[test]
fn large_outgoing_payload_is_split_without_changing_ciphertext() {
    let mut session = ready_session();
    let payload: Vec<_> = (0..MAX_INPUT_BYTES)
        .map(|index| (index % 251) as u8)
        .collect();
    let output = session.encode(&payload, NOW).unwrap();
    assert_eq!(unwrap_applications(&output), payload);
    assert!(output.len() <= MAX_INPUT_BYTES + 5 * (MAX_INPUT_BYTES / 100 + 1));
    assert_eq!(
        result_error(session.encode(&vec![0; MAX_INPUT_BYTES + 1], NOW)),
        Error::InputTooLarge
    );
}

#[test]
fn maximum_wire_record_and_multiple_records_stay_bounded() {
    let mut session = ready_session();
    let payload = vec![0x72; MAX_RECORD_PAYLOAD];
    let wire = application(&payload);
    for chunk in wire[..wire.len() - 1].chunks(17) {
        assert!(session.receive(chunk, NOW).unwrap().ciphertext.is_empty());
        assert!(session.pending.len() <= MAX_RECORD_PAYLOAD + 5);
    }
    assert_eq!(
        session
            .receive(&wire[wire.len() - 1..], NOW)
            .unwrap()
            .ciphertext,
        payload
    );
    let wire = [application(b"a"), application(b""), application(b"b")].concat();
    assert_eq!(session.receive(&wire, NOW).unwrap().ciphertext, b"ab");
}

#[test]
fn oversized_feed_is_terminal_and_not_retained() {
    let mut session = ready_session();
    assert_eq!(
        result_error(session.receive(&vec![0; MAX_INPUT_BYTES + 1], NOW)),
        Error::InputTooLarge
    );
    assert!(session.pending.is_empty());
    assert_eq!(
        result_error(session.receive(&application(b"cipher"), NOW)),
        Error::Closed
    );
    assert_eq!(result_error(session.encode(b"cipher", NOW)), Error::Closed);
}

#[test]
fn record_versions_and_handshake_order_are_exact() {
    for header in [[0x16, 3, 3, 0, 4], [0x17, 3, 3, 0, 1], [0x16, 3, 1, 0, 3]] {
        assert_eq!(
            result_error(server().session().receive(&header, NOW)),
            Error::InvalidRecord
        );
    }
    let mut session = server().session();
    session.receive(&hello(NOW, 5, None), NOW).unwrap();
    assert_eq!(
        result_error(session.receive(&application(b"early"), NOW)),
        Error::InvalidRecord
    );
    let mut session = server().session();
    session.receive(&hello(NOW, 6, None), NOW).unwrap();
    assert_eq!(
        result_error(session.receive(&[0x14, 3, 3, 0, 1, 2], NOW)),
        Error::InvalidRecord
    );
    let mut session = ready_session();
    assert_eq!(
        result_error(session.receive(&[0x17, 3, 1, 0, 0], NOW)),
        Error::InvalidRecord
    );
}

#[test]
fn invalid_authentication_is_not_accepted_or_added_to_cache() {
    let server = server();
    let valid = hello(NOW, 7, None);
    let mut invalid = valid.clone();
    invalid[33] ^= 1;
    assert_eq!(
        result_error(server.session().receive(&invalid, NOW)),
        Error::AuthenticationFailed
    );
    assert!(server.session().receive(&valid, NOW).is_ok());
    let mut session = server.session();
    session.receive(&hello(NOW, 8, None), NOW).unwrap();
    let mut wrong_finish = finished();
    *wrong_finish.last_mut().unwrap() ^= 1;
    let wire = [wrong_finish, application(b"must-not-be-returned")].concat();
    assert_eq!(
        result_error(session.receive(&wire, NOW)),
        Error::AuthenticationFailed
    );
    assert_eq!(result_error(session.encode(b"x", NOW)), Error::Closed);
}

#[test]
fn timestamp_limits_and_actual_startup_offset_match_reference() {
    let options = Options {
        max_time_difference: 100,
        ..Options::default()
    };
    let server = Server::with_options(METHOD, &KEY, NOW, options).unwrap();
    assert!(server
        .session()
        .receive(&hello(NOW - 100, 1, None), NOW)
        .is_ok());
    assert!(server
        .session()
        .receive(&hello(NOW + 100, 2, None), NOW)
        .is_ok());
    for timestamp in [NOW - 101, NOW + 101] {
        assert_eq!(
            result_error(server.session().receive(&hello(timestamp, 3, None), NOW)),
            Error::TimestampRejected
        );
    }
    // Reference startup_time is actual start minus 1800. With a 4000-second
    // window, its additional lower timestamp boundary is start-3800.
    let options = Options {
        max_time_difference: 4000,
        ..Options::default()
    };
    let server = Server::with_options(METHOD, &KEY, NOW, options).unwrap();
    assert!(server
        .session()
        .receive(&hello(NOW - 3800, 4, None), NOW)
        .is_ok());
    assert_eq!(
        result_error(server.session().receive(&hello(NOW - 3801, 5, None), NOW)),
        Error::TimestampRejected
    );
}

#[test]
fn timestamp_checks_can_be_explicitly_disabled_without_disabling_replay() {
    let server = Server::with_options(
        METHOD,
        &KEY,
        NOW,
        Options {
            max_time_difference: 0,
            ..Options::default()
        },
    )
    .unwrap();
    let wire = hello(1, 1, None);
    assert!(server.session().receive(&wire, NOW).is_ok());
    assert_eq!(
        result_error(server.session().receive(&wire, NOW)),
        Error::ReplayDetected
    );
}

#[test]
fn timestamp_comparison_handles_u32_wrap() {
    let server = Server::new(METHOD, &KEY, u32::MAX - 100).unwrap();
    assert!(server
        .session()
        .receive(&hello(u32::MAX - 1, 1, None), 2)
        .is_ok());
}

#[test]
fn cloned_server_shares_replay_cache_and_replay_refreshes_expiry() {
    let server = server();
    let wire = hello(NOW, 9, None);
    assert!(server.session().receive(&wire, NOW).is_ok());
    assert_eq!(
        result_error(server.clone().session().receive(&wire, NOW + 200)),
        Error::ReplayDetected
    );
    assert_eq!(
        result_error(server.session().receive(&wire, NOW + 300)),
        Error::ReplayDetected
    );
    // Even after an idle gap, the existing nonce refreshes before any sweep.
    assert_eq!(
        result_error(server.session().receive(&wire, NOW + 601)),
        Error::ReplayDetected
    );
    // A different nonce triggers the old sweep ordering before insertion.
    assert!(server
        .session()
        .receive(&hello(NOW, 21, None), NOW + 902)
        .is_ok());
    assert!(server.session().receive(&wire, NOW + 902).is_ok());
}

#[test]
fn bounded_cache_rejects_new_sessions_without_evicting_live_entries() {
    let server = Server::with_options(
        METHOD,
        &KEY,
        NOW,
        Options {
            replay_capacity: 1,
            ..Options::default()
        },
    )
    .unwrap();
    let first = hello(NOW, 10, None);
    let second = hello(NOW, 11, None);
    assert!(server.session().receive(&first, NOW).is_ok());
    assert_eq!(
        result_error(server.session().receive(&second, NOW)),
        Error::ReplayCacheFull
    );
    assert_eq!(
        result_error(server.session().receive(&first, NOW)),
        Error::ReplayDetected
    );
    assert_eq!(
        result_error(server.session().receive(&second, NOW + 300)),
        Error::ReplayCacheFull
    );
    assert!(server.session().receive(&second, NOW + 301).is_ok());
}

#[test]
fn backwards_clock_does_not_shorten_cache_retention() {
    let server = server();
    let wire = hello(NOW, 12, None);
    assert!(server.session().receive(&wire, NOW).is_ok());
    assert_eq!(
        result_error(server.session().receive(&wire, NOW - 200)),
        Error::ReplayDetected
    );
    assert_eq!(
        result_error(server.session().receive(&wire, NOW + 100)),
        Error::ReplayDetected
    );
}

#[test]
fn shared_cache_check_and_insert_is_atomic() {
    let server = server();
    let wire = hello(NOW, 13, None);
    let gate = Arc::new(std::sync::Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let server = server.clone();
            let wire = wire.clone();
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.wait();
                server.session().receive(&wire, NOW).map(|_| ())
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(Error::ReplayDetected))
            .count(),
        7
    );
}

#[test]
fn sni_is_exact_length_delimited_without_hostname_normalization() {
    let out = server()
        .session()
        .receive(&hello(NOW, 14, Some(b"MiXeD.fixture.invalid")), NOW)
        .unwrap();
    assert_eq!(
        out.server_name.unwrap().as_bytes(),
        b"MiXeD.fixture.invalid"
    );
    for host in [None, Some(b"".as_slice())] {
        assert!(server()
            .session()
            .receive(&hello(NOW, 15, host), NOW)
            .unwrap()
            .server_name
            .is_none());
    }
    assert_eq!(
        result_error(
            server()
                .session()
                .receive(&hello(NOW, 16, Some(&[0xff])), NOW)
        ),
        Error::InvalidHello
    );
}

#[test]
fn duplicate_or_inconsistent_sni_vectors_are_rejected() {
    let extensions = [
        sni_extensions(Some(b"one.invalid")),
        sni_extensions(Some(b"two.invalid")),
    ]
    .concat();
    assert_eq!(
        result_error(
            server()
                .session()
                .receive(&hello_with_extensions(NOW, 17, &extensions), NOW)
        ),
        Error::InvalidHello
    );
    let malformed = [0, 0, 0, 5, 0, 4, 0, 0, 0];
    assert_eq!(
        result_error(
            server()
                .session()
                .receive(&hello_with_extensions(NOW, 18, &malformed), NOW)
        ),
        Error::InvalidHello
    );
}

#[test]
fn hello_internal_lengths_and_session_id_size_are_checked() {
    let valid = hello(NOW, 19, None);
    for offset in [7, 8, 43, 76, 77, 80, 82] {
        let mut malformed = valid.clone();
        malformed[offset] = 0xff;
        assert!(server().session().receive(&malformed, NOW).is_err());
    }
}

#[test]
fn error_text_contains_only_fixed_identifiers() {
    let mut invalid = hello(NOW, 20, Some(b"private.synthetic.invalid"));
    invalid[33] ^= 1;
    let error = result_error(server().session().receive(&invalid, NOW));
    assert_eq!(error.to_string(), "obfs_authentication_failed");
    assert_eq!(format!("{error:?}"), "AuthenticationFailed");
}

#[test]
fn complete_input_eof_preserves_send_direction_and_rejects_further_input() {
    let mut session = ready_session();
    let received = session.receive(&application(b"upload"), NOW).unwrap();
    assert_eq!(received.ciphertext, b"upload");
    session.finish_receive().unwrap();
    assert_eq!(
        unwrap_applications(&session.encode(b"response-after-eof", NOW).unwrap()),
        b"response-after-eof"
    );
    for input in [b"".as_slice(), application(b"late").as_slice()] {
        assert_eq!(
            result_error(session.receive(input, NOW)),
            Error::ReceiveClosed
        );
    }
    session.finish_receive().unwrap();
    assert_eq!(
        unwrap_applications(&session.encode(b"remaining-response", NOW).unwrap()),
        b"remaining-response"
    );
    assert!(session.encode(b"", NOW).unwrap().is_empty());
}

#[test]
fn every_incomplete_hello_prefix_is_terminal_at_input_eof() {
    let wire = hello(NOW, 22, Some(b"eof.fixture.invalid"));
    for end in 0..wire.len() {
        let mut session = server().session();
        session.receive(&wire[..end], NOW).unwrap();
        assert_eq!(session.finish_receive(), Err(Error::TruncatedInput));
        assert_eq!(session.finish_receive(), Err(Error::Closed));
        assert_eq!(result_error(session.encode(b"x", NOW)), Error::Closed);
        assert_eq!(result_error(session.receive(b"", NOW)), Error::Closed);
    }
}

#[test]
fn every_incomplete_ccs_finished_prefix_is_terminal_at_input_eof() {
    let wire = finished();
    for end in 0..wire.len() {
        let mut session = server().session();
        session.receive(&hello(NOW, 23, None), NOW).unwrap();
        session.receive(&wire[..end], NOW).unwrap();
        assert_eq!(session.finish_receive(), Err(Error::TruncatedInput));
        assert_eq!(result_error(session.encode(b"x", NOW)), Error::Closed);
    }
    let mut session = ready_session();
    session.finish_receive().unwrap();
    assert!(session.encode(b"", NOW).unwrap().is_empty());
}

#[test]
fn partial_application_header_or_payload_is_rejected_at_input_eof() {
    let wire = application(b"final-ciphertext");
    for end in 1..wire.len() {
        let mut session = ready_session();
        assert!(session
            .receive(&wire[..end], NOW)
            .unwrap()
            .ciphertext
            .is_empty());
        assert_eq!(session.finish_receive(), Err(Error::TruncatedInput));
        assert_eq!(result_error(session.encode(b"x", NOW)), Error::Closed);
    }
    // A prior complete record does not hide a following incomplete header.
    let mut session = ready_session();
    let combined = [wire, vec![0x17, 3]].concat();
    assert_eq!(
        session.receive(&combined, NOW).unwrap().ciphertext,
        b"final-ciphertext"
    );
    assert_eq!(session.finish_receive(), Err(Error::TruncatedInput));
}

#[test]
fn empty_application_record_can_end_and_existing_failure_stays_terminal() {
    let mut session = ready_session();
    assert!(session
        .receive(&application(b""), NOW)
        .unwrap()
        .ciphertext
        .is_empty());
    session.finish_receive().unwrap();
    assert_eq!(
        unwrap_applications(&session.encode(b"reply", NOW).unwrap()),
        b"reply"
    );

    let mut failed = ready_session();
    assert_eq!(
        result_error(failed.receive(&[0x17, 3, 1, 0, 0], NOW)),
        Error::InvalidRecord
    );
    assert_eq!(failed.finish_receive(), Err(Error::Closed));
    assert_eq!(Error::TruncatedInput.to_string(), "obfs_input_truncated");
    assert_eq!(Error::ReceiveClosed.to_string(), "obfs_receive_closed");
}
