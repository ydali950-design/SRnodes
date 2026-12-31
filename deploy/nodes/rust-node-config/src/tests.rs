use std::net::{IpAddr, SocketAddr};

use serde_json::json;

use crate::header::*;
use crate::*;

fn node() -> Value {
    json!({"node_speedlimit":0.0,"traffic_rate":1.0,"mu_only":-1,"sort":0})
}

fn user(id: u32, port: u16, mode: u8) -> Value {
    // Exact field names from tests/node-plain-mock-api.py; all values synthetic.
    json!({"id":id,"port":port,"passwd":"synthetic-only-password",
        "method":"aes-256-cfb","protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth",
        "protocol_param":"","obfs_param":"","forbidden_ip":"","forbidden_port":"",
        "disconnect_ip":"","is_multi_user":mode,"node_speedlimit":0.0,"u":0.0,"d":0,
        "email":"synthetic@example.test","uuid":"unused-api-metadata"})
}

fn template() -> MuTemplate {
    MuTemplate::new("%5m%id.%suffix", "example.test").unwrap()
}

#[test]
fn empty_success_revokes_without_synthesizing_carriers() {
    let mut node = node();
    node["mu_only"] = json!(2);
    // No method is necessary on empty successful users: legacy returns first.
    for users in [Value::Null, json!([])] {
        let snapshot = NodeSnapshot::from_api(&node, &users, &template()).unwrap();
        assert!(snapshot.users().is_empty());
        assert!(snapshot.listeners().is_empty());
    }
    assert_eq!(
        NodeSnapshot::from_api(&node, &json!({}), &template()).err(),
        Some(ConfigError::Shape)
    );
    assert_eq!(
        NodeSnapshot::from_api(&Value::Null, &Value::Null, &template()).err(),
        Some(ConfigError::Shape)
    );
}

#[test]
fn udp_over_tcp_mode_header_allows_zero_port_but_datagrams_do_not() {
    let mode = [9, 0, 0, 0, 0, 0, 0];
    match parse_initial_request(&mode).unwrap() {
        ParseResult::Complete { value, .. } => {
            assert_eq!(value.header.connect_type, ConnectType::UdpOverTcp);
            assert_eq!(value.header.port, 0);
        }
        _ => panic!("complete initial mode header expected"),
    }
    let mut frame = vec![0, 10, 0];
    frame.extend_from_slice(&mode);
    assert!(parse_udp_over_tcp_frame(&frame).is_err());
}

#[test]
fn nullable_policies_and_floating_counters_are_accepted() {
    let mut row = user(7, 30007, 0);
    for field in [
        "forbidden_ip",
        "forbidden_port",
        "disconnect_ip",
        "protocol_param",
        "obfs_param",
    ] {
        row[field] = Value::Null;
    }
    row["u"] = json!(12345.0);
    row["d"] = json!(45678);
    let snapshot = NodeSnapshot::from_api(&node(), &json!([row]), &template()).unwrap();
    assert_eq!(snapshot.users().len(), 1);
    assert_eq!(snapshot.listeners().len(), 1);
    assert!(snapshot.validate_runtime_support().is_ok());
}

#[test]
fn counter_integer_bounds_do_not_round_through_floating_point() {
    for value in [json!(i64::MAX), json!(9_223_372_036_854_774_784.0)] {
        let mut row = user(7, 30007, 0);
        row["u"] = value;
        assert!(NodeSnapshot::from_api(&node(), &json!([row]), &template()).is_ok());
    }
    for value in [
        json!(9_223_372_036_854_775_808u64),
        json!(9_223_372_036_854_775_808.0),
        json!(-1),
    ] {
        let mut row = user(7, 30007, 0);
        row["d"] = value;
        assert!(NodeSnapshot::from_api(&node(), &json!([row]), &template()).is_err());
    }
}

#[test]
fn wrong_case_and_numeric_strings_are_not_guessed() {
    let mut row = user(7, 30007, 0);
    row.as_object_mut().unwrap().remove("method");
    row["Method"] = json!("aes-256-cfb");
    assert_eq!(
        NodeSnapshot::from_api(&node(), &json!([row]), &template()).err(),
        Some(ConfigError::Missing)
    );
    let mut row = user(7, 30007, 0);
    row["port"] = json!("30007");
    assert_eq!(
        NodeSnapshot::from_api(&node(), &json!([row]), &template()).err(),
        Some(ConfigError::Value)
    );
}

#[test]
fn duplicate_ids_ports_and_mu_hosts_reject_entire_snapshot() {
    for rows in [
        json!([user(7, 30007, 0), user(7, 30008, 0)]),
        json!([user(7, 30007, 0), user(8, 30007, 0)]),
    ] {
        assert_eq!(
            NodeSnapshot::from_api(&node(), &rows, &template()).err(),
            Some(ConfigError::Duplicate)
        );
    }
    let fixed_host = MuTemplate::new("fixed.%suffix", "example.test").unwrap();
    assert_eq!(
        NodeSnapshot::from_api(
            &node(),
            &json!([user(7, 30007, 0), user(8, 30008, 0)]),
            &fixed_host
        )
        .err(),
        Some(ConfigError::Duplicate)
    );
}

#[test]
fn logical_users_survive_carrier_only_filtering() {
    let rows = json!([user(7, 30007, 0), user(8, 30008, 1), user(9, 30009, 2)]);
    for (mu_only, expected) in [
        (-1, vec![30007]),
        (0, vec![30007, 30008, 30009]),
        (1, vec![30008, 30009]),
    ] {
        let mut node = node();
        node["mu_only"] = json!(mu_only);
        let snapshot = NodeSnapshot::from_api(&node, &rows, &template()).unwrap();
        assert_eq!(
            snapshot.users().keys().copied().collect::<Vec<_>>(),
            vec![7]
        );
        assert_eq!(
            snapshot
                .listeners()
                .iter()
                .map(|listener| listener.port)
                .collect::<Vec<_>>(),
            expected
        );
    }
    let mut node = node();
    node["mu_only"] = Value::Null;
    let snapshot = NodeSnapshot::from_api(&node, &rows, &template()).unwrap();
    assert_eq!(snapshot.listeners().len(), 3);
}

#[test]
fn ordinary_listeners_accept_exact_md5_and_sha1_protocols() {
    for protocol in ["auth_aes128_md5", "auth_aes128_sha1"] {
        let mut row = user(7, 30007, 0);
        row["protocol"] = json!(protocol);
        let snapshot = NodeSnapshot::from_api(&node(), &json!([row]), &template()).unwrap();
        assert_eq!(snapshot.users().len(), 1);
        assert_eq!(snapshot.users()[&7].settings.protocol, protocol);
        assert_eq!(snapshot.listeners().len(), 1);
        assert_eq!(snapshot.listeners()[0].source_user_id, Some(7));
        assert_eq!(snapshot.listeners()[0].settings.protocol, protocol);
        assert!(snapshot.validate_runtime_support().is_ok());
    }
}

#[test]
fn synthetic_carrier_is_not_a_billable_id_zero() {
    for protocol in ["auth_aes128_md5", "auth_aes128_sha1"] {
        let mut node = node();
        node["mu_only"] = json!(2);
        node["method"] = json!(format!(
            "31000,synthetic-carrier,aes-256-cfb,{protocol},tls1.2_ticket_auth"
        ));
        let snapshot =
            NodeSnapshot::from_api(&node, &json!([user(7, 30007, 0)]), &template()).unwrap();
        assert_eq!(snapshot.users().len(), 1);
        assert!(!snapshot.users().contains_key(&0));
        assert_eq!(snapshot.listeners().len(), 1);
        assert_eq!(snapshot.listeners()[0].source_user_id, None);
        assert_eq!(snapshot.listeners()[0].mode, MultiUserMode::Host);
        assert_eq!(snapshot.listeners()[0].port, 31000);
        assert_eq!(snapshot.listeners()[0].settings.protocol, protocol);
        assert!(snapshot.validate_runtime_support().is_ok());
    }
}

#[test]
fn unsupported_protocols_reject_ordinary_and_synthetic_listeners() {
    for protocol in [
        "unsupported-protocol",
        "Auth_aes128_sha1",
        "auth_aes128_sha1 ",
    ] {
        let mut row = user(7, 30007, 0);
        row["protocol"] = json!(protocol);
        let snapshot = NodeSnapshot::from_api(&node(), &json!([row]), &template()).unwrap();
        assert_eq!(
            snapshot.validate_runtime_support(),
            Err(ConfigError::UnsupportedProtocol)
        );

        let mut node = node();
        node["mu_only"] = json!(2);
        node["method"] = json!(format!(
            "31000,synthetic-carrier,aes-256-cfb,{protocol},tls1.2_ticket_auth"
        ));
        let snapshot =
            NodeSnapshot::from_api(&node, &json!([user(7, 30007, 0)]), &template()).unwrap();
        assert_eq!(
            snapshot.validate_runtime_support(),
            Err(ConfigError::UnsupportedProtocol)
        );
    }
}

#[test]
fn legacy_ss_branch_and_sort_ten_explicitly_reject_runtime_support() {
    let mut node = node();
    node["mu_only"] = json!(2);
    node["method"] =
        json!("31000,synthetic-carrier,aes-256-cfb,auth_aes128_md5,tls1.2_ticket_auth#31001");
    let snapshot = NodeSnapshot::from_api(&node, &json!([user(7, 30007, 0)]), &template()).unwrap();
    assert_eq!(snapshot.listeners().len(), 2);
    assert_eq!(
        snapshot.validate_runtime_support(),
        Err(ConfigError::UnsupportedSs)
    );
    node["sort"] = json!(10);
    let snapshot = NodeSnapshot::from_api(&node, &json!([user(7, 30007, 0)]), &template()).unwrap();
    assert_eq!(
        snapshot.validate_runtime_support(),
        Err(ConfigError::UnsupportedRelay)
    );
}

#[test]
fn non_relay_sort_retains_the_legacy_ssr_branch() {
    let mut node = node();
    node["sort"] = json!(1);
    let snapshot = NodeSnapshot::from_api(&node, &json!([user(7, 30007, 0)]), &template()).unwrap();
    assert_eq!(snapshot.sort(), 1);
    assert!(snapshot.validate_runtime_support().is_ok());
}

#[test]
fn unsupported_cipher_and_parameters_are_not_downgraded() {
    for (field, value, error) in [
        (
            "method",
            "unsupported-method",
            ConfigError::UnsupportedCipher,
        ),
        (
            "protocol",
            "Auth_aes128_md5",
            ConfigError::UnsupportedProtocol,
        ),
        ("obfs", "plain", ConfigError::UnsupportedObfs),
        ("protocol_param", "32", ConfigError::UnsupportedParameter),
        (
            "obfs_param",
            "example.test",
            ConfigError::UnsupportedParameter,
        ),
    ] {
        let mut row = user(7, 30007, 0);
        row[field] = json!(value);
        let snapshot = NodeSnapshot::from_api(&node(), &json!([row]), &template()).unwrap();
        assert_eq!(snapshot.validate_runtime_support(), Err(error));
    }
}

#[test]
fn rate_uses_larger_node_or_user_limit_without_traffic_multiplier() {
    let mut node = node();
    node["node_speedlimit"] = json!(2.5);
    node["traffic_rate"] = json!(17.0);
    let mut row = user(7, 30007, 0);
    row["node_speedlimit"] = json!(1.0);
    let snapshot = NodeSnapshot::from_api(&node, &json!([row.clone()]), &template()).unwrap();
    assert_eq!(snapshot.users()[&7].bytes_per_second, 327_680.0);
    row["node_speedlimit"] = json!(4.0);
    let snapshot = NodeSnapshot::from_api(&node, &json!([row]), &template()).unwrap();
    assert_eq!(snapshot.users()[&7].bytes_per_second, 524_288.0);
}

#[test]
fn mu_template_matches_legacy_positive_and_negative_slices() {
    let digest = "0123456789abcdef0123456789abcdef";
    let template = MuTemplate::new("%5m%id.%-5m.%suffix", "example.test").unwrap();
    assert_eq!(
        template.render(7, digest).unwrap(),
        "012347.bcdef.example.test"
    );
    let template = MuTemplate::new("%99m.%-40m.%suffix", "example.test").unwrap();
    assert_eq!(
        template.render(7, digest).unwrap(),
        format!("{digest}.89abcdef.example.test")
    );
    assert!(MuTemplate::new("%0m.%suffix", "example.test").is_err());
    assert!(MuTemplate::new("%ID.%suffix", "example.test").is_err());
}

#[test]
fn identity_md5_uses_the_exact_legacy_concatenation() {
    // RFC 1321's 80-digit test vector, split across the five identity fields.
    let mut row = user(1, 30001, 0);
    row["passwd"] = json!("2345678901234567890");
    row["method"] = json!("12345678901234567890");
    row["obfs"] = json!("12345678901234567890");
    row["protocol"] = json!("12345678901234567890");
    let template = MuTemplate::new("%32m.%id.%suffix", "example.test").unwrap();
    let snapshot = NodeSnapshot::from_api(&node(), &json!([row]), &template).unwrap();
    assert_eq!(
        snapshot.users()[&1].mu_host,
        "57edf4a22be3c955ac49da2e2107b67a.1.example.test"
    );
}

#[test]
fn snapshot_work_bounds_and_invalid_numeric_values_fail_closed() {
    let rows = Value::Array(vec![Value::Null; MAX_USERS + 1]);
    assert_eq!(
        NodeSnapshot::from_api(&node(), &rows, &template()).err(),
        Some(ConfigError::Limit)
    );
    let mut nested = Value::Null;
    for _ in 0..18 {
        nested = json!([nested]);
    }
    let mut node = node();
    node["unused_metadata"] = nested;
    assert_eq!(
        NodeSnapshot::from_api(&node, &json!([]), &template()).err(),
        Some(ConfigError::Limit)
    );
    node.as_object_mut().unwrap().remove("unused_metadata");
    node["node_speedlimit"] = json!(-1);
    assert_eq!(
        NodeSnapshot::from_api(&node, &json!([]), &template()).err(),
        Some(ConfigError::Value)
    );
}

#[test]
fn ip_network_preserves_inferred_prefix_and_mapped_ipv4() {
    let networks = IpNetworks::parse("192.0.2.0,127.0.0.0/24,::ff:1/112,::1,0.0.0.0").unwrap();
    for address in [
        "192.0.2.1",
        "192.0.3.1",
        "127.0.0.1",
        "::ff:ffff",
        "::1",
        "0.0.0.0",
        "::ffff:192.0.3.1",
    ] {
        assert!(networks.contains(address.parse().unwrap()));
    }
    for address in ["192.0.4.1", "127.0.1.1", "::2", "0.0.0.1"] {
        assert!(!networks.contains(address.parse().unwrap()));
    }
    let all = IpNetworks::parse("0.0.0.0/0,::/0").unwrap();
    assert!(all.contains("203.0.113.1".parse().unwrap()));
    assert!(all.contains("2001:db8::1".parse().unwrap()));
    assert!(IpNetworks::parse("192.0.2.0/33").is_err());
}

#[test]
fn ports_clamp_merge_and_reject_bad_policy() {
    let ports = PortRanges::parse("0,80,100-103,102-106,65000-99999,900-800,70000").unwrap();
    for port in [0, 80, 100, 103, 106, 65000, 65535] {
        assert!(ports.contains(port));
    }
    for port in [1, 79, 107, 850, 64999] {
        assert!(!ports.contains(port));
    }
    assert_eq!(
        PortRanges::parse("80,invalid,443").err(),
        Some(ConfigError::Policy)
    );
    assert_eq!(
        IpNetworks::parse(&",".repeat(policy::MAX_POLICY_ENTRIES)).err(),
        Some(ConfigError::Limit)
    );
}

#[test]
fn tcp_and_udp_disconnect_addresses_are_different() {
    let policy = AccessPolicy::parse("198.51.100.8/32", "25", "192.0.2.7/32").unwrap();
    let client: IpAddr = "192.0.2.7".parse().unwrap();
    let target: SocketAddr = "203.0.113.9:443".parse().unwrap();
    assert!(!policy.allows_tcp(client, target));
    assert!(policy.allows_udp(target));
    let other: IpAddr = "203.0.113.8".parse().unwrap();
    let target: SocketAddr = "192.0.2.7:443".parse().unwrap();
    assert!(policy.allows_tcp(other, target));
    assert!(!policy.allows_udp(target));
    assert!(!policy.allows_tcp(other, "198.51.100.8:443".parse().unwrap()));
    assert!(!policy.allows_udp("203.0.113.9:25".parse().unwrap()));
}

#[test]
fn audit_rules_preserve_python_expression_without_reinterpretation() {
    let expression = "(?<=prefix)needle\\1\n";
    let rules = AuditRules::from_api(
        &json!([{"id":1,"type":1,"regex":expression},{"id":2,"type":2,"regex":"616263"}]),
    )
    .unwrap();
    assert_eq!(rules.rules()[0].expression, expression);
    assert_eq!(rules.rules()[0].kind, AuditKind::Text);
    assert_eq!(rules.rules()[1].kind, AuditKind::Hex);
    assert!(AuditRules::from_api(&Value::Null).is_err());
    assert_eq!(
        AuditRules::from_api(&json!([{"id":1,"type":1,"regex":"a".repeat(MAX_RULE_BYTES+1)}]))
            .err(),
        Some(ConfigError::Limit)
    );
}

#[test]
fn audit_ids_follow_signed_bigint_instead_of_user_integer_bounds() {
    let rules = AuditRules::from_api(&json!([{"id":i64::MAX,"type":1,"regex":"x"}])).unwrap();
    assert_eq!(rules.rules()[0].id, i64::MAX as u64);
    for id in [json!(0), json!(-1), json!(i64::MAX as u64 + 1)] {
        assert_eq!(
            AuditRules::from_api(&json!([{"id":id,"type":1,"regex":"x"}])).err(),
            Some(ConfigError::Value)
        );
    }
}

fn complete<T>(result: ParseResult<T>) -> (T, usize) {
    match result {
        ParseResult::Complete { value, consumed } => (value, consumed),
        ParseResult::NeedMore => panic!("synthetic fixture unexpectedly incomplete"),
    }
}

#[test]
fn target_headers_parse_legacy_vectors_and_connect_type() {
    let fixture = b"\x03\x0ewww.google.com\x00\x50";
    for length in 0..fixture.len() {
        assert!(matches!(
            parse_target_header(&fixture[..length]).unwrap(),
            ParseResult::NeedMore
        ));
    }
    let (header, consumed) = complete(parse_target_header(fixture).unwrap());
    assert_eq!(consumed, 18);
    assert!(header.address == TargetAddress::Domain("www.google.com".into()));
    assert_eq!(header.port, 80);
    assert_eq!(header.connect_type, ConnectType::Tcp);
    let (header, consumed) =
        complete(parse_target_header(b"\x09\x08\x08\x08\x08\x00\x35payload").unwrap());
    assert_eq!(consumed, 7);
    assert_eq!(header.connect_type, ConnectType::UdpOverTcp);
    assert_eq!(header.port, 53);
    assert!(header.address == TargetAddress::Ip("8.8.8.8".parse().unwrap()));
    let ipv6 = [
        4, 0x24, 4, 0x68, 0, 0x40, 5, 8, 5, 0, 0, 0, 0, 0, 0, 0x10, 0x11, 0, 80,
    ];
    let (header, consumed) = complete(parse_target_header(&ipv6).unwrap());
    assert_eq!(consumed, 19);
    assert!(header.address == TargetAddress::Ip("2404:6800:4005:805::1011".parse().unwrap()));
}

#[test]
fn all_simple_padding_wrappers_are_incremental() {
    let target = b"\x01\x08\x08\x08\x08\x00\x35";
    for prefix in [
        vec![0x80, 2, 41, 42],
        vec![0x81],
        vec![0x82, 0, 2, 41, 42],
        vec![],
    ] {
        let mut data = prefix;
        data.extend_from_slice(target);
        for length in 0..data.len() {
            assert!(matches!(
                parse_initial_request(&data[..length]).unwrap(),
                ParseResult::NeedMore
            ));
        }
        data.extend_from_slice(b"payload");
        let (request, consumed) = complete(parse_initial_request(&data).unwrap());
        assert_eq!(consumed, data.len());
        assert_eq!(request.header.port, 53);
        assert_eq!(request.payload, b"payload");
    }
}

fn crc_fixture(tag: u8) -> Vec<u8> {
    let mut data = vec![tag, 0, 19, 2, 42, 1, 8, 8, 8, 8, 0, 53, 11, 12, 13];
    // Legacy complement-CRC packing: shadowsocks/obfsplugin/http_simple.py:318.
    let checksum = u32::MAX - crc32fast::hash(&data);
    data.extend_from_slice(&checksum.to_le_bytes());
    data
}

#[test]
fn crc_padding_checks_complete_frame_and_keeps_trailing_bytes() {
    for tag in [0x88, 0x77] {
        let mut data = crc_fixture(tag);
        for length in 0..data.len() {
            assert!(matches!(
                pre_parse_header(&data[..length]).unwrap(),
                ParseResult::NeedMore
            ));
        }
        data.extend_from_slice(&[14, 15]);
        let (request, consumed) = complete(parse_initial_request(&data).unwrap());
        assert_eq!(consumed, 21);
        assert_eq!(request.header.port, 53);
        assert_eq!(request.payload, [11, 12, 13, 14, 15]);
        data[10] ^= 1;
        assert_eq!(pre_parse_header(&data).err(), Some(HeaderError::Checksum));
    }
}

#[test]
fn malformed_or_oversized_headers_fail_without_leaking_payload() {
    assert_eq!(
        parse_target_header(&[5]).err(),
        Some(HeaderError::AddressType)
    );
    assert_eq!(
        parse_target_header(&[3, 0, 0, 80]).err(),
        Some(HeaderError::Invalid)
    );
    assert_eq!(
        parse_target_header(b"\x03\x01\xff\x00\x50").err(),
        Some(HeaderError::Invalid)
    );
    assert_eq!(
        parse_target_header(&[1, 8, 8, 8, 8, 0, 0]).err(),
        Some(HeaderError::Invalid)
    );
    assert_eq!(
        pre_parse_header(&[0x88, 0, 3, 1]).err(),
        Some(HeaderError::Invalid)
    );
    assert_eq!(
        pre_parse_header(&vec![0; MAX_DECODE_BUFFER + 1]).err(),
        Some(HeaderError::Limit)
    );
}

#[test]
fn udp_over_tcp_frames_handle_splits_coalescing_and_fragments() {
    let source: SocketAddr = "192.0.2.9:5353".parse().unwrap();
    let first = encode_udp_over_tcp_response(source, b"first").unwrap();
    for length in 0..first.len() {
        assert!(matches!(
            parse_udp_over_tcp_frame(&first[..length]).unwrap(),
            ParseResult::NeedMore
        ));
    }
    let second = encode_udp_over_tcp_response(source, b"second").unwrap();
    let joined = [first.as_slice(), second.as_slice()].concat();
    let (datagram, consumed) = complete(parse_udp_over_tcp_frame(&joined).unwrap());
    assert_eq!(consumed, first.len());
    assert_eq!(datagram.unwrap().payload, b"first");
    let (datagram, consumed2) = complete(parse_udp_over_tcp_frame(&joined[consumed..]).unwrap());
    assert_eq!(consumed2, second.len());
    assert_eq!(datagram.unwrap().payload, b"second");
    let mut fragmented = first;
    fragmented[2] = 1;
    let (datagram, consumed) = complete(parse_udp_over_tcp_frame(&fragmented).unwrap());
    assert!(datagram.is_none());
    assert_eq!(consumed, fragmented.len());
}

#[test]
fn udp_lengths_never_wrap_and_plain_response_has_no_framing() {
    let source: SocketAddr = "192.0.2.9:53".parse().unwrap();
    assert_eq!(
        encode_udp_response(source, b"x").unwrap(),
        [1, 192, 0, 2, 9, 0, 53, b'x']
    );
    assert_eq!(
        parse_udp_over_tcp_frame(&[0, 0]).err(),
        Some(HeaderError::Invalid)
    );
    assert_eq!(
        parse_udp_over_tcp_frame(&[0, 3, 0]).err(),
        Some(HeaderError::Invalid)
    );
    assert_eq!(
        encode_udp_over_tcp_response(source, &vec![0; MAX_UDP_FRAME - 9]).err(),
        Some(HeaderError::Limit)
    );
    let result = encode_udp_over_tcp_response(source, &vec![0; MAX_UDP_FRAME - 10]).unwrap();
    assert_eq!(result.len(), MAX_UDP_FRAME);
    assert_eq!(&result[..2], &[255, 255]);
}
