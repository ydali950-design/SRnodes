use super::*;

const CONFIG: &str = r#"{"WEBAPI_URL":"https://panel.example.test","WEBAPI_TOKEN":"synthetic-secret-marker","NODE_ID":17}"#;

#[test]
fn only_top_level_objects_are_accepted() {
    // Positional values include every field; derived serde structs accept this
    // shape unless an object-only visitor runs before field deserialization.
    for input in [
        r#"["https://panel.example.test","synthetic-secret-marker",17,"%5m%id.%suffix","microsoft.com","1.1.1.1","8.8.8.8","0.0.0.0","::","/run/jznode-rust",4096,4096,60]"#,
        "[]",
        "null",
        "true",
        "17",
    ] {
        assert_eq!(
            RuntimeConfig::from_json(input.as_bytes()).err(),
            Some(HostError::ConfigJson)
        );
    }
}

#[test]
fn malformed_unknown_and_duplicate_fields_do_not_echo_inputs() {
    let inputs = [
        CONFIG.replace("\"NODE_ID\":17", "\"NODE_ID\":17,\"NODE_ID\":18"),
        CONFIG.replace("\"NODE_ID\":17", "\"NODE_ID\":17,\"node_id\":18"),
        CONFIG.replace("\"NODE_ID\":17", "\"NODE_ID\":\"17\""),
        CONFIG.replace(
            "\"NODE_ID\":17",
            "\"NODE_ID\":17,\"BIND_IPV6\":null,\"BIND_IPV6\":null",
        ),
        CONFIG.replace(
            "\"NODE_ID\":17",
            "\"NODE_ID\":17,\"DNS1\":\"resolver.example.test\"",
        ),
        CONFIG.replace("\"NODE_ID\":17", "\"NODE_ID\":17.0"),
        format!("{CONFIG} {CONFIG}"),
        "synthetic-secret-marker".to_owned(),
    ];
    for input in inputs {
        let error = RuntimeConfig::from_json(input.as_bytes())
            .err()
            .expect("must reject JSON");
        assert_eq!(error, HostError::ConfigJson);
        for description in [error.to_string(), format!("{error:?}")] {
            assert!(!description.contains("synthetic-secret-marker"));
            assert!(!description.contains("panel.example.test"));
            assert!(!description.contains("resolver.example.test"));
        }
    }
    assert_eq!(
        RuntimeConfig::from_json(&vec![b' '; MAX_CONFIG_BYTES + 1]).err(),
        Some(HostError::ConfigTooLarge)
    );
}

#[cfg(unix)]
#[test]
fn defaults_exact_fields_and_null_ipv6_are_preserved() {
    let config = RuntimeConfig::from_json(CONFIG.as_bytes()).unwrap();
    assert_eq!(config.proxy_protocol_mode(), ProxyProtocolMode::Auto);
    assert_eq!(config.core().node_id(), 17);
    assert_eq!(config.core().webapi_token(), "synthetic-secret-marker");
    assert_eq!(config.mu_regex(), "%5m%id.%suffix");
    assert_eq!(config.mu_suffix(), "microsoft.com");
    assert_eq!(config.dns_servers(), [default_dns1(), default_dns2()]);
    assert_eq!(config.bind_ipv4(), Ipv4Addr::UNSPECIFIED);
    assert_eq!(config.bind_ipv6(), Some(Ipv6Addr::UNSPECIFIED));
    assert_eq!(config.max_tcp_connections(), 4096);
    assert_eq!(config.max_udp_associations(), 4096);
    assert_eq!(config.api_update_interval(), Duration::from_secs(60));
    assert_eq!(
        config.control_socket(),
        Path::new("/run/jznode-rust/17/control.sock")
    );
    let input = CONFIG.replace("\"NODE_ID\":17", "\"NODE_ID\":17,\"BIND_IPV6\":null,\"API_UPDATE_TIME\":1,\"MAX_TCP_CONNECTIONS\":1,\"MAX_UDP_ASSOCIATIONS\":65535,\"DNS1\":\"2001:db8::1\"");
    let config = RuntimeConfig::from_json(input.as_bytes()).unwrap();
    assert_eq!(config.bind_ipv6(), None);
    assert_eq!(config.api_update_interval(), Duration::from_secs(1));
    assert_eq!(config.max_tcp_connections(), 1);
    assert_eq!(config.max_udp_associations(), 65535);
    assert_eq!(
        config.dns_servers()[0],
        "2001:db8::1".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn proxy_protocol_defaults_to_auto_and_preserves_exact_legacy_booleans() {
    assert_eq!(
        RuntimeConfig::from_json(CONFIG.as_bytes())
            .unwrap()
            .proxy_protocol_mode(),
        ProxyProtocolMode::Auto
    );
    for (value, expected) in [
        ("false", ProxyProtocolMode::Off),
        ("true", ProxyProtocolMode::Required),
        (r#""auto""#, ProxyProtocolMode::Auto),
    ] {
        let input = CONFIG.replace(
            "\"NODE_ID\":17",
            &format!("\"NODE_ID\":17,\"PROXY_PROTOCOL\":{value}"),
        );
        assert_eq!(
            RuntimeConfig::from_json(input.as_bytes())
                .unwrap()
                .proxy_protocol_mode(),
            expected
        );
        assert_eq!(serde_json::to_string(&expected).unwrap(), value);
    }
}

#[test]
fn outbound_preference_defaults_to_ipv4_and_is_independent_of_listener_binds() {
    assert_eq!(
        RuntimeConfig::from_json(CONFIG.as_bytes())
            .unwrap()
            .outbound_preference(),
        OutboundPreference::Ipv4
    );
    for (value, expected) in [
        ("ipv4", OutboundPreference::Ipv4),
        ("ipv6", OutboundPreference::Ipv6),
    ] {
        for bind in ["null", "\"::1\""] {
            let input = CONFIG.replace(
                "\"NODE_ID\":17",
                &format!(
                    "\"NODE_ID\":17,\"OUTBOUND_PREFERENCE\":\"{value}\",\"BIND_IPV4\":\"127.0.0.2\",\"BIND_IPV6\":{bind}"
                ),
            );
            let config = RuntimeConfig::from_json(input.as_bytes()).unwrap();
            assert_eq!(config.outbound_preference(), expected);
            assert_eq!(
                serde_json::to_string(&expected).unwrap(),
                format!("\"{value}\"")
            );
        }
    }
}

#[test]
fn outbound_preference_rejects_wrong_types_aliases_and_duplicates_without_echo() {
    for field in [
        "\"OUTBOUND_PREFERENCE\":\"IPV4\"",
        "\"OUTBOUND_PREFERENCE\":\"IPv6\"",
        "\"OUTBOUND_PREFERENCE\":\" ipv4\"",
        "\"OUTBOUND_PREFERENCE\":\"ipv6 \"",
        "\"OUTBOUND_PREFERENCE\":\"auto\"",
        "\"OUTBOUND_PREFERENCE\":\"\"",
        "\"OUTBOUND_PREFERENCE\":\"synthetic-secret-marker\"",
        "\"OUTBOUND_PREFERENCE\":4",
        "\"OUTBOUND_PREFERENCE\":6.0",
        "\"OUTBOUND_PREFERENCE\":false",
        "\"OUTBOUND_PREFERENCE\":null",
        "\"OUTBOUND_PREFERENCE\":[]",
        "\"OUTBOUND_PREFERENCE\":{}",
        "\"OUTBOUND_PREFERENCE\":{\"ipv4\":null}",
        "\"OUTBOUND_PREFERENCE\":[\"ipv6\"]",
        "\"outbound_preference\":\"ipv4\"",
        "\"OUTBOUND_PREFERENCE\":\"ipv4\",\"OUTBOUND_PREFERENCE\":\"ipv6\"",
        "\"OUTBOUND_PREFERENCE\":\"ipv6\",\"OUTBOUND_PREFERENCE\":\"ipv6\"",
        "\"OUTBOUND_PREFERENCE\":null,\"OUTBOUND_PREFERENCE\":\"ipv4\"",
        "\"OUTBOUND_PREFERENCE\":\"ipv4\",\"OUTBOUND_PREFERENCE\":null",
    ] {
        let input = CONFIG.replace("\"NODE_ID\":17", &format!("\"NODE_ID\":17,{field}"));
        let error = RuntimeConfig::from_json(input.as_bytes()).err().unwrap();
        assert_eq!(error, HostError::ConfigJson);
        for output in [error.to_string(), format!("{error:?}")] {
            assert!(!output.contains("synthetic-secret-marker"));
            assert!(!output.contains("panel.example.test"));
        }
    }
}

#[test]
fn proxy_protocol_rejects_wrong_types_spelling_and_duplicates_without_echo() {
    for field in [
        "\"PROXY_PROTOCOL\":\"true\"",
        "\"PROXY_PROTOCOL\":\"false\"",
        "\"PROXY_PROTOCOL\":\"off\"",
        "\"PROXY_PROTOCOL\":\"required\"",
        "\"PROXY_PROTOCOL\":\"AUTO\"",
        "\"PROXY_PROTOCOL\":\"Auto\"",
        "\"PROXY_PROTOCOL\":\" auto\"",
        "\"PROXY_PROTOCOL\":\"auto \"",
        "\"PROXY_PROTOCOL\":\"synthetic-secret-marker\"",
        "\"PROXY_PROTOCOL\":0",
        "\"PROXY_PROTOCOL\":1",
        "\"PROXY_PROTOCOL\":1.0",
        "\"PROXY_PROTOCOL\":null",
        "\"PROXY_PROTOCOL\":[]",
        "\"PROXY_PROTOCOL\":{}",
        "\"proxy_protocol\":true",
        "\"PROXY_PROTOCOL\":true,\"PROXY_PROTOCOL\":false",
        "\"PROXY_PROTOCOL\":\"auto\",\"PROXY_PROTOCOL\":\"auto\"",
        "\"PROXY_PROTOCOL\":null,\"PROXY_PROTOCOL\":\"auto\"",
        "\"PROXY_PROTOCOL\":\"auto\",\"PROXY_PROTOCOL\":null",
    ] {
        let input = CONFIG.replace("\"NODE_ID\":17", &format!("\"NODE_ID\":17,{field}"));
        let error = RuntimeConfig::from_json(input.as_bytes()).err().unwrap();
        assert_eq!(error, HostError::ConfigJson);
        for output in [error.to_string(), format!("{error:?}")] {
            assert!(!output.contains("synthetic-secret-marker"));
            assert!(!output.contains("panel.example.test"));
        }
    }
}

#[cfg(unix)]
#[test]
fn limits_node_identity_and_core_protocol_are_validated() {
    for fields in [
        "\"MAX_TCP_CONNECTIONS\":0",
        "\"MAX_TCP_CONNECTIONS\":65536",
        "\"MAX_UDP_ASSOCIATIONS\":0",
        "\"MAX_UDP_ASSOCIATIONS\":65536",
        "\"API_UPDATE_TIME\":0",
        "\"API_UPDATE_TIME\":3601",
    ] {
        let input = CONFIG.replace("\"NODE_ID\":17", &format!("\"NODE_ID\":17,{fields}"));
        assert_eq!(
            RuntimeConfig::from_json(input.as_bytes()).err(),
            Some(HostError::ConfigLimits)
        );
    }
    for number in [0, i32::MAX as u32 + 1] {
        let input = CONFIG.replace("\"NODE_ID\":17", &format!("\"NODE_ID\":{number}"));
        assert_eq!(
            RuntimeConfig::from_json(input.as_bytes()).err(),
            Some(HostError::Core(jz_node_control::ConfigError::InvalidNodeId))
        );
    }
    let input = CONFIG.replace("https://", "http://");
    assert_eq!(
        RuntimeConfig::from_json(input.as_bytes()).err(),
        Some(HostError::Core(jz_node_control::ConfigError::InvalidSite))
    );
    for path in ["relative", "/", "/run/../tmp/jznode"] {
        let input = CONFIG.replace(
            "\"NODE_ID\":17",
            &format!("\"NODE_ID\":17,\"RUNTIME_DIR\":\"{path}\""),
        );
        assert_eq!(
            RuntimeConfig::from_json(input.as_bytes()).err(),
            Some(HostError::InvalidPath)
        );
    }
}

#[cfg(unix)]
#[test]
fn load_rejects_readable_writable_symlink_and_nonregular_files() {
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    let directory = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("node.json");
    fs::write(&path, CONFIG).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(RuntimeConfig::load(&path).unwrap().core().node_id(), 17);
    for mode in [0o640, 0o620, 0o604, 0o602, 0o666] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            RuntimeConfig::load(&path).err(),
            Some(HostError::InvalidPermissions)
        );
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(RuntimeConfig::load(&path).is_ok());
    let link = directory.path().join("linked.json");
    symlink(&path, &link).unwrap();
    assert_eq!(
        RuntimeConfig::load(&link).err(),
        Some(HostError::InvalidFile)
    );
    let parent_link = directory.path().join("linked-parent");
    symlink(directory.path(), &parent_link).unwrap();
    assert_eq!(
        RuntimeConfig::load(parent_link.join("node.json")).err(),
        Some(HostError::InvalidPath)
    );
    assert_eq!(
        RuntimeConfig::load(directory.path()).err(),
        Some(HostError::InvalidFile)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
    assert_eq!(
        RuntimeConfig::load(&path).err(),
        Some(HostError::ConfigTooLarge)
    );
}

#[cfg(not(unix))]
#[test]
fn unsupported_platform_never_reads_configuration() {
    assert_eq!(
        RuntimeConfig::load("synthetic-secret-path").err(),
        Some(HostError::Unsupported)
    );
}

#[cfg(unix)]
#[test]
fn public_json_validation_accepts_exact_size_limit_and_rejects_overflow() {
    let mut input = CONFIG.as_bytes().to_vec();
    input.resize(MAX_CONFIG_BYTES, b' ');
    assert!(RuntimeConfig::from_json(&input).is_ok());
    input.push(b' ');
    assert_eq!(
        RuntimeConfig::from_json(&input).err(),
        Some(HostError::ConfigTooLarge)
    );
    let too_long = format!("/run/{}", "x".repeat(200));
    let input = CONFIG.replace(
        "\"NODE_ID\":17",
        &format!("\"NODE_ID\":17,\"RUNTIME_DIR\":\"{too_long}\""),
    );
    assert_eq!(
        RuntimeConfig::from_json(input.as_bytes()).err(),
        Some(HostError::InvalidPath)
    );
}
