use super::*;

const DNS: &[u8] = b"DNS1 = \"1.1.1.1\"\nDNS2 = \"8.8.8.8\"\n";

#[test]
fn toml_supports_comments_quotes_order_and_ipv6_without_extending_the_schema() {
    let parsed = DnsConfig::from_toml(
        b"# custom resolvers\nDNS2 = '2606:4700:4700::1111'\nDNS1 = \"2001:4860:4860::8888\" # Google\n",
    )
    .unwrap();
    assert_eq!(
        parsed.servers(),
        [
            "2001:4860:4860::8888".parse::<IpAddr>().unwrap(),
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
        ]
    );
    assert_eq!(DnsConfig::from_toml(DNS).unwrap().to_toml().as_bytes(), DNS);
}

#[test]
fn invalid_schema_addresses_and_text_are_rejected_without_echoing_input() {
    for text in [
        "",
        "DNS1 = '1.1.1.1'",
        "DNS1 = '1.1.1.1'\nDNS2 = '8.8.8.8'\nDNS2 = '9.9.9.9'",
        "dns1 = '1.1.1.1'\nDNS2 = '8.8.8.8'",
        "DNS1 = '1.1.1.1'\nDNS2 = '8.8.8.8'\nEXTRA = true",
        "[resolvers]\nDNS1 = '1.1.1.1'\nDNS2 = '8.8.8.8'",
        "DNS1 = 1\nDNS2 = '8.8.8.8'",
        "DNS1 = ['1.1.1.1']\nDNS2 = '8.8.8.8'",
        "DNS1 = 'resolver.example.test'\nDNS2 = '8.8.8.8'",
        "DNS1 = 'https://resolver.example.test/dns-query'\nDNS2 = '8.8.8.8'",
        "DNS1 = '1.1.1.1:53'\nDNS2 = '8.8.8.8'",
        "synthetic-secret-marker",
    ] {
        let error = DnsConfig::from_toml(text.as_bytes()).err().unwrap();
        assert_eq!(error, HostError::DnsConfigInvalid);
        assert_eq!(error.to_string(), "runtime_dns_config_invalid");
        assert!(!format!("{error:?}").contains("synthetic-secret-marker"));
    }
    for address in [
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "::ffff:255.255.255.255",
    ] {
        for text in [
            format!("DNS1 = '{address}'\nDNS2 = '8.8.8.8'"),
            format!("DNS1 = '1.1.1.1'\nDNS2 = '{address}'"),
        ] {
            assert_eq!(
                DnsConfig::from_toml(text.as_bytes()).err(),
                Some(HostError::DnsConfigInvalid)
            );
        }
    }
    assert_eq!(
        DnsConfig::from_toml(&[0xff]).err(),
        Some(HostError::DnsConfigInvalid)
    );
}

#[test]
fn dns_text_is_bounded_before_parsing() {
    let mut input = DNS.to_vec();
    input.resize(MAX_DNS_CONFIG_BYTES, b' ');
    assert!(DnsConfig::from_toml(&input).is_ok());
    input.push(b' ');
    assert_eq!(
        DnsConfig::from_toml(&input).err(),
        Some(HostError::DnsConfigTooLarge)
    );
}

#[cfg(unix)]
mod files {
    use super::*;
    use crate::RuntimeConfig;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    const JSON: &[u8] = br#"{"WEBAPI_URL":"https://panel.example.test","WEBAPI_TOKEN":"synthetic-secret-marker","NODE_ID":17,"DNS1":"9.9.9.9","DNS2":"149.112.112.112"}"#;

    fn instance() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory.path().join("node.json");
        write_private(&path, JSON);
        (directory, path)
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn exact_sidecar_overrides_json_and_instances_do_not_share_settings() {
        let (first, first_path) = instance();
        let (_second, second_path) = instance();
        let legacy = RuntimeConfig::load(&first_path).unwrap().dns_servers();
        assert_eq!(legacy[0], "9.9.9.9".parse::<IpAddr>().unwrap());
        write_private(&first.path().join("dns.toml"), b"invalid lowercase file");
        assert_eq!(
            RuntimeConfig::load(&first_path).unwrap().dns_servers(),
            legacy
        );
        write_private(&first.path().join(DNS_FILE_NAME), DNS);
        assert_eq!(
            RuntimeConfig::load(&first_path).unwrap().dns_servers(),
            DnsConfig::from_toml(DNS).unwrap().servers()
        );
        assert_eq!(
            RuntimeConfig::load(&second_path).unwrap().dns_servers(),
            legacy
        );
        assert_eq!(
            RuntimeConfig::load_base(&first_path).unwrap().dns_servers(),
            legacy
        );
        assert_eq!(fs::read(&first_path).unwrap(), JSON);
    }

    #[test]
    fn invalid_sidecar_blocks_startup_but_preserves_identity_and_health_configuration() {
        let (directory, path) = instance();
        write_private(
            &directory.path().join(DNS_FILE_NAME),
            b"DNS1 = 'private-dns-marker'",
        );
        assert_eq!(
            RuntimeConfig::load(&path).err(),
            Some(HostError::DnsConfigInvalid)
        );
        let base = RuntimeConfig::load_base(&path).unwrap();
        assert_eq!(base.core().node_id(), 17);
        assert_eq!(
            base.control_socket(),
            Path::new("/run/jznode-rust/17/control.sock")
        );
    }

    #[test]
    fn missing_is_distinct_from_links_permissions_nonregular_and_oversized_files() {
        let (directory, path) = instance();
        let dns_path = directory.path().join(DNS_FILE_NAME);
        assert!(DnsConfig::load_for_config(&path).unwrap().is_none());
        symlink(directory.path().join("absent"), &dns_path).unwrap();
        assert_eq!(
            DnsConfig::load_for_config(&path).err(),
            Some(HostError::InvalidFile)
        );
        fs::remove_file(&dns_path).unwrap();
        fs::create_dir(&dns_path).unwrap();
        assert_eq!(
            DnsConfig::load_for_config(&path).err(),
            Some(HostError::InvalidFile)
        );
        fs::remove_dir(&dns_path).unwrap();
        write_private(&dns_path, DNS);
        for mode in [0o640, 0o620, 0o604, 0o602, 0o601] {
            fs::set_permissions(&dns_path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                DnsConfig::load_for_config(&path).err(),
                Some(HostError::InvalidPermissions)
            );
        }
        fs::set_permissions(&dns_path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(DnsConfig::load_for_config(&path).unwrap().is_some());
        fs::set_permissions(&dns_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&dns_path, directory.path().join("alias")).unwrap();
        assert_eq!(
            DnsConfig::load_for_config(&path).err(),
            Some(HostError::InvalidFile)
        );
        fs::remove_file(directory.path().join("alias")).unwrap();
        write_private(&dns_path, &vec![b' '; MAX_DNS_CONFIG_BYTES + 1]);
        assert_eq!(
            DnsConfig::load_for_config(&path).err(),
            Some(HostError::DnsConfigTooLarge)
        );
        let linked_parent = directory.path().join("linked-parent");
        symlink(directory.path(), &linked_parent).unwrap();
        assert_eq!(
            DnsConfig::load_for_config(&linked_parent.join("node.json")).err(),
            Some(HostError::InvalidPath)
        );
        assert_eq!(
            DnsConfig::load_for_config(&directory.path().join("absent/node.json")).err(),
            Some(HostError::InvalidPath)
        );
        for suffix in ["node.json/", "node.json/."] {
            assert_eq!(
                DnsConfig::load_for_config(&directory.path().join(suffix)).err(),
                Some(HostError::InvalidPath)
            );
        }
    }

    #[test]
    fn legacy_non_unicast_is_rejected_for_traffic_but_valid_sidecar_can_replace_it() {
        let (directory, path) = instance();
        write_private(
            &path,
            String::from_utf8(JSON.to_vec())
                .unwrap()
                .replace("9.9.9.9", "0.0.0.0")
                .as_bytes(),
        );
        assert_eq!(
            RuntimeConfig::load(&path).err(),
            Some(HostError::DnsConfigInvalid)
        );
        assert!(RuntimeConfig::load_base(&path).is_ok());
        write_private(&directory.path().join(DNS_FILE_NAME), DNS);
        assert!(RuntimeConfig::load(&path).is_ok());
    }
}
