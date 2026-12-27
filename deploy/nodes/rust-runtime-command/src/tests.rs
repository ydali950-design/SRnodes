use super::*;
use std::io::{self, Read};

const INPUT: &[u8] = b"https://panel.example.test\nsynthetic-secret-marker\n17\n";

fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn assert_redacted(error: &CommandError) {
    for output in [error.to_string(), format!("{error:?}")] {
        assert!(!output.contains("synthetic-secret-marker"));
        assert!(!output.contains("panel.example.test"));
        assert!(!output.contains("private-config-path"));
    }
}

#[test]
fn only_exact_command_forms_are_accepted() {
    assert!(matches!(parse_args(&[]), Ok(Command::Help)));
    assert!(matches!(parse_args(&args(&["--help"])), Ok(Command::Help)));
    assert!(matches!(
        parse_args(&args(&["--version"])),
        Ok(Command::Version)
    ));
    for (verb, expected) in [
        ("run", Command::Run(PathBuf::from("private-config-path"))),
        (
            "check",
            Command::Check(PathBuf::from("private-config-path")),
        ),
        (
            "health",
            Command::Health(PathBuf::from("private-config-path")),
        ),
        (
            "identity",
            Command::Identity(PathBuf::from("private-config-path")),
        ),
        (
            "dns-init",
            Command::DnsInit(PathBuf::from("private-config-path")),
        ),
        (
            "configure",
            Command::Configure(
                PathBuf::from("private-config-path"),
                ConfigureOptions::default(),
            ),
        ),
    ] {
        assert!(
            parse_args(&args(&[verb, "--config", "private-config-path"]))
                .is_ok_and(|command| command == expected)
        );
    }
    assert!(matches!(
        parse_args(&args(&["run", "--config", "./-node.json"])),
        Ok(Command::Run(_))
    ));
}

#[test]
fn configure_options_are_typed_and_only_accepted_after_config() {
    let parsed = parse_args(&args(&[
        "configure",
        "--config",
        "private-config-path",
        "--proxy-protocol",
        "required",
        "--bind-ipv6",
        "off",
        "--bind-ipv4",
        "127.0.0.2",
    ]))
    .unwrap();
    let Command::Configure(path, options) = parsed else {
        panic!("wrong command")
    };
    assert_eq!(path, PathBuf::from("private-config-path"));
    assert_eq!(options.bind_ipv4, Some("127.0.0.2".parse().unwrap()));
    assert_eq!(options.bind_ipv6, Some(None));
    assert_eq!(options.proxy_protocol, Some(ProxyProtocolMode::Required));
    let json = input::configuration_json_with_options(INPUT, &options).unwrap();
    let fields: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(fields.as_object().unwrap().len(), 6);
    assert_eq!(fields["BIND_IPV4"], "127.0.0.2");
    assert!(fields["BIND_IPV6"].is_null());
    assert_eq!(fields["PROXY_PROTOCOL"], true);
    assert_eq!(fields["WEBAPI_TOKEN"], "synthetic-secret-marker");
}

#[test]
fn configure_can_explicitly_disable_proxy_or_select_ipv6_without_extra_defaults() {
    let parsed = parse_args(&args(&[
        "configure",
        "--config",
        "private-config-path",
        "--bind-ipv6",
        "::1",
        "--proxy-protocol",
        "off",
    ]))
    .unwrap();
    let Command::Configure(_, options) = parsed else {
        panic!("wrong command")
    };
    let json = input::configuration_json_with_options(INPUT, &options).unwrap();
    let fields: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(fields.as_object().unwrap().len(), 5);
    assert!(fields.get("BIND_IPV4").is_none());
    assert_eq!(fields["BIND_IPV6"], "::1");
    assert_eq!(fields["PROXY_PROTOCOL"], false);
}

#[test]
fn configure_proxy_modes_preserve_exact_bytes_and_unspecified_config_shape() {
    const BASE: &[u8] = br#"{"WEBAPI_URL":"https://panel.example.test","WEBAPI_TOKEN":"synthetic-secret-marker","NODE_ID":17}"#;
    let default_json = input::configuration_json(INPUT).unwrap();
    assert_eq!(default_json.as_slice(), BASE);
    assert_eq!(
        RuntimeConfig::from_json(&default_json)
            .unwrap()
            .proxy_protocol_mode(),
        ProxyProtocolMode::Auto
    );
    for (option, mode, suffix) in [
        ("off", ProxyProtocolMode::Off, r#","PROXY_PROTOCOL":false}"#),
        (
            "auto",
            ProxyProtocolMode::Auto,
            r#","PROXY_PROTOCOL":"auto"}"#,
        ),
        (
            "required",
            ProxyProtocolMode::Required,
            r#","PROXY_PROTOCOL":true}"#,
        ),
    ] {
        let parsed = parse_args(&args(&[
            "configure",
            "--config",
            "private-config-path",
            "--proxy-protocol",
            option,
        ]))
        .unwrap();
        let Command::Configure(_, options) = parsed else {
            panic!("wrong command")
        };
        assert_eq!(options.proxy_protocol, Some(mode));
        let json = input::configuration_json_with_options(INPUT, &options).unwrap();
        let mut expected = BASE[..BASE.len() - 1].to_vec();
        expected.extend_from_slice(suffix.as_bytes());
        assert_eq!(json.as_slice(), expected.as_slice());
        assert_eq!(
            RuntimeConfig::from_json(&json)
                .unwrap()
                .proxy_protocol_mode(),
            mode
        );
    }
}

#[test]
fn configure_outbound_preference_preserves_default_bytes_and_serializes_only_explicit_values() {
    const BASE: &[u8] = br#"{"WEBAPI_URL":"https://panel.example.test","WEBAPI_TOKEN":"synthetic-secret-marker","NODE_ID":17}"#;
    let json = input::configuration_json(INPUT).unwrap();
    assert_eq!(json.as_slice(), BASE);
    assert_eq!(
        RuntimeConfig::from_json(&json)
            .unwrap()
            .outbound_preference(),
        OutboundPreference::Ipv4
    );
    assert!(ConfigureOptions::default().outbound_preference.is_none());
    for (value, expected) in [
        ("ipv4", OutboundPreference::Ipv4),
        ("ipv6", OutboundPreference::Ipv6),
    ] {
        let parsed = parse_args(&args(&[
            "configure",
            "--config",
            "private-config-path",
            "--outbound-preference",
            value,
        ]))
        .unwrap();
        let Command::Configure(_, options) = parsed else {
            panic!("wrong command")
        };
        assert_eq!(options.outbound_preference, Some(expected));
        let json = input::configuration_json_with_options(INPUT, &options).unwrap();
        let mut bytes = BASE[..BASE.len() - 1].to_vec();
        bytes.extend_from_slice(format!(",\"OUTBOUND_PREFERENCE\":\"{value}\"}}").as_bytes());
        assert_eq!(json.as_slice(), bytes.as_slice());
        assert_eq!(
            RuntimeConfig::from_json(&json)
                .unwrap()
                .outbound_preference(),
            expected
        );
    }
}

#[test]
fn configure_outbound_preference_rejects_invalid_duplicates_and_non_configure_use() {
    for options in [
        vec!["--outbound-preference"],
        vec!["--outbound-preference", ""],
        vec!["--outbound-preference", "IPV4"],
        vec!["--outbound-preference", "IPv6"],
        vec!["--outbound-preference", " ipv4"],
        vec!["--outbound-preference", "ipv6 "],
        vec!["--outbound-preference", "4"],
        vec!["--outbound-preference", "auto"],
        vec!["--outbound-preference", "synthetic-secret-marker"],
        vec!["--outbound-preference=ipv4"],
        vec!["--OUTBOUND-PREFERENCE", "ipv4"],
        vec![
            "--outbound-preference",
            "ipv4",
            "--outbound-preference",
            "ipv6",
        ],
        vec![
            "--outbound-preference",
            "ipv6",
            "--outbound-preference",
            "ipv6",
        ],
    ] {
        let mut values = vec!["configure", "--config", "private-config-path"];
        values.extend(options);
        let error = parse_args(&args(&values)).err().unwrap();
        assert_eq!(error, CommandError::InvalidArguments);
        assert_redacted(&error);
    }
    for verb in ["run", "check", "health", "identity", "dns-init"] {
        let error = parse_args(&args(&[
            verb,
            "--config",
            "private-config-path",
            "--outbound-preference",
            "ipv6",
        ]))
        .err()
        .unwrap();
        assert_eq!(error, CommandError::InvalidArguments);
    }
    assert!(parse_args(&args(&[
        "configure",
        "--outbound-preference",
        "ipv4",
        "--config",
        "private-config-path",
    ]))
    .is_err());
}

#[test]
fn configure_rejects_duplicate_malformed_and_wrong_command_options_without_echo() {
    for options in [
        vec!["--bind-ipv4"],
        vec!["--bind-ipv4", "panel.example.test"],
        vec!["--bind-ipv4", "::1"],
        vec!["--bind-ipv4", "127.0.0.1/8"],
        vec!["--bind-ipv4", "127.0.0.1", "--bind-ipv4", "127.0.0.2"],
        vec!["--bind-ipv6", "127.0.0.1"],
        vec!["--bind-ipv6", "OFF"],
        vec!["--bind-ipv6", "off", "--bind-ipv6", "::1"],
        vec!["--proxy-protocol", "AUTO"],
        vec!["--proxy-protocol", "Auto"],
        vec!["--proxy-protocol", " auto"],
        vec!["--proxy-protocol", "auto "],
        vec!["--proxy-protocol", "true"],
        vec!["--proxy-protocol", "off", "--proxy-protocol", "required"],
        vec!["--proxy-protocol", "auto", "--proxy-protocol", "auto"],
        vec!["--proxy-protocol", "auto", "--proxy-protocol", "off"],
        vec!["--proxy-protocol", "synthetic-secret-marker"],
        vec!["--BIND-IPV4", "127.0.0.1"],
        vec!["--bind-ipv4=127.0.0.1"],
    ] {
        let mut values = vec!["configure", "--config", "private-config-path"];
        values.extend(options);
        let error = parse_args(&args(&values)).err().unwrap();
        assert_eq!(error, CommandError::InvalidArguments);
        assert_redacted(&error);
    }
    for verb in ["run", "check", "health", "identity"] {
        assert!(parse_args(&args(&[
            verb,
            "--config",
            "private-config-path",
            "--proxy-protocol",
            "required",
        ]))
        .is_err());
    }
    assert!(parse_args(&args(&[
        "configure",
        "--bind-ipv4",
        "127.0.0.1",
        "--config",
        "private-config-path",
    ]))
    .is_err());
}

#[test]
fn identity_rejects_aliases_reordering_and_extra_arguments_without_echo() {
    for values in [
        vec!["identity"],
        vec!["identity", "--config"],
        vec!["identity", "--config", ""],
        vec!["identity", "--config", "-private-config-path"],
        vec!["IDENTITY", "--config", "private-config-path"],
        vec!["Identity", "--config", "private-config-path"],
        vec!["identity", "--CONFIG", "private-config-path"],
        vec!["--config", "private-config-path", "identity"],
        vec!["identity", "--config=private-config-path"],
        vec![
            "identity",
            "--config",
            "private-config-path",
            "synthetic-secret-marker",
        ],
        vec![
            "identity",
            "--config",
            "private-config-path",
            "--config",
            "other",
        ],
    ] {
        let error = parse_args(&args(&values)).err().unwrap();
        assert_eq!(error, CommandError::InvalidArguments);
        assert_redacted(&error);
    }
}

#[test]
fn identity_digest_matches_known_vector_and_removes_only_one_final_slash() {
    // Official sha2 0.10.9 src/lib.rs one-shot SHA-256 fixture. This tests the
    // digest formatter, independently of RuntimeConfig's HTTPS URL validation.
    const EXPECTED: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    assert_eq!(site_digest("hello world"), EXPECTED);
    assert_eq!(site_digest("hello world/"), EXPECTED);
    assert_ne!(site_digest("hello world//"), EXPECTED);
}

fn identity_config(site: &str, token: &str, id: u32) -> RuntimeConfig {
    let json = serde_json::to_vec(&serde_json::json!({
        "WEBAPI_URL": site,
        "WEBAPI_TOKEN": token,
        "NODE_ID": id,
        "RUNTIME_DIR": std::env::temp_dir().join("jz-identity-synthetic"),
    }))
    .unwrap();
    RuntimeConfig::from_json(&json).unwrap()
}

#[test]
fn identity_output_is_two_lines_without_site_token_path_or_extra_labels() {
    let config = identity_config("https://panel.example.test", "synthetic-secret-marker", 17);
    let output = identity_output(&config);
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "17");
    assert_eq!(lines[1].len(), 64);
    assert!(lines[1]
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_eq!(output, format!("17\n{}\n", lines[1]));
    for private in [
        "https://",
        "panel.example.test",
        "synthetic-secret-marker",
        "jz-identity-synthetic",
    ] {
        assert!(!output.contains(private));
    }
    assert_eq!(
        output,
        identity_output(&identity_config(
            "https://panel.example.test",
            "another-synthetic-token",
            17
        ))
    );
    assert_eq!(
        identity_output(&identity_config(
            "https://panel.example.test",
            "synthetic-secret-marker",
            18
        )),
        format!("18\n{}\n", lines[1])
    );
}

#[test]
fn identity_preserves_site_case_and_explicit_port_but_ignores_one_final_slash() {
    let base = identity_output(&identity_config(
        "https://panel.example.test",
        "synthetic-secret-marker",
        17,
    ));
    assert_eq!(
        base,
        identity_output(&identity_config(
            "https://panel.example.test/",
            "synthetic-secret-marker",
            17
        ))
    );
    for site in [
        "HTTPS://panel.example.test",
        "https://Panel.Example.Test",
        "https://panel.example.test:443",
    ] {
        let config = identity_config(site, "synthetic-secret-marker", 17);
        assert_eq!(config.core().site_url(), site);
        assert_ne!(base, identity_output(&config));
    }
}

#[test]
fn invalid_or_secret_bearing_arguments_never_echo_their_values() {
    for values in [
        vec!["run"],
        vec!["run", "--config"],
        vec!["run", "--config", ""],
        vec!["run", "--config", "--config"],
        vec!["run", "--CONFIG", "private-config-path"],
        vec!["RUN", "--config", "private-config-path"],
        vec!["--config", "private-config-path", "run"],
        vec!["run", "--config=private-config-path"],
        vec!["--help", "synthetic-secret-marker"],
        vec!["--version", "synthetic-secret-marker"],
        vec![
            "run",
            "--config",
            "private-config-path",
            "--config",
            "other",
        ],
        vec!["configure", "--token", "synthetic-secret-marker"],
        vec!["synthetic-secret-marker"],
    ] {
        let error = parse_args(&args(&values)).err().unwrap();
        assert_eq!(error, CommandError::InvalidArguments);
        assert_redacted(&error);
    }
}

#[test]
fn three_fields_are_escaped_without_trimming_or_extra_json_fields() {
    for source in [
        "https://panel.example.test\n synthetic-\"secret\\marker \n17\n\n",
        "https://panel.example.test\r\n synthetic-\"secret\\marker \r\n17\r\n\r\n",
        "https://panel.example.test\n synthetic-\"secret\\marker \n17",
    ] {
        let json = input::configuration_json(source.as_bytes()).unwrap();
        let fields: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(fields.as_object().unwrap().len(), 3);
        assert_eq!(fields["WEBAPI_URL"], "https://panel.example.test");
        assert_eq!(fields["WEBAPI_TOKEN"], " synthetic-\"secret\\marker ");
        assert_eq!(fields["NODE_ID"], 17);
    }
}

#[test]
fn missing_extra_nonempty_and_malformed_lines_are_rejected() {
    for source in [
        "",
        "https://panel.example.test\nsynthetic-secret-marker\n",
        "https://panel.example.test\n\n17\n",
        "https://panel.example.test\nsynthetic-secret-marker\n17\nextra\n",
        "https://panel.example.test\nsynthetic-secret-marker\n17\n \n",
        "https://panel.example.test\nsynthetic-secret-marker\n0\n",
        "https://panel.example.test\nsynthetic-secret-marker\n017\n",
        "https://panel.example.test\nsynthetic-secret-marker\n+17\n",
        "https://panel.example.test\nsynthetic-secret-marker\n17.0\n",
        "https://panel.example.test\nsynthetic-secret-marker\n-17\n",
        "https://panel.example.test\nsynthetic-secret-marker\n17 \n",
        "https://panel.example.test\nsynthetic-secret-marker\n4294967296\n",
    ] {
        let error = input::configuration_json(source.as_bytes()).err().unwrap();
        assert_eq!(error, CommandError::InvalidInput);
        assert_redacted(&error);
    }
    let mut non_utf8 = INPUT.to_vec();
    non_utf8[0] = 0xff;
    assert_eq!(
        input::configuration_json(non_utf8.as_slice()).err(),
        Some(CommandError::InvalidInput)
    );
}

#[test]
fn real_runtime_validation_rejects_invalid_site_token_and_node_range() {
    for source in [
        "http://panel.example.test\nsynthetic-secret-marker\n17\n",
        "https://panel.example.test/api\nsynthetic-secret-marker\n17\n",
        "https://panel.example.test\nsynthetic-secret-marker\0\n17\n",
        "https://panel.example.test\nsynthetic-secret-marker\n2147483648\n",
    ] {
        let error = input::configuration_json(source.as_bytes()).err().unwrap();
        assert_eq!(error, CommandError::InvalidConfig);
        assert_redacted(&error);
    }
}

#[test]
fn each_line_and_total_input_are_bounded_including_blank_suffixes() {
    let oversized = format!(
        "https://panel.example.test\n{}\n17\n",
        "s".repeat(input::MAX_LINE_BYTES + 1)
    );
    assert_eq!(
        input::configuration_json(oversized.as_bytes()).err(),
        Some(CommandError::InputTooLarge)
    );
    let boundary = format!(
        "https://panel.example.test\n{}\n17\n",
        "s".repeat(input::MAX_LINE_BYTES)
    );
    assert!(input::configuration_json(boundary.as_bytes()).is_ok());
    let mut total = INPUT.to_vec();
    total.resize(input::MAX_INPUT_BYTES, b'\n');
    assert!(input::configuration_json(total.as_slice()).is_ok());
    total.push(b'\n');
    assert_eq!(
        input::configuration_json(total.as_slice()).err(),
        Some(CommandError::InputTooLarge)
    );
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other(
            "synthetic-secret-marker private-config-path",
        ))
    }
}

impl BufRead for FailingReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Err(io::Error::other(
            "synthetic-secret-marker private-config-path",
        ))
    }
    fn consume(&mut self, _: usize) {}
}

#[test]
fn input_io_errors_are_redacted() {
    let error = input::configuration_json(FailingReader).err().unwrap();
    assert_eq!(error, CommandError::InputIo);
    assert_redacted(&error);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn unsupported_platform_does_not_read_stdin_or_touch_paths() {
    assert_eq!(
        configure_from_reader(Path::new("private-config-path"), FailingReader),
        Err(CommandError::Unsupported)
    );
    assert_eq!(
        initialize_dns(Path::new("private-config-path")),
        Err(CommandError::Unsupported)
    );
}

#[test]
fn dns_init_rejects_aliases_input_values_and_additional_options() {
    for values in [
        vec!["DNS-init", "--config", "private-config-path"],
        vec!["dns_init", "--config", "private-config-path"],
        vec!["dns-init", "--config=private-config-path"],
        vec![
            "dns-init",
            "--config",
            "private-config-path",
            "--config",
            "other",
        ],
        vec![
            "dns-init",
            "--config",
            "private-config-path",
            "--bind-ipv4",
            "127.0.0.1",
        ],
        vec![
            "dns-init",
            "--config",
            "private-config-path",
            "synthetic-secret-marker",
        ],
        vec!["dns-init", "--config", ""],
    ] {
        let error = parse_args(&args(&values)).err().unwrap();
        assert_eq!(error, CommandError::InvalidArguments);
        assert_redacted(&error);
    }
}

#[cfg(unix)]
#[test]
fn argument_paths_are_preserved_as_os_strings() {
    use std::os::unix::ffi::OsStringExt;
    let path = OsString::from_vec(b"/tmp/private-\xff-config".to_vec());
    let values = [
        OsString::from("run"),
        OsString::from("--config"),
        path.clone(),
    ];
    assert!(matches!(parse_args(&values), Ok(Command::Run(value)) if value.as_os_str() == path));
    let values = [
        OsString::from("identity"),
        OsString::from("--config"),
        path.clone(),
    ];
    assert!(
        matches!(parse_args(&values), Ok(Command::Identity(value)) if value.as_os_str() == path)
    );
    let invalid = [OsString::from_vec(vec![0xff])];
    assert!(matches!(
        parse_args(&invalid),
        Err(CommandError::InvalidArguments)
    ));
}
