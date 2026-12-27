//! Controlled ordinary-mode UDP interoperability client. Credentials are read
//! only from stdin; one connected loopback socket is retained until close/EOF.
//! Wire composition matches src/tests.rs::client_wire / plain_reply and uses
//! the existing cipher library and auth crate's HMAC verification operation.
//! First line: {server_port, method, password, protocol, user_id}.
//! Commands: {op:"send",domain,port,payload_hex}, {op:"receive",timeout_ms},
//! {op:"close"}. Output uses status ready/sent/received/timeout/error; close and
//! EOF after ready exit successfully without another output line.
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use hmac::{Hmac, Mac};
use jz_node_config::header::{parse_target_header, ConnectType, ParseResult, TargetAddress};
use jz_ssr_cipher::{CipherKey, StreamMethod};
use md5::Md5;
use serde_json::{json, Map, Value};

const MAX_LINE_BYTES: usize = 16_384;
const MAX_PAYLOAD_BYTES: usize = 4_096;
const MAX_PASSWORD_BYTES: usize = 1_024;
const MAX_WIRE_BYTES: usize = 65_507;
const MAX_TIMEOUT_MS: u64 = 30_000;
type Result<T> = std::result::Result<T, &'static str>;

struct Configuration {
    server_port: u16,
    user_id: u32,
    key: CipherKey,
}

enum Command {
    Send {
        domain: String,
        port: u16,
        payload: Vec<u8>,
    },
    Receive {
        timeout_ms: u64,
    },
    Close,
}

struct Reply {
    family: u8,
    port: u16,
    payload: Vec<u8>,
}

fn read_line(input: &mut impl BufRead) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let count = input
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut line)
        .map_err(|_| "input_read_failed")?;
    if count == 0 {
        return Ok(None);
    }
    if count > MAX_LINE_BYTES {
        return Err("input_too_large");
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    Ok(Some(line))
}

fn object(line: &[u8]) -> Result<Map<String, Value>> {
    if line.len() > MAX_LINE_BYTES {
        return Err("input_too_large");
    }
    let Value::Object(object) = serde_json::from_slice(line).map_err(|_| "invalid_input")? else {
        return Err("invalid_input");
    };
    // This protocol has only strings and unsigned integer fields. Validate with
    // serde_json first, then count unquoted colons to detect duplicate keys that
    // Value would otherwise replace. Nested values are rejected, not interpreted.
    if object
        .values()
        .any(|value| !value.is_string() && !value.is_u64())
    {
        return Err("invalid_input");
    }
    let (mut quoted, mut escaped, mut fields) = (false, false, 0);
    for byte in line {
        if quoted {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                quoted = false;
            }
        } else if *byte == b'"' {
            quoted = true;
        } else if *byte == b':' {
            fields += 1;
        }
    }
    if fields != object.len() {
        return Err("invalid_input");
    }
    Ok(object)
}

fn fields(object: &Map<String, Value>, names: &[&str]) -> Result<()> {
    if object.len() == names.len() && names.iter().all(|name| object.contains_key(*name)) {
        Ok(())
    } else {
        Err("invalid_input")
    }
}

fn string<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or("invalid_input")
}

fn integer(object: &Map<String, Value>, name: &str) -> Result<u64> {
    object
        .get(name)
        .and_then(Value::as_u64)
        .ok_or("invalid_input")
}

fn port(object: &Map<String, Value>, name: &str) -> Result<u16> {
    let port = u16::try_from(integer(object, name)?).map_err(|_| "invalid_input")?;
    if port == 0 {
        return Err("invalid_input");
    }
    Ok(port)
}

fn configuration(line: &[u8]) -> Result<Configuration> {
    let object = object(line)?;
    fields(
        &object,
        &["server_port", "method", "password", "protocol", "user_id"],
    )?;
    if string(&object, "protocol")? != "auth_aes128_md5" {
        return Err("unsupported_protocol");
    }
    let method =
        StreamMethod::parse(string(&object, "method")?).map_err(|_| "unsupported_method")?;
    let password = string(&object, "password")?;
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err("invalid_input");
    }
    Ok(Configuration {
        server_port: port(&object, "server_port")?,
        user_id: u32::try_from(integer(&object, "user_id")?).map_err(|_| "invalid_input")?,
        key: CipherKey::from_password(method, password.as_bytes())
            .map_err(|_| "key_setup_failed")?,
    })
}

fn decode_hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() > MAX_PAYLOAD_BYTES * 2 {
        return Err("invalid_payload");
    }
    fn digit(byte: u8) -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err("invalid_payload"),
        }
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 15)] as char);
    }
    encoded
}

fn domain_header(domain: &str, port: u16) -> Result<Vec<u8>> {
    if domain.is_empty() || domain.len() > u8::MAX as usize || port == 0 {
        return Err("invalid_target");
    }
    let mut header = vec![3, domain.len() as u8];
    header.extend_from_slice(domain.as_bytes());
    header.extend_from_slice(&port.to_be_bytes());
    match parse_target_header(&header).map_err(|_| "invalid_target")? {
        ParseResult::Complete { value, consumed }
            if consumed == header.len()
                && value.connect_type == ConnectType::Tcp
                && matches!(value.address, TargetAddress::Domain(_)) =>
        {
            Ok(header)
        }
        _ => Err("invalid_target"),
    }
}

fn command(line: &[u8]) -> Result<Command> {
    let object = object(line)?;
    match string(&object, "op")? {
        "send" => {
            fields(&object, &["op", "domain", "port", "payload_hex"])?;
            let domain = string(&object, "domain")?;
            let port = port(&object, "port")?;
            domain_header(domain, port)?;
            Ok(Command::Send {
                domain: domain.to_owned(),
                port,
                payload: decode_hex(string(&object, "payload_hex")?)?,
            })
        }
        "receive" => {
            fields(&object, &["op", "timeout_ms"])?;
            let timeout_ms = integer(&object, "timeout_ms")?;
            if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
                return Err("invalid_input");
            }
            Ok(Command::Receive { timeout_ms })
        }
        "close" => {
            fields(&object, &["op"])?;
            Ok(Command::Close)
        }
        _ => Err("invalid_operation"),
    }
}

fn tag(key: &CipherKey, bytes: &[u8]) -> Result<[u8; 16]> {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key.as_bytes())
        .map_err(|_| "authentication_setup_failed")?;
    mac.update(bytes);
    Ok(mac.finalize().into_bytes().into())
}

fn client_wire(config: &Configuration, domain: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err("invalid_payload");
    }
    let mut bytes = domain_header(domain, port)?;
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&config.user_id.to_le_bytes());
    bytes.extend_from_slice(&tag(&config.key, &bytes)?[..4]);
    if bytes.len() + config.key.method().iv_len() > MAX_WIRE_BYTES {
        return Err("invalid_payload");
    }
    jz_ssr_cipher::encrypt_udp(&config.key, &bytes).map_err(|_| "encode_failed")
}

fn decode_reply(key: &CipherKey, wire: &[u8]) -> Result<Reply> {
    if wire.len() > MAX_WIRE_BYTES {
        return Err("invalid_reply");
    }
    let bytes = jz_ssr_cipher::decrypt_udp(key, wire)
        .map_err(|_| "invalid_reply")?
        .payload;
    if bytes.len() < 4 {
        return Err("invalid_reply");
    }
    let (body, expected) = bytes.split_at(bytes.len() - 4);
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key.as_bytes())
        .map_err(|_| "authentication_setup_failed")?;
    mac.update(body);
    mac.verify_truncated_left(expected)
        .map_err(|_| "invalid_reply")?;
    let ParseResult::Complete { value, consumed } =
        parse_target_header(body).map_err(|_| "invalid_reply")?
    else {
        return Err("invalid_reply");
    };
    if value.connect_type != ConnectType::Tcp || body.len() - consumed > MAX_PAYLOAD_BYTES {
        return Err("invalid_reply");
    }
    let family = match value.address {
        TargetAddress::Ip(ip) => {
            if ip.is_ipv4() {
                4
            } else {
                6
            }
        }
        TargetAddress::Domain(_) => return Err("invalid_reply"),
    };
    Ok(Reply {
        family,
        port: value.port,
        payload: body[consumed..].to_vec(),
    })
}

fn emit(output: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, value).map_err(|_| "output_failed")?;
    output.write_all(b"\n").map_err(|_| "output_failed")?;
    output.flush().map_err(|_| "output_failed")
}

fn run() -> Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let config = configuration(&read_line(&mut input)?.ok_or("configuration_missing")?)?;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "socket_setup_failed")?;
    socket
        .connect((Ipv4Addr::LOCALHOST, config.server_port))
        .map_err(|_| "socket_setup_failed")?;
    emit(&mut output, &json!({"status":"ready"}))?;
    while let Some(line) = read_line(&mut input)? {
        match command(&line)? {
            Command::Send {
                domain,
                port,
                payload,
            } => {
                let wire = client_wire(&config, &domain, port, &payload)?;
                let count = socket.send(&wire).map_err(|_| "send_failed")?;
                if count != wire.len() {
                    return Err("send_failed");
                }
                emit(&mut output, &json!({"status":"sent"}))?;
            }
            Command::Receive { timeout_ms } => {
                socket
                    .set_read_timeout(Some(Duration::from_millis(timeout_ms)))
                    .map_err(|_| "socket_setup_failed")?;
                let mut wire = vec![0; MAX_WIRE_BYTES + 1];
                match socket.recv(&mut wire) {
                    Ok(length) => {
                        let reply = decode_reply(&config.key, &wire[..length])?;
                        emit(
                            &mut output,
                            &json!({
                                "status":"received", "family":reply.family, "port":reply.port,
                                "payload_hex":encode_hex(&reply.payload)
                            }),
                        )?;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        emit(&mut output, &json!({"status":"timeout"}))?;
                    }
                    Err(_) => return Err("receive_failed"),
                }
            }
            Command::Close => return Ok(()),
        }
    }
    Ok(())
}

fn main() {
    // Unexpected panics must not format an input-bearing value on stderr.
    std::panic::set_hook(Box::new(|_| {}));
    if let Err(reason) = run() {
        let _ = emit(
            &mut io::stdout().lock(),
            &json!({"status":"error","reason":reason}),
        );
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jz_node_config::header::encode_udp_response;
    use jz_node_config::{MuTemplate, NodeSnapshot};
    use jz_runtime_session::ListenerSecurity;
    use std::io::Cursor;
    use std::net::SocketAddr;

    fn settings(method: &str) -> Value {
        json!({"server_port":31007,"method":method,"password":"synthetic-example-password",
            "protocol":"auth_aes128_md5","user_id":7})
    }

    fn configured(method: &str) -> Configuration {
        configuration(&serde_json::to_vec(&settings(method)).unwrap()).unwrap()
    }

    fn listener(method: &str) -> ListenerSecurity {
        let snapshot = NodeSnapshot::from_api(
            &json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":0,"sort":0}),
            &json!([{"id":7,"port":31007,"passwd":"synthetic-example-password",
                "method":method,"protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth",
                "protocol_param":"","obfs_param":"","forbidden_ip":"","forbidden_port":"",
                "disconnect_ip":"","is_multi_user":0,"node_speedlimit":0,"u":0,"d":0}]),
            &MuTemplate::new("%5m%id.%suffix", "fixture.test").unwrap(),
        )
        .unwrap();
        ListenerSecurity::new(&snapshot.listeners()[0], snapshot.users(), 1, 1_700_000_000).unwrap()
    }

    #[test]
    fn ordinary_request_and_reply_interoperate_with_existing_session_library() {
        for method in ["aes-256-cfb", "chacha20-ietf"] {
            let config = configured(method);
            let security = listener(method);
            for payload in [b"".as_slice(), b"normal-payload"] {
                let wire = client_wire(&config, "MiXeD.fixture.test.", 5353, payload).unwrap();
                let decoded = security.decode_udp(&wire).unwrap();
                assert_eq!(decoded.user_id, 7);
                let ParseResult::Complete { value, consumed } =
                    parse_target_header(&decoded.plaintext).unwrap()
                else {
                    panic!("complete domain request required");
                };
                assert!(
                    matches!(value.address, TargetAddress::Domain(ref name) if name == "MiXeD.fixture.test.")
                );
                assert_eq!(value.port, 5353);
                assert_eq!(&decoded.plaintext[consumed..], payload);
                let clear = jz_ssr_cipher::decrypt_udp(&config.key, &wire)
                    .unwrap()
                    .payload;
                assert_eq!(
                    &clear[clear.len() - 8..clear.len() - 4],
                    &config.user_id.to_le_bytes()
                );
                for source in ["127.0.0.1:5353", "[::1]:5353"] {
                    let source: SocketAddr = source.parse().unwrap();
                    let response = security
                        .encode_udp(&encode_udp_response(source, payload).unwrap())
                        .unwrap();
                    let reply = decode_reply(&config.key, &response).unwrap();
                    assert_eq!(reply.family, if source.is_ipv4() { 4 } else { 6 });
                    assert_eq!(reply.port, 5353);
                    assert_eq!(reply.payload, payload);
                }
            }
        }
    }

    #[test]
    fn malformed_response_is_rejected_before_exposing_a_payload() {
        let config = configured("chacha20-ietf");
        let security = listener("chacha20-ietf");
        let body = encode_udp_response("127.0.0.1:53".parse().unwrap(), b"reply").unwrap();
        let mut clear = body.clone();
        let mut incorrect_tag = tag(&config.key, &body).unwrap();
        incorrect_tag[0] ^= 1;
        clear.extend_from_slice(&incorrect_tag[..4]);
        let wire = jz_ssr_cipher::encrypt_udp(&config.key, &clear).unwrap();
        assert!(decode_reply(&config.key, &wire).is_err());
        assert!(decode_reply(&config.key, &[]).is_err());
        assert!(decode_reply(&config.key, &vec![0; MAX_WIRE_BYTES + 1]).is_err());
        let domain = domain_header("reply.fixture.test.", 53).unwrap();
        assert!(decode_reply(&config.key, &security.encode_udp(&domain).unwrap()).is_err());
        assert!(decode_reply(&config.key, &security.encode_udp(&[1]).unwrap()).is_err());
        let oversized =
            encode_udp_response("[::1]:53".parse().unwrap(), &vec![0; MAX_PAYLOAD_BYTES + 1])
                .unwrap();
        assert!(decode_reply(&config.key, &security.encode_udp(&oversized).unwrap()).is_err());
    }

    #[test]
    fn strict_schema_rejects_unknown_duplicate_missing_and_wrong_type_fields() {
        let valid = settings("chacha20-ietf");
        for (name, bad) in [
            ("server_port", json!(0)),
            ("server_port", json!(65536)),
            ("server_port", json!("31007")),
            ("user_id", json!(-1)),
            ("user_id", json!(4_294_967_296_u64)),
            ("protocol", json!("Auth_aes128_md5")),
            ("method", json!("CHACHA20-IETF")),
            ("password", json!("")),
            ("password", json!("x".repeat(MAX_PASSWORD_BYTES + 1))),
        ] {
            let mut changed = valid.clone();
            changed[name] = bad;
            assert!(configuration(&serde_json::to_vec(&changed).unwrap()).is_err());
        }
        let mut extra = valid.clone();
        extra["mode"] = json!("ordinary");
        assert!(configuration(&serde_json::to_vec(&extra).unwrap()).is_err());
        let mut missing = valid;
        missing.as_object_mut().unwrap().remove("user_id");
        assert!(configuration(&serde_json::to_vec(&missing).unwrap()).is_err());
        assert!(command(br#"{"op":"close","op":"close"}"#).is_err());
        assert!(command(br#"{"op":"close","\u006fp":"close"}"#).is_err());
        assert!(command(br#"{"op":"close","extra":null}"#).is_err());
        assert!(command(br#"{"op":"receive","timeout_ms":1.0}"#).is_err());
        assert!(command(br#"{"op":"receive","timeout_ms":0}"#).is_err());
        assert!(command(br#"{"op":"receive","timeout_ms":30001}"#).is_err());
        assert!(command(br#"{"op":"Close"}"#).is_err());
        assert!(command(br#"{"op":"close"} trailing"#).is_err());
        let escaped = json!({"op":"send","domain":"host.fixture.test","port":53,"payload_hex":""});
        assert!(command(&serde_json::to_vec(&escaped).unwrap()).is_ok());
        let mut escaped_password = settings("chacha20-ietf");
        escaped_password["password"] = json!("colon:quote\"slash\\end");
        assert!(configuration(&serde_json::to_vec(&escaped_password).unwrap()).is_ok());
    }

    #[test]
    fn header_and_hex_bounds_preserve_empty_payload_and_domain_spelling() {
        assert_eq!(domain_header("MiXeD.fixture.test.", 53).unwrap()[0], 3);
        assert!(domain_header("", 53).is_err());
        assert!(domain_header(&"a".repeat(256), 53).is_err());
        assert!(domain_header("space name", 53).is_err());
        assert!(domain_header("host.fixture.test", 0).is_err());
        assert!(domain_header(&"a".repeat(255), 53).is_ok());
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        assert_eq!(decode_hex("00aAfF").unwrap(), [0, 170, 255]);
        assert_eq!(encode_hex(&[0, 170, 255]), "00aaff");
        for value in ["a", "0g", "é"] {
            assert!(decode_hex(value).is_err());
        }
        assert_eq!(
            decode_hex(&"00".repeat(MAX_PAYLOAD_BYTES)).unwrap().len(),
            MAX_PAYLOAD_BYTES
        );
        assert!(decode_hex(&"00".repeat(MAX_PAYLOAD_BYTES + 1)).is_err());
        let config = configured("chacha20-ietf");
        assert!(client_wire(
            &config,
            "host.fixture.test",
            53,
            &vec![0; MAX_PAYLOAD_BYTES]
        )
        .is_ok());
        assert!(client_wire(
            &config,
            "host.fixture.test",
            53,
            &vec![0; MAX_PAYLOAD_BYTES + 1]
        )
        .is_err());
    }

    #[test]
    fn input_lines_are_bounded_and_eof_never_becomes_a_command() {
        let mut input = Cursor::new(b"{\"op\":\"close\"}\r\n");
        assert_eq!(
            read_line(&mut input).unwrap().unwrap(),
            br#"{"op":"close"}"#
        );
        assert!(read_line(&mut input).unwrap().is_none());
        assert!(read_line(&mut Cursor::new(vec![b'x'; MAX_LINE_BYTES + 1])).is_err());
        assert_eq!(
            read_line(&mut Cursor::new(vec![b'x'; MAX_LINE_BYTES]))
                .unwrap()
                .unwrap()
                .len(),
            MAX_LINE_BYTES
        );
        assert!(command(&read_line(&mut Cursor::new(b"\n")).unwrap().unwrap()).is_err());
    }

    #[test]
    fn every_emitted_result_is_one_json_line_and_is_flushed() {
        #[derive(Default)]
        struct Output {
            bytes: Vec<u8>,
            flushes: usize,
        }
        impl Write for Output {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }
        let mut output = Output::default();
        emit(&mut output, &json!({"status":"ready"})).unwrap();
        emit(&mut output, &json!({"status":"timeout"})).unwrap();
        assert_eq!(output.flushes, 2);
        assert_eq!(
            output
                .bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count(),
            2
        );
    }
}
