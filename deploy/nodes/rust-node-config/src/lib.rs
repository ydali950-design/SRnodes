//! Bounded interpretation of the existing node API, not an authorization lease.
//! Account-bearing types deliberately have no Debug or Serialize implementation.

use std::collections::{BTreeMap, BTreeSet};

use md5::{Digest, Md5};
use serde_json::{Map, Value};
use thiserror::Error;

mod policy;
pub use policy::{AccessPolicy, IpNetworks, PortRanges};
pub mod header;

pub const MAX_USERS: usize = 65_535;
pub const MAX_POLICY_BYTES: usize = 65_536;
pub const MAX_RULES: usize = 4_096;
pub const MAX_RULE_BYTES: usize = 4_096;
pub const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 1_024;
const MAX_NUMERIC_ID: u64 = i32::MAX as u64;
const MAX_SPEED_MBPS: f64 = 9_999_999_999.99;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    #[error("node_configuration_shape_invalid")]
    Shape,
    #[error("node_configuration_field_missing")]
    Missing,
    #[error("node_configuration_value_invalid")]
    Value,
    #[error("node_configuration_limit_exceeded")]
    Limit,
    #[error("node_configuration_duplicate_identity")]
    Duplicate,
    #[error("node_configuration_policy_invalid")]
    Policy,
    #[error("node_configuration_template_invalid")]
    Template,
    #[error("node_configuration_cipher_unsupported")]
    UnsupportedCipher,
    #[error("node_configuration_protocol_unsupported")]
    UnsupportedProtocol,
    #[error("node_configuration_obfs_unsupported")]
    UnsupportedObfs,
    #[error("node_configuration_relay_unsupported")]
    UnsupportedRelay,
    #[error("node_configuration_ss_listener_unsupported")]
    UnsupportedSs,
    #[error("node_configuration_parameter_unsupported")]
    UnsupportedParameter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiUserMode {
    Ordinary,
    Host,
    Protocol,
}

impl MultiUserMode {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Ordinary => 0,
            Self::Host => 1,
            Self::Protocol => 2,
        }
    }
}

/// Exact names are retained for identity MD5 and support checks.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtocolSettings {
    pub method: String,
    pub protocol: String,
    pub protocol_param: String,
    pub obfs: String,
    pub obfs_param: String,
}

#[derive(Clone, PartialEq)]
pub struct UserConfig {
    pub id: u32,
    pub port: u16,
    pub password: String,
    pub settings: ProtocolSettings,
    pub policy: AccessPolicy,
    /// Legacy max(node,user) Mbps converted to bytes/second, separately per direction.
    pub bytes_per_second: f64,
    pub mu_host: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerKind {
    Ssr,
    LegacySs,
}

#[derive(Clone, PartialEq)]
pub struct ListenerConfig {
    /// None identifies the synthetic id0 carrier; never a billable user.
    pub source_user_id: Option<u32>,
    pub port: u16,
    pub password: String,
    pub mode: MultiUserMode,
    pub kind: ListenerKind,
    pub settings: ProtocolSettings,
    pub policy: AccessPolicy,
    pub bytes_per_second: f64,
}

#[derive(Clone, PartialEq)]
pub struct NodeSnapshot {
    users: BTreeMap<u32, UserConfig>,
    listeners: Vec<ListenerConfig>,
    sort: i64,
    mu_only: i64,
}

impl NodeSnapshot {
    /// Inputs are the already successful envelope's data values. Never pass a
    /// transport failure as null: successful null explicitly revokes all users.
    pub fn from_api(
        node: &Value,
        users: &Value,
        template: &MuTemplate,
    ) -> Result<Self, ConfigError> {
        validate_value_budget(node)?;
        validate_value_budget(users)?;
        let node = object(node)?;
        let node_speed = speed(required(node, "node_speedlimit")?)?;
        let rate = required(node, "traffic_rate")?
            .as_f64()
            .ok_or(ConfigError::Value)?;
        if !rate.is_finite() || rate < 0.0 {
            return Err(ConfigError::Value);
        }
        let mu_only_value = required(node, "mu_only")?;
        // The schema permits null; Python's comparisons then apply no filter,
        // exactly as for zero. Do not apply this coercion to other integers.
        let mu_only = if mu_only_value.is_null() {
            0
        } else {
            integer(mu_only_value)?
        };
        if ![-1, 0, 1, 2].contains(&mu_only) {
            return Err(ConfigError::Value);
        }
        let sort = integer(required(node, "sort")?)?;
        if i32::try_from(sort).is_err() {
            return Err(ConfigError::Value);
        }
        let rows = match users {
            Value::Null => &[][..],
            Value::Array(rows) if rows.len() <= MAX_USERS => rows.as_slice(),
            Value::Array(_) => return Err(ConfigError::Limit),
            _ => return Err(ConfigError::Shape),
        };
        let mut snapshot = Self {
            users: BTreeMap::new(),
            listeners: Vec::new(),
            sort,
            mu_only,
        };
        // The old pull path returns before synthesizing carriers for [] / null.
        if rows.is_empty() {
            return Ok(snapshot);
        }
        let mut ids = BTreeSet::new();
        let mut ports = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        for row in rows {
            let row = object(row)?;
            let id = id(required(row, "id")?)?;
            let port = port(required(row, "port")?)?;
            if !ids.insert(id) || !ports.insert(port) {
                return Err(ConfigError::Duplicate);
            }
            let mode = match integer(required(row, "is_multi_user")?)? {
                0 => MultiUserMode::Ordinary,
                1 => MultiUserMode::Host,
                2 => MultiUserMode::Protocol,
                _ => return Err(ConfigError::Value),
            };
            let password = text(required(row, "passwd")?, 1, MAX_TEXT_BYTES)?.to_owned();
            let settings = ProtocolSettings {
                method: text(required(row, "method")?, 1, 64)?.to_owned(),
                protocol: text(required(row, "protocol")?, 1, 128)?.to_owned(),
                protocol_param: nullable_text(required(row, "protocol_param")?, 128)?.to_owned(),
                obfs: text(required(row, "obfs")?, 1, 128)?.to_owned(),
                obfs_param: nullable_text(required(row, "obfs_param")?, 128)?.to_owned(),
            };
            // u/d may be JSON floating numbers because the PHP model casts them.
            // They are validated only; local billing counters never start here.
            for field in ["u", "d"] {
                let number = required(row, field)?;
                let valid = if let Some(value) = number.as_u64() {
                    value <= i64::MAX as u64
                } else if let Some(value) = number.as_f64() {
                    value.is_finite() && (0.0..9_223_372_036_854_775_808.0).contains(&value)
                } else {
                    false
                };
                if !valid {
                    return Err(ConfigError::Value);
                }
            }
            let policy = AccessPolicy::parse(
                nullable_text(required(row, "forbidden_ip")?, MAX_POLICY_BYTES)?,
                nullable_text(required(row, "forbidden_port")?, MAX_POLICY_BYTES)?,
                nullable_text(required(row, "disconnect_ip")?, MAX_POLICY_BYTES)?,
            )?;
            let rate = legacy_rate(node_speed, speed(required(row, "node_speedlimit")?)?);
            if mode == MultiUserMode::Ordinary {
                let mut digest = Md5::new();
                digest.update(id.to_string().as_bytes());
                for bytes in [
                    &password,
                    &settings.method,
                    &settings.obfs,
                    &settings.protocol,
                ] {
                    digest.update(bytes.as_bytes());
                }
                let digest = format!("{:x}", digest.finalize());
                let user = UserConfig {
                    id,
                    port,
                    password: password.clone(),
                    settings: settings.clone(),
                    policy: policy.clone(),
                    bytes_per_second: rate,
                    mu_host: template.render(id, &digest)?,
                };
                if !hosts.insert(user.mu_host.clone()) {
                    return Err(ConfigError::Duplicate);
                }
                snapshot.users.insert(id, user);
            }
            let listen = match mu_only {
                -1 => mode == MultiUserMode::Ordinary,
                1 | 2 => mode != MultiUserMode::Ordinary,
                _ => true,
            };
            if listen {
                snapshot.listeners.push(ListenerConfig {
                    source_user_id: Some(id),
                    port,
                    password,
                    mode,
                    kind: ListenerKind::Ssr,
                    settings,
                    policy,
                    bytes_per_second: rate,
                });
            }
        }
        if mu_only == 2 {
            snapshot.synthesize_carriers(node, node_speed, &mut ports)?;
        }
        snapshot.listeners.sort_by_key(|listener| listener.port);
        Ok(snapshot)
    }

    fn synthesize_carriers(
        &mut self,
        node: &Map<String, Value>,
        node_speed: f64,
        ports: &mut BTreeSet<u16>,
    ) -> Result<(), ConfigError> {
        let description = text(required(node, "method")?, 1, MAX_TEXT_BYTES)?;
        let (ssr, ss_port) = match description.split_once('#') {
            Some((ssr, port)) if !port.contains('#') => (ssr, Some(parse_port_text(port)?)),
            Some(_) => return Err(ConfigError::Value),
            None => (description, None),
        };
        let fields: Vec<_> = ssr.split(',').collect();
        if fields.len() != 5 || fields.iter().any(|value| value.is_empty()) {
            return Err(ConfigError::Value);
        }
        let port = parse_port_text(fields[0])?;
        if !ports.insert(port) {
            return Err(ConfigError::Duplicate);
        }
        self.listeners.push(ListenerConfig {
            source_user_id: None,
            port,
            password: fields[1].to_owned(),
            mode: MultiUserMode::Host,
            kind: ListenerKind::Ssr,
            settings: ProtocolSettings {
                method: fields[2].to_owned(),
                protocol: fields[3].to_owned(),
                protocol_param: String::new(),
                obfs: fields[4].to_owned(),
                obfs_param: String::new(),
            },
            policy: AccessPolicy::parse("", "", "")?,
            bytes_per_second: legacy_rate(node_speed, 0.0),
        });
        if let Some(port) = ss_port {
            if !ports.insert(port) {
                return Err(ConfigError::Duplicate);
            }
            self.listeners.push(ListenerConfig {
                source_user_id: None,
                port,
                password: fields[1].to_owned(),
                mode: MultiUserMode::Host,
                kind: ListenerKind::LegacySs,
                settings: ProtocolSettings {
                    method: "aes-128-gcm".into(),
                    protocol: "origin".into(),
                    protocol_param: String::new(),
                    obfs: "simple_obfs_http".into(),
                    obfs_param: String::new(),
                },
                policy: AccessPolicy::parse("", "", "")?,
                bytes_per_second: legacy_rate(node_speed, 0.0),
            });
        }
        Ok(())
    }

    pub fn users(&self) -> &BTreeMap<u32, UserConfig> {
        &self.users
    }
    pub fn listeners(&self) -> &[ListenerConfig] {
        &self.listeners
    }
    pub fn sort(&self) -> i64 {
        self.sort
    }
    pub fn mu_only(&self) -> i64 {
        self.mu_only
    }

    /// Must be called before publication by the current runtime. Parsing an API
    /// snapshot alone does not claim support for all old registered algorithms.
    pub fn validate_runtime_support(&self) -> Result<(), ConfigError> {
        // The old pull path selects relay only for exactly 10; every other
        // sort takes the ordinary SSR branch and still needs codec validation.
        if self.sort == 10 {
            return Err(ConfigError::UnsupportedRelay);
        }
        for listener in &self.listeners {
            if listener.kind == ListenerKind::LegacySs {
                return Err(ConfigError::UnsupportedSs);
            }
            let settings = &listener.settings;
            if !["aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "chacha20-ietf"]
                .contains(&settings.method.as_str())
            {
                return Err(ConfigError::UnsupportedCipher);
            }
            if !["auth_aes128_md5", "auth_aes128_sha1"].contains(&settings.protocol.as_str()) {
                return Err(ConfigError::UnsupportedProtocol);
            }
            if settings.obfs != "tls1.2_ticket_auth" {
                return Err(ConfigError::UnsupportedObfs);
            }
            if !settings.protocol_param.is_empty() || !settings.obfs_param.is_empty() {
                return Err(ConfigError::UnsupportedParameter);
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MuTemplate {
    regex: String,
    suffix: String,
}

impl MuTemplate {
    pub fn new(regex: &str, suffix: &str) -> Result<Self, ConfigError> {
        if regex.is_empty()
            || regex.len() > 253
            || suffix.is_empty()
            || suffix.len() > 253
            || !regex.is_ascii()
            || !suffix.is_ascii()
            || regex
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            || suffix
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        {
            return Err(ConfigError::Template);
        }
        let template = Self {
            regex: regex.to_owned(),
            suffix: suffix.to_owned(),
        };
        template.render(1, "0123456789abcdef0123456789abcdef")?;
        Ok(template)
    }

    pub fn render(&self, id: u32, md5: &str) -> Result<String, ConfigError> {
        if id == 0 || md5.len() != 32 || !md5.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ConfigError::Template);
        }
        let input = self
            .regex
            .replace("%id", &id.to_string())
            .replace("%suffix", &self.suffix);
        let bytes = input.as_bytes();
        let mut output = String::new();
        let mut offset = 0;
        while offset < bytes.len() {
            if bytes[offset] != b'%' {
                output.push(bytes[offset] as char);
                offset += 1;
                continue;
            }
            let mut end = offset + 1;
            let negative = bytes.get(end) == Some(&b'-');
            if negative {
                end += 1;
            }
            if !bytes.get(end).is_some_and(|b| (b'1'..=b'9').contains(b)) {
                return Err(ConfigError::Template);
            }
            let start = end;
            while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            if bytes.get(end) != Some(&b'm') {
                return Err(ConfigError::Template);
            }
            let amount = input[start..end]
                .parse::<usize>()
                .map_err(|_| ConfigError::Template)?;
            // Positive Python slicing clamps; negative legacy expression starts
            // at 32-n and Python re-normalizes a negative start once more.
            let piece = if negative {
                let start = 32_i128 - amount as i128;
                let start = if start < 0 {
                    (32 + start).max(0)
                } else {
                    start
                } as usize;
                &md5[start.min(32)..]
            } else {
                &md5[..amount.min(32)]
            };
            output.push_str(piece);
            offset = end + 1;
        }
        if output.is_empty()
            || output.len() > 253
            || output
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        {
            return Err(ConfigError::Template);
        }
        Ok(output)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditKind {
    Text,
    Hex,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditRule {
    pub id: u64,
    pub kind: AuditKind,
    pub expression: String,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuditRules {
    rules: Vec<AuditRule>,
}

impl AuditRules {
    pub fn from_api(value: &Value) -> Result<Self, ConfigError> {
        validate_value_budget(value)?;
        let entries = value.as_array().ok_or(ConfigError::Shape)?;
        if entries.len() > MAX_RULES {
            return Err(ConfigError::Limit);
        }
        let mut ids = BTreeSet::new();
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            let entry = object(entry)?;
            let id = rule_id(required(entry, "id")?)?;
            if !ids.insert(id) {
                return Err(ConfigError::Duplicate);
            }
            let kind = if integer(required(entry, "type")?)? == 1 {
                AuditKind::Text
            } else {
                AuditKind::Hex
            };
            let expression = required(entry, "regex")?
                .as_str()
                .ok_or(ConfigError::Value)?;
            if expression.len() > MAX_RULE_BYTES {
                return Err(ConfigError::Limit);
            }
            rules.push(AuditRule {
                id,
                kind,
                expression: expression.to_owned(),
            });
        }
        Ok(Self { rules })
    }
    pub fn rules(&self) -> &[AuditRule] {
        &self.rules
    }
}

fn object(value: &Value) -> Result<&Map<String, Value>, ConfigError> {
    value.as_object().ok_or(ConfigError::Shape)
}
fn required<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a Value, ConfigError> {
    object.get(field).ok_or(ConfigError::Missing)
}
fn integer(value: &Value) -> Result<i64, ConfigError> {
    value.as_i64().ok_or(ConfigError::Value)
}
fn id(value: &Value) -> Result<u32, ConfigError> {
    let number = value.as_u64().ok_or(ConfigError::Value)?;
    if number == 0 || number > MAX_NUMERIC_ID {
        return Err(ConfigError::Value);
    }
    Ok(number as u32)
}
fn rule_id(value: &Value) -> Result<u64, ConfigError> {
    let number = value.as_u64().ok_or(ConfigError::Value)?;
    if number == 0 || number > i64::MAX as u64 {
        return Err(ConfigError::Value);
    }
    Ok(number)
}
fn port(value: &Value) -> Result<u16, ConfigError> {
    let number = value.as_u64().ok_or(ConfigError::Value)?;
    if number == 0 || number > u16::MAX as u64 {
        return Err(ConfigError::Value);
    }
    Ok(number as u16)
}
fn parse_port_text(value: &str) -> Result<u16, ConfigError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::Value);
    }
    let port = value.parse::<u16>().map_err(|_| ConfigError::Value)?;
    if port == 0 {
        return Err(ConfigError::Value);
    }
    Ok(port)
}
fn speed(value: &Value) -> Result<f64, ConfigError> {
    let value = value.as_f64().ok_or(ConfigError::Value)?;
    if !value.is_finite() || !(0.0..=MAX_SPEED_MBPS).contains(&value) {
        return Err(ConfigError::Value);
    }
    Ok(value)
}
fn legacy_rate(node: f64, user: f64) -> f64 {
    node.max(user) * 128.0 * 1024.0
}
fn text(value: &Value, min: usize, max: usize) -> Result<&str, ConfigError> {
    let value = value.as_str().ok_or(ConfigError::Value)?;
    if value.len() < min || value.len() > max {
        return Err(ConfigError::Limit);
    }
    if value.chars().any(char::is_control) {
        return Err(ConfigError::Value);
    }
    Ok(value)
}
fn nullable_text(value: &Value, max: usize) -> Result<&str, ConfigError> {
    if value.is_null() {
        Ok("")
    } else {
        text(value, 0, max)
    }
}

/// Bound work even if an embedding caller bypasses the API's 8 MiB body limit.
/// Unknown metadata is ignored semantically but still contributes to this bound.
fn validate_value_budget(value: &Value) -> Result<(), ConfigError> {
    fn visit(
        value: &Value,
        depth: usize,
        remaining: &mut usize,
        nodes: &mut usize,
    ) -> Result<(), ConfigError> {
        if depth > 16 || *nodes == 0 {
            return Err(ConfigError::Limit);
        }
        *nodes -= 1;
        let bytes = match value {
            Value::String(text) => text.len(),
            Value::Object(map) => map.keys().try_fold(0usize, |sum, key| {
                sum.checked_add(key.len()).ok_or(ConfigError::Limit)
            })?,
            _ => 16,
        };
        *remaining = remaining.checked_sub(bytes).ok_or(ConfigError::Limit)?;
        match value {
            Value::Array(values) => {
                for value in values {
                    visit(value, depth + 1, remaining, nodes)?;
                }
            }
            Value::Object(values) => {
                for value in values.values() {
                    visit(value, depth + 1, remaining, nodes)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut remaining = MAX_JSON_BYTES;
    let mut nodes = MAX_USERS * 32;
    visit(value, 0, &mut remaining, &mut nodes)
}

#[cfg(test)]
mod tests;
