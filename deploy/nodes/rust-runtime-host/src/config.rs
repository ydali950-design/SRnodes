use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jz_node_control::NodeConfig;
use serde::de::{Error, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{DnsConfig, HostError};

pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Outbound address-family preference, independent of listener bind addresses.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub enum OutboundPreference {
    #[default]
    #[serde(rename = "ipv4")]
    Ipv4,
    #[serde(rename = "ipv6")]
    Ipv6,
}

impl<'de> Deserialize<'de> for OutboundPreference {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PreferenceVisitor;

        impl Visitor<'_> for PreferenceVisitor {
            type Value = OutboundPreference;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("the string ipv4 or ipv6")
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "ipv4" => Ok(OutboundPreference::Ipv4),
                    "ipv6" => Ok(OutboundPreference::Ipv6),
                    _ => Err(E::custom("invalid outbound preference")),
                }
            }
        }

        deserializer.deserialize_str(PreferenceVisitor)
    }
}

/// Listener policy only; it contains no configuration secrets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProxyProtocolMode {
    Off,
    #[default]
    Auto,
    Required,
}

impl<'de> Deserialize<'de> for ProxyProtocolMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ModeVisitor;

        impl Visitor<'_> for ModeVisitor {
            type Value = ProxyProtocolMode;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a boolean or the string auto")
            }

            fn visit_bool<E: Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(if value {
                    ProxyProtocolMode::Required
                } else {
                    ProxyProtocolMode::Off
                })
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                if value == "auto" {
                    Ok(ProxyProtocolMode::Auto)
                } else {
                    Err(E::custom("invalid proxy protocol mode"))
                }
            }
        }

        deserializer.deserialize_any(ModeVisitor)
    }
}

impl Serialize for ProxyProtocolMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Off => serializer.serialize_bool(false),
            Self::Auto => serializer.serialize_str("auto"),
            Self::Required => serializer.serialize_bool(true),
        }
    }
}

/// Secrets deliberately have no Debug/Serialize implementation.
pub struct RuntimeConfig {
    core: NodeConfig,
    mu_regex: String,
    mu_suffix: String,
    dns: [IpAddr; 2],
    bind_ipv4: Ipv4Addr,
    bind_ipv6: Option<Ipv6Addr>,
    runtime_dir: PathBuf,
    max_tcp_connections: usize,
    max_udp_associations: usize,
    api_update_interval: Duration,
    proxy_protocol: ProxyProtocolMode,
    outbound_preference: OutboundPreference,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(rename = "WEBAPI_URL")]
    webapi_url: String,
    #[serde(rename = "WEBAPI_TOKEN")]
    webapi_token: String,
    #[serde(rename = "NODE_ID")]
    node_id: u32,
    #[serde(rename = "MU_REGEX", default = "default_mu_regex")]
    mu_regex: String,
    #[serde(rename = "MU_SUFFIX", default = "default_mu_suffix")]
    mu_suffix: String,
    #[serde(rename = "DNS1", default = "default_dns1")]
    dns1: IpAddr,
    #[serde(rename = "DNS2", default = "default_dns2")]
    dns2: IpAddr,
    #[serde(rename = "BIND_IPV4", default = "default_bind_ipv4")]
    bind_ipv4: Ipv4Addr,
    #[serde(rename = "BIND_IPV6", default = "default_bind_ipv6")]
    bind_ipv6: Option<Ipv6Addr>,
    #[serde(rename = "RUNTIME_DIR", default = "default_runtime_dir")]
    runtime_dir: PathBuf,
    #[serde(rename = "MAX_TCP_CONNECTIONS", default = "default_capacity")]
    max_tcp_connections: usize,
    #[serde(rename = "MAX_UDP_ASSOCIATIONS", default = "default_capacity")]
    max_udp_associations: usize,
    #[serde(rename = "API_UPDATE_TIME", default = "default_update_time")]
    api_update_time: u64,
    #[serde(rename = "PROXY_PROTOCOL", default)]
    proxy_protocol: ProxyProtocolMode,
    #[serde(rename = "OUTBOUND_PREFERENCE", default)]
    outbound_preference: OutboundPreference,
}

fn default_mu_regex() -> String {
    "%5m%id.%suffix".to_owned()
}
fn default_mu_suffix() -> String {
    "microsoft.com".to_owned()
}
fn default_dns1() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
}
fn default_dns2() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
}
fn default_bind_ipv4() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}
fn default_bind_ipv6() -> Option<Ipv6Addr> {
    Some(Ipv6Addr::UNSPECIFIED)
}
fn default_runtime_dir() -> PathBuf {
    PathBuf::from("/run/jznode-rust")
}
fn default_capacity() -> usize {
    4096
}
fn default_update_time() -> u64 {
    60
}

impl RuntimeConfig {
    /// Loads a bounded regular file through no-follow directory descriptors.
    /// Unix owner must be the effective user and group/other cannot read/write.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, HostError> {
        let path = path.as_ref();
        let mut config = Self::load_base(path)?;
        if let Some(dns) = DnsConfig::load_for_config(path)? {
            config.dns = dns.servers();
        }
        DnsConfig::from_servers(config.dns)?;
        Ok(config)
    }

    /// Reads only the original JSON for identity and local health inspection.
    /// Never use this entry point to start or check proxy traffic.
    pub fn load_base(path: impl AsRef<Path>) -> Result<Self, HostError> {
        #[cfg(unix)]
        {
            let bytes = crate::unix::read_config(path.as_ref())?;
            Self::from_json(&bytes)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(HostError::Unsupported)
        }
    }

    /// Validates bounded JSON content only, without reading or checking a file.
    /// Used by configuration writers before creating a private file. Runtime
    /// startup must use load; callers own the lifetime of their input secrets.
    pub fn from_json(bytes: &[u8]) -> Result<Self, HostError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(HostError::ConfigTooLarge);
        }
        // Struct deserialization rejects duplicate fields, including a duplicate null.
        let raw: RawConfig = crate::object::from_slice(bytes).map_err(|_| HostError::ConfigJson)?;
        if !(1..=65_535).contains(&raw.max_tcp_connections)
            || !(1..=65_535).contains(&raw.max_udp_associations)
            || !(1..=3600).contains(&raw.api_update_time)
        {
            return Err(HostError::ConfigLimits);
        }
        if !raw.runtime_dir.is_absolute()
            || raw.runtime_dir.file_name().is_none()
            || raw
                .runtime_dir
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            || raw
                .runtime_dir
                .as_os_str()
                .to_string_lossy()
                .chars()
                .any(char::is_control)
        {
            return Err(HostError::InvalidPath);
        }
        let values = BTreeMap::from([
            ("WEBAPI_URL".to_owned(), raw.webapi_url),
            ("WEBAPI_TOKEN".to_owned(), raw.webapi_token),
            ("NODE_ID".to_owned(), raw.node_id.to_string()),
        ]);
        let core = NodeConfig::from_values(&values)?;
        let result = Self {
            core,
            mu_regex: raw.mu_regex,
            mu_suffix: raw.mu_suffix,
            dns: [raw.dns1, raw.dns2],
            bind_ipv4: raw.bind_ipv4,
            bind_ipv6: raw.bind_ipv6,
            runtime_dir: raw.runtime_dir,
            max_tcp_connections: raw.max_tcp_connections,
            max_udp_associations: raw.max_udp_associations,
            api_update_interval: Duration::from_secs(raw.api_update_time),
            proxy_protocol: raw.proxy_protocol,
            outbound_preference: raw.outbound_preference,
        };
        #[cfg(unix)]
        std::os::unix::net::SocketAddr::from_pathname(result.control_socket())
            .map_err(|_| HostError::InvalidPath)?;
        Ok(result)
    }

    pub fn core(&self) -> &NodeConfig {
        &self.core
    }
    pub fn mu_regex(&self) -> &str {
        &self.mu_regex
    }
    pub fn mu_suffix(&self) -> &str {
        &self.mu_suffix
    }
    pub fn dns_servers(&self) -> [IpAddr; 2] {
        self.dns
    }
    pub fn bind_ipv4(&self) -> Ipv4Addr {
        self.bind_ipv4
    }
    pub fn bind_ipv6(&self) -> Option<Ipv6Addr> {
        self.bind_ipv6
    }
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }
    pub fn max_tcp_connections(&self) -> usize {
        self.max_tcp_connections
    }
    pub fn max_udp_associations(&self) -> usize {
        self.max_udp_associations
    }
    pub fn api_update_interval(&self) -> Duration {
        self.api_update_interval
    }
    pub fn proxy_protocol_mode(&self) -> ProxyProtocolMode {
        self.proxy_protocol
    }
    pub fn outbound_preference(&self) -> OutboundPreference {
        self.outbound_preference
    }
    pub fn control_socket(&self) -> PathBuf {
        self.runtime_dir
            .join(self.core.node_id().to_string())
            .join("control.sock")
    }
}

#[cfg(test)]
mod tests;
