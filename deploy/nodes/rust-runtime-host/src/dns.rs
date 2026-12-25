use std::net::IpAddr;
use std::path::Path;

use serde::Deserialize;

use crate::HostError;

pub const DNS_FILE_NAME: &str = "DNS.toml";
pub const MAX_DNS_CONFIG_BYTES: usize = 4096;

/// A validated pair of numeric DNS server addresses. No domain or URL parsing.
pub struct DnsConfig {
    servers: [IpAddr; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDnsConfig {
    #[serde(rename = "DNS1")]
    dns1: IpAddr,
    #[serde(rename = "DNS2")]
    dns2: IpAddr,
}

impl DnsConfig {
    /// Only a missing leaf is optional. Bad files, links and paths fail closed.
    pub fn load_for_config(config_path: &Path) -> Result<Option<Self>, HostError> {
        #[cfg(unix)]
        {
            let raw_path = config_path.as_os_str().as_encoded_bytes();
            if raw_path.ends_with(b"/") || raw_path.ends_with(b"/.") {
                return Err(HostError::InvalidPath);
            }
            config_path.file_name().ok_or(HostError::InvalidPath)?;
            crate::unix::read_dns_config(&config_path.with_file_name(DNS_FILE_NAME))?
                .map(|bytes| Self::from_toml(&bytes))
                .transpose()
        }
        #[cfg(not(unix))]
        {
            let _ = config_path;
            Err(HostError::Unsupported)
        }
    }

    pub fn from_toml(bytes: &[u8]) -> Result<Self, HostError> {
        if bytes.len() > MAX_DNS_CONFIG_BYTES {
            return Err(HostError::DnsConfigTooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| HostError::DnsConfigInvalid)?;
        let raw: RawDnsConfig = toml::from_str(text).map_err(|_| HostError::DnsConfigInvalid)?;
        Self::from_servers([raw.dns1, raw.dns2])
    }

    pub fn from_servers(servers: [IpAddr; 2]) -> Result<Self, HostError> {
        if servers.iter().any(|ip| {
            let ip = match ip {
                IpAddr::V6(ip) => ip
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(*ip)),
                ip => *ip,
            };
            ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
        }) {
            return Err(HostError::DnsConfigInvalid);
        }
        Ok(Self { servers })
    }

    pub fn servers(&self) -> [IpAddr; 2] {
        self.servers
    }

    /// IpAddr's numeric rendering contains no quotes or control characters.
    pub fn to_toml(&self) -> String {
        format!(
            "DNS1 = \"{}\"\nDNS2 = \"{}\"\n",
            self.servers[0], self.servers[1]
        )
    }
}

#[cfg(test)]
mod tests;
