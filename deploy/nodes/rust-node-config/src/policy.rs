//! Legacy IPNetwork/PortRange interpretation with bounded, fail-closed input.

use std::net::{IpAddr, SocketAddr};

use crate::{ConfigError, MAX_POLICY_BYTES};

pub const MAX_POLICY_ENTRIES: usize = 4_096;

#[derive(Clone, PartialEq, Eq)]
struct Network {
    ipv4: bool,
    significant: u128,
    shift: u32,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct IpNetworks {
    networks: Vec<Network>,
}

impl IpNetworks {
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        check_bound(input)?;
        let mut networks = Vec::new();
        for entry in input.split(',').filter(|entry| !entry.is_empty()) {
            let mut components = entry.split('/');
            let address = components.next().ok_or(ConfigError::Policy)?;
            // This exact textual replacement is part of the old contract.
            let address = address.replace("::ffff:", "");
            let ip = address.parse::<IpAddr>().map_err(|_| ConfigError::Policy)?;
            let (ipv4, bits, width) = ip_parts(ip);
            let shift = match components.next() {
                Some(prefix) => {
                    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ConfigError::Policy);
                    }
                    let prefix = prefix.parse::<u32>().map_err(|_| ConfigError::Policy)?;
                    if prefix > width {
                        return Err(ConfigError::Policy);
                    }
                    width - prefix
                }
                // A bare address is an inferred network, except zero is /width.
                None => {
                    if bits == 0 {
                        0
                    } else {
                        bits.trailing_zeros().min(width)
                    }
                }
            };
            if components.next().is_some() {
                return Err(ConfigError::Policy);
            }
            networks.push(Network {
                ipv4,
                significant: shift_right(bits, shift),
                shift,
            });
        }
        Ok(Self { networks })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (ipv4, bits, _) = ip_parts(ip);
        self.networks.iter().any(|network| {
            network.ipv4 == ipv4 && network.significant == shift_right(bits, network.shift)
        })
    }
}

fn ip_parts(ip: IpAddr) -> (bool, u128, u32) {
    match ip {
        IpAddr::V4(ip) => (true, u32::from(ip) as u128, 32),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => (true, u32::from(ip) as u128, 32),
            None => (false, u128::from(ip), 128),
        },
    }
}

fn shift_right(value: u128, amount: u32) -> u128 {
    value.checked_shr(amount).unwrap_or(0)
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PortRanges {
    ranges: Vec<(u16, u16)>,
}

impl PortRanges {
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        check_bound(input)?;
        let mut ranges = Vec::new();
        for entry in input.split(',').filter(|entry| !entry.is_empty()) {
            let parts: Vec<_> = entry.split('-').collect();
            let (start, end) = match parts.as_slice() {
                [single] => {
                    let value = policy_integer(single)?;
                    // The legacy set could contain integers outside port space;
                    // no u16 target can match them, so preserve that no-op.
                    if !(0..=65_535).contains(&value) {
                        continue;
                    }
                    (value, value)
                }
                [start, end] => (
                    policy_integer(start)?.max(0),
                    policy_integer(end)?.min(65_535),
                ),
                _ => return Err(ConfigError::Policy),
            };
            if start > end || start > 65_535 || end < 0 {
                continue;
            }
            ranges.push((start as u16, end as u16));
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(previous) if start <= previous.1.saturating_add(1) => {
                    previous.1 = previous.1.max(end)
                }
                _ => merged.push((start, end)),
            }
        }
        Ok(Self { ranges: merged })
    }

    pub fn contains(&self, port: u16) -> bool {
        let index = self.ranges.partition_point(|&(start, _)| start <= port);
        index > 0 && port <= self.ranges[index - 1].1
    }
}

fn policy_integer(value: &str) -> Result<i64, ConfigError> {
    // Python int accepts surrounding whitespace and a leading +.
    value.trim().parse::<i64>().map_err(|_| ConfigError::Policy)
}

fn check_bound(input: &str) -> Result<(), ConfigError> {
    if input.len() > MAX_POLICY_BYTES || input.split(',').count() > MAX_POLICY_ENTRIES {
        return Err(ConfigError::Limit);
    }
    Ok(())
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct AccessPolicy {
    forbidden_ip: IpNetworks,
    forbidden_port: PortRanges,
    disconnect_ip: IpNetworks,
}

impl AccessPolicy {
    pub fn parse(
        forbidden_ip: &str,
        forbidden_port: &str,
        disconnect_ip: &str,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            forbidden_ip: IpNetworks::parse(forbidden_ip)?,
            forbidden_port: PortRanges::parse(forbidden_port)?,
            disconnect_ip: IpNetworks::parse(disconnect_ip)?,
        })
    }

    /// TCP checks disconnect_ip against the client's IP, before connecting.
    pub fn allows_tcp(&self, client: IpAddr, target: SocketAddr) -> bool {
        !self.forbidden_ip.contains(target.ip())
            && !self.forbidden_port.contains(target.port())
            && !self.disconnect_ip.contains(client)
    }

    /// UDP's original check uses the target IP, unlike TCP's client check.
    pub fn allows_udp(&self, target: SocketAddr) -> bool {
        !self.forbidden_ip.contains(target.ip())
            && !self.forbidden_port.contains(target.port())
            && !self.disconnect_ip.contains(target.ip())
    }
}
