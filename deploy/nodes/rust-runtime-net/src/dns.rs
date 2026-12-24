use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::Query;
use hickory_resolver::proto::rr::{Name, RecordType};
use hickory_resolver::{Hosts, Resolver, TokioResolver};
use jz_node_config::header::TargetAddress;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::RuntimeNetError;

const TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESULTS: usize = 16;
const MAX_CONCURRENT: usize = 64;

/// Clones share the resolver, bounded cache and admission semaphore.
#[derive(Clone)]
pub struct DnsResolver {
    resolver: TokioResolver,
    hosts: Arc<Hosts>,
    permits: Arc<Semaphore>,
}

impl DnsResolver {
    pub fn new(servers: [IpAddr; 2]) -> Result<Self, RuntimeNetError> {
        Self::with_server_addresses(servers.map(|ip| SocketAddr::new(ip, 53)))
    }

    /// Explicit ports allow loopback fixtures without changing host DNS settings.
    pub fn with_server_addresses(servers: [SocketAddr; 2]) -> Result<Self, RuntimeNetError> {
        // The pinned legacy resolver chooses AAAA first only when an IPv6 UDP
        // socket can connect to ::1. No DNS query or external traffic is sent.
        let ipv6 = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))
            .and_then(|socket| socket.connect((std::net::Ipv6Addr::LOCALHOST, 0)))
            .is_ok();
        Self::with_server_addresses_and_ipv6(servers, ipv6)
    }

    /// Inject the established startup capability for deterministic dual-stack tests.
    pub fn with_server_addresses_and_ipv6(
        servers: [SocketAddr; 2],
        ipv6: bool,
    ) -> Result<Self, RuntimeNetError> {
        if servers.iter().any(|server| {
            server.port() == 0 || server.ip().is_unspecified() || server.ip().is_multicast()
        }) {
            return Err(RuntimeNetError::DnsInitialization);
        }
        let mut distinct = Vec::with_capacity(2);
        for address in servers {
            if !distinct.contains(&address) {
                distinct.push(address);
            }
        }
        let servers = distinct
            .into_iter()
            .map(|address| {
                let mut server = NameServerConfig::udp_and_tcp(address.ip());
                for connection in &mut server.connections {
                    connection.port = address.port();
                }
                server
            })
            .collect();
        // No domain/search suffix is inherited from resolv.conf.
        let mut builder = Resolver::builder_with_config(
            ResolverConfig::from_name_servers(servers),
            TokioRuntimeProvider::default(),
        );
        let options = builder.options_mut();
        options.ip_strategy = if ipv6 {
            LookupIpStrategy::Ipv6thenIpv4
        } else {
            LookupIpStrategy::Ipv4thenIpv6
        };
        // Load hosts once below, then share the same snapshot with Hickory.
        options.use_hosts_file = ResolveHosts::Never;
        options.timeout = Duration::from_secs(2);
        options.attempts = 1;
        options.num_concurrent_reqs = 2;
        options.max_active_requests = MAX_CONCURRENT;
        options.cache_size = 1_024;
        options.positive_max_ttl = Some(Duration::from_secs(300));
        options.negative_max_ttl = Some(Duration::from_secs(30));
        options.try_tcp_on_error = true;
        let hosts = Arc::new(Hosts::from_system().unwrap_or_default());
        let mut resolver = builder
            .build()
            .map_err(|_| RuntimeNetError::DnsInitialization)?;
        resolver.set_hosts(hosts.clone());
        Ok(Self {
            resolver,
            hosts,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        })
    }

    pub async fn resolve(
        &self,
        target: &TargetAddress,
        port: u16,
        cancel: &CancellationToken,
    ) -> Result<Vec<SocketAddr>, RuntimeNetError> {
        if cancel.is_cancelled() {
            return Err(RuntimeNetError::Cancelled);
        }
        if port == 0 {
            return Err(RuntimeNetError::DnsInvalid);
        }
        let host = match target {
            TargetAddress::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, port)]),
            TargetAddress::Domain(host) => host,
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let name = exact_name(host)?;
        // A hosts entry in either family takes precedence over every network
        // answer. Hickory alone checks hosts only for the current query family.
        let record_types = if self.resolver.options().ip_strategy == LookupIpStrategy::Ipv6thenIpv4
        {
            [RecordType::AAAA, RecordType::A]
        } else {
            [RecordType::A, RecordType::AAAA]
        };
        for record_type in record_types {
            if let Some(response) = self
                .hosts
                .lookup_static_host(&Query::query(name.clone(), record_type))
            {
                let result = bounded_addresses(
                    response
                        .answers()
                        .iter()
                        .filter_map(|record| record.data.ip_addr()),
                    port,
                );
                if !result.is_empty() {
                    return Ok(result);
                }
            }
        }
        let lookup = async {
            let _permit = self
                .permits
                .acquire()
                .await
                .map_err(|_| RuntimeNetError::DnsFailed)?;
            let response = self
                .resolver
                .lookup_ip(name)
                .await
                .map_err(|_| RuntimeNetError::DnsFailed)?;
            let result = bounded_addresses(response.iter(), port);
            if result.is_empty() {
                return Err(RuntimeNetError::DnsFailed);
            }
            Ok(result)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(RuntimeNetError::Cancelled),
            result = tokio::time::timeout(TOTAL_TIMEOUT, lookup) => {
                if cancel.is_cancelled() {
                    Err(RuntimeNetError::Cancelled)
                } else {
                    result.map_err(|_| RuntimeNetError::Timeout)?
                }
            }
        }
    }
}

fn bounded_addresses(ips: impl IntoIterator<Item = IpAddr>, port: u16) -> Vec<SocketAddr> {
    let mut result = Vec::new();
    for ip in ips {
        let address = SocketAddr::new(ip, port);
        if !result.contains(&address) {
            result.push(address);
        }
        if result.len() == MAX_RESULTS {
            break;
        }
    }
    result
}

fn exact_name(host: &str) -> Result<Name, RuntimeNetError> {
    if host.is_empty() || host.len() > 255 || !host.is_ascii() {
        return Err(RuntimeNetError::DnsInvalid);
    }
    let bare = host.strip_suffix('.').unwrap_or(host);
    if bare.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    }) {
        return Err(RuntimeNetError::DnsInvalid);
    }
    let mut name = Name::from_ascii(host).map_err(|_| RuntimeNetError::DnsInvalid)?;
    name.set_fqdn(true);
    Ok(name)
}

#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;
