use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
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

#[path = "dns_hot_cache.rs"]
mod hot_cache;
use hot_cache::HotCache;

const TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESULTS: usize = 16;
const MAX_CONCURRENT: usize = 64;

type FamilyLookup = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, RuntimeNetError>> + Send>>;

/// Caller-polled, ordered address families. Only the requested family performs
/// work; dropping `next()` abandons that family without starting the next one.
pub struct TcpLookup {
    families: VecDeque<FamilyLookup>,
    cancel: CancellationToken,
}

impl TcpLookup {
    /// Already-resolved addresses still pass transport ACLs before dialing.
    pub fn from_addresses(addresses: Vec<SocketAddr>) -> Self {
        Self::ready(addresses, &CancellationToken::new())
    }

    fn ready(addresses: Vec<SocketAddr>, cancel: &CancellationToken) -> Self {
        let mut families = VecDeque::new();
        if let Some(first) = addresses.first() {
            for ipv6 in [first.is_ipv6(), !first.is_ipv6()] {
                let mut batch = Vec::new();
                for address in addresses.iter().filter(|address| address.is_ipv6() == ipv6) {
                    if !batch.contains(address) {
                        batch.push(*address);
                    }
                    if batch.len() == MAX_RESULTS {
                        break;
                    }
                }
                if !batch.is_empty() {
                    families.push_back(Box::pin(async move { Ok(batch) }) as FamilyLookup);
                }
            }
        }
        Self {
            families,
            cancel: cancel.clone(),
        }
    }

    /// True when another family can be requested. This never polls DNS.
    pub fn has_pending_family(&self) -> bool {
        !self.families.is_empty()
    }

    pub async fn next(&mut self) -> Option<Result<Vec<SocketAddr>, RuntimeNetError>> {
        // Take ownership before awaiting: an outer family deadline must drop
        // this work, rather than resume the expired family on the next call.
        let family = self.families.pop_front()?;
        if self.cancel.is_cancelled() {
            return Some(Err(RuntimeNetError::Cancelled));
        }
        Some(family.await)
    }
}

/// Clones share the resolver, bounded cache and admission semaphore.
#[derive(Clone)]
pub struct DnsResolver {
    resolver: TokioResolver,
    hosts: Arc<Hosts>,
    permits: Arc<Semaphore>,
    hot_cache: Arc<HotCache>,
}

impl DnsResolver {
    /// Compatibility entry point for the ordered target lookup.
    pub fn tcp_lookup(
        &self,
        target: &TargetAddress,
        port: u16,
        cancel: &CancellationToken,
    ) -> Result<TcpLookup, RuntimeNetError> {
        self.ordered_lookup(target, port, cancel)
    }

    /// Each `next()` starts one family in preference order. The caller owns
    /// the complete target deadline across DNS and socket attempts. Hosts is
    /// authoritative across families; network DNS never supplements a hosts hit.
    pub fn ordered_lookup(
        &self,
        target: &TargetAddress,
        port: u16,
        cancel: &CancellationToken,
    ) -> Result<TcpLookup, RuntimeNetError> {
        if cancel.is_cancelled() {
            return Err(RuntimeNetError::Cancelled);
        }
        if port == 0 {
            return Err(RuntimeNetError::DnsInvalid);
        }
        let host = match target {
            TargetAddress::Ip(ip) => {
                return Ok(TcpLookup::ready(vec![SocketAddr::new(*ip, port)], cancel));
            }
            TargetAddress::Domain(host) => host,
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(TcpLookup::ready(vec![SocketAddr::new(ip, port)], cancel));
        }
        let name = exact_name(host)?;
        let types = if self.resolver.options().ip_strategy == LookupIpStrategy::Ipv6thenIpv4 {
            [RecordType::AAAA, RecordType::A]
        } else {
            [RecordType::A, RecordType::AAAA]
        };
        let mut hosts = Vec::new();
        for record_type in types {
            if let Some(response) = self
                .hosts
                .lookup_static_host(&Query::query(name.clone(), record_type))
            {
                hosts.extend(bounded_addresses(
                    response
                        .answers()
                        .iter()
                        .filter_map(|record| record.data.ip_addr()),
                    port,
                ));
            }
        }
        if !hosts.is_empty() {
            return Ok(TcpLookup::ready(hosts, cancel));
        }
        let family = |record_type| {
            let resolver = self.resolver.clone();
            let permits = self.permits.clone();
            let hot_cache = self.hot_cache.clone();
            let name = name.clone();
            let cancel = cancel.clone();
            Box::pin(async move {
                // A previous family's socket attempts do not consume this
                // family's DNS allowance. The caller still bounds the target.
                let deadline = tokio::time::Instant::now() + TOTAL_TIMEOUT;
                let lookup = async {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(RuntimeNetError::Timeout);
                    }
                    let query = Query::query(name.clone(), record_type);
                    if let Some(mut addresses) =
                        hot_cache.get(&query, port, std::time::Instant::now())
                    {
                        addresses.retain(|address| {
                            address.is_ipv6() == (record_type == RecordType::AAAA)
                        });
                        if !addresses.is_empty() {
                            return Ok(addresses);
                        }
                    }
                    let _permit = permits
                        .acquire()
                        .await
                        .map_err(|_| RuntimeNetError::DnsFailed)?;
                    if tokio::time::Instant::now() >= deadline {
                        return Err(RuntimeNetError::Timeout);
                    }
                    // Another admitted lookup may have populated the cache
                    // while this family was waiting for its permit.
                    if let Some(mut addresses) =
                        hot_cache.get(&query, port, std::time::Instant::now())
                    {
                        addresses.retain(|address| {
                            address.is_ipv6() == (record_type == RecordType::AAAA)
                        });
                        if !addresses.is_empty() {
                            return Ok(addresses);
                        }
                    }
                    let lookup_started = std::time::Instant::now();
                    let response = resolver
                        .lookup(name, record_type)
                        .await
                        .map_err(|_| RuntimeNetError::DnsFailed)?;
                    let addresses = bounded_addresses(
                        response
                            .answers()
                            .iter()
                            .filter_map(|record| record.data.ip_addr())
                            .filter(|ip| ip.is_ipv6() == (record_type == RecordType::AAAA)),
                        port,
                    );
                    if addresses.is_empty() {
                        Err(RuntimeNetError::DnsFailed)
                    } else {
                        hot_cache.remember(query, &response, &addresses, lookup_started);
                        Ok(addresses)
                    }
                };
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Err(RuntimeNetError::Cancelled),
                    result = tokio::time::timeout_at(deadline, lookup) => {
                        if cancel.is_cancelled() { Err(RuntimeNetError::Cancelled) }
                        else if tokio::time::Instant::now() >= deadline { Err(RuntimeNetError::Timeout) }
                        else { result.map_err(|_| RuntimeNetError::Timeout)? }
                    }
                }
            }) as FamilyLookup
        };
        Ok(TcpLookup {
            families: VecDeque::from([family(types[0]), family(types[1])]),
            cancel: cancel.clone(),
        })
    }

    pub fn new(servers: [IpAddr; 2]) -> Result<Self, RuntimeNetError> {
        Self::with_server_addresses(servers.map(|ip| SocketAddr::new(ip, 53)))
    }

    /// Explicit ports allow loopback fixtures without changing host DNS settings.
    pub fn with_server_addresses(servers: [SocketAddr; 2]) -> Result<Self, RuntimeNetError> {
        Self::with_server_addresses_and_ipv6(servers, false)
    }

    /// Explicit preference only; this does not claim either family is reachable.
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
            hot_cache: Arc::new(HotCache::default()),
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
        let deadline = tokio::time::Instant::now() + TOTAL_TIMEOUT;
        let lookup = async {
            // A cached fallback family alone cannot bypass the preferred
            // family's lookup: UDP retains Hickory's existing sequential policy.
            let preferred_query = Query::query(name.clone(), record_types[0]);
            if let Some(result) =
                self.hot_cache
                    .get(&preferred_query, port, std::time::Instant::now())
            {
                return Ok(result);
            }
            let _permit = self
                .permits
                .acquire()
                .await
                .map_err(|_| RuntimeNetError::DnsFailed)?;
            if let Some(result) =
                self.hot_cache
                    .get(&preferred_query, port, std::time::Instant::now())
            {
                return Ok(result);
            }
            let lookup_started = std::time::Instant::now();
            let response = self
                .resolver
                .lookup_ip(name.clone())
                .await
                .map_err(|_| RuntimeNetError::DnsFailed)?;
            let result = bounded_addresses(response.iter(), port);
            if result.is_empty() {
                return Err(RuntimeNetError::DnsFailed);
            }
            self.hot_cache.remember(
                Query::query(name, response.query().query_type()),
                response.as_lookup(),
                &result,
                lookup_started,
            );
            Ok(result)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(RuntimeNetError::Cancelled),
            result = tokio::time::timeout_at(deadline, lookup) => {
                if cancel.is_cancelled() {
                    Err(RuntimeNetError::Cancelled)
                } else if tokio::time::Instant::now() >= deadline {
                    Err(RuntimeNetError::Timeout)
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
