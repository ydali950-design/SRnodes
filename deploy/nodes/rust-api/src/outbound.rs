use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use reqwest::{Client, Request, Response, Url};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{transport_error, ApiError, NodeApi};

const MAX_ADDRESSES_PER_FAMILY: usize = 16;
const MAX_CACHED_CLIENTS: usize = 16;
const MAX_CONNECT_TIME: Duration = Duration::from_secs(3);

pub(super) enum Transport {
    Sequential(Sequential),
    #[cfg(test)]
    Fixed(Client),
}

impl Transport {
    pub(super) async fn send(
        &self,
        request: Request,
        expires: Instant,
        cancel: &CancellationToken,
    ) -> Result<Response, ApiError> {
        match self {
            Self::Sequential(clients) => clients.send(&request, expires, cancel).await,
            #[cfg(test)]
            Self::Fixed(client) => client.execute(request).await.map_err(transport_error),
        }
    }
}

/// Each cached client is pinned to exactly one address and one NodeApi identity.
/// Only client/TLS configuration is cached; HTTP connections are never pooled.
/// A DNS refresh cannot mutate the resolution of an already-running request.
pub(super) struct Sequential {
    deadline: Duration,
    prefer_ipv6: bool,
    clients: Mutex<VecDeque<(SocketAddr, Client)>>,
    #[cfg(test)]
    addresses: Option<Vec<SocketAddr>>,
    #[cfg(test)]
    roots: Option<Vec<reqwest::Certificate>>,
}

impl Sequential {
    pub(super) fn new(deadline: Duration, prefer_ipv6: bool) -> Self {
        Self {
            deadline,
            prefer_ipv6,
            clients: Mutex::new(VecDeque::new()),
            #[cfg(test)]
            addresses: None,
            #[cfg(test)]
            roots: None,
        }
    }

    async fn addresses(&self, url: &Url) -> Result<[Vec<SocketAddr>; 2], ApiError> {
        #[cfg(test)]
        if let Some(addresses) = &self.addresses {
            return Ok(group_addresses(addresses.iter().copied(), self.prefer_ipv6));
        }
        let addresses = if let Some(host) = url.domain() {
            let port = url
                .port_or_known_default()
                .ok_or(ApiError::Initialization)?;
            // Keep the existing system resolver. This resolves both families;
            // it does not start TCP connections or change the HTTPS authority.
            group_addresses(
                tokio::net::lookup_host((host, port))
                    .await
                    .map_err(|_| ApiError::Connection)?,
                self.prefer_ipv6,
            )
        } else {
            // Url::socket_addrs does not consult DNS for a numeric host. It
            // returns exactly that literal IPv4/IPv6 address and the URL port.
            group_addresses(
                url.socket_addrs(|| None)
                    .map_err(|_| ApiError::Initialization)?,
                self.prefer_ipv6,
            )
        };
        if addresses.iter().all(Vec::is_empty) {
            return Err(ApiError::Connection);
        }
        Ok(addresses)
    }

    fn connect_time(&self) -> Duration {
        MAX_CONNECT_TIME.min(self.deadline / 2)
    }

    fn client(
        &self,
        url: &Url,
        address: SocketAddr,
        connect_time: Duration,
    ) -> Result<Client, ApiError> {
        // Normal attempts reuse bounded client configuration. A boundary attempt is
        // not cached: its timeout must not replace a normal cached client's.
        let cacheable = connect_time == self.connect_time();
        let mut clients = self.clients.lock().map_err(|_| ApiError::Initialization)?;
        if cacheable {
            if let Some(index) = clients.iter().position(|(key, _)| *key == address) {
                let entry = clients.remove(index).ok_or(ApiError::Initialization)?;
                let client = entry.1.clone();
                clients.push_back(entry);
                return Ok(client);
            }
        }
        let mut builder = NodeApi::client_builder(self.deadline).connect_timeout(connect_time);
        if let Some(host) = url.domain() {
            builder = builder.resolve(host, address);
        }
        #[cfg(test)]
        if let Some(roots) = &self.roots {
            builder = builder.tls_certs_only(roots.clone());
        }
        let client = builder.build().map_err(|_| ApiError::Initialization)?;
        if cacheable {
            if clients.len() == MAX_CACHED_CLIENTS {
                clients.pop_front();
            }
            clients.push_back((address, client.clone()));
        }
        Ok(client)
    }

    async fn send(
        &self,
        request: &Request,
        expires: Instant,
        cancel: &CancellationToken,
    ) -> Result<Response, ApiError> {
        let [preferred, fallback] = self.addresses(request.url()).await?;
        let now = Instant::now();
        let remaining = expires
            .checked_duration_since(now)
            .ok_or(ApiError::Timeout)?;
        // Reserve half of the remaining total deadline for the other family.
        // A successful connection can use the entire remaining response budget;
        // family deadlines only bound connection establishment, never HTTP replay.
        let preferred_until = if preferred.is_empty() || fallback.is_empty() {
            expires
        } else {
            now + remaining / 2
        };
        let mut last_error = ApiError::Connection;
        for (addresses, family_until) in [(preferred, preferred_until), (fallback, expires)] {
            for address in addresses {
                if cancel.is_cancelled() {
                    return Err(ApiError::Cancelled);
                }
                let now = Instant::now();
                if now >= expires {
                    return Err(ApiError::Timeout);
                }
                let Some(remaining) = family_until.checked_duration_since(now) else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                let usual = self.connect_time();
                let connect_time = if remaining > usual {
                    usual
                } else {
                    // Leave room for synchronous client construction at a
                    // deadline boundary. Recheck before any socket is started.
                    remaining / 2
                };
                if connect_time.is_zero() {
                    break;
                }
                let client = self.client(request.url(), address, connect_time)?;
                if Instant::now() + connect_time > family_until {
                    break;
                }
                if cancel.is_cancelled() {
                    return Err(ApiError::Cancelled);
                }
                let mut attempt = request.try_clone().ok_or(ApiError::InvalidRequest)?;
                *attempt.timeout_mut() = Some(expires.saturating_duration_since(Instant::now()));
                match client.execute(attempt).await {
                    Ok(response) => return Ok(response),
                    // reqwest 0.13.4 forwards hyper-util's Connect category,
                    // produced before pooled.try_send_request receives the
                    // HTTP request. This includes TLS failures; no HTTP body
                    // has been sent. Do not broaden this to generic timeout,
                    // send/body errors, status errors or missing responses.
                    Err(error) if error.is_connect() => last_error = transport_error(error),
                    Err(error) => return Err(transport_error(error)),
                }
            }
        }
        Err(last_error)
    }
}

fn group_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    prefer_ipv6: bool,
) -> [Vec<SocketAddr>; 2] {
    let mut groups = [Vec::new(), Vec::new()];
    for address in addresses {
        let index = usize::from(address.is_ipv6() != prefer_ipv6);
        let group = &mut groups[index];
        if group.len() < MAX_ADDRESSES_PER_FAMILY && !group.contains(&address) {
            group.push(address);
        }
    }
    groups
}

#[cfg(test)]
#[path = "outbound_tests.rs"]
mod tests;
