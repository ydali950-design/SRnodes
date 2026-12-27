//! Bounded, cancellable access to the existing ordinary node API.
//! No retry layer, traffic queue, or SSR forwarding process is started here.

use std::time::Duration;

use jz_node_control::{parse_traffic_response, NodeConfig, TrafficRequest};
use reqwest::{ClientBuilder, Method, StatusCode, Url};
use serde_json::Value;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

mod outbound;
mod reports;
mod strict_json;

pub use reports::{AliveIp, DetectLog, NodeStatus, MAX_CONTROL_ROWS};
use strict_json::StrictValue;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const USER_AGENT: &str = "JZ-Speed-Cloud-Node/0.1.0";

/// Deliberately contains no upstream error, URL, key, or response body.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApiError {
    #[error("api_client_initialization_failed")]
    Initialization,
    #[error("api_request_cancelled")]
    Cancelled,
    #[error("api_request_timeout")]
    Timeout,
    #[error("api_connection_failed")]
    Connection,
    #[error("api_transport_failed")]
    Transport,
    #[error("api_http_status_{0}")]
    HttpStatus(u16),
    #[error("api_response_too_large")]
    ResponseTooLarge,
    #[error("api_response_invalid")]
    InvalidResponse,
    #[error("api_response_rejected")]
    Rejected,
    #[error("api_request_invalid")]
    InvalidRequest,
}

/// Account-bearing responses intentionally do not implement Debug or Serialize.
pub struct AccountData(Value);

impl AccountData {
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

/// An API instance is bound to one startup identity. Before reconfiguration,
/// the caller must cancel the old session token and await its outstanding work.
/// Constructing another instance does not cancel the previous instance.
pub struct NodeApi {
    transport: outbound::Transport,
    base: Url,
    token: String,
    node_id: u64,
    deadline: Duration,
}

impl NodeApi {
    pub fn new(config: &NodeConfig) -> Result<Self, ApiError> {
        Self::new_with_ipv6_preference(config, false)
    }

    /// Prefer one address family, then fall back sequentially before HTTP is sent.
    /// The original HTTPS authority remains the TLS and Host identity.
    pub fn new_with_ipv6_preference(
        config: &NodeConfig,
        prefer_ipv6: bool,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            transport: outbound::Transport::Sequential(outbound::Sequential::new(
                REQUEST_TIMEOUT,
                prefer_ipv6,
            )),
            base: Url::parse(config.site_url()).map_err(|_| ApiError::Initialization)?,
            token: config.webapi_token().to_owned(),
            node_id: config.node_id(),
            deadline: REQUEST_TIMEOUT,
        })
    }

    #[cfg(test)]
    fn build(
        base: Url,
        token: String,
        node_id: u64,
        deadline: Duration,
        builder: ClientBuilder,
    ) -> Result<Self, ApiError> {
        let client = builder.build().map_err(|_| ApiError::Initialization)?;
        Ok(Self {
            transport: outbound::Transport::Fixed(client),
            base,
            token,
            node_id,
            deadline,
        })
    }

    fn client_builder(deadline: Duration) -> ClientBuilder {
        reqwest::Client::builder()
            .https_only(true)
            .tls_backend_rustls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            // hyper-util 0.1.22 can detach an in-progress dial when a pooled
            // connection becomes idle. Disable that race for this control
            // channel, including sharing through negotiated HTTP/2.
            .http1_only()
            .pool_max_idle_per_host(0)
            .user_agent(USER_AGENT)
            .timeout(deadline)
            .connect_timeout(deadline)
    }

    pub async fn ping(&self, cancel: &CancellationToken) -> Result<(), ApiError> {
        let (_, body) = self
            .request(Method::GET, "func/ping", false, None, cancel)
            .await?;
        if envelope(&body)?.as_str() != Some("pong") {
            return Err(ApiError::InvalidResponse);
        }
        Ok(())
    }

    pub async fn node_info(&self, cancel: &CancellationToken) -> Result<AccountData, ApiError> {
        let path = format!("nodes/{}/info", self.node_id);
        let (_, body) = self
            .request(Method::GET, &path, false, None, cancel)
            .await?;
        let data = envelope(&body)?;
        if !data.is_object() {
            return Err(ApiError::InvalidResponse);
        }
        Ok(AccountData(data))
    }

    /// The existing server updates node_heartbeat when this endpoint is read.
    /// Call only as part of an actual node configuration refresh, not a probe.
    pub async fn users(&self, cancel: &CancellationToken) -> Result<AccountData, ApiError> {
        let (_, body) = self
            .request(Method::GET, "users", true, None, cancel)
            .await?;
        let data = envelope(&body)?;
        // The deployed controller uses null when a node has exhausted its quota.
        if !data.is_array() && !data.is_null() {
            return Err(ApiError::InvalidResponse);
        }
        Ok(AccountData(data))
    }

    pub async fn detect_rules(&self, cancel: &CancellationToken) -> Result<AccountData, ApiError> {
        self.rule_list("func/detect_rules", false, cancel).await
    }

    pub async fn relay_rules(&self, cancel: &CancellationToken) -> Result<AccountData, ApiError> {
        self.rule_list("func/relay_rules", true, cancel).await
    }

    async fn rule_list(
        &self,
        path: &str,
        include_node_id: bool,
        cancel: &CancellationToken,
    ) -> Result<AccountData, ApiError> {
        let (_, body) = self
            .request(Method::GET, path, include_node_id, None, cancel)
            .await?;
        let data = envelope(&body)?;
        let rows = data.as_array().ok_or(ApiError::InvalidResponse)?;
        if rows.len() > MAX_CONTROL_ROWS || rows.iter().any(|row| !row.is_object()) {
            return Err(ApiError::InvalidResponse);
        }
        Ok(AccountData(data))
    }

    /// These reports share the traffic channel's single-attempt semantics.
    /// No returned error authorizes replaying the same captured batch.
    pub async fn alive_ip(
        &self,
        rows: &[AliveIp],
        cancel: &CancellationToken,
    ) -> Result<(), ApiError> {
        self.post_ok("users/aliveip", reports::alive_payload(rows)?, cancel)
            .await
    }

    pub async fn detect_log(
        &self,
        rows: &[DetectLog],
        cancel: &CancellationToken,
    ) -> Result<(), ApiError> {
        self.post_ok("users/detectlog", reports::detect_payload(rows)?, cancel)
            .await
    }

    pub async fn node_status(
        &self,
        status: &NodeStatus,
        cancel: &CancellationToken,
    ) -> Result<(), ApiError> {
        let path = format!("nodes/{}/info", self.node_id);
        // The legacy web_transfer POST includes node_id even though this route
        // also identifies the node in its path. Preserve the exact request.
        self.post_ok(&path, status.payload()?, cancel).await
    }

    async fn post_ok(
        &self,
        path: &str,
        payload: Vec<u8>,
        cancel: &CancellationToken,
    ) -> Result<(), ApiError> {
        let (_, body) = self
            .request(Method::POST, path, true, Some(payload), cancel)
            .await?;
        if envelope(&body)?.as_str() != Some("ok") {
            return Err(ApiError::InvalidResponse);
        }
        Ok(())
    }

    /// Sends HTTP once. Only a proven pre-HTTP connection failure permits trying
    /// another address. A timeout, cancellation, or lost response after sending
    /// may mean the server already charged this request; never replay its body.
    pub async fn traffic(
        &self,
        report: &TrafficRequest,
        cancel: &CancellationToken,
    ) -> Result<(), ApiError> {
        let payload = report.to_json().map_err(|_| ApiError::InvalidRequest)?;
        let (status, body) = self
            .request(Method::POST, "users/traffic", true, Some(payload), cancel)
            .await?;
        parse_traffic_response(status.as_u16(), &body).map_err(|error| match error {
            jz_node_control::ProtocolError::Rejected => ApiError::Rejected,
            _ => ApiError::InvalidResponse,
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        include_node_id: bool,
        payload: Option<Vec<u8>>,
        cancel: &CancellationToken,
    ) -> Result<(StatusCode, Vec<u8>), ApiError> {
        if cancel.is_cancelled() {
            return Err(ApiError::Cancelled);
        }
        if payload
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_REQUEST_BYTES)
        {
            return Err(ApiError::InvalidRequest);
        }
        let mut url = self.base.clone();
        url.set_path(&format!("/mod_mu/{path}"));
        {
            let mut query = url.query_pairs_mut();
            if include_node_id {
                query.append_pair("node_id", &self.node_id.to_string());
            }
            query.append_pair("key", &self.token);
        }
        let expires = tokio::time::Instant::now() + self.deadline;
        let operation = async {
            let mut request = reqwest::Request::new(method, url);
            if let Some(bytes) = payload {
                request.headers_mut().insert(
                    reqwest::header::CONTENT_TYPE,
                    reqwest::header::HeaderValue::from_static("application/json"),
                );
                *request.body_mut() = Some(bytes.into());
            }
            let mut response = self.transport.send(request, expires, cancel).await?;
            let status = response.status();
            if !status.is_success() {
                return Err(ApiError::HttpStatus(status.as_u16()));
            }
            if response
                .content_length()
                .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
            {
                return Err(ApiError::ResponseTooLarge);
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
                if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
                    return Err(ApiError::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok((status, body))
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ApiError::Cancelled),
            result = tokio::time::timeout_at(expires, operation) => {
                if cancel.is_cancelled() {
                    Err(ApiError::Cancelled)
                } else {
                    result.map_err(|_| ApiError::Timeout)?
                }
            }
        }
    }
}

fn transport_error(error: reqwest::Error) -> ApiError {
    if error.is_timeout() {
        ApiError::Timeout
    } else if error.is_connect() {
        ApiError::Connection
    } else {
        ApiError::Transport
    }
}

fn envelope(body: &[u8]) -> Result<Value, ApiError> {
    let StrictValue(value) = serde_json::from_slice(body).map_err(|_| ApiError::InvalidResponse)?;
    let Value::Object(mut object) = value else {
        return Err(ApiError::InvalidResponse);
    };
    let ret = object
        .get("ret")
        .and_then(Value::as_i64)
        .ok_or(ApiError::InvalidResponse)?;
    if ret == 0 {
        return Err(ApiError::Rejected);
    }
    if ret != 1 {
        return Err(ApiError::InvalidResponse);
    }
    object.remove("data").ok_or(ApiError::InvalidResponse)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod tls_support;

#[cfg(test)]
mod tls_tests;
