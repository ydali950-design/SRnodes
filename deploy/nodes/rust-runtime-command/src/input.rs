use std::io::{BufRead, Read};
use std::net::{Ipv4Addr, Ipv6Addr};

use jz_node_runtime_host::{
    OutboundPreference, ProxyProtocolMode, RuntimeConfig, MAX_CONFIG_BYTES,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{CommandError, ConfigureOptions};

pub(super) const MAX_LINE_BYTES: usize = 4096;
pub(super) const MAX_INPUT_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
struct InitialConfig<'a> {
    #[serde(rename = "WEBAPI_URL")]
    webapi_url: &'a str,
    #[serde(rename = "WEBAPI_TOKEN")]
    webapi_token: &'a str,
    #[serde(rename = "NODE_ID")]
    node_id: u32,
    #[serde(rename = "BIND_IPV4", skip_serializing_if = "Option::is_none")]
    bind_ipv4: Option<Ipv4Addr>,
    #[serde(rename = "BIND_IPV6", skip_serializing_if = "Option::is_none")]
    bind_ipv6: Option<Option<Ipv6Addr>>,
    #[serde(rename = "PROXY_PROTOCOL", skip_serializing_if = "Option::is_none")]
    proxy_protocol: Option<ProxyProtocolMode>,
    #[serde(
        rename = "OUTBOUND_PREFERENCE",
        skip_serializing_if = "Option::is_none"
    )]
    outbound_preference: Option<OutboundPreference>,
}

#[cfg(test)]
pub(super) fn configuration_json(input: impl BufRead) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    configuration_json_with_options(input, &ConfigureOptions::default())
}

pub(super) fn configuration_json_with_options(
    input: impl BufRead,
    options: &ConfigureOptions,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    // Preallocate the bounded buffers so a secret-bearing allocation never
    // needs to be moved by Vec growth before Zeroizing clears it.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT_BYTES + 1));
    input
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CommandError::InputIo)?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(CommandError::InputTooLarge);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| CommandError::InvalidInput)?;
    let mut values = [""; 3];
    let mut count = 0;
    for line in text.split_inclusive('\n') {
        // Strip only LF or CRLF framing, never whitespace from the field.
        let value = match line.strip_suffix('\n') {
            Some(value) => value.strip_suffix('\r').unwrap_or(value),
            None => line,
        };
        if value.len() > MAX_LINE_BYTES {
            return Err(CommandError::InputTooLarge);
        }
        if count < values.len() {
            if value.is_empty() {
                return Err(CommandError::InvalidInput);
            }
            values[count] = value;
            count += 1;
        } else if !value.is_empty() {
            return Err(CommandError::InvalidInput);
        }
    }
    if count != values.len()
        || values[2].starts_with('0')
        || !values[2].bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(CommandError::InvalidInput);
    }
    let node_id = values[2]
        .parse::<u32>()
        .map_err(|_| CommandError::InvalidInput)?;
    let config = InitialConfig {
        webapi_url: values[0],
        webapi_token: values[1],
        node_id,
        bind_ipv4: options.bind_ipv4,
        bind_ipv6: options.bind_ipv6,
        proxy_protocol: options.proxy_protocol,
        outbound_preference: options.outbound_preference,
    };
    let mut json = Zeroizing::new(Vec::with_capacity(MAX_CONFIG_BYTES));
    serde_json::to_writer(&mut *json, &config).map_err(|_| CommandError::InvalidConfig)?;
    RuntimeConfig::from_json(&json).map_err(|_| CommandError::InvalidConfig)?;
    Ok(json)
}
