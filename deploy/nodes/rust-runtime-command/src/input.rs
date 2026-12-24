use std::io::{BufRead, Read};

use jz_node_runtime_host::{RuntimeConfig, MAX_CONFIG_BYTES};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::CommandError;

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
}

pub(super) fn configuration_json(input: impl BufRead) -> Result<Zeroizing<Vec<u8>>, CommandError> {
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
    };
    let mut json = Zeroizing::new(Vec::with_capacity(MAX_CONFIG_BYTES));
    serde_json::to_writer(&mut *json, &config).map_err(|_| CommandError::InvalidConfig)?;
    RuntimeConfig::from_json(&json).map_err(|_| CommandError::InvalidConfig)?;
    Ok(json)
}
