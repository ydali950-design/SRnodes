use std::net::IpAddr;

use serde::Serialize;

use crate::ApiError;

/// Bounds one control report or rule list; callers must not build an unbounded
/// queue between report intervals. Reports are sent once without retry storage.
pub const MAX_CONTROL_ROWS: usize = 65_535;
const MAX_USER_ID: u64 = i32::MAX as u64;
const MAX_RULE_ID: u64 = i64::MAX as u64;

/// Contains an actual address and identity. Deliberately no Debug/Serialize.
pub struct AliveIp {
    pub ip: IpAddr,
    pub user_id: u64,
}

/// Rule identity uses the schema's signed BIGINT; user identity is signed INT.
/// Deliberately no Debug/Serialize.
pub struct DetectLog {
    pub list_id: u64,
    pub user_id: u64,
}

/// Exact legacy string fields, validated before reaching the HTTP channel.
/// The database stores uptime as FLOAT and load as VARCHAR(32).
pub struct NodeStatus {
    uptime: String,
    load: String,
}

impl NodeStatus {
    pub fn new(uptime: &str, load: &str) -> Result<Self, ApiError> {
        if uptime.is_empty()
            || uptime.len() > 64
            || !finite_nonnegative(uptime)
            || uptime
                .parse::<f64>()
                .map_or(true, |value| value > f32::MAX as f64)
            || load.is_empty()
            || load.len() > 32
        {
            return Err(ApiError::InvalidRequest);
        }
        let parts: Vec<_> = load.split_ascii_whitespace().collect();
        if parts.len() != 3 || parts.iter().any(|part| !finite_nonnegative(part)) {
            return Err(ApiError::InvalidRequest);
        }
        Ok(Self {
            uptime: uptime.to_owned(),
            load: load.to_owned(),
        })
    }

    pub(crate) fn payload(&self) -> Result<Vec<u8>, ApiError> {
        #[derive(Serialize)]
        struct Wire<'a> {
            uptime: &'a str,
            load: &'a str,
        }
        serde_json::to_vec(&Wire {
            uptime: &self.uptime,
            load: &self.load,
        })
        .map_err(|_| ApiError::InvalidRequest)
    }
}

fn finite_nonnegative(value: &str) -> bool {
    !value.is_empty()
        && !value.bytes().any(|byte| byte.is_ascii_whitespace())
        && value
            .parse::<f64>()
            .is_ok_and(|number| number.is_finite() && number >= 0.0)
}

#[derive(Serialize)]
struct Rows<T> {
    data: Vec<T>,
}

pub(crate) fn alive_payload(rows: &[AliveIp]) -> Result<Vec<u8>, ApiError> {
    if rows.len() > MAX_CONTROL_ROWS
        || rows
            .iter()
            .any(|row| row.user_id == 0 || row.user_id > MAX_USER_ID)
    {
        return Err(ApiError::InvalidRequest);
    }
    #[derive(Serialize)]
    struct Wire {
        ip: IpAddr,
        user_id: u64,
    }
    let data = rows
        .iter()
        .map(|row| Wire {
            ip: row.ip,
            user_id: row.user_id,
        })
        .collect();
    serde_json::to_vec(&Rows { data }).map_err(|_| ApiError::InvalidRequest)
}

pub(crate) fn detect_payload(rows: &[DetectLog]) -> Result<Vec<u8>, ApiError> {
    if rows.len() > MAX_CONTROL_ROWS
        || rows.iter().any(|row| {
            row.user_id == 0
                || row.user_id > MAX_USER_ID
                || row.list_id == 0
                || row.list_id > MAX_RULE_ID
        })
    {
        return Err(ApiError::InvalidRequest);
    }
    #[derive(Serialize)]
    struct Wire {
        list_id: u64,
        user_id: u64,
    }
    let data = rows
        .iter()
        .map(|row| Wire {
            list_id: row.list_id,
            user_id: row.user_id,
        })
        .collect();
    serde_json::to_vec(&Rows { data }).map_err(|_| ApiError::InvalidRequest)
}
