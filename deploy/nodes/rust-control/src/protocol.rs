use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::marker::PhantomData;
use thiserror::Error;

pub const TRAFFIC_PATH: &str = "/mod_mu/users/traffic";
// database/schema.sql: user/user_traffic_log counters are signed BIGINT;
// their user identity fields are signed INT.
pub(crate) const MAX_COUNTER: u64 = i64::MAX as u64;
pub(crate) const MAX_USER_ID: u64 = i32::MAX as u64;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("traffic_json_invalid")]
    Json,
    #[error("traffic_http_status")]
    HttpStatus,
    #[error("traffic_rejected")]
    Rejected,
    #[error("traffic_response_invalid")]
    InvalidResponse,
    #[error("traffic_counter_invalid")]
    InvalidCounter,
    #[error("traffic_user_id_invalid")]
    InvalidUserId,
}

/// Exact ordinary-report fields. Declaration order follows web_transfer.py.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct TrafficRow {
    pub u: u64,
    pub d: u64,
    pub user_id: u64,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct TrafficRequest {
    pub data: Vec<TrafficRow>,
}

// Serde's derived struct visitor also accepts positional sequences. The deployed
// JSON protocol requires objects, while duplicate/unknown field checks must stay
// in the derived field visitor rather than being lost through a Value map.
fn object_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a protocol object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

impl<'de> Deserialize<'de> for TrafficRow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            u: u64,
            d: u64,
            user_id: u64,
        }
        let fields: Fields = object_only(deserializer)?;
        Ok(Self {
            u: fields.u,
            d: fields.d,
            user_id: fields.user_id,
        })
    }
}

impl<'de> Deserialize<'de> for TrafficRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            data: Vec<TrafficRow>,
        }
        let fields: Fields = object_only(deserializer)?;
        Ok(Self { data: fields.data })
    }
}

impl TrafficRequest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let request: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::Json)?;
        request.validate()?;
        Ok(request)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| ProtocolError::Json)
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        for row in &self.data {
            if row.u > MAX_COUNTER || row.d > MAX_COUNTER {
                return Err(ProtocolError::InvalidCounter);
            }
            if row.user_id == 0 || row.user_id > MAX_USER_ID {
                return Err(ProtocolError::InvalidUserId);
            }
        }
        Ok(())
    }
}

struct TrafficResponse {
    ret: i64,
    data: Option<String>,
}

impl<'de> Deserialize<'de> for TrafficResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            ret: i64,
            #[serde(default)]
            data: Option<String>,
        }
        let fields: Fields = object_only(deserializer)?;
        Ok(Self {
            ret: fields.ret,
            data: fields.data,
        })
    }
}

/// Error text and response bodies never enter the returned error.
pub fn parse_traffic_response(status: u16, body: &[u8]) -> Result<(), ProtocolError> {
    if !(200..300).contains(&status) {
        return Err(ProtocolError::HttpStatus);
    }
    let response: TrafficResponse =
        serde_json::from_slice(body).map_err(|_| ProtocolError::Json)?;
    if response.ret == 0 {
        return Err(ProtocolError::Rejected);
    }
    if response.ret != 1 || response.data.as_deref() != Some("ok") {
        return Err(ProtocolError::InvalidResponse);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_wire_body_contains_only_the_original_fields() {
        let body = TrafficRequest {
            data: vec![
                TrafficRow {
                    u: 100,
                    d: 200,
                    user_id: 901,
                },
                TrafficRow {
                    u: 2,
                    d: 3,
                    user_id: 901,
                },
            ],
        };
        let json = body.to_json().unwrap();
        assert_eq!(
            json,
            br#"{"data":[{"u":100,"d":200,"user_id":901},{"u":2,"d":3,"user_id":901}]}"#
        );
        assert_eq!(TrafficRequest::from_json(&json).unwrap(), body);
        assert_eq!(TRAFFIC_PATH, "/mod_mu/users/traffic");
    }

    #[test]
    fn rejects_wrong_types_unknown_and_duplicate_fields() {
        for invalid in [
            r#"{"data":[],"sequence":"1"}"#,
            r#"{"data":[],"data":[]}"#,
            r#"{"data":[{"u":"1","d":2,"user_id":3}]}"#,
            r#"{"data":[{"u":-1,"d":2,"user_id":3}]}"#,
            r#"{"data":[{"u":1.0,"d":2,"user_id":3}]}"#,
            r#"{"data":[{"u":1,"d":2,"user_id":3,"extra":0}]}"#,
            r#"{"data":[{"u":1,"u":2,"d":2,"user_id":3}]}"#,
        ] {
            assert!(TrafficRequest::from_json(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn request_requires_an_object_instead_of_a_positional_array() {
        for bytes in [b"[[]]".as_slice(), b"[]", b"null", b"1", b"\"data\""] {
            assert_eq!(TrafficRequest::from_json(bytes), Err(ProtocolError::Json));
            assert!(serde_json::from_slice::<TrafficRequest>(bytes).is_err());
        }
    }

    #[test]
    fn each_traffic_row_requires_an_object() {
        assert_eq!(
            TrafficRequest::from_json(br#"{"data":[[1,2,3]]}"#),
            Err(ProtocolError::Json)
        );
        assert!(serde_json::from_slice::<TrafficRow>(b"[1,2,3]").is_err());
    }

    #[test]
    fn response_requires_an_object_and_preserves_duplicate_rejection() {
        for body in [
            br#"[1,"ok"]"#.as_slice(),
            br#"{"ret":0,"ret":1,"data":"ok"}"#,
            br#"{"ret":1,"data":"bad","data":"ok"}"#,
        ] {
            assert_eq!(parse_traffic_response(200, body), Err(ProtocolError::Json));
        }
    }

    #[test]
    fn accepts_database_numeric_boundaries() {
        let request = TrafficRequest {
            data: vec![
                TrafficRow {
                    u: 0,
                    d: 0,
                    user_id: 1,
                },
                TrafficRow {
                    u: MAX_COUNTER,
                    d: MAX_COUNTER,
                    user_id: MAX_USER_ID,
                },
            ],
        };
        let json = request.to_json().unwrap();
        assert_eq!(TrafficRequest::from_json(&json).unwrap(), request);
    }

    #[test]
    fn rejects_out_of_database_range_in_both_directions() {
        for (row, expected) in [
            (
                TrafficRow {
                    u: MAX_COUNTER + 1,
                    d: 0,
                    user_id: 1,
                },
                ProtocolError::InvalidCounter,
            ),
            (
                TrafficRow {
                    u: 0,
                    d: MAX_COUNTER + 1,
                    user_id: 1,
                },
                ProtocolError::InvalidCounter,
            ),
            (
                TrafficRow {
                    u: 0,
                    d: 0,
                    user_id: 0,
                },
                ProtocolError::InvalidUserId,
            ),
            (
                TrafficRow {
                    u: 0,
                    d: 0,
                    user_id: MAX_USER_ID + 1,
                },
                ProtocolError::InvalidUserId,
            ),
        ] {
            let request = TrafficRequest { data: vec![row] };
            let raw_json = serde_json::to_vec(&request).unwrap();
            assert_eq!(request.to_json().unwrap_err(), expected);
            assert_eq!(TrafficRequest::from_json(&raw_json), Err(expected));
        }
    }

    #[test]
    fn response_requires_real_success_and_keeps_error_body_private() {
        assert_eq!(
            parse_traffic_response(200, br#"{"ret":1,"data":"ok"}"#),
            Ok(())
        );
        assert_eq!(
            parse_traffic_response(200, br#"{"ret":0}"#),
            Err(ProtocolError::Rejected)
        );
        assert_eq!(
            parse_traffic_response(200, br#"{"ret":0,"data":"synthetic-secret"}"#),
            Err(ProtocolError::Rejected)
        );
        assert_eq!(
            parse_traffic_response(403, b"<html>synthetic-secret</html>"),
            Err(ProtocolError::HttpStatus)
        );
        for body in [
            br#"{"ret":"1","data":"ok"}"#.as_slice(),
            br#"{"ret":1}"#,
            br#"{"ret":2,"data":"ok"}"#,
            br#"{"ret":1,"data":"pong"}"#,
        ] {
            assert!(parse_traffic_response(200, body).is_err());
        }
        assert!(!ProtocolError::Rejected
            .to_string()
            .contains("synthetic-secret"));
    }
}
