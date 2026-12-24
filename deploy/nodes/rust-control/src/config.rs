use std::collections::BTreeMap;

use thiserror::Error;
use url::Url;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ConfigError {
    #[error("configuration_field_missing")]
    Missing,
    #[error("configuration_site_invalid")]
    InvalidSite,
    #[error("configuration_token_invalid")]
    InvalidToken,
    #[error("configuration_node_id_invalid")]
    InvalidNodeId,
}

/// Secrets deliberately have no Debug or Serialize implementation.
pub struct NodeConfig {
    site_url: String,
    node_id: u64,
    token: String,
}

impl NodeConfig {
    pub fn from_values(values: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let get = |key| values.get(key).ok_or(ConfigError::Missing);
        let site_url = get("WEBAPI_URL")?.clone();
        if site_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ConfigError::InvalidSite);
        }
        let url = Url::parse(&site_url).map_err(|_| ConfigError::InvalidSite)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err(ConfigError::InvalidSite);
        }
        let token = get("WEBAPI_TOKEN")?.clone();
        if token.is_empty() || token.chars().any(char::is_control) {
            return Err(ConfigError::InvalidToken);
        }
        let raw_node_id = get("NODE_ID")?;
        if raw_node_id.starts_with('0')
            || raw_node_id.is_empty()
            || !raw_node_id.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(ConfigError::InvalidNodeId);
        }
        let node_id = raw_node_id
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidNodeId)?;
        if node_id > i32::MAX as u64 {
            return Err(ConfigError::InvalidNodeId);
        }
        Ok(Self {
            site_url,
            node_id,
            token,
        })
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        let values = ["WEBAPI_URL", "WEBAPI_TOKEN", "NODE_ID"]
            .into_iter()
            .map(|key| {
                std::env::var(key)
                    .map(|value| (key.to_owned(), value))
                    .map_err(|_| ConfigError::Missing)
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        Self::from_values(&values)
    }

    pub fn site_url(&self) -> &str {
        &self.site_url
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    pub fn webapi_token(&self) -> &str {
        &self.token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_config_without_echoing_secrets() {
        let mut values = BTreeMap::from([
            ("WEBAPI_URL".into(), "https://panel.example.test".into()),
            ("WEBAPI_TOKEN".into(), "synthetic-secret".into()),
            ("NODE_ID".into(), "17".into()),
        ]);
        let config = NodeConfig::from_values(&values).unwrap();
        assert_eq!(config.node_id(), 17);
        assert_eq!(config.webapi_token(), "synthetic-secret");
        for bad in [
            "http://panel.example.test",
            " https://panel.example.test",
            "https://panel.example.test\n",
            "https://user:secret@panel.example.test",
            "https://panel.example.test/api",
            "https://panel.example.test?key=secret",
        ] {
            values.insert("WEBAPI_URL".into(), bad.into());
            assert!(matches!(
                NodeConfig::from_values(&values),
                Err(ConfigError::InvalidSite)
            ));
        }
        values.insert("WEBAPI_URL".into(), "https://panel.example.test".into());
        for bad in ["0", "017", "-17", "17 ", "9223372036854775808"] {
            values.insert("NODE_ID".into(), bad.into());
            assert!(matches!(
                NodeConfig::from_values(&values),
                Err(ConfigError::InvalidNodeId)
            ));
        }
        assert!(!ConfigError::InvalidSite.to_string().contains("secret"));
    }

    #[test]
    fn node_id_fits_the_positive_signed_int_database_key() {
        let mut values = BTreeMap::from([
            ("WEBAPI_URL".into(), "https://panel.example.test".into()),
            ("WEBAPI_TOKEN".into(), "synthetic-secret".into()),
            ("NODE_ID".into(), i32::MAX.to_string()),
        ]);
        assert_eq!(
            NodeConfig::from_values(&values).unwrap().node_id(),
            i32::MAX as u64
        );
        values.insert("NODE_ID".into(), (i32::MAX as u64 + 1).to_string());
        assert!(matches!(
            NodeConfig::from_values(&values),
            Err(ConfigError::InvalidNodeId)
        ));
    }
}
