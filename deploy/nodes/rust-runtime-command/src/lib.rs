//! Exact command-line syntax and private first-time configuration creation.
//! No daemon, network requests, environment reads or logging live here.

use std::ffi::OsString;
use std::io::BufRead;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use jz_node_runtime_host::{HostError, OutboundPreference, ProxyProtocolMode, RuntimeConfig};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[cfg(any(target_os = "linux", test))]
mod input;
#[cfg(target_os = "linux")]
mod linux;

/// Deliberately no Debug: a path supplied by the caller may contain secrets.
#[derive(PartialEq, Eq)]
pub enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Health(PathBuf),
    Identity(PathBuf),
    DnsInit(PathBuf),
    Configure(PathBuf, ConfigureOptions),
    Version,
    Help,
}

/// Optional, nonsecret initial settings. None preserves the existing default.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConfigureOptions {
    pub bind_ipv4: Option<Ipv4Addr>,
    pub bind_ipv6: Option<Option<Ipv6Addr>>,
    pub proxy_protocol: Option<ProxyProtocolMode>,
    pub outbound_preference: Option<OutboundPreference>,
}

impl ConfigureOptions {
    fn parse(args: &[OsString]) -> Result<Self, CommandError> {
        let mut options = Self::default();
        let mut pairs = args.chunks_exact(2);
        for pair in &mut pairs {
            let value = pair[1].to_str().ok_or(CommandError::InvalidArguments)?;
            if pair[0] == "--bind-ipv4" && options.bind_ipv4.is_none() {
                options.bind_ipv4 =
                    Some(value.parse().map_err(|_| CommandError::InvalidArguments)?);
            } else if pair[0] == "--bind-ipv6" && options.bind_ipv6.is_none() {
                options.bind_ipv6 = Some(if value == "off" {
                    None
                } else {
                    Some(value.parse().map_err(|_| CommandError::InvalidArguments)?)
                });
            } else if pair[0] == "--proxy-protocol" && options.proxy_protocol.is_none() {
                options.proxy_protocol = Some(match value {
                    "off" => ProxyProtocolMode::Off,
                    "auto" => ProxyProtocolMode::Auto,
                    "required" => ProxyProtocolMode::Required,
                    _ => return Err(CommandError::InvalidArguments),
                });
            } else if pair[0] == "--outbound-preference" && options.outbound_preference.is_none() {
                options.outbound_preference = Some(match value {
                    "ipv4" => OutboundPreference::Ipv4,
                    "ipv6" => OutboundPreference::Ipv6,
                    _ => return Err(CommandError::InvalidArguments),
                });
            } else {
                return Err(CommandError::InvalidArguments);
            }
        }
        if !pairs.remainder().is_empty() {
            return Err(CommandError::InvalidArguments);
        }
        Ok(options)
    }
}

/// Fixed categories only; no input, path, underlying IO error or secret.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CommandError {
    #[error("runtime_command_arguments_invalid")]
    InvalidArguments,
    #[error("runtime_command_input_io_failed")]
    InputIo,
    #[error("runtime_command_input_too_large")]
    InputTooLarge,
    #[error("runtime_command_input_invalid")]
    InvalidInput,
    #[error("runtime_command_configuration_invalid")]
    InvalidConfig,
    #[error("runtime_command_path_invalid")]
    InvalidPath,
    #[error("runtime_command_permissions_invalid")]
    InvalidPermissions,
    #[error("runtime_command_file_invalid")]
    InvalidFile,
    #[error("runtime_command_configuration_exists")]
    AlreadyExists,
    #[error("runtime_command_path_conflict")]
    PathConflict,
    #[error("runtime_command_configuration_io_failed")]
    ConfigIo,
    #[error("runtime_command_unsupported")]
    Unsupported,
    #[error(transparent)]
    Host(#[from] HostError),
}

/// `args` excludes argv[0]. The command and --config FILE precede optional
/// configure-only settings. No aliases, positional secrets or duplicate flags.
pub fn parse_args(args: &[OsString]) -> Result<Command, CommandError> {
    match args {
        [] => Ok(Command::Help),
        [flag] if flag == "--help" => Ok(Command::Help),
        [flag] if flag == "--version" => Ok(Command::Version),
        [verb, flag, file, options @ ..]
            if verb == "configure"
                && flag == "--config"
                && !file.is_empty()
                && !file.as_encoded_bytes().starts_with(b"-") =>
        {
            Ok(Command::Configure(
                PathBuf::from(file),
                ConfigureOptions::parse(options)?,
            ))
        }
        [verb, flag, file]
            if flag == "--config"
                && !file.is_empty()
                && !file.as_encoded_bytes().starts_with(b"-") =>
        {
            let path = PathBuf::from(file);
            if verb == "run" {
                Ok(Command::Run(path))
            } else if verb == "check" {
                Ok(Command::Check(path))
            } else if verb == "health" {
                Ok(Command::Health(path))
            } else if verb == "identity" {
                Ok(Command::Identity(path))
            } else if verb == "dns-init" {
                Ok(Command::DnsInit(path))
            } else {
                Err(CommandError::InvalidArguments)
            }
        }
        _ => Err(CommandError::InvalidArguments),
    }
}

/// Two newline-terminated, nonsecret lines: decimal node ID and lowercase
/// SHA-256 of the stored site URL after removing at most one trailing slash.
/// Callers load configuration through RuntimeConfig::load_base, then print verbatim.
/// No URL reparsing, case conversion, token, path or configuration Debug output.
pub fn identity_output(config: &RuntimeConfig) -> String {
    format!(
        "{}\n{}\n",
        config.core().node_id(),
        site_digest(config.core().site_url())
    )
}

fn site_digest(site: &str) -> String {
    let site = site.strip_suffix('/').unwrap_or(site);
    format!("{:x}", Sha256::digest(site.as_bytes()))
}

/// Read WEBAPI_URL, WEBAPI_TOKEN and NODE_ID from three bounded stdin lines.
/// The caller must provision the private 0700 parent directory first.
/// Existing files are never replaced. Only Linux supports configuration writes.
pub fn configure_from_reader(path: &Path, input: impl BufRead) -> Result<(), CommandError> {
    configure_with_options(path, input, &ConfigureOptions::default())
}

/// The three private stdin lines remain unchanged; options never carry secrets.
pub fn configure_with_options(
    path: &Path,
    input: impl BufRead,
    options: &ConfigureOptions,
) -> Result<(), CommandError> {
    #[cfg(target_os = "linux")]
    {
        let json = input::configuration_json_with_options(input, options)?;
        linux::write_config(path, &json)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, input, options);
        Err(CommandError::Unsupported)
    }
}

/// Create the per-instance DNS.toml once, without stdin or JSON changes.
/// Existing files must validate and are never replaced or permission-repaired.
pub fn initialize_dns(path: &Path) -> Result<(), CommandError> {
    #[cfg(target_os = "linux")]
    {
        use jz_node_runtime_host::{DnsConfig, DNS_FILE_NAME};
        let config = RuntimeConfig::load_base(path)?;
        if DnsConfig::load_for_config(path)?.is_some() {
            return Ok(());
        }
        let dns = DnsConfig::from_servers(config.dns_servers())?;
        match linux::write_config(
            &path.with_file_name(DNS_FILE_NAME),
            dns.to_toml().as_bytes(),
        ) {
            Ok(()) => Ok(()),
            Err(CommandError::AlreadyExists) => {
                // Another initializer won publication. Validate what it wrote.
                DnsConfig::load_for_config(path)?
                    .ok_or(CommandError::PathConflict)
                    .map(|_| ())
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(CommandError::Unsupported)
    }
}

#[cfg(test)]
mod tests;
