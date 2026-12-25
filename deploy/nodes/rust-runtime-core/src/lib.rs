//! Account publication and bounded, single-attempt report capture.
//! The runtime validates the entire configuration and prepares its listeners
//! before applying a snapshot. A failed internal publication is terminal.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use jz_node_api::{AliveIp, DetectLog, MAX_CONTROL_ROWS};
use jz_node_config::{NodeSnapshot, UserConfig, MAX_USERS};
use jz_node_control::TrafficRequest;
use jz_node_relay::{AccountMeter, AuthenticatedAccount, BookError, TrafficBook};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuntimeCoreError {
    #[error("runtime_account_publication_failed")]
    Publication,
    #[error("runtime_account_registry_closed")]
    Closed,
    #[error("runtime_report_state_unavailable")]
    ReportState,
    #[error("runtime_report_identity_invalid")]
    Identity,
}

/// Admission failures retain their source without exposing account data or I/O text.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum AccountAdmissionError {
    #[error("runtime_account_identity_mismatch")]
    Identity,
    #[error("runtime_account_revoked")]
    Revoked,
    #[error("runtime_account_io_{0:?}")]
    Io(std::io::ErrorKind),
}

/// No Debug or serialization: policy, credentials, addresses and counters are
/// never emitted by formatting these runtime objects.
#[derive(Clone)]
pub struct LiveAccount {
    pub config: Arc<UserConfig>,
    pub meter: AccountMeter,
}

impl LiveAccount {
    /// Invoke only AFTER the protocol and MU identity have both been verified.
    pub fn after_authentication(&self) -> Result<AuthenticatedAccount, AccountAdmissionError> {
        if self.meter.user_id() != u64::from(self.config.id)
            || self.meter.port() != self.config.port
        {
            return Err(AccountAdmissionError::Identity);
        }
        // Identity validation stays first. At this specific relay boundary,
        // PermissionDenied only comes from AccountMeter::check_active revocation.
        AuthenticatedAccount::after_authentication(&self.meter).map_err(|error| {
            match error.kind() {
                std::io::ErrorKind::PermissionDenied => AccountAdmissionError::Revoked,
                kind => AccountAdmissionError::Io(kind),
            }
        })
    }
}

pub type AccountMap = BTreeMap<u32, LiveAccount>;

pub struct AppliedAccounts {
    pub accounts: Arc<AccountMap>,
    /// The ONLY traffic batch for this cycle. Includes retiring tails and
    /// unchanged accounts. Do not send a second empty report for the same cycle.
    pub traffic: TrafficRequest,
}

pub struct AccountRegistry {
    book: Option<TrafficBook>,
    accounts: Arc<AccountMap>,
}

impl AccountRegistry {
    pub fn new() -> Result<Self, RuntimeCoreError> {
        Ok(Self {
            book: Some(TrafficBook::new(MAX_USERS).map_err(|_| RuntimeCoreError::Publication)?),
            accounts: Arc::new(BTreeMap::new()),
        })
    }

    pub fn accounts(&self) -> Arc<AccountMap> {
        self.accounts.clone()
    }

    /// Compare credential, policy, port and rate identity. API counters and
    /// unrelated metadata were already excluded by NodeSnapshot's parser.
    pub fn apply(&mut self, snapshot: &NodeSnapshot) -> Result<AppliedAccounts, RuntimeCoreError> {
        if self.book.is_none() {
            return Err(RuntimeCoreError::Closed);
        }
        let result = self.apply_inner(snapshot);
        match result {
            Ok(applied) => Ok(applied),
            Err(_) => {
                // Internal generation/counter/lock failure must not leave a
                // partially published account set serving. Dropping the book
                // revokes every external meter. Ordinary API failures never
                // call this path; they keep the previous valid snapshot.
                self.close();
                Err(RuntimeCoreError::Publication)
            }
        }
    }

    fn apply_inner(&mut self, snapshot: &NodeSnapshot) -> Result<AppliedAccounts, BookError> {
        let book = self.book.as_mut().ok_or(BookError::NotCurrent)?;
        let retiring: Vec<_> = self
            .accounts
            .iter()
            .filter(|(id, account)| snapshot.users().get(id) != Some(account.config.as_ref()))
            .map(|(_, account)| account.meter.clone())
            .collect();
        let traffic = book.retire_many(&retiring)?;
        let mut next = BTreeMap::new();
        for (&id, config) in snapshot.users() {
            let account = match self.accounts.get(&id) {
                Some(old) if old.config.as_ref() == config => old.clone(),
                _ => LiveAccount {
                    meter: book.open_account(config.port, u64::from(id))?,
                    config: Arc::new(config.clone()),
                },
            };
            next.insert(id, account);
        }
        self.accounts = Arc::new(next);
        Ok(AppliedAccounts {
            accounts: self.accounts.clone(),
            traffic,
        })
    }

    pub fn capture(&mut self) -> Result<TrafficRequest, RuntimeCoreError> {
        self.book
            .as_mut()
            .ok_or(RuntimeCoreError::Closed)?
            .capture()
            .map_err(|_| RuntimeCoreError::Publication)
    }

    /// A valid users response may revoke identities even when an unrelated
    /// node/rule update fails. This operation can only remove old permissions;
    /// it never adds an account or replaces its credential/policy generation.
    /// Its return value is the single traffic capture for that refresh cycle.
    pub fn restrict_to(
        &mut self,
        verified_users: &NodeSnapshot,
    ) -> Result<TrafficRequest, RuntimeCoreError> {
        let retiring: Vec<_> = self
            .accounts
            .iter()
            .filter(|(id, account)| verified_users.users().get(id) != Some(account.config.as_ref()))
            .map(|(_, account)| account.meter.clone())
            .collect();
        let traffic = self
            .book
            .as_mut()
            .ok_or(RuntimeCoreError::Closed)?
            .retire_many(&retiring)
            .map_err(|_| RuntimeCoreError::Publication);
        match traffic {
            Ok(traffic) => {
                self.accounts = Arc::new(
                    self.accounts
                        .iter()
                        .filter(|(id, account)| {
                            verified_users.users().get(id) == Some(account.config.as_ref())
                        })
                        .map(|(id, account)| (*id, account.clone()))
                        .collect(),
                );
                Ok(traffic)
            }
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    pub fn retire_all(&mut self) -> Result<TrafficRequest, RuntimeCoreError> {
        let meters: Vec<_> = self.accounts.values().map(|a| a.meter.clone()).collect();
        let result = self
            .book
            .as_mut()
            .ok_or(RuntimeCoreError::Closed)?
            .retire_many(&meters)
            .map_err(|_| RuntimeCoreError::Publication);
        self.close();
        result
    }

    pub fn close(&mut self) {
        self.book = None;
        self.accounts = Arc::new(BTreeMap::new());
    }
}

#[derive(Default)]
struct PendingEvents {
    alive: BTreeSet<(u32, IpAddr)>,
    detected: BTreeSet<(u32, u64)>,
    dropped: u64,
}

#[derive(Default, Clone)]
pub struct EventBook(Arc<Mutex<PendingEvents>>);

pub struct CapturedEvents {
    pub alive: Vec<AliveIp>,
    pub detected: Vec<DetectLog>,
    pub dropped: u64,
}

impl EventBook {
    pub fn record_alive(&self, user_id: u32, ip: IpAddr) -> Result<(), RuntimeCoreError> {
        valid_user(user_id)?;
        let mut pending = self.0.lock().map_err(|_| RuntimeCoreError::ReportState)?;
        if pending.alive.len() < MAX_CONTROL_ROWS {
            pending.alive.insert((user_id, ip));
        } else if !pending.alive.contains(&(user_id, ip)) {
            pending.dropped = pending.dropped.saturating_add(1);
        }
        Ok(())
    }

    pub fn record_detected(&self, user_id: u32, rule_id: u64) -> Result<(), RuntimeCoreError> {
        valid_user(user_id)?;
        if rule_id == 0 || rule_id > i64::MAX as u64 {
            return Err(RuntimeCoreError::Identity);
        }
        let mut pending = self.0.lock().map_err(|_| RuntimeCoreError::ReportState)?;
        if pending.detected.len() < MAX_CONTROL_ROWS {
            pending.detected.insert((user_id, rule_id));
        } else if !pending.detected.contains(&(user_id, rule_id)) {
            pending.dropped = pending.dropped.saturating_add(1);
        }
        Ok(())
    }

    /// Destructive capture: HTTP failure never puts this data back in memory.
    pub fn capture(&self) -> Result<CapturedEvents, RuntimeCoreError> {
        let pending =
            std::mem::take(&mut *self.0.lock().map_err(|_| RuntimeCoreError::ReportState)?);
        Ok(CapturedEvents {
            alive: pending
                .alive
                .into_iter()
                .map(|(id, ip)| AliveIp {
                    ip,
                    user_id: u64::from(id),
                })
                .collect(),
            detected: pending
                .detected
                .into_iter()
                .map(|(id, rule)| DetectLog {
                    list_id: rule,
                    user_id: u64::from(id),
                })
                .collect(),
            dropped: pending.dropped,
        })
    }
}

fn valid_user(id: u32) -> Result<(), RuntimeCoreError> {
    if id == 0 || id > i32::MAX as u32 {
        Err(RuntimeCoreError::Identity)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
