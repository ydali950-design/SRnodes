use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fancy_regex::{BytesMode, Regex, RegexBuilder};
use jz_node_config::header::MAX_DECODE_BUFFER;
use jz_node_config::{AuditKind, AuditRules, MAX_RULES, MAX_RULE_BYTES};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::RuntimeNetError;

#[path = "audit_syntax.rs"]
mod syntax;

const MAX_TOTAL_PATTERN_BYTES: usize = 64 * 1024;
const MAX_TOTAL_PATTERN_COST: usize = 32 * 1024;
const MAX_TOTAL_MATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_VM_INSTRUCTIONS: usize = 256 * 1024;
const BACKTRACK_LIMIT: usize = 20_000;
const AUDIT_TIMEOUT: Duration = Duration::from_secs(5);
const WORKERS: usize = 4;
const MAX_PENDING: usize = 64;

struct CompiledRule {
    id: u64,
    kind: AuditKind,
    expression: Regex,
}

/// All expressions are checked and compiled before any new set is published.
/// Deliberately no Debug: Regex's Debug contains the original expression.
#[derive(Clone)]
pub struct AuditMatcher {
    rules: Arc<Vec<CompiledRule>>,
}

impl AuditMatcher {
    pub fn new(rules: &AuditRules) -> Result<Self, RuntimeNetError> {
        if rules.rules().len() > MAX_RULES {
            return Err(RuntimeNetError::Limit);
        }
        let mut total_bytes = 0usize;
        let mut total_cost = 0usize;
        // Validate the entire set before beginning expensive compilation.
        for rule in rules.rules() {
            if rule.expression.len() > MAX_RULE_BYTES {
                return Err(RuntimeNetError::Limit);
            }
            total_bytes = total_bytes.saturating_add(rule.expression.len());
            total_cost = total_cost.saturating_add(syntax::validate(&rule.expression)?);
            if total_bytes > MAX_TOTAL_PATTERN_BYTES || total_cost > MAX_TOTAL_PATTERN_COST {
                return Err(RuntimeNetError::Limit);
            }
        }
        let count = rules.rules().len().max(1);
        let mut compiled = Vec::with_capacity(rules.rules().len());
        // Legacy code checks every text expression before checking hex ones.
        for kind in [AuditKind::Text, AuditKind::Hex] {
            for rule in rules.rules().iter().filter(|rule| rule.kind == kind) {
                let mut builder = RegexBuilder::new(&rule.expression);
                builder
                    .backtrack_limit(BACKTRACK_LIMIT)
                    .delegate_size_limit(256 * 1024)
                    .delegate_dfa_size_limit(256 * 1024)
                    .delegate_dfa_skip_cache_capacity_check(false)
                    .max_prog_size((MAX_VM_INSTRUCTIONS / count).min(16 * 1024));
                if kind == AuditKind::Hex {
                    builder.bytes_mode(BytesMode::Ascii);
                }
                let expression = builder.build().map_err(|_| RuntimeNetError::AuditCompile)?;
                compiled.push(CompiledRule {
                    id: rule.id,
                    kind,
                    expression,
                });
            }
        }
        Ok(Self {
            rules: Arc::new(compiled),
        })
    }

    pub async fn check(
        &self,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Result<Option<u64>, RuntimeNetError> {
        if cancel.is_cancelled() {
            return Err(RuntimeNetError::Cancelled);
        }
        if bytes.len() > MAX_DECODE_BUFFER {
            return Err(RuntimeNetError::Limit);
        }
        if self.rules.is_empty() {
            return Ok(None);
        }
        let cost = self.rules.iter().try_fold(0usize, |cost, rule| {
            let length = match rule.kind {
                AuditKind::Text => bytes.len() * 4 + 3,
                AuditKind::Hex => bytes.len() * 2,
            };
            cost.checked_add(length.max(1))
                .filter(|cost| *cost <= MAX_TOTAL_MATCH_BYTES)
                .ok_or(RuntimeNetError::Limit)
        })?;
        debug_assert!(cost <= MAX_TOTAL_MATCH_BYTES);
        // Bound queued input copies as well as active CPU workers. A cancelled
        // caller can leave at most WORKERS still-running closures behind.
        let _admission = pending_pool()
            .try_acquire_owned()
            .map_err(|_| RuntimeNetError::Limit)?;
        let input = bytes.to_vec();
        let rules = self.rules.clone();
        run_bounded(cancel, move |job_cancel| {
            let deadline = std::time::Instant::now() + AUDIT_TIMEOUT;
            let mut text = None;
            let mut hex = None;
            for rule in rules.iter() {
                if job_cancel.is_cancelled() {
                    return Err(RuntimeNetError::Cancelled);
                }
                if std::time::Instant::now() >= deadline {
                    return Err(RuntimeNetError::Timeout);
                }
                let matched = match rule.kind {
                    AuditKind::Text => rule.expression.is_match(
                        text.get_or_insert_with(|| python_bytes_repr(&input))
                            .as_str(),
                    ),
                    AuditKind::Hex => rule
                        .expression
                        .is_match(hex.get_or_insert_with(|| lowercase_hex(&input)).as_slice()),
                }
                .map_err(|_| RuntimeNetError::AuditExecution)?;
                if matched {
                    return Ok(Some(rule.id));
                }
            }
            Ok(None)
        })
        .await
    }
}

fn worker_pool() -> Arc<Semaphore> {
    static POOL: OnceLock<Arc<Semaphore>> = OnceLock::new();
    POOL.get_or_init(|| Arc::new(Semaphore::new(WORKERS)))
        .clone()
}

fn pending_pool() -> Arc<Semaphore> {
    static POOL: OnceLock<Arc<Semaphore>> = OnceLock::new();
    POOL.get_or_init(|| Arc::new(Semaphore::new(MAX_PENDING)))
        .clone()
}

struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

async fn run_bounded<T: Send + 'static>(
    cancel: &CancellationToken,
    operation: impl FnOnce(CancellationToken) -> Result<T, RuntimeNetError> + Send + 'static,
) -> Result<T, RuntimeNetError> {
    run_with_pool(cancel, worker_pool(), operation).await
}

async fn run_with_pool<T: Send + 'static>(
    cancel: &CancellationToken,
    pool: Arc<Semaphore>,
    operation: impl FnOnce(CancellationToken) -> Result<T, RuntimeNetError> + Send + 'static,
) -> Result<T, RuntimeNetError> {
    let deadline = tokio::time::Instant::now() + AUDIT_TIMEOUT;
    let permit = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(RuntimeNetError::Cancelled),
        permit = tokio::time::timeout_at(deadline, pool.acquire_owned()) => {
            permit.map_err(|_| RuntimeNetError::Timeout)?
                .map_err(|_| RuntimeNetError::AuditExecution)?
        }
    };
    let job_cancel = cancel.child_token();
    let _cancel_on_drop = CancelOnDrop(job_cancel.clone());
    // The owned permit lives INSIDE the blocking closure. Cancelling or dropping
    // this future never frees capacity while the actual CPU task is still live.
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if job_cancel.is_cancelled() {
            return Err(RuntimeNetError::Cancelled);
        }
        operation(job_cancel)
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(RuntimeNetError::Cancelled),
        result = tokio::time::timeout_at(deadline, task) => {
            if cancel.is_cancelled() {
                Err(RuntimeNetError::Cancelled)
            } else {
                result.map_err(|_| RuntimeNetError::Timeout)?
                    .map_err(|_| RuntimeNetError::AuditExecution)?
            }
        }
    }
}

/// CPython PyBytes_Repr(smartquotes=1), also used by Python3 str(bytes).
fn python_bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    let mut result = String::with_capacity(bytes.len() * 4 + 3);
    result.push('b');
    result.push(char::from(quote));
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        if byte == quote || byte == b'\\' {
            result.push('\\');
            result.push(char::from(byte));
        } else {
            match byte {
                b'\t' => result.push_str("\\t"),
                b'\n' => result.push_str("\\n"),
                b'\r' => result.push_str("\\r"),
                0x20..=0x7e => result.push(char::from(byte)),
                _ => {
                    result.push_str("\\x");
                    result.push(char::from(DIGITS[usize::from(byte >> 4)]));
                    result.push(char::from(DIGITS[usize::from(byte & 15)]));
                }
            }
        }
    }
    result.push(char::from(quote));
    result
}

fn lowercase_hex(bytes: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = Vec::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(DIGITS[usize::from(byte >> 4)]);
        output.push(DIGITS[usize::from(byte & 15)]);
    }
    output
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
