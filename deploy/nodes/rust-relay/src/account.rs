use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;

use jz_node_control::{CounterSnapshot, PlainTraffic, SnapshotError, TrafficRequest};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

// Matches database/schema.sql and rust-control's protocol validation.
const MAX_COUNTER: u64 = i64::MAX as u64;
const MAX_USER_ID: u64 = i32::MAX as u64;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BookError {
    #[error("relay_account_capacity_invalid")]
    InvalidCapacity,
    #[error("relay_account_capacity_reached")]
    CapacityReached,
    #[error("relay_account_identity_invalid")]
    InvalidIdentity,
    #[error("relay_account_already_active")]
    AlreadyActive,
    #[error("relay_account_not_current")]
    NotCurrent,
    #[error("relay_retirement_duplicate_account")]
    DuplicateRetirement,
    #[error("relay_generation_exhausted")]
    GenerationExhausted,
    #[error("relay_account_lock_poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
}

struct Counters {
    active: bool,
    u: u64,
    d: u64,
}

struct Account {
    port: u16,
    user_id: u64,
    generation: u64,
    counters: Mutex<Counters>,
    revoked: CancellationToken,
}

// Keep target I/O separate from local authorization/accounting failures. In
// particular UDP must not close its association because one target send failed.
pub(crate) enum UploadFailure {
    TargetIo(io::ErrorKind),
    Revoked,
    LockPoisoned,
    CounterExhausted,
    DatagramCapacity,
    InvalidCount,
}

impl UploadFailure {
    pub(crate) fn closes_upload(&self, datagram: bool) -> bool {
        match self {
            Self::TargetIo(kind) => {
                !datagram && !matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
            }
            Self::DatagramCapacity => false,
            _ => true,
        }
    }

    pub(crate) fn into_io(self) -> io::Error {
        let (kind, code) = match self {
            Self::TargetIo(kind) => (kind, "relay_target_write_failed"),
            Self::Revoked => (io::ErrorKind::PermissionDenied, "relay_account_revoked"),
            Self::LockPoisoned => (io::ErrorKind::Other, "relay_account_lock_poisoned"),
            Self::CounterExhausted => (io::ErrorKind::Other, "relay_counter_exhausted"),
            Self::DatagramCapacity => {
                (io::ErrorKind::Other, "relay_datagram_capacity_insufficient")
            }
            Self::InvalidCount => (io::ErrorKind::InvalidData, "relay_socket_count_invalid"),
        };
        fixed_io(kind, code)
    }
}

/// Immutable account ownership shared by all of its TCP/UDP connections.
/// Only TrafficBook can create a meter. No Debug/serialization exposes identity.
#[derive(Clone)]
pub struct AccountMeter {
    inner: Arc<Account>,
}

/// Explicit caller authentication boundary, bound permanently to one account.
/// Construction does not verify SSR. The caller must already have authenticated
/// and mapped the protocol principal to the exact logical billing account.
#[derive(Clone)]
pub struct AuthenticatedAccount {
    meter: AccountMeter,
}

impl AuthenticatedAccount {
    pub fn after_authentication(meter: &AccountMeter) -> io::Result<Self> {
        meter.check_active()?;
        Ok(Self {
            meter: meter.clone(),
        })
    }

    /// Legacy UDP/UDP-over-TCP boundary: record one complete encoded TARGET
    /// response before its first client write. Ordinary TCP uses successful
    /// socket bytes instead. Handshake/auth/obfs/control replies remain unbilled. The session
    /// can be created before target connection and survives TCP upload half-close;
    /// account retirement revokes this permission.
    pub fn record_encoded_download(&self, length: usize) -> io::Result<()> {
        self.meter.record_encoded_download(length)
    }

    /// Recheck after DNS, queueing or another asynchronous operation. Actual
    /// network polls must still use the guarded socket adapters.
    pub fn ensure_active(&self) -> io::Result<()> {
        self.meter.check_active()
    }

    /// Observation only; callers cannot cancel another account through this API.
    pub async fn revoked(&self) {
        self.meter.inner.revoked.cancelled().await;
    }

    pub(crate) fn meter(&self) -> &AccountMeter {
        &self.meter
    }
}

impl AccountMeter {
    pub fn port(&self) -> u16 {
        self.inner.port
    }

    pub fn user_id(&self) -> u64 {
        self.inner.user_id
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    fn counters(&self) -> Result<MutexGuard<'_, Counters>, BookError> {
        self.inner
            .counters
            .lock()
            .map_err(|_| BookError::LockPoisoned)
    }

    fn snapshot_from(&self, counters: &Counters) -> CounterSnapshot {
        CounterSnapshot {
            port: self.port(),
            user_id: self.user_id(),
            u: counters.u,
            d: counters.d,
        }
    }

    /// Read-only diagnostics/sampling; a revoked meter retains its own counters.
    pub fn snapshot(&self) -> Result<CounterSnapshot, BookError> {
        let counters = self.counters()?;
        Ok(self.snapshot_from(&counters))
    }

    pub(crate) fn check_active(&self) -> io::Result<()> {
        let counters = self
            .counters()
            .map_err(|_| fixed_io(io::ErrorKind::Other, "relay_account_lock_poisoned"))?;
        if !counters.active {
            return Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_account_revoked",
            ));
        }
        Ok(())
    }

    pub(crate) fn revocation(&self) -> CancellationToken {
        self.inner.revoked.clone()
    }

    /// Preserve the existing DOWNSTREAM boundary: count the complete encoded
    /// response once before its first client write, never on a short-write retry.
    fn record_encoded_download(&self, length: usize) -> io::Result<()> {
        let mut counters = self
            .counters()
            .map_err(|_| fixed_io(io::ErrorKind::Other, "relay_account_lock_poisoned"))?;
        if !counters.active {
            return Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_account_revoked",
            ));
        }
        let length = u64::try_from(length)
            .map_err(|_| fixed_io(io::ErrorKind::Other, "relay_counter_exhausted"))?;
        if length > MAX_COUNTER - counters.d {
            return Err(fixed_io(io::ErrorKind::Other, "relay_counter_exhausted"));
        }
        counters.d += length;
        Ok(())
    }

    // This private callback is invoked only by concrete socket wrappers, or by
    // synthetic unit fixtures. It must perform ONE nonblocking socket poll.
    // A short std mutex critical section linearizes revocation and successful
    // writes. The guard never survives this synchronous function or an await.
    pub(crate) fn poll_upload(
        &self,
        input: &[u8],
        datagram: bool,
        write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<Result<usize, UploadFailure>> {
        let mut counters = match self.counters() {
            Ok(counters) => counters,
            Err(_) => return Poll::Ready(Err(UploadFailure::LockPoisoned)),
        };
        if !counters.active {
            return Poll::Ready(Err(UploadFailure::Revoked));
        }
        if input.is_empty() && !datagram {
            return Poll::Ready(Ok(0));
        }
        let remaining = usize::try_from(MAX_COUNTER - counters.u).unwrap_or(usize::MAX);
        if remaining == 0 && !input.is_empty() {
            return Poll::Ready(Err(UploadFailure::CounterExhausted));
        }
        if datagram && input.len() > remaining {
            return Poll::Ready(Err(UploadFailure::DatagramCapacity));
        }
        let offered = &input[..input.len().min(remaining)];
        match write(offered) {
            Poll::Ready(Ok(n)) if n <= offered.len() => {
                counters.u += n as u64;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(UploadFailure::InvalidCount)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(UploadFailure::TargetIo(error.kind()))),
            Poll::Pending => Poll::Pending,
        }
    }

    /// One TCP target-response socket poll and its successful-byte count share
    /// the retirement lock. Capacity limits the offered prefix before I/O;
    /// Pending and failures never reserve or add downstream traffic.
    pub(crate) fn poll_download(
        &self,
        input: &[u8],
        write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let mut counters = match self.counters() {
            Ok(counters) => counters,
            Err(_) => {
                return Poll::Ready(Err(fixed_io(
                    io::ErrorKind::Other,
                    "relay_account_lock_poisoned",
                )))
            }
        };
        if !counters.active {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_account_revoked",
            )));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let remaining = usize::try_from(MAX_COUNTER - counters.d).unwrap_or(usize::MAX);
        if remaining == 0 {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::Other,
                "relay_counter_exhausted",
            )));
        }
        let offered = &input[..input.len().min(remaining)];
        match write(offered) {
            Poll::Ready(Ok(n)) if n <= offered.len() => {
                counters.d += n as u64;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(fixed_io(
                io::ErrorKind::InvalidData,
                "relay_socket_count_invalid",
            ))),
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(fixed_io(error.kind(), "relay_client_write_failed")))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    pub(crate) fn poll_upload_vectored(
        &self,
        input: &[io::IoSlice<'_>],
        write: impl FnOnce(&[io::IoSlice<'_>]) -> Poll<io::Result<usize>>,
    ) -> Poll<Result<usize, UploadFailure>> {
        self.poll_tcp_vectored(input, false, write)
    }

    pub(crate) fn poll_download_vectored(
        &self,
        input: &[io::IoSlice<'_>],
        write: impl FnOnce(&[io::IoSlice<'_>]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        self.poll_tcp_vectored(input, true, write).map(|result| {
            result.map_err(|error| match error {
                UploadFailure::TargetIo(kind) => fixed_io(kind, "relay_client_write_failed"),
                other => other.into_io(),
            })
        })
    }

    // TCP-only scatter/gather. Slice metadata stays on the stack and the
    // offered prefix is bounded before the ONE raw socket poll under this lock.
    fn poll_tcp_vectored(
        &self,
        input: &[io::IoSlice<'_>],
        download: bool,
        write: impl FnOnce(&[io::IoSlice<'_>]) -> Poll<io::Result<usize>>,
    ) -> Poll<Result<usize, UploadFailure>> {
        let mut counters = match self.counters() {
            Ok(counters) => counters,
            Err(_) => return Poll::Ready(Err(UploadFailure::LockPoisoned)),
        };
        if !counters.active {
            return Poll::Ready(Err(UploadFailure::Revoked));
        }
        if input.iter().all(|bytes| bytes.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let counter = if download {
            &mut counters.d
        } else {
            &mut counters.u
        };
        let remaining = usize::try_from(MAX_COUNTER - *counter).unwrap_or(usize::MAX);
        if remaining == 0 {
            return Poll::Ready(Err(UploadFailure::CounterExhausted));
        }
        let mut offered: [io::IoSlice<'_>; 32] = std::array::from_fn(|_| io::IoSlice::new(&[]));
        let (mut count, mut length) = (0, 0);
        for bytes in input {
            if bytes.is_empty() {
                continue;
            }
            let size = bytes.len().min(remaining - length);
            offered[count] = io::IoSlice::new(&bytes[..size]);
            count += 1;
            length += size;
            if count == offered.len() || length == remaining {
                break;
            }
        }
        match write(&offered[..count]) {
            Poll::Ready(Ok(n)) if n <= length => {
                *counter += n as u64;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(UploadFailure::InvalidCount)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(UploadFailure::TargetIo(error.kind()))),
            Poll::Pending => Poll::Pending,
        }
    }

    /// One synchronous nonblocking operation, protected by the same retirement
    /// gate as TCP polls. It cannot register or replace a task's socket Waker.
    pub(crate) fn try_authorized<T>(
        &self,
        failure_code: &'static str,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        match self.poll_authorized(failure_code, || Poll::Ready(operation())) {
            Poll::Ready(result) => result,
            Poll::Pending => unreachable!("synchronous authorized operation cannot be pending"),
        }
    }

    pub(crate) fn poll_authorized<T>(
        &self,
        failure_code: &'static str,
        operation: impl FnOnce() -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let counters = match self.counters() {
            Ok(counters) => counters,
            Err(_) => {
                return Poll::Ready(Err(fixed_io(
                    io::ErrorKind::Other,
                    "relay_account_lock_poisoned",
                )))
            }
        };
        if !counters.active {
            return Poll::Ready(Err(fixed_io(
                io::ErrorKind::PermissionDenied,
                "relay_account_revoked",
            )));
        }
        operation().map_err(|error| fixed_io(error.kind(), failure_code))
    }

    fn revoke_on_drop(&self) {
        // Poisoned state cannot authorize more writes, but still wake waiters.
        self.inner
            .counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active = false;
        self.inner.revoked.cancel();
    }

    #[cfg(test)]
    pub(crate) fn seed_counters(&self, u: u64, d: u64) {
        assert!(u <= MAX_COUNTER && d <= MAX_COUNTER);
        let mut counters = self.counters().unwrap();
        counters.u = u;
        counters.d = d;
    }
}

/// Sole owner of account admission, ordinary-report baselines and retirement.
/// `&mut self` serializes lifecycle operations. A meter is shared by logical
/// account, not recreated for each physical listener/connection/address family.
pub struct TrafficBook {
    accounts: BTreeMap<u16, AccountMeter>,
    active_users: BTreeSet<u64>,
    traffic: PlainTraffic,
    max_accounts: usize,
    last_generation: u64,
}

impl TrafficBook {
    pub fn new(max_accounts: usize) -> Result<Self, BookError> {
        if max_accounts == 0 || max_accounts > usize::from(u16::MAX) {
            return Err(BookError::InvalidCapacity);
        }
        Ok(Self {
            accounts: BTreeMap::new(),
            active_users: BTreeSet::new(),
            traffic: PlainTraffic::new(),
            max_accounts,
            last_generation: 0,
        })
    }

    pub fn open_account(&mut self, port: u16, user_id: u64) -> Result<AccountMeter, BookError> {
        if port == 0 || user_id == 0 || user_id > MAX_USER_ID {
            return Err(BookError::InvalidIdentity);
        }
        if self.accounts.contains_key(&port) || self.active_users.contains(&user_id) {
            return Err(BookError::AlreadyActive);
        }
        if self.accounts.len() == self.max_accounts {
            return Err(BookError::CapacityReached);
        }
        let generation = self
            .last_generation
            .checked_add(1)
            .ok_or(BookError::GenerationExhausted)?;
        let meter = AccountMeter {
            inner: Arc::new(Account {
                port,
                user_id,
                generation,
                counters: Mutex::new(Counters {
                    active: true,
                    u: 0,
                    d: 0,
                }),
                revoked: CancellationToken::new(),
            }),
        };
        self.accounts.insert(port, meter.clone());
        self.active_users.insert(user_id);
        self.last_generation = generation;
        Ok(meter)
    }

    /// Resolve a previously admitted logical account; never silently create one.
    pub fn account(&self, port: u16, user_id: u64) -> Result<AccountMeter, BookError> {
        let meter = self.accounts.get(&port).ok_or(BookError::NotCurrent)?;
        if meter.user_id() != user_id {
            return Err(BookError::NotCurrent);
        }
        Ok(meter.clone())
    }

    /// Advances baselines now. Send the returned request only once; on HTTP
    /// failure discard it. This book holds no pending/retry/ACK queue.
    pub fn capture(&mut self) -> Result<TrafficRequest, BookError> {
        let snapshots: Result<Vec<_>, _> =
            self.accounts.values().map(AccountMeter::snapshot).collect();
        Ok(self.traffic.capture(&snapshots?)?)
    }

    /// Retire one exact lease while sampling the entire book. Configuration
    /// changes removing several accounts must use retire_many once, not send
    /// separate per-account HTTP reports.
    pub fn retire(&mut self, meter: &AccountMeter) -> Result<TrafficRequest, BookError> {
        self.retire_many(std::slice::from_ref(meter))
    }

    /// Validate the complete set before touching state. Sample all accounts in
    /// one ordinary batch, including non-retiring accounts with new traffic.
    /// An empty set is a whole-book capture. No pending tail/retry queue exists.
    pub fn retire_many(&mut self, meters: &[AccountMeter]) -> Result<TrafficRequest, BookError> {
        let mut retiring = BTreeSet::new();
        for meter in meters {
            let current = self
                .accounts
                .get(&meter.port())
                .ok_or(BookError::NotCurrent)?;
            if current.user_id() != meter.user_id()
                || current.generation() != meter.generation()
                || !Arc::ptr_eq(&current.inner, &meter.inner)
            {
                return Err(BookError::NotCurrent);
            }
            if !retiring.insert(meter.port()) {
                return Err(BookError::DuplicateRetirement);
            }
        }

        // BTreeMap gives a fixed logical-port lock order. Writers only acquire
        // one account lock, and no guard crosses an await. If any lock fails,
        // the already acquired guards drop without revocation/baseline changes.
        let mut locked = Vec::with_capacity(self.accounts.len());
        for meter in self.accounts.values() {
            locked.push((meter, meter.counters()?));
        }
        let snapshots: Vec<_> = locked
            .iter()
            .map(|(meter, counters)| meter.snapshot_from(counters))
            .collect();
        // capture is atomic on error. Successful capture validates every exact
        // port/user baseline, making subsequent forget operations well-defined.
        let final_request = self.traffic.capture(&snapshots)?;
        for (meter, counters) in &mut locked {
            if retiring.contains(&meter.port()) {
                counters.active = false;
            }
        }
        drop(locked);
        // Wake only after all selected accounts have been revoked and unlocked.
        for meter in meters {
            meter.inner.revoked.cancel();
        }
        for meter in meters {
            self.traffic
                .forget_stopped_port(meter.port(), meter.user_id())?;
            self.accounts.remove(&meter.port());
            self.active_users.remove(&meter.user_id());
        }
        Ok(final_request)
    }
}

impl Drop for TrafficBook {
    fn drop(&mut self) {
        for meter in self.accounts.values() {
            meter.revoke_on_drop();
        }
    }
}

pub(crate) fn fixed_io(kind: io::ErrorKind, code: &'static str) -> io::Error {
    io::Error::new(kind, code)
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use std::sync::{mpsc, TryLockError};
    use std::task::{Context, Waker};
    use std::thread;
    use std::time::Duration;

    use crate::upload::UploadState;

    #[test]
    fn generation_exhaustion_never_wraps_or_creates_an_account() {
        let mut book = TrafficBook::new(1).unwrap();
        book.last_generation = u64::MAX;
        assert!(matches!(
            book.open_account(9001, 17),
            Err(BookError::GenerationExhausted)
        ));
        assert!(book.accounts.is_empty());
        assert!(book.capture().unwrap().data.is_empty());
    }

    #[test]
    fn failed_retirement_lock_or_snapshot_keeps_all_leases_and_baselines() {
        let mut book = TrafficBook::new(2).unwrap();
        let first = book.open_account(9001, 17).unwrap();
        let second = book.open_account(9002, 18).unwrap();
        first.seed_counters(3, 0);
        second.seed_counters(3, 0);
        book.capture().unwrap();
        first.seed_counters(5, 0);
        second.seed_counters(6, 0);
        let mut udp = UploadState::default();
        udp.bind(&AuthenticatedAccount::after_authentication(&second).unwrap())
            .unwrap();

        // The second lock fails after the first was acquired. Neither account
        // may be revoked and the first account's baseline must not advance.
        assert!(std::panic::catch_unwind(|| {
            let _guard = second.inner.counters.lock().unwrap();
            panic!("synthetic lock poison");
        })
        .is_err());
        let failure = udp.poll(
            &mut Context::from_waker(Waker::noop()),
            b"packet",
            true,
            |_| panic!("poisoned gate touched UDP socket"),
        );
        assert!(matches!(failure, Poll::Ready(Err(_))));
        assert_eq!(
            book.retire_many(&[first.clone(), second.clone()]),
            Err(BookError::LockPoisoned)
        );
        assert!(first.check_active().is_ok());
        second.inner.counters.clear_poison();
        assert!(second.check_active().is_ok());
        assert!(matches!(
            udp.poll(
                &mut Context::from_waker(Waker::noop()),
                b"next",
                true,
                |_| panic!("local fatal error did not close UDP association")
            ),
            Poll::Ready(Err(_))
        ));

        // A malformed private snapshot also fails before capture commits or
        // retirement changes any gate. Production writes cannot create this.
        second.inner.counters.lock().unwrap().u = MAX_COUNTER + 1;
        assert_eq!(
            book.retire_many(&[first.clone(), second.clone()]),
            Err(BookError::Snapshot(SnapshotError::InvalidCounter))
        );
        second.inner.counters.lock().unwrap().u = 6;
        assert!(first.check_active().is_ok());
        assert!(second.check_active().is_ok());
        let delta = book.capture().unwrap();
        assert_eq!(delta.data.len(), 2);
        assert_eq!((delta.data[0].user_id, delta.data[0].u), (17, 2));
        assert_eq!((delta.data[1].user_id, delta.data[1].u), (18, 3));
    }

    #[test]
    fn concurrent_successful_write_and_retirement_capture_the_bytes_exactly_once() {
        let mut book = TrafficBook::new(1).unwrap();
        let meter = book.open_account(9001, 17).unwrap();
        let writer_meter = meter.clone();
        let retire_meter = meter.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let (writer_tx, writer_rx) = mpsc::channel();
        let (retired_tx, retired_rx) = mpsc::channel();
        let limit = Duration::from_secs(5);

        let writer_thread = thread::spawn(move || {
            let mut writer = UploadState::default();
            writer
                .bind(&AuthenticatedAccount::after_authentication(&writer_meter).unwrap())
                .unwrap();
            let result = writer.poll(
                &mut Context::from_waker(Waker::noop()),
                b"four",
                false,
                |_| {
                    entered_tx.send(()).unwrap();
                    // Test-only callback holds the same lock as the real socket
                    // poll, giving an explicit overlap without scheduler sleeps.
                    release_rx.recv_timeout(limit).unwrap();
                    Poll::Ready(Ok(4))
                },
            );
            assert!(matches!(result, Poll::Ready(Ok(4))));
            assert!(writer_tx.send(writer).is_ok());
        });
        entered_rx.recv_timeout(limit).unwrap();
        let retire_thread = thread::spawn(move || {
            assert!(matches!(
                retire_meter.inner.counters.try_lock(),
                Err(TryLockError::WouldBlock)
            ));
            started_tx.send(()).unwrap();
            let tail = book.retire(&retire_meter).unwrap();
            let after = book.capture().unwrap();
            assert!(retired_tx.send((tail, after)).is_ok());
        });
        started_rx.recv_timeout(limit).unwrap();
        release_tx.send(()).unwrap();
        let mut writer = writer_rx.recv_timeout(limit).unwrap();
        let (tail, after) = retired_rx.recv_timeout(limit).unwrap();
        writer_thread.join().unwrap();
        retire_thread.join().unwrap();
        assert_eq!(tail.data.len(), 1);
        assert_eq!((tail.data[0].user_id, tail.data[0].u), (17, 4));
        assert!(after.data.is_empty());
        assert_eq!(meter.snapshot().unwrap().u, 4);
        assert!(matches!(
            writer.poll(
                &mut Context::from_waker(Waker::noop()),
                b"late",
                false,
                |_| panic!("retired writer touched socket")
            ),
            Poll::Ready(Err(_))
        ));
    }
}

#[cfg(test)]
#[path = "download_account_tests.rs"]
mod download_account_tests;
