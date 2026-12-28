# Authenticated UDP runtime

`UdpFactory::new()` implements `jz_runtime_transport::DatagramFactory`.
`open(SessionContext)` returns a `DatagramChannel` with 32-entry request and
response queues. Each open is a new session; the implementation never shares
associations across opens, users, account generations, listener generations or
client peers. Within that session, each original `TargetAddress` and port owns a
32-entry target queue. IP and domain forms remain distinct; domain spelling,
case and trailing dots are retained in the association key. After the first
successful send, that association owns one fixed target and source socket.
Kernel routing chooses the outbound source;
listener bind addresses are not reinterpreted as outbound-binding settings.

`run_listener(Arc<UdpSocket>, watch::Receiver<Arc<ListenerView>>, Arc<Services>,
Arc<UdpFactory>, CancellationToken)` owns native UDP dispatch for one physical
socket. The caller owns/awaits this long-lived physical task. A cancelled old view
drops packets while a replacement is pending; it does not end the physical loop.
Explicit cancellation or closure of the watch channel stops the loop.

## Ownership, admission and cancellation

- The global `Services.udp_session_slots` budget bounds even empty channels.
  `Services.udp_slots` separately bounds target associations, including pending
  DNS and first-send work. Both use the
  configured UDP maximum and are shared by every factory instance. New admission
  fails immediately at capacity; it never blocks physical UDP receive.
- Each native peer has one 32-entry dispatcher queue. Its active authenticated
  account is immutable until a serial ownership transition cancels and drains
  the old channel. Late replies from that old channel cannot reach the new user.
- Packet dispatch checks only its matching peer/target entry. Finished workers
  return the original target key and a weak queue-instance identity through their
  `JoinSet`; cleanup compares that identity (and the native listener generation)
  before removing the closed entry. A late completion cannot remove a new worker
  using the same address. New target admission drains available completions, so
  finished historical entries do not accumulate as sockets are replaced. Only
  low-frequency view refresh scans the peer map. A worker panic fails closed and
  clears its owning scope rather than retaining an unidentified dead entry.
- Authentication and target-header parsing use the view published at receipt.
  The full authenticated plaintext is audited for **every native datagram**,
  including packets on existing associations. Native input accepts only ordinary
  address headers and nonzero target ports; TCP padding, UDP-over-TCP mode headers
  and legacy control envelopes are rejected.
- DNS and first-send selection run inside each bounded target worker, so a slow
  target cannot block other targets in the same session. The shared resolver's
  `ordered_lookup` supplies one family at a time in its configured preference;
  hosts remains authoritative and literal IPs have no invented alternate family.
  Initialization has one absolute ten-second budget, including queue-to-worker
  scheduling, DNS, bind and first send. If another family remains, the preferred
  family uses at most the first five seconds. No socket sends run concurrently.
- Before the first successful send only, a socket-send error whose typed
  `UdpSendError::can_retry_target()` is true permits another address. The failed
  socket is dropped before continuing. Bind failures are classified separately:
  only verified Linux x86_64/aarch64 `EAFNOSUPPORT` (97), `EADDRNOTAVAIL` (99), and
  `ENETUNREACH` (101) allow fallback. Other platforms, unclassified I/O,
  permission/account/readiness failures and send/bind timeouts fail closed.
- Every successful send, including an empty datagram, fixes the selected target
  and source socket until the association ends. Later packets recheck both the
  carrier and logical-user UDP policies plus account/cancellation gates without
  re-resolving. Missing replies never trigger replay or address migration.
  A later send failure ends the association and drops its queued packets; a new
  caller packet can create a fresh association only after the old one closes.
  DNS, ACL, capacity and target I/O failures drop the affected datagram/association
  without emitting a fatal `responses` error or terminating other targets on the
  same UDP-over-TCP carrier. Only internal session-state damage emits that error.
- Actual target writes exclusively use authenticated `UdpUpload`. Every reply
  must match the association's exact target address and port. Stray replies never
  refresh that association's idle timer or alter counters.
- Associations expire 60 seconds after their last successful send or verified
  target reply. Sessions expire 60 seconds after a request or actual association
  activity, including empty sessions with no first request. Activity uses the
  original monotonic timestamp; queued notifications do not extend it later.
- Native ingress, per-target queues and response overflow drop the current
  datagram. TCP callers may await the bounded public request queue to apply
  backpressure to their own stream. Slow DNS cannot block another target within
  the same channel; slow audit or a stalled peer cannot block shared native receive.
- Every session, association and native peer worker is tracked in both global
  and listener-generation `TaskTracker`s. A registration followed by a final
  lifecycle check prevents stale-view spawn after cancellation/wait. Session
  shutdown cancels and joins all its target workers before releasing its permit.
  Channel drop, explicit cancellation, listener cancellation and account
  revocation all stop forwarding. The daemon must cancel then wait listener
  tasks before publishing a new generation, and globally wait on final shutdown.

## Accounting and protocol compatibility

The factory counts only bytes successfully written to the target through
`UdpUpload`; it returns raw target payloads and never records downstream traffic.
Native dispatch adds the source-address header, calls the existing security UDP
encoder, then invokes `account.send_encoded_datagram` exactly once for the complete
encoded response. This preserves the established downstream pre-send boundary,
including a client send failure. UDP-over-TCP callers own response framing,
stream encoding and their one downstream accounting operation.

Zero-length target datagrams are allowed and actually sent; they add zero upload
bytes. The shared relay adapter supplies this behavior. No new hash-based replay
suppression is introduced. Unauthenticated/control packets cannot authorize a
logical user or contribute another user's traffic.

Deliberate changes from the fixed legacy server: the old native cache keyed only
peer and address family, accepted arbitrary response sources, and audited only
new sockets. This runtime isolates exact target/user generations, validates reply
sources and audits every native packet. It uses one 60-second association policy
instead of the old special ten-second, first-response DNS cache. The old native
zero-payload drop is replaced by the explicit zero-datagram support requirement.

The factory is an authenticated internal API: callers must perform audit on the
original header-plus-payload bytes before submitting `UdpDatagram`. Native
dispatch does so here; the TCP orchestrator does so before sending UDP-over-TCP
frames into the factory. No address, payload, token, credential or raw error is
logged or exposed through Debug implementations in this crate.

## Validation

Static formatting command (no compilation or runtime/test execution):

```powershell
cargo fmt --manifest-path deploy/nodes/rust-runtime-udp/Cargo.toml --check
```

Test source uses synthetic credentials and local fixtures. It covers real
native/raw echo, zero-length datagrams, complete downstream encoding, failed
client send accounting, exact source filtering, same-peer multi-user/session
isolation, revocation/late responses, cancellation, sixty-second idle expiration,
session/socket/queue limits, both ACL levels, same-generation audit refresh,
physical socket reuse after a view cancellation, malformed native input, repeated
authenticated datagrams, and a deliberately unanswered DNS query while another
peer continues. Selection tests additionally cover ordered family budgets,
sequential bind failures, real first-send failure with exact byte accounting,
stable original-target keys, TTL-zero DNS changes without migration, empty-first
success, same-session DNS isolation, cancelled late answers, and dropped queues.
The real no-route test requires an isolated Linux x86_64/aarch64 network namespace
with IPv4/IPv6 loopback enabled and no route to unscoped `fe80::1`; it explicitly
asserts errno 101 rather than assuming public-network reachability. Execute only
on the authorized test host:

```sh
cargo test --manifest-path deploy/nodes/rust-runtime-udp/Cargo.toml --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-runtime-udp/Cargo.toml --all-targets --locked --offline -- -D warnings
```

Compiling this test source does not establish runtime acceptance. The main task
owns remote execution and full native/UDP-over-TCP deployment interoperability.

Existing delayed-completion, concurrent cleanup, natural-expiration/reopen and
concurrent native-peer accounting coverage remains in place. Remote acceptance
subsequently passed the 54-check UDP suite and both 38-check IPv4/IPv6 loopback
selection matrices. See the v0.1.7 record in the repository's VALIDATION.md;
loopback results do not establish public-network IPv6 reachability.
