# Shared transport contract

`Services` holds the resolver, event book, monotonic clock, global TCP/UDP admission limits and background task tracker. No tracing subscriber is installed; upstream DNS library debug events must not expose targets.

TCP address history is private to one `Services`, bounded to 1024 exact account-generation/domain/target-port keys, and used only as an ordering hint for addresses already resolved and approved by both ACLs. Opaque leases never implement Debug or serialization. A fixed 30-second window begins at an active account's successful TCP connection; successes within that window do not extend it. Expired-window leases cannot renew it. Confirmed failures clear only the matching preference, retaining the window deadline. Cancellation and losing races perform no history mutation. A Services-wide monotonic lease sequence rejects stale results, including eviction/reinsertion of the same key; poisoned locks or sequence exhaustion disable the optimization rather than failing connections.

The map and insertion-order FIFO each contain at most 1024 keys and are changed under the same mutex. Only a new key appends to the FIFO; replacing its preference, expiration and repeated begins never append. Full capacity removes one FIFO entry without scanning the map. Locks are taken at connection begin, successful completion and exact remembered-address failure, never on every socket poll.

Each physical listener generation has an immutable `ListenerView`. Account refreshes retain its cancellation token, task tracker, replay state and unchanged users' rate debt. Replacing or removing a listener requires cancelling this token, closing its tracker and waiting for its tasks before publishing the replacement; account retirement alone is insufficient when carrier configuration changes. New listening sockets must be prepared before changing the active publication.

Only a UID from the authenticated codec may create `SessionContext`. `guard` combines listener cancellation and account revocation. Every delayed operation must use it, and concrete target/client socket writes must additionally use `jz-node-relay`'s account gate. Both the carrier and the logical user's destination policies apply. Audit input includes the parsed target header, and only an actual matched rule creates a detection event.

Account admission checks the account identity before checking retirement. Its typed errors classify confirmed retirement as cancellation, identity mismatch as failure, and other I/O errors by their original kind. General I/O permission errors remain failures. This classification changes diagnostics only; admission order, allowed sessions and accounting are unchanged.

TCP upload rate debt uses client wire reads, download debt uses target reads, matching the old boundary. Ordinary users use the listener limit; multi-user connections also use the logical user's limit. These limits are unrelated to billing: upload counts actual target writes, download counts the entire encoded target response once before its first client-write attempt. Handshake/control traffic is unbilled.

`DatagramFactory::open` returns bounded request/response channels for one authenticated session. Dropping the channel cancels its workers. The UDP implementation must bind each target association to the account generation, client session and exact permitted destination; enforce the global association limit and idle expiration; accept response packets only from that destination. Native UDP and UDP-over-TCP share this interface. All spawned workers are tracked both globally and by their listener generation.

Local verification is compile-only. Execute tests on the authorized isolated Linux machine:

```sh
cargo test --manifest-path deploy/nodes/rust-runtime-transport/Cargo.toml --locked --offline
```
