# SSR runtime session composition

`jz-runtime-session` composes the existing, separately verified obfs, cipher and authentication crates. It has no network, DNS, target-header parsing, traffic accounting or API client. Account-bearing models and outputs have no `Debug` or `Serialize` implementation. Errors contain fixed categories and fixed underlying codec errors only.

## Public API

| Type | Operations |
| --- | --- |
| `ListenerSecurity` | `new(&ListenerConfig,&BTreeMap<u32,UserConfig>,generation,started_at_unix)`, `refresh_users(&self,&BTreeMap<...>)`, `new_tcp_session(tcp_mss)`, `decode_udp(wire)`, `encode_udp(payload)`, `generation()` |
| `SessionCodec` | `receive(wire,AuthTime)`, `encode_target(payload,unix_seconds)`, `finish_input()`, `user_id()`, `generation()` |
| `DecodedTcp` | `control:Vec<u8>`, `plaintext:Vec<u8>`, `user_id:Option<u32>` |
| `DecodedUdp` | `user_id:u32`, `plaintext:Vec<u8>` |

All operations except the two accessors return `Result<...,SessionError>`. `AuthTime` is re-exported from `jz-ssr-auth`. `new_tcp_session` can fail because it validates MSS and creates a fresh random downstream IV. Accepted MSS is 501..1500, exactly the existing `FrameSizing` contract; nothing is silently clamped.

`new` supports only SSR listeners using AES-128/192/256-CFB or chacha20-ietf, auth_aes128_md5 or auth_aes128_sha1, tls1.2_ticket_auth and empty protocol/obfs parameters. Exact strings are preserved. Unknown algorithms, legacy SS listeners and nonempty parameters are errors. Pass the real listener start time; the obfs crate applies its own startup offset once.

## Logical identity

- Ordinary TCP/UDP listeners only map `AuthPrincipal::PortKey` to their existing `source_user_id`. Arbitrary protocol wire UIDs never become billing identities. The source account must agree with the listener's port, method, protocol settings and derived key.
- Host-mode TCP uses the exact SNI bytes before the first colon to look up `UserConfig.mu_host`. There is no case folding. Port-key auth requires a matching host. User auth requires both the authenticated UID and the host to identify the same account.
- Protocol-mode TCP requires `AuthPrincipal::User(uid)` in the current account snapshot; SNI does not decide billing.
- Both multi-user UDP modes require a verified user principal. UDP has no SNI fallback. UDP response authentication uses the port key, following the existing protocol.

No plaintext is returned before authentication and successful logical-account mapping. Once set, a session's logical user ID cannot change. Any decoding or mapping error is terminal; subsequent sends fail. An obfs handshake reply may be returned before account authentication. Authenticated empty replies are generated only after logical-account mapping succeeds.

## Control ordering and accounting boundary

`receive` returns obfs handshake control first, followed by authenticated empty replies encoded through auth → cipher → obfs. These controls must not be counted as target downloads and must not be encoded a second time. `plaintext` contains only authenticated upstream plaintext; the caller still parses its target headers and performs policy/account-lease checks before forwarding.

`encode_target` accepts only target response payload, and returns its complete auth → cipher → obfs encoding. Empty target payload emits no bytes. The caller records the complete encoded download exactly once before its first client-write attempt. Partial-write retries are not counted again. Uploads use a different boundary: only bytes successfully written to the target socket are counted.

**Use one ordered writer for the client stream.** Encoding a control reply advances the same downstream auth sequence and cipher state used by `encode_target`. Preserve the order in which outputs are generated when enqueueing them. Locking only the codec while separate tasks race socket writes is insufficient: the already-encoded stream can be reordered. Do not interleave or reorder returned buffers, and retain unwritten tails after partial writes in the root runtime.

## Refresh and lifecycle

`refresh_users` keeps the same authentication protocol, generation, obfs `Server` and `Arc<SharedAuthState>`. It replaces only immutable auth credentials and host/user mappings for new sessions. Multi-user credentials use the carrier's authentication protocol even when logical accounts have different protocol settings. Both replay caches survive account changes; unchanged accounts do not lose their replay history. Shared auth permits up to 65,536 cumulative principals per generation, including the port-key principal and identities removed from later snapshots. It never evicts an identity just to create room. The pinned empty-parameter default is 64 clients per principal.

An ordinary listener whose source account's key, port or protocol settings change returns `ListenerChanged` on refresh and requires the root runtime's listener replacement path. Removing that account returns an identity error. Policy/rate changes do not reset replay state. Multi-user credential changes preserve the listener's key, generation and replay state.

Existing sessions retain the old immutable credential snapshot. This codec has no revocation lease. The root runtime must revoke the relevant `AccountMeter` before forwarding, sending, accounting or delayed completion when an account changes or disappears. Listener replacement, shutdown and cancellation belong to that runtime.

`finish_input` validates that obfs handshake/records, cipher IV and auth frames are complete. A clean upstream EOF is idempotent and preserves downstream encoding. Further `receive` calls return `InputFinished` without closing the downstream half. A partial handshake, IV or frame is a terminal error. A failed session cannot be reused.

## Bounds and clocks

| Resource | Fixed bound |
| --- | --- |
| One TCP wire input | 64 KiB |
| One target encode input | 64 KiB |
| Plaintext, control, encoded target output | 128 KiB each |
| UDP wire | 65,535 bytes, with cipher/auth bounds enforced underneath |
| Logical account snapshot | 65,535 users |
| Account/listener password | 1,024 bytes |
| Host lookup key | 253 ASCII bytes, no whitespace/control/colon |
| Auth frame sizing buffer | 32,768 − 5 − 9 = 32,754 bytes |

All codec-layer inputs are split to their own maximum sizes. Method-specific receive IVs are taken from the cipher decoder: 12 bytes for chacha20-ietf and 16 for CFB. Never substitute a fixed-length IV. Output bounds apply per call; callers also need connection, queue and backpressure bounds.

Supply one monotonic clock domain to all auth calls sharing a listener generation. The clock adapter and network/account generation checks remain root-runtime responsibilities. This crate reads no system clock.

## Verification boundary

Sixteen synthetic composition tests cover all four ciphers, ordinary/Host/Protocol identities, exact SNI and UID mismatch, all two-part TCP splits, bytewise input, separate controls and auth sequences, three-layer EOF/truncation, half-close response, refresh replay preservation, immutable old snapshots, UDP auth/response keys and input/output bounds. Fixtures are adapted from the existing codec tests and are **not an independent cryptographic reference**.

Only format and compile checks were run in this worktree:

```text
cargo fmt --manifest-path deploy/nodes/rust-runtime-session/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-runtime-session/Cargo.toml --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-runtime-session/Cargo.toml --all-targets --locked --offline -- -D warnings
```

The test module is compiled by those commands but was not executed locally. The root task runs it and full interoperability/lifecycle tests on the authorized isolated test host.
