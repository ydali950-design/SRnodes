# Rust node configuration and policy

This crate interprets the existing API contract. It opens no sockets and stores no credentials on disk. It is not an account validity lease. API request failures must remain errors; never convert them to a successful `null` user list.

## Integration

1. The API client checks the real `ret` envelope and HTTPS response first. Pass only successful `data` values to `NodeSnapshot::from_api`.
2. Supply the installation's exact `MU_REGEX` and `MU_SUFFIX` through `MuTemplate::new`. No domain default or case normalization is invented.
3. Parse `AuditRules` separately. Expressions remain Python rule text. A compatible matcher must be attached or nonempty rules explicitly rejected; this crate does not claim Rust regex equivalence.
4. Call `validate_runtime_support` before publishing any listeners. The current allowlist is (AES-128/192/256-CFB or chacha20-ietf) + (auth_aes128_md5 or auth_aes128_sha1) + tls1.2_ticket_auth with empty protocol/obfs parameters. Protocol names must match exactly for both ordinary listeners and `mu_only=2` synthetic carriers. Both cipher families passed the independent protocol reference checks with auth_aes128_md5; auth_aes128_sha1 requires the matching runtime implementation and isolated interoperability validation before publication. Relay `sort=10`, the legacy SS `#port` branch and unsupported protocol settings are explicit errors. Other sort values take the ordinary SSR branch, exactly as the old backend does.
5. Reconcile the complete snapshot atomically. `users` contains ordinary logical billing accounts, while `listeners` contains the transport carriers selected by `mu_only`. Synthetic carriers have `source_user_id=None`; they must never be billed as user zero.
6. Policy checks receive resolved IPs, not unresolved names. TCP checks `disconnect_ip` against the client IP, UDP against the destination IP. The runtime controls cancellation, policy refresh, rate scheduling and upload accounting after successful target socket writes. Download accounting records each complete encoded target response once before the first client-write attempt; control replies are not billed.

Successful user `null` and `[]` both produce an empty snapshot, before synthetic carrier construction. Node info `null`, missing fields, incorrect field case, numeric strings, duplicate IDs/ports/host identities, malformed policy and bounded-input violations return fixed errors. Known numeric casts accept JSON floating values for speeds and counters; identity, mode and port fields require JSON integers. The schema permits `mu_only=null`; the old comparisons then apply no filter, so only that field maps null to zero. Nullable protocol/obfs names are rejected rather than inventing defaults: the old ordinary-user MD5 requires actual strings. The site already filters account status, quota and expiration; these fields are not returned and this crate invents no offline expiration.

## Legacy details retained

- Identity MD5 input is exactly decimal user ID + password + method + obfs + protocol in UTF-8, using `md-5`. The configured `%id`, `%suffix`, `%Nm` and `%-Nm` substitutions follow the pinned Python source, including its negative slicing behavior. No other percent syntax is accepted.
- `mu_only=-1` listens on ordinary accounts, `0` listens on all rows, `1/2` listens only on multi-user rows. Mode `2` also synthesizes the five comma-separated node `method` fields into a mode-1 carrier. All ordinary identities remain available to carrier authentication. The optional `#port` branch is represented but explicitly unsupported by this runtime.
- The speed is `max(node_speedlimit,user.node_speedlimit)*128*1024` bytes/second. `traffic_rate` is validated but never applied to local counters; the site applies billing multiplication. Directional TCP buckets and whether to limit UDP are runtime decisions; old UDP did not have an equivalent bucket.
- Bare IP policy entries infer a network from trailing zero bits (`192.0.2.0` means `/23`); a bare zero address remains a single address. Explicit CIDR `/0` and mapped IPv4 are handled. Port intervals are clamped to port space and merged without enumerating every port. Malformed port rules now reject the snapshot instead of logging and silently skipping the bad entry.
- Python regex text, including control characters, is retained verbatim within the byte bound. `type=1` is text and other integer types are hex, as in the old source.

## Plaintext framing

`header::parse_initial_request` atomically removes the optional `0x80/0x81/0x82/0x88/0x77` initial wrapper and parses IPv4/domain/IPv6 target headers. `NeedMore` consumes nothing: retain the original buffer and retry after appending. CRC frames require their full declared frame and the old `>14` total-byte minimum. CRC32 uses the standard `crc32fast` crate. Returned payload includes plaintext after the address and bytes following a CRC frame. Empty domains, zero target ports, invalid UTF-8 and domain whitespace/control characters are rejected before DNS/socket use.

`parse_target_header` exposes the connect-type flag (`8` means UDP-over-TCP). `parse_udp_over_tcp_frame` returns one length-prefixed datagram and the exact consumed count. A nonzero fragment marker consumes and drops the frame as the old loop did. Keep incomplete input, and loop over unconsumed bytes for coalesced frames. The response helpers encode source address/port; UDP-over-TCP additionally adds the two-byte total length and zero fragment byte. Payload bytes have no `Debug` or `Serialize` implementation through these models.

## Fixed limits

| Input | Limit |
| --- | --- |
| API value budget | 8 MiB semantic bytes per value, nesting depth 16, 2,097,120 value nodes |
| User rows / numeric user ID | 65,535 / 1..2,147,483,647 |
| Password / synthetic descriptor | 1,024 bytes |
| User method / protocol / obfs | 64 / 128 / 128 bytes |
| Protocol and obfs parameters | 128 bytes each; null becomes empty |
| Each policy string / entries | 65,536 bytes / 4,096 comma-separated entries |
| Audit rules / expression | 4,096 / 4,096 bytes each |
| Audit rule ID | 1..9,223,372,036,854,775,807 (signed BIGINT) |
| MU template, suffix, rendered host | 253 ASCII bytes each |
| Speed in Mbps | 0..9,999,999,999.99, finite |
| Incoming plaintext buffer | 128 KiB |
| Address header / domain | 259 / 255 bytes |
| UDP-over-TCP total frame | 65,535 bytes including two-byte prefix |

The value budget bounds already-decoded `serde_json::Value` traversal. It does not replace the caller's HTTP body and JSON parser limits. Carrier components share the 1,024-byte descriptor bound. Sensitive models intentionally omit `Debug` and `Serialize`; errors contain only fixed classes.

## Source contract

API: `app/Controllers/Mod_Mu/NodeController.php:get_info`, `UserController.php:index`, `FuncController.php:get_detect_logs`, and casts in `app/Models/{Node,User}.php`. Synthetic response fields were checked against `tests/node-plain-mock-api.py` in the main worktree.

Pinned legacy image `ydali950/jz-slim@sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531`: `web_transfer.py:204-407` (snapshots and filters), `shadowsocks/common.py:173-186,226-306,312-409` (MU template, padding, address and policies), `shadowsocks/tcprelay.py:348-385,1396-1411` (UDP-over-TCP), and `shadowsocks/udprelay.py` (UDP policy/response).

## Validation

Only static validation is authorized in this worktree:

```text
cargo fmt --manifest-path deploy/nodes/rust-node-config/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-node-config/Cargo.toml --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-node-config/Cargo.toml --all-targets --locked --offline -- -D warnings
```

The test module is compiled by those commands but not run here. Runtime, interoperability and lifecycle tests belong to the root task's isolated test environment.
