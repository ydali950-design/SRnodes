# Source and license notice

Upstream wire behavior was read from `/root/ssrmu/shadowsocks/obfsplugin/obfs_tls.py` in the fixed image:

`ydali950/jz-slim@sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531`

The source header states:

> Copyright 2015-2015 breakwa11
>
> Licensed under the Apache License, Version 2.0.

The included LICENSE contains the upstream Apache-2.0 license text. The Rust code is a new implementation of the observed server protocol; it retains this attribution and is distributed under Apache-2.0. No Python runtime, GPL gnupg module or unrelated cipher implementation was copied into this crate.

Source references:

- `shadowsocks/obfsplugin/obfs_tls.py:54`: shared replay cache, 300-second lifetime and startup time offset.
- `shadowsocks/lru_cache.py:61` and `:94`: lookup refreshes before sweep; sweep retains entries at exactly the timeout boundary.
- `:83`: time/random/HMAC authentication block.
- `:163`: ServerHello, optional ticket, ChangeCipherSpec, Finished and authentication tag.
- `:200`: receive state machine and application records.
- `:302`: legacy fixed-offset host extraction replaced by explicit vector/SNI parsing.
- `shadowsocks/tcprelay.py:1233`: receive/decrypt order and handshake sendback integration.

Intentional differences are documented in README.md: bounded memory/cache, buffered short records, strict SNI/vector parsing, a fixed 32-byte session ID, terminal redacted errors and no compatible-mode fallback. These changes do not establish complete multi-user runtime compatibility without separate acceptance.
