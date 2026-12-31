# Sources and notices

This module adapts existing protocol framing and queue behavior from
`ydali950/jz-slim@sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531`.

- `shadowsocks/obfsplugin/auth.py` and `shadowsocks/obfsplugin/plain.py`: Copyright 2015 breakwa11, Apache License 2.0.
- `shadowsocks/lru_cache.py`: Copyright 2015 clowwindy, Apache License 2.0.
- `shadowsocks/common.py`: Copyright 2013–2015 clowwindy, Apache License 2.0.
- HMAC-MD5/HMAC-SHA1 use RustCrypto `hmac`, `md-5` and `sha1`; AES-CBC and legacy key derivation are provided by the sibling `jz-ssr-cipher` crate. Dependency licenses remain in their packages. This crate does not implement cryptographic primitives.

The accompanying LICENSE contains Apache License 2.0. This notice applies only to the listed adapted sources and this module; other source-image directories may have different licenses.
