# Sources and notices

This module adapts wire behavior from the fixed `ydali950/jz-slim` image:
`sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531`.

- `shadowsocks/encrypt.py` and `shadowsocks/crypto/openssl.py`: Copyright 2012–2015 clowwindy, Apache License2.0.
- `shadowsocks/obfsplugin/auth.py`: Copyright 2015 breakwa11, Apache License2.0.
- `shadowsocks/crypto/sodium.py`: Copyright 2015 clowwindy, Apache License2.0.
- AES, CFB, CBC and ChaCha20 operations use RustCrypto crates; their MIT/Apache-2.0 notices remain in the dependency packages. This crate does not copy or implement their cipher primitives.
- Functional AES-CFB known-answer data comes from NIST SP800-38A, sections F.3.15–F.3.18: https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38a.pdf . The AES-128 partial-block example is from cfb-mode0.8.2 documentation (MIT OR Apache-2.0).

The accompanying LICENSE contains Apache License2.0. Other directories of the upstream image contain different licenses; this notice applies only to the listed source files and this adapter.

ChaCha20 functional known-answer data: RFC8439 Appendix A.1, https://www.rfc-editor.org/rfc/rfc8439.txt .
