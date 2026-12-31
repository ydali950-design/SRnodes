use super::*;

pub(crate) fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "fixture hex length");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("fixture hex encoding");
            u8::from_str_radix(pair, 16).expect("fixture hex digits")
        })
        .collect()
}

fn nist_vector(method: AesCfbMethod) -> (CipherKey, Vec<u8>, Vec<u8>, Vec<u8>) {
    // NIST SP 800-38A F.3.15-F.3.18; functional known-answer vectors only.
    let (key, ciphertext) = match method {
        AesCfbMethod::Aes192Cfb => (
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "cdc80d6fddf18cab34c25909c99a417467ce7f7f81173621961a2b70171d3d7a2e1e8a1dd59b88b1c8e60fed1efac4c9c05f9f9ca9834fa042ae8fba584b09ff",
        ),
        AesCfbMethod::Aes256Cfb => (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407bdf10132415e54b92a13ed0a8267ae2f975a385741ab9cef82031623d55b1e471",
        ),
        AesCfbMethod::Aes128Cfb | AesCfbMethod::ChaCha20Ietf => unreachable!(),
    };
    (
        CipherKey::from_bytes(method, &bytes(key)).unwrap(),
        bytes("000102030405060708090a0b0c0d0e0f"),
        bytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"),
        bytes(ciphertext),
    )
}

#[test]
fn matches_independent_cfb_known_answers() {
    for method in [AesCfbMethod::Aes192Cfb, AesCfbMethod::Aes256Cfb] {
        let (key, iv, plaintext, expected) = nist_vector(method);
        let mut cipher = TcpEncryptor::with_iv(&key, &iv).unwrap();
        let wire = cipher.encrypt(&plaintext).unwrap();
        assert_eq!(&wire[..IV_LEN], iv);
        assert_eq!(&wire[IV_LEN..], expected);
        assert_eq!(TcpDecryptor::new(&key).decrypt(&wire).unwrap(), plaintext);
    }
    // RustCrypto cfb-mode0.8.2 documented example, including a partial final block.
    let key = CipherKey::from_bytes(AesCfbMethod::Aes128Cfb, &[0x42; 16]).unwrap();
    let wire = TcpEncryptor::with_iv(&key, &[0x24; 16])
        .unwrap()
        .encrypt(b"hello world! this is my plaintext.")
        .unwrap();
    assert_eq!(
        &wire[IV_LEN..],
        bytes("3357121ebb5a29468bd861467596ce3d6f99e251cc2d9f0a598032ae386d0ab995b3")
    );
}

#[test]
fn every_tcp_split_preserves_cfb_state_and_iv() {
    for method in [
        AesCfbMethod::Aes128Cfb,
        AesCfbMethod::Aes192Cfb,
        AesCfbMethod::Aes256Cfb,
        AesCfbMethod::ChaCha20Ietf,
    ] {
        let key = CipherKey::from_password(method, b"synthetic-password").unwrap();
        let iv = vec![0x25; method.iv_len()];
        let plaintext: Vec<u8> = (0..181).map(|n| (n % 251) as u8).collect();
        let expected = TcpEncryptor::with_iv(&key, &iv)
            .unwrap()
            .encrypt(&plaintext)
            .unwrap();
        for split in 0..=plaintext.len() {
            let mut encryptor = TcpEncryptor::with_iv(&key, &iv).unwrap();
            let mut wire = encryptor.encrypt(&plaintext[..split]).unwrap();
            wire.extend(encryptor.encrypt(&plaintext[split..]).unwrap());
            assert_eq!(wire, expected);
        }
        for split in 0..=expected.len() {
            let mut decryptor = TcpDecryptor::new(&key);
            let mut recovered = decryptor.decrypt(&expected[..split]).unwrap();
            recovered.extend(decryptor.decrypt(&expected[split..]).unwrap());
            assert_eq!(recovered, plaintext);
            assert_eq!(decryptor.recv_iv(), Some(iv.as_slice()));
        }
        let mut decryptor = TcpDecryptor::new(&key);
        let mut recovered = Vec::new();
        for one in expected.chunks(1) {
            recovered.extend(decryptor.decrypt(one).unwrap());
        }
        assert_eq!(recovered, plaintext);
    }
}

#[test]
fn empty_tcp_input_never_sends_or_completes_iv() {
    let key = CipherKey::from_password(AesCfbMethod::Aes256Cfb, b"synthetic").unwrap();
    let iv = [0x53; IV_LEN];
    let mut enc = TcpEncryptor::with_iv(&key, &iv).unwrap();
    assert!(enc.encrypt(&[]).unwrap().is_empty());
    assert_eq!(enc.encrypt(b"x").unwrap().len(), IV_LEN + 1);
    assert!(enc.encrypt(&[]).unwrap().is_empty());
    assert_eq!(enc.encrypt(b"y").unwrap().len(), 1);

    let mut dec = TcpDecryptor::new(&key);
    assert!(dec.decrypt(&[]).unwrap().is_empty());
    assert!(dec.recv_iv().is_none());
    assert!(dec.decrypt(&iv[..15]).unwrap().is_empty());
    assert!(dec.decrypt(&[]).unwrap().is_empty());
    assert!(dec.recv_iv().is_none());
    assert!(dec.decrypt(&iv[15..]).unwrap().is_empty());
    assert_eq!(dec.recv_iv(), Some(iv.as_slice()));
}

#[test]
fn rejected_stream_input_does_not_advance_state() {
    let (key, iv, plaintext, _) = nist_vector(AesCfbMethod::Aes256Cfb);
    let oversized = vec![0; MAX_STREAM_INPUT_BYTES + 1];
    let mut enc = TcpEncryptor::with_iv(&key, &iv).unwrap();
    assert_eq!(enc.encrypt(&oversized), Err(CipherError::InputTooLarge));
    let wire = enc.encrypt(&plaintext).unwrap();
    assert_eq!(
        wire,
        TcpEncryptor::with_iv(&key, &iv)
            .unwrap()
            .encrypt(&plaintext)
            .unwrap()
    );
    let mut dec = TcpDecryptor::new(&key);
    assert!(dec.decrypt(&wire[..7]).unwrap().is_empty());
    assert_eq!(dec.decrypt(&oversized), Err(CipherError::InputTooLarge));
    assert_eq!(dec.decrypt(&wire[7..]).unwrap(), plaintext);
}

#[test]
fn maximum_stream_chunk_round_trips_across_bounded_reads() {
    let key = CipherKey::from_password(AesCfbMethod::Aes256Cfb, b"synthetic").unwrap();
    let plaintext = vec![0x25; MAX_STREAM_INPUT_BYTES];
    let wire = TcpEncryptor::new(&key)
        .unwrap()
        .encrypt(&plaintext)
        .unwrap();
    let mut dec = TcpDecryptor::new(&key);
    let mut recovered = Vec::new();
    for chunk in wire.chunks(MAX_STREAM_INPUT_BYTES) {
        recovered.extend(dec.decrypt(chunk).unwrap());
    }
    assert_eq!(recovered, plaintext);
}

#[test]
fn udp_carries_one_independent_iv_and_supports_empty_payload() {
    for method in [
        AesCfbMethod::Aes128Cfb,
        AesCfbMethod::Aes192Cfb,
        AesCfbMethod::Aes256Cfb,
        AesCfbMethod::ChaCha20Ietf,
    ] {
        let key = CipherKey::from_password(method, b"synthetic").unwrap();
        for length in [
            0,
            1,
            11,
            12,
            15,
            16,
            17,
            63,
            64,
            65,
            8192,
            MAX_UDP_PACKET_BYTES - method.iv_len(),
        ] {
            let plaintext = vec![0x2a; length];
            let packet = encrypt_udp(&key, &plaintext).unwrap();
            assert_eq!(packet.len(), method.iv_len() + length);
            let recovered = decrypt_udp(&key, &packet).unwrap();
            assert_eq!(recovered.iv, packet[..method.iv_len()]);
            assert_eq!(recovered.payload, plaintext);
        }
    }
    let (source_key, iv, plaintext, expected) = nist_vector(AesCfbMethod::Aes256Cfb);
    let packet = [iv.as_slice(), expected.as_slice()].concat();
    assert_eq!(
        decrypt_udp(&source_key, &packet).unwrap().payload,
        plaintext
    );
}

#[test]
fn invalid_key_iv_and_datagram_sizes_are_rejected() {
    for name in [
        "AES-256-CFB",
        "aes-256-cfb8",
        " aes-256-cfb",
        "aes-256-gcm",
        "CHACHA20-IETF",
        "chacha20",
        "chacha20-ietf-poly1305",
        "none",
    ] {
        assert_eq!(
            AesCfbMethod::parse(name),
            Err(CipherError::UnsupportedMethod)
        );
    }
    for method in [
        AesCfbMethod::Aes128Cfb,
        AesCfbMethod::Aes192Cfb,
        AesCfbMethod::Aes256Cfb,
        AesCfbMethod::ChaCha20Ietf,
    ] {
        assert_eq!(AesCfbMethod::parse(method.name()).unwrap(), method);
        assert!(matches!(
            CipherKey::from_bytes(method, &[0; 1]),
            Err(CipherError::InvalidKeyLength)
        ));
    }
    assert!(matches!(
        CipherKey::from_password(AesCfbMethod::Aes256Cfb, &vec![0; MAX_PASSWORD_BYTES + 1]),
        Err(CipherError::PasswordTooLarge)
    ));
    let key = CipherKey::from_password(AesCfbMethod::Aes256Cfb, b"").unwrap();
    for length in [0, 1, 15, 17, 32] {
        assert!(matches!(
            TcpEncryptor::with_iv(&key, &vec![0; length]),
            Err(CipherError::InvalidIvLength)
        ));
    }
    for length in 0..IV_LEN {
        assert!(matches!(
            decrypt_udp(&key, &vec![0; length]),
            Err(CipherError::TruncatedDatagram)
        ));
    }
    assert!(matches!(
        decrypt_udp(&key, &vec![0; MAX_UDP_PACKET_BYTES + 1]),
        Err(CipherError::InputTooLarge)
    ));
    assert_eq!(
        encrypt_udp(&key, &vec![0; MAX_UDP_PACKET_BYTES - IV_LEN + 1]),
        Err(CipherError::InputTooLarge)
    );
}

#[test]
fn auth_cbc_header_is_one_unpadded_block() {
    for length in [16, 24, 32] {
        let user_key = vec![0x31; length];
        let header = *b"synthetic-header";
        let encrypted = aes128_cbc_encrypt_block(&user_key, &header).unwrap();
        assert_eq!(encrypted.len(), 16);
        assert_eq!(
            aes128_cbc_decrypt_block(&user_key, &encrypted).unwrap(),
            header
        );
    }
    for length in [0, 1, 15, 17, 33] {
        assert_eq!(
            aes128_cbc_decrypt_block(&vec![0; length], &[0; 16]),
            Err(CipherError::InvalidKeyLength)
        );
    }
}

#[test]
fn auth_cbc_sha1_salt_and_twenty_byte_user_key_are_explicit() {
    let header = *b"synthetic-header";
    for length in [16, 20, 24, 32] {
        let user_key = vec![0x31; length];
        let encrypted =
            aes128_cbc_encrypt_block_with_salt(&user_key, &header, b"auth_aes128_sha1").unwrap();
        assert_eq!(
            aes128_cbc_decrypt_block_with_salt(&user_key, &encrypted, b"auth_aes128_sha1").unwrap(),
            header
        );
        if length != 20 {
            assert_ne!(
                encrypted,
                aes128_cbc_encrypt_block(&user_key, &header).unwrap()
            );
            assert_eq!(
                aes128_cbc_encrypt_block_with_salt(&user_key, &header, b"auth_aes128_md5").unwrap(),
                aes128_cbc_encrypt_block(&user_key, &header).unwrap()
            );
        }
    }
    assert_eq!(
        aes128_cbc_encrypt_block(&[0; 20], &header),
        Err(CipherError::InvalidKeyLength)
    );
    for length in [0, 1, 15, 17, 19, 21, 33] {
        assert_eq!(
            aes128_cbc_decrypt_block_with_salt(&vec![0; length], &[0; 16], b"auth_aes128_sha1"),
            Err(CipherError::InvalidKeyLength)
        );
    }
    for salt in [b"".as_slice(), b"AUTH_AES128_SHA1", b"auth_aes128_sha1 "] {
        assert_eq!(
            aes128_cbc_encrypt_block_with_salt(&[0; 20], &header, salt),
            Err(CipherError::UnsupportedAuthSalt)
        );
        assert_eq!(
            aes128_cbc_decrypt_block_with_salt(&[0; 20], &header, salt),
            Err(CipherError::UnsupportedAuthSalt)
        );
    }
}

#[test]
fn chacha20_ietf_matches_rfc8439_counter_zero_and_one() {
    // RFC 8439 A.1 vectors 1 and 2: fixed functional known answers only.
    let key = CipherKey::from_bytes(StreamMethod::ChaCha20Ietf, &[0; 32]).unwrap();
    let nonce = [0; CHACHA20_IETF_IV_LEN];
    let expected = bytes(concat!(
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
        "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
        "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed",
        "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"
    ));
    let mut enc = TcpEncryptor::with_iv(&key, &nonce).unwrap();
    let mut wire = enc.encrypt(&[0; 63]).unwrap();
    wire.extend(enc.encrypt(&[0; 2]).unwrap());
    wire.extend(enc.encrypt(&[0; 63]).unwrap());
    assert_eq!(&wire[..12], nonce);
    assert_eq!(&wire[12..], expected);
    assert_eq!(
        TcpDecryptor::new(&key).decrypt(&wire).unwrap(),
        vec![0; 128]
    );
    assert_eq!(decrypt_udp(&key, &wire).unwrap().payload, vec![0; 128]);
}

#[test]
fn chacha20_rejects_wrong_nonce_and_preserves_state_on_oversize() {
    let key = CipherKey::from_password(StreamMethod::ChaCha20Ietf, b"synthetic").unwrap();
    for size in [0, 1, 8, 11, 13, 16, 32] {
        assert!(matches!(
            TcpEncryptor::with_iv(&key, &vec![0; size]),
            Err(CipherError::InvalidIvLength)
        ));
    }
    for size in 0..12 {
        assert!(matches!(
            decrypt_udp(&key, &vec![0; size]),
            Err(CipherError::TruncatedDatagram)
        ));
    }
    assert_eq!(
        encrypt_udp(&key, &vec![0; MAX_UDP_PACKET_BYTES - 11]),
        Err(CipherError::InputTooLarge)
    );
    let mut enc = TcpEncryptor::with_iv(&key, &[7; 12]).unwrap();
    assert!(enc.encrypt(&[]).unwrap().is_empty());
    assert_eq!(
        enc.encrypt(&vec![0; MAX_STREAM_INPUT_BYTES + 1]),
        Err(CipherError::InputTooLarge)
    );
    let clear = vec![0x35; MAX_STREAM_INPUT_BYTES];
    let wire = enc.encrypt(&clear).unwrap();
    let mut dec = TcpDecryptor::new(&key);
    assert!(dec.decrypt(&wire[..11]).unwrap().is_empty());
    assert!(dec.recv_iv().is_none());
    assert_eq!(
        dec.decrypt(&vec![0; MAX_STREAM_INPUT_BYTES + 1]),
        Err(CipherError::InputTooLarge)
    );
    let mut actual = Vec::new();
    for part in wire[11..].chunks(MAX_STREAM_INPUT_BYTES) {
        actual.extend(dec.decrypt(part).unwrap());
    }
    assert_eq!(actual, clear);
    assert_eq!(dec.recv_iv(), Some([7; 12].as_slice()));
}

#[test]
fn chacha20_library_exhaustion_is_a_fixed_error_without_counter_wrap() {
    use chacha20::cipher::StreamCipherSeek;
    let key = CipherKey::from_bytes(StreamMethod::ChaCha20Ietf, &[0; 32]).unwrap();
    let mut enc = TcpEncryptor::with_iv(&key, &[0; 12]).unwrap();
    let EncryptState::ChaCha20(cipher) = &mut enc.cipher else {
        panic!("fixture method")
    };
    // Seek is test-only: no public stream API can reset a live connection.
    cipher.try_seek(u64::from(u32::MAX - 1) * 64).unwrap();
    assert_eq!(enc.encrypt(&[0; 65]), Err(CipherError::StreamExhausted));
    assert!(!enc.iv_sent);
    assert_eq!(enc.encrypt(&[0; 64]).unwrap().len(), 76);
    assert_eq!(enc.encrypt(&[0]), Err(CipherError::StreamExhausted));
    assert!(enc.encrypt(&[]).unwrap().is_empty());
}
