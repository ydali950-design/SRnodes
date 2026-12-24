use jz_ssr_cipher::{
    aes128_cbc_decrypt_block, aes128_cbc_encrypt_block, decrypt_udp, AesCfbMethod, CipherKey,
    TcpDecryptor, TcpEncryptor, IV_LEN,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixtures {
    cfb: Vec<CfbFixture>,
    cbc: Vec<CbcFixture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CfbFixture {
    method: String,
    password_hex: String,
    key_hex: String,
    iv_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CbcFixture {
    user_key_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "fixture hex length");
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("fixture encoding"), 16)
                .expect("fixture hex digits")
        })
        .collect()
}

/// Parent runs this only with independent fixtures produced on the Linux test host.
#[test]
#[ignore = "requires JZ_SSR_CIPHER_FIXTURES from the independent reference implementation"]
fn pinned_server_reference_fixtures() {
    let path = std::env::var_os("JZ_SSR_CIPHER_FIXTURES").expect("reference fixture path missing");
    assert!(
        std::fs::metadata(&path).expect("fixture metadata").len() <= 1024 * 1024,
        "fixture too large"
    );
    let raw = std::fs::read(path).expect("fixture read failed");
    let fixtures: Fixtures =
        serde_json::from_slice(&raw).unwrap_or_else(|_| panic!("invalid fixture schema"));
    assert!(fixtures.cfb.len() >= 3, "three CFB variants required");
    for method in ["aes-128-cfb", "aes-192-cfb", "aes-256-cfb"] {
        assert!(
            fixtures.cfb.iter().any(|row| row.method == method),
            "missing CFB variant"
        );
    }
    for fixture in fixtures.cfb {
        let method = AesCfbMethod::parse(&fixture.method).expect("fixture method invalid");
        let key = CipherKey::from_password(method, &hex(&fixture.password_hex))
            .expect("fixture password invalid");
        assert!(
            key.as_bytes() == hex(&fixture.key_hex),
            "legacy derivation mismatch"
        );
        let iv = hex(&fixture.iv_hex);
        let plaintext = hex(&fixture.plaintext_hex);
        let ciphertext = hex(&fixture.ciphertext_hex);
        let mut enc = TcpEncryptor::with_iv(&key, &iv).expect("fixture IV invalid");
        let mut actual = Vec::new();
        for part in plaintext.chunks(7) {
            actual.extend(enc.encrypt(part).expect("fixture encryption failed"));
        }
        if plaintext.is_empty() {
            assert!(actual.is_empty(), "empty TCP input changed state");
        } else {
            assert!(
                actual[..IV_LEN] == iv && actual[IV_LEN..] == ciphertext,
                "reference CFB encryption mismatch"
            );
        }
        let packet = [iv.as_slice(), ciphertext.as_slice()].concat();
        let mut dec = TcpDecryptor::new(&key);
        let mut actual = Vec::new();
        for part in packet.chunks(3) {
            actual.extend(dec.decrypt(part).expect("fixture decryption failed"));
        }
        assert!(actual == plaintext, "reference CFB decryption mismatch");
        assert!(
            decrypt_udp(&key, &packet)
                .expect("UDP fixture failed")
                .payload
                == plaintext,
            "reference UDP mismatch"
        );
    }
    assert!(
        fixtures.cbc.len() >= 2,
        "single-user and multi-user CBC fixtures required"
    );
    for hex_length in [32, 64] {
        assert!(
            fixtures
                .cbc
                .iter()
                .any(|row| row.user_key_hex.len() == hex_length),
            "missing CBC user-key length"
        );
    }
    for fixture in fixtures.cbc {
        let user_key = hex(&fixture.user_key_hex);
        let plaintext: [u8; 16] = hex(&fixture.plaintext_hex)
            .try_into()
            .expect("CBC plaintext length");
        let ciphertext: [u8; 16] = hex(&fixture.ciphertext_hex)
            .try_into()
            .expect("CBC ciphertext length");
        assert!(
            aes128_cbc_encrypt_block(&user_key, &plaintext).expect("CBC encryption failed")
                == ciphertext,
            "reference CBC encryption mismatch"
        );
        assert!(
            aes128_cbc_decrypt_block(&user_key, &ciphertext).expect("CBC decryption failed")
                == plaintext,
            "reference CBC decryption mismatch"
        );
    }
}
