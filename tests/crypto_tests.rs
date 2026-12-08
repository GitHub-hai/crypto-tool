use crypto_tool::crypto::asymmetric::{
    ed25519_sign, ed25519_verify, generate_ed25519_keypair, generate_rsa_keypair,
    load_ed25519_private_key_from_pem, load_ed25519_public_key_from_pem,
    load_rsa_private_key_from_pem, load_rsa_public_key_from_pem, rsa_decrypt, rsa_encrypt,
    rsa_sign, rsa_verify, serialize_ed25519_private_key, serialize_ed25519_public_key,
    serialize_rsa_private_key, serialize_rsa_public_key,
};
use crypto_tool::crypto::encoding::{from_base64, from_hex, to_base64, to_hex};
use crypto_tool::crypto::hash::{
    derive_key, hash_data, hmac_sign, hmac_verify, sm3_hash, sm3_salted_hash,
};
use crypto_tool::crypto::sm2::{
    generate_sm2_keypair, load_sm2_private_key_from_pem, load_sm2_public_key_from_pem, sm2_decrypt,
    sm2_encrypt, sm2_keypair_to_pem, sm2_sign, sm2_sign_raw, sm2_verify, sm2_verify_raw, Sm2Mode,
};
use crypto_tool::crypto::symmetric::{
    aes_decrypt_cbc, aes_decrypt_gcm, aes_encrypt_cbc, aes_encrypt_gcm, chacha20_decrypt,
    chacha20_encrypt, generate_aes_key, generate_sm4_key, sm4_decrypt_cbc, sm4_decrypt_ecb,
    sm4_encrypt_cbc, sm4_encrypt_ecb,
};

// ── AES Tests ───────────────────────────────────────────────────────────

#[test]
fn test_aes_key_generation() {
    for bits in [128, 192, 256] {
        let key = generate_aes_key(bits).unwrap();
        assert_eq!(key.len(), bits / 8);
    }
    assert!(generate_aes_key(512).is_err());
}

#[test]
fn test_aes_cbc_roundtrip_and_binary() {
    let key = generate_aes_key(256).unwrap();
    let plaintext = b"Hello, World! This is a test message.";
    let (iv, ct) = aes_encrypt_cbc(plaintext, &key).unwrap();
    assert_ne!(ct, plaintext);
    let pt = aes_decrypt_cbc(&iv, &ct, &key).unwrap();
    assert_eq!(pt, plaintext);

    let binary: Vec<u8> = (0..=255).collect();
    let (iv2, ct2) = aes_encrypt_cbc(&binary, &key).unwrap();
    assert_eq!(aes_decrypt_cbc(&iv2, &ct2, &key).unwrap(), binary);
}

#[test]
fn test_aes_gcm_roundtrip_aad_tamper_wrong_key() {
    let key = generate_aes_key(256).unwrap();
    let plaintext = b"Secret message for GCM mode.";
    let (iv, ct, tag) = aes_encrypt_gcm(plaintext, &key, b"").unwrap();
    assert_eq!(
        aes_decrypt_gcm(&iv, &ct, &tag, &key, b"").unwrap(),
        Some(plaintext.to_vec())
    );

    let aad = b"authenticated metadata";
    let (iv2, ct2, tag2) = aes_encrypt_gcm(b"Data with AAD.", &key, aad).unwrap();
    assert_eq!(
        aes_decrypt_gcm(&iv2, &ct2, &tag2, &key, aad).unwrap(),
        Some(b"Data with AAD.".to_vec())
    );

    let mut tampered = ct.clone();
    tampered[0] ^= 0x01;
    assert_eq!(
        aes_decrypt_gcm(&iv, &tampered, &tag, &key, b"").unwrap(),
        None
    );

    let wrong_key = generate_aes_key(256).unwrap();
    assert_eq!(
        aes_decrypt_gcm(&iv, &ct, &tag, &wrong_key, b"").unwrap(),
        None
    );
}

#[test]
fn test_aes_multiline_and_unicode() {
    let key = generate_aes_key(256).unwrap();
    let multiline = b"Line 1\nLine 2\nLine 3\n\nEnd of message.";
    let (iv, ct, tag) = aes_encrypt_gcm(multiline, &key, b"").unwrap();
    assert_eq!(
        aes_decrypt_gcm(&iv, &ct, &tag, &key, b"").unwrap(),
        Some(multiline.to_vec())
    );

    let unicode = "你好，世界！这是测试。".as_bytes();
    let (iv2, ct2, tag2) = aes_encrypt_gcm(unicode, &key, b"").unwrap();
    let pt2 = aes_decrypt_gcm(&iv2, &ct2, &tag2, &key, b"")
        .unwrap()
        .unwrap();
    assert_eq!(std::str::from_utf8(&pt2).unwrap(), "你好，世界！这是测试。");
}

// ── SM4 Tests ───────────────────────────────────────────────────────────

#[test]
fn test_sm4_key_and_modes() {
    let key = generate_sm4_key();
    assert_eq!(key.len(), 16);

    let msg = b"SM4-CBC encryption test.";
    let (iv, ct) = sm4_encrypt_cbc(msg, &key).unwrap();
    assert_ne!(ct, msg);
    assert_eq!(sm4_decrypt_cbc(&iv, &ct, &key).unwrap(), msg);

    let binary: Vec<u8> = (0..=255).collect();
    let (iv2, ct2) = sm4_encrypt_cbc(&binary, &key).unwrap();
    assert_eq!(sm4_decrypt_cbc(&iv2, &ct2, &key).unwrap(), binary);

    let ecb_ct = sm4_encrypt_ecb(b"SM4-ECB mode test.", &key).unwrap();
    assert_eq!(
        sm4_decrypt_ecb(&ecb_ct, &key).unwrap(),
        b"SM4-ECB mode test."
    );

    let zh = "国密SM4分组密码算法测试".as_bytes();
    let (iv3, ct3) = sm4_encrypt_cbc(zh, &key).unwrap();
    assert_eq!(sm4_decrypt_cbc(&iv3, &ct3, &key).unwrap(), zh);
}

#[test]
fn test_sm4_invalid_key_and_wrong_key() {
    let k1 = generate_sm4_key();
    let k2 = generate_sm4_key();
    let (iv, ct) = sm4_encrypt_cbc(b"test", &k1).unwrap();
    assert!(sm4_decrypt_cbc(&iv, &ct, &k2).is_err());
    assert!(sm4_encrypt_cbc(b"test", b"too short").is_err());
    assert!(sm4_encrypt_cbc(b"test", b"this key is way too long for SM4").is_err());
}

// ── ChaCha20 Tests ──────────────────────────────────────────────────────

#[test]
fn test_chacha20_roundtrip_and_tamper() {
    let key = generate_aes_key(256).unwrap();
    let pt = b"ChaCha20-Poly1305 authenticated message.";
    let (nonce, ct, tag) = chacha20_encrypt(pt, &key, b"").unwrap();
    assert_eq!(
        chacha20_decrypt(&nonce, &ct, &tag, &key, b"").unwrap(),
        Some(pt.to_vec())
    );

    let mut tampered = ct.clone();
    tampered[0] ^= 0xFF;
    assert_eq!(
        chacha20_decrypt(&nonce, &tampered, &tag, &key, b"").unwrap(),
        None
    );
}

// ── RSA & Ed25519 Tests ─────────────────────────────────────────────────

#[test]
fn test_rsa_encrypt_decrypt_sign_verify_pem() {
    let (sk, pk) = generate_rsa_keypair(2048).unwrap();
    let msg = b"RSA test message.";
    let ct = rsa_encrypt(msg, &pk).unwrap();
    assert_eq!(rsa_decrypt(&ct, &sk).unwrap(), msg);

    let data = b"Data to be signed.";
    let sig = rsa_sign(data, &sk).unwrap();
    assert!(rsa_verify(data, &sig, &pk));
    assert!(!rsa_verify(b"Tampered data.", &sig, &pk));

    let sk_pem = serialize_rsa_private_key(&sk).unwrap();
    let pk_pem = serialize_rsa_public_key(&pk).unwrap();
    let loaded_sk = load_rsa_private_key_from_pem(&sk_pem).unwrap();
    let loaded_pk = load_rsa_public_key_from_pem(&pk_pem).unwrap();
    let ct2 = rsa_encrypt(b"serialization test", &loaded_pk).unwrap();
    assert_eq!(
        rsa_decrypt(&ct2, &loaded_sk).unwrap(),
        b"serialization test"
    );
}

#[test]
fn test_ed25519_sign_verify_pem() {
    let (sk, pk) = generate_ed25519_keypair();
    let msg = b"Ed25519 signature test.";
    let sig = ed25519_sign(msg, &sk);
    assert!(ed25519_verify(msg, &sig, &pk));
    assert!(!ed25519_verify(b"Tampered", &sig, &pk));

    let sk_pem = serialize_ed25519_private_key(&sk).unwrap();
    let pk_pem = serialize_ed25519_public_key(&pk).unwrap();
    let loaded_sk = load_ed25519_private_key_from_pem(&sk_pem).unwrap();
    let loaded_pk = load_ed25519_public_key_from_pem(&pk_pem).unwrap();
    let sig2 = ed25519_sign(msg, &loaded_sk);
    assert!(ed25519_verify(msg, &sig2, &loaded_pk));
}

// ── SM2 Tests ───────────────────────────────────────────────────────────

#[test]
fn test_sm2_keygen_encrypt_sign_pem_modes() {
    let (priv_hex, pub_hex) = generate_sm2_keypair();
    assert_eq!(priv_hex.len(), 64);
    assert_eq!(pub_hex.len(), 128);

    let msg = b"SM2 encryption test message.";
    let ct0 = sm2_encrypt(msg, &pub_hex, Sm2Mode::C1C2C3).unwrap();
    assert_ne!(ct0, msg);
    assert_eq!(sm2_decrypt(&ct0, &priv_hex, Sm2Mode::C1C2C3).unwrap(), msg);

    let ct1 = sm2_encrypt(msg, &pub_hex, Sm2Mode::C1C3C2).unwrap();
    assert_eq!(sm2_decrypt(&ct1, &priv_hex, Sm2Mode::C1C3C2).unwrap(), msg);

    let zh = "SM2国密算法测试数据".as_bytes();
    let ct_zh = sm2_encrypt(zh, &pub_hex, Sm2Mode::C1C2C3).unwrap();
    assert_eq!(sm2_decrypt(&ct_zh, &priv_hex, Sm2Mode::C1C2C3).unwrap(), zh);

    let sig = sm2_sign(b"Data to be signed with SM2.", &priv_hex).unwrap();
    assert_eq!(sig.len(), 128);
    assert!(sm2_verify(b"Data to be signed with SM2.", &sig, &pub_hex).unwrap());
    assert!(!sm2_verify(b"Tampered message.", &sig, &pub_hex).unwrap());

    // Raw sign/verify on pre-computed SM3 digest
    let digest = from_hex(&sm3_hash(b"Raw sign test.")).unwrap();
    let raw_sig = sm2_sign_raw(&digest, &priv_hex).unwrap();
    assert_eq!(raw_sig.len(), 128);
    assert!(sm2_verify_raw(&digest, &raw_sig, &pub_hex).unwrap());

    // PEM roundtrip
    let (priv_pem, pub_pem) = sm2_keypair_to_pem(&priv_hex, &pub_hex);
    assert!(priv_pem.contains("BEGIN SM2 PRIVATE KEY"));
    assert!(pub_pem.contains("BEGIN SM2 PUBLIC KEY"));
    let loaded_priv = load_sm2_private_key_from_pem(&priv_pem).unwrap();
    let loaded_pub = load_sm2_public_key_from_pem(&pub_pem).unwrap();
    assert_eq!(loaded_priv, priv_hex);
    assert_eq!(loaded_pub, pub_hex);
}

// ── Hash, SM3, HMAC, KDF, Encoding Tests ────────────────────────────────

#[test]
fn test_sm3_known_vectors_and_salted() {
    assert_eq!(sm3_hash(b"").len(), 64);
    assert_eq!(
        sm3_hash(b"abc"),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    );
    assert_eq!(
        sm3_hash(&b"abcd".repeat(16)),
        "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
    );
    assert_eq!(
        hash_data(b"abc", "sm3").unwrap(),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    );

    // SM3+SALT (Java NationalSecret3 compatibility)
    assert_eq!(
        sm3_salted_hash(b"hello world", b""),
        sm3_hash(b"hello world")
    );
    assert_eq!(
        sm3_salted_hash(b"mydata", b"mysalt"),
        sm3_hash(b"mysaltmydata")
    );
}

#[test]
fn test_sha_md5_hmac_and_kdf() {
    assert_eq!(
        hash_data(b"abc", "sha256").unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hash_data(b"abc", "sha512").unwrap(),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(hash_data(b"hello", "md5").unwrap().len(), 32);
    assert_eq!(hash_data(b"abc", "sha384").unwrap().len(), 96);
    assert_eq!(hash_data(b"abc", "sha1").unwrap().len(), 40);
    assert!(hash_data(b"test", "nonexistent").is_err());

    // RFC 4231 HMAC-SHA256
    assert_eq!(
        hmac_sign(b"Hi There", &[0x0b; 20], "sha256").unwrap(),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let sm3_mac = hmac_sign(b"authenticated message", b"secret key", "sm3").unwrap();
    assert_eq!(sm3_mac.len(), 64);
    assert!(hmac_verify(b"authenticated message", b"secret key", &sm3_mac, "sm3").unwrap());
    assert!(!hmac_verify(b"tampered", b"secret key", &sm3_mac, "sm3").unwrap());
    assert!(hmac_sign(b"data", b"key", "md5").is_err());

    // PBKDF2
    let salt = b"12345678abcdefgh";
    let k1 = derive_key("my_password", salt, 32, 600_000);
    let k2 = derive_key("my_password", salt, 32, 600_000);
    let k3 = derive_key("other_password", salt, 32, 600_000);
    assert_eq!(k1.len(), 32);
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[test]
fn test_encoding_roundtrips() {
    let orig = b"\x00\xff\xab\x12\xde\xad\xbe\xef";
    assert_eq!(from_hex(&to_hex(orig)).unwrap(), orig);
    assert_eq!(from_hex("  ab cd ef \n").unwrap(), b"\xab\xcd\xef");
    assert_eq!(from_hex("ABCDEF").unwrap(), from_hex("abcdef").unwrap());
    assert_eq!(from_base64(&to_base64(orig)).unwrap(), orig);
}
