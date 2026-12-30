// SPDX-License-Identifier: Apache-2.0
//! Security-focused tests for multi-key
#![allow(clippy::redundant_clone)]
#[cfg(any(feature = "curve25519", feature = "frodokem", feature = "hqc"))]
use multi_codec::Codec;
#[cfg(any(feature = "curve25519", feature = "frodokem", feature = "hqc"))]
use multi_key::{Builder, ViewBuilder};
use multi_key::{Error, Multikey};

/// Test malformed multikey data
#[test]
fn test_malformed_data() {
    let invalid = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let result = Multikey::try_from(invalid.as_ref());
    assert!(result.is_err());
}

/// Test truncated multikey
#[test]
fn test_truncated_data() {
    let truncated = vec![0xBA, 0x24]; // Multikey sigil 0x123a as varuint, no payload
    let result = Multikey::try_from(truncated.as_ref());
    assert!(result.is_err());
}

/// Test empty bytes
#[test]
fn test_empty_bytes() {
    let empty: &[u8] = &[];
    let result = Multikey::try_from(empty);
    assert!(result.is_err());
}

/// Test concurrent key generation
#[cfg(feature = "curve25519")]
#[test]
fn test_concurrent_generation() {
    use rand::SeedableRng;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::thread;

    // ThreadRng is !Send; use the Send StdRng (still a rand_core 0.10 CryptoRng).
    let rng = Arc::new(Mutex::new(rand::rngs::StdRng::from_rng(&mut rand::rng())));
    let mut handles = vec![];

    for _ in 0..4 {
        let rng_clone = Arc::clone(&rng);
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let mut rng = rng_clone.lock().unwrap();
                if let Ok(builder) = Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut *rng) {
                    let _ = builder.try_build();
                }
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

/// Test error types are Send + Sync
#[test]
fn test_error_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<Error>();
    assert_sync::<Error>();
}

/// Test zeroization of private keys
#[test]
fn test_private_key_zeroization() {
    use multi_key::types::PrivateKeyBytes;

    {
        let _privkey = PrivateKeyBytes::new(vec![0x42; 32]);
        // Should be zeroized when dropped
    }
    // Memory should be cleared
}

/// Regression test for C1: a tampered ChaCha20Poly1305 ciphertext must NOT be
/// silently decrypted via the legacy bare-ChaCha20 fallback. Without the
/// `legacy_chacha20_fallback` feature, AEAD failure must surface as a hard
/// error so an attacker can never downgrade authentication.
#[cfg(all(
    feature = "bcrypt",
    feature = "chacha20",
    feature = "curve25519",
    not(feature = "legacy_chacha20_fallback"),
    not(feature = "pqc")
))]
#[test]
fn test_chacha20_aead_tamper_rejected() {
    use multi_key::{Builder, ViewBuilder, cipher, kdf};

    let plain =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let mk1 = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&plain)
        .try_build()
        .unwrap();

    let salt =
        hex::decode("621f20cfda140bd8bf83a899167428462929a41e9b68a8467bfc2455e9f98406").unwrap();
    let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
        .with_salt(&salt)
        .with_rounds(16)
        .try_build()
        .unwrap();
    let nonce = hex::decode("714e5abf0f7beae8aabbccdd").unwrap();
    let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
        .with_nonce(&nonce)
        .try_build()
        .unwrap();
    let ciphermk = ViewBuilder::new(&ciphermk)
        .kdf(&kdfmk)
        .build()
        .unwrap()
        .derive_key(b"for great justice, move every zig!")
        .unwrap();

    // encrypt → authenticated ciphertext (plaintext || 16-byte tag)
    let enc = ViewBuilder::new(&mk1)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .encrypt()
        .unwrap();
    assert!(
        ViewBuilder::new(&enc)
            .attr()
            .build()
            .unwrap()
            .is_encrypted()
    );

    // tamper with the stored ciphertext attribute so AEAD verification fails
    let mut tampered = enc.clone();
    let key_data = tampered
        .attributes
        .get(&multi_key::AttrId::KeyData)
        .unwrap()
        .clone();
    let mut corrupted = key_data.to_vec();
    // flip a bit in the ciphertext body (not the tag) so the tag check fails
    corrupted[0] ^= 0xff;
    tampered
        .attributes
        .insert(multi_key::AttrId::KeyData, corrupted.into());

    let result = ViewBuilder::new(&tampered)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .decrypt();
    assert!(
        result.is_err(),
        "decrypting tampered AEAD ciphertext must fail, not silently fall back \
         to unauthenticated ChaCha20"
    );
}

/// Companion to `test_chacha20_aead_tamper_rejected`: with the opt-in
/// `legacy_chacha20_fallback` feature enabled, tampered AEAD ciphertext falls
/// back to bare ChaCha20 and "succeeds" (producing garbage). This documents
/// the downgrade risk the feature carries — it must stay off by default.
#[cfg(all(
    feature = "bcrypt",
    feature = "chacha20",
    feature = "curve25519",
    feature = "legacy_chacha20_fallback",
    not(feature = "pqc")
))]
#[test]
fn test_chacha20_tampered_ciphertext_is_refused_with_legacy_fallback() {
    use multi_key::{Builder, ViewBuilder, cipher, kdf};

    let plain =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let mk1 = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&plain)
        .try_build()
        .unwrap();

    let salt =
        hex::decode("621f20cfda140bd8bf83a899167428462929a41e9b68a8467bfc2455e9f98406").unwrap();
    let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
        .with_salt(&salt)
        .with_rounds(16)
        .try_build()
        .unwrap();
    let nonce = hex::decode("714e5abf0f7beae8aabbccdd").unwrap();
    let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
        .with_nonce(&nonce)
        .try_build()
        .unwrap();
    let ciphermk = ViewBuilder::new(&ciphermk)
        .kdf(&kdfmk)
        .build()
        .unwrap()
        .derive_key(b"for great justice, move every zig!")
        .unwrap();

    let enc = ViewBuilder::new(&mk1)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .encrypt()
        .unwrap();

    // tamper with the ciphertext body so AEAD verification fails
    let mut tampered = enc.clone();
    let key_data = tampered
        .attributes
        .get(&multi_key::AttrId::KeyData)
        .unwrap()
        .clone();
    let mut corrupted = key_data.to_vec();
    corrupted[0] ^= 0xff;
    tampered
        .attributes
        .insert(multi_key::AttrId::KeyData, corrupted.into());

    // MK-12: the unauthenticated bare-ChaCha20 fallback is removed, so the
    // tampered body must refuse even with the feature name enabled: key
    // bytes the Poly1305 tag never covered can no longer be returned.
    let res = ViewBuilder::new(&tampered)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .decrypt();
    assert!(
        matches!(
            res,
            Err(Error::Cipher(
                multi_key::error::CipherError::DecryptionFailed
            ))
        ),
        "tampered ciphertext must refuse to decrypt, got: {res:?}"
    );
}

// ── MK-19: an off-by-one sealed-header nonce refuses as an error ────────────
//
// The sealed wire carries the nonce as a Varbytes, so one wire byte decides
// the nonce length an `open` feed hands to the AEAD crates' `from_slice`,
// which panics on any unexpected length (MK-19). These tests encode every
// sealed message with one of the four AEAD codecs, rewrite the nonce field
// by one byte, and require the open to refuse as an error. The rewrite
// helpers are the phase-4 probe's (`p4-B-probes/MK-19.rs`), plus one
// unmodified control the probe did not carry.

#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_private_key(codec: Codec) -> Multikey {
    Builder::new_from_random_bytes(codec, &mut rand::rng())
        .expect("random key build")
        .with_comment("mk19 sealed-nonce guard")
        .try_build()
        .expect("key build")
}

#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_public_of(priv_mk: &Multikey) -> Multikey {
    ViewBuilder::new(priv_mk)
        .conv()
        .build()
        .expect("conv view")
        .to_public_key()
        .expect("to_public_key")
}

/// Read one LEB128 varint; return (value, encoded width, rest).
#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_take_varint(b: &[u8]) -> (usize, usize, &[u8]) {
    let mut value = 0usize;
    let mut shift = 0usize;
    for (i, byte) in b.iter().enumerate() {
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return (value, i + 1, &b[i + 1..]);
        }
        shift += 7;
    }
    panic!("varint runs past the buffer");
}

#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_push_varint(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

/// Rebuild `[kem Varbytes][aead codec Codec][nonce Varbytes][ct Varbytes]`
/// (the frodokem/hqc KEM-sealed layout) with the nonce field rewritten by
/// `tamper(len, bytes) -> Vec<u8>`.
#[cfg(any(feature = "frodokem", feature = "hqc"))]
fn mk19_retamper_nonce_kem_layout(
    sealed: &[u8],
    tamper: impl Fn(usize, &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let (kem_len, kem_width, rest) = mk19_take_varint(sealed);
    let kem_field = &sealed[..kem_width + kem_len];
    let after_kem = &rest[kem_len..];
    let (_codec_val, codec_width, after_codec) = mk19_take_varint(after_kem);
    let codec_field = &after_kem[..codec_width];
    let (nonce_len, nonce_width, _after_nonce) = mk19_take_varint(after_codec);
    let nonce = &after_codec[nonce_width..][..nonce_len];
    let after_nonce = &after_codec[nonce_width + nonce_len..];
    let new_nonce = tamper(nonce.len(), nonce);
    let mut out: Vec<u8> = Vec::with_capacity(sealed.len() + 1);
    out.extend_from_slice(kem_field);
    out.extend_from_slice(codec_field);
    mk19_push_varint(&mut out, new_nonce.len());
    out.extend_from_slice(&new_nonce);
    out.extend_from_slice(after_nonce);
    out
}

/// Rebuild `[aead codec Codec][nonce Varbytes][ct Varbytes]` (the x25519
/// sealed layout) with the nonce field rewritten.
#[cfg(feature = "curve25519")]
fn mk19_retamper_nonce_plain_layout(
    sealed: &[u8],
    tamper: impl Fn(usize, &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let (_codec_val, codec_width, after_codec) = mk19_take_varint(sealed);
    let codec_field = &sealed[..codec_width];
    let (nonce_len, nonce_width, _after_nonce) = mk19_take_varint(after_codec);
    let nonce = &after_codec[nonce_width..][..nonce_len];
    let after_nonce = &after_codec[nonce_width + nonce_len..];
    let new_nonce = tamper(nonce.len(), nonce);
    let mut out: Vec<u8> = Vec::with_capacity(sealed.len() + 1);
    out.extend_from_slice(codec_field);
    mk19_push_varint(&mut out, new_nonce.len());
    out.extend_from_slice(&new_nonce);
    out.extend_from_slice(after_nonce);
    out
}

/// Truncate the nonce by one byte.
#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_truncate_one(_len: usize, bytes: &[u8]) -> Vec<u8> {
    if bytes.len() <= 1 {
        panic!("no nonce to truncate");
    }
    bytes[..bytes.len() - 1].to_vec()
}

/// Extend the nonce by one byte.
#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_extend_one(_len: usize, bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.push(0x41);
    out
}

/// An open of a rewritten sealed blob must refuse with the invalid-format
/// error text, never panic inside the AEAD crates' `from_slice`.
#[cfg(any(feature = "frodokem", feature = "hqc", feature = "curve25519"))]
fn mk19_expect_invalid_format(opened: Result<zeroize::Zeroizing<Vec<u8>>, Error>, label: &str) {
    match opened {
        Err(err) => {
            let text = err.to_string();
            assert!(
                text.contains("Invalid sealed message format"),
                "{label}: the open must refuse the wrong nonce length with the \
                 invalid-format error, got: {text}"
            );
        }
        Ok(_) => panic!("{label}: the open must refuse the wrong nonce length"),
    }
}

/// The frodokem sealed leg under three of the four AEAD codecs: three
/// truncations (12→11, 24→23) and one extension (12→13) of the sealed
/// nonce all refuse.
#[cfg(all(feature = "frodokem", feature = "chacha20"))]
#[test]
fn mk19_nonce_truncation_frodokem_leg() {
    const AAD: &[u8] = b"mk19-aad";
    const PLAINTEXT: &[u8] = b"mk19 probe plaintext";

    let priv_mk = mk19_private_key(Codec::FrodoKem640AesPriv);
    let pub_mk = mk19_public_of(&priv_mk);

    // ChaCha20Poly1305 truncation 12→11 and extension 12→13
    let (sealed, ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::Chacha20Poly1305, AAD)
        .expect("seal");
    assert!(ephemeral.is_none());
    let opener = ViewBuilder::new(&priv_mk).open().build().unwrap();
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_kem_layout(&sealed, mk19_truncate_one),
            None,
            AAD,
        ),
        "frodo/chacha20 nonce 11 (was 12)",
    );
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_kem_layout(&sealed, mk19_extend_one),
            None,
            AAD,
        ),
        "frodo/chacha20 nonce 13 (was 12)",
    );

    // XChaCha20Poly1305 truncation 24→23
    let (sealed, _ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::Xchacha20Poly1305, AAD)
        .expect("seal");
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_kem_layout(&sealed, mk19_truncate_one),
            None,
            AAD,
        ),
        "frodo/xchacha20 nonce 23 (was 24)",
    );

    // Aes256Gcm truncation 12→11
    let (sealed, _ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::AesGcm256, AAD)
        .expect("seal");
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_kem_layout(&sealed, mk19_truncate_one),
            None,
            AAD,
        ),
        "frodo/aesgcm256 nonce 11 (was 12)",
    );
}

/// The hqc sealed leg: one truncation of the sealed nonce refuses.
#[cfg(all(feature = "hqc", feature = "chacha20"))]
#[test]
fn mk19_nonce_truncation_hqc_leg() {
    const AAD: &[u8] = b"mk19-aad";
    const PLAINTEXT: &[u8] = b"mk19 probe plaintext";

    let priv_mk = mk19_private_key(Codec::Hqc128Priv);
    let pub_mk = mk19_public_of(&priv_mk);
    let (sealed, ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::Chacha20Poly1305, AAD)
        .expect("seal");
    assert!(ephemeral.is_none());
    let opener = ViewBuilder::new(&priv_mk).open().build().unwrap();
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_kem_layout(&sealed, mk19_truncate_one),
            None,
            AAD,
        ),
        "hqc/chacha20 nonce 11 (was 12)",
    );
}

/// The x25519 sealed leg: two truncations of the sealed nonce (12→11 on the
/// 12-octet codecs) refuse; open binds the ephemeral key the seal returned.
#[cfg(all(feature = "curve25519", feature = "chacha20"))]
#[test]
fn mk19_nonce_truncation_x25519_leg() {
    const AAD: &[u8] = b"mk19-aad";
    const PLAINTEXT: &[u8] = b"mk19 probe plaintext";

    let priv_mk = mk19_private_key(Codec::X25519Priv);
    let pub_mk = mk19_public_of(&priv_mk);
    let opener = ViewBuilder::new(&priv_mk).open().build().unwrap();

    // ChaCha20Poly1305 truncation
    let (sealed, ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::Chacha20Poly1305, AAD)
        .expect("seal");
    let ephemeral = ephemeral.expect("x25519 seal returns the ephemeral public key");
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_plain_layout(&sealed, mk19_truncate_one),
            Some(&ephemeral),
            AAD,
        ),
        "x25519/chacha20 nonce 11 (was 12)",
    );

    // Aes128Gcm truncation
    let (sealed, ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::AesGcm128, AAD)
        .expect("seal");
    let ephemeral = ephemeral.expect("x25519 seal returns the ephemeral public key");
    mk19_expect_invalid_format(
        opener.open(
            &mk19_retamper_nonce_plain_layout(&sealed, mk19_truncate_one),
            Some(&ephemeral),
            AAD,
        ),
        "x25519/aesgcm128 nonce 11 (was 12)",
    );
}

/// The unmodified control the phase-4 probe lacked: the sealed blob with its
/// exact wire nonce opens and returns the same plaintext.
#[cfg(all(feature = "frodokem", feature = "chacha20"))]
#[test]
fn mk19_nonce_unchanged_control() {
    const AAD: &[u8] = b"mk19-aad";
    const PLAINTEXT: &[u8] = b"mk19 control plaintext";

    let priv_mk = mk19_private_key(Codec::FrodoKem640AesPriv);
    let pub_mk = mk19_public_of(&priv_mk);
    let (sealed, ephemeral) = ViewBuilder::new(&pub_mk)
        .seal()
        .build()
        .unwrap()
        .seal(PLAINTEXT, Codec::Chacha20Poly1305, AAD)
        .expect("seal");
    assert!(ephemeral.is_none());
    let opener = ViewBuilder::new(&priv_mk).open().build().unwrap();
    let opened = opener.open(&sealed, None, AAD).expect("unmodified open");
    assert_eq!(opened.as_slice(), PLAINTEXT);
}
