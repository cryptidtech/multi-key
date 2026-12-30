// SPDX-License-Identifier: Apache-2.0
//! The `KeyIsEncrypted` refusal tests of the secret-serving view paths
//!
//! A key stamped `KeyIsEncrypted` carries its secret bytes under an AEAD,
//! so every view whose `AttrView` decodes the attribute (the stamp shape
//! the cipher `CipherView::encrypt` leg writes) refuses the secret-serving
//! paths with [`multi_key::error::AttributesError::EncryptedKey`]: the
//! `DataView` secret bytes and the key extractions that pull them, while
//! the public flows that read `key_bytes` keep working. The tests pick the
//! same codec representatives the builder views cover, one per family plus
//! the X25519–FrodoKEM hybrid. The `pqc` profile bans the generation of
//! every XMSS key and of the X25519–FrodoKEM hybrid keys
//! (`mk::pqc_banned_keygen_codecs`), so those two refusal tests sit out
//! the `pqc` profile while the other four run there.

#[cfg(any(
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use multi_key::{AttrId, Builder, ViewBuilder};
#[cfg(any(
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use multi_util::Varuint;
#[cfg(any(
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use zeroize::Zeroizing;

#[cfg(any(
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use multi_codec::Codec;

/// stamp `KeyIsEncrypted` on a key the way the cipher `encrypt` leg does
#[cfg(any(
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
fn stamp_encrypted(mk: &mut multi_key::Multikey) {
    let is_encrypted: Vec<u8> = Varuint(true).into();
    mk.attributes
        .insert(AttrId::KeyIsEncrypted, Zeroizing::new(is_encrypted));
}

/// a random private multikey of one codec
#[cfg(any(
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
fn random_key(codec: Codec) -> multi_key::Multikey {
    Builder::new_from_random_bytes(codec, &mut rand::rng())
        .unwrap()
        .try_build()
        .unwrap()
}

/// the encrypted refusal: the attribute view reports the stamp, the data
/// view refuses the secret bytes and the public-key extraction, and the
/// plaintext key next to it stays readable
#[cfg(any(
    feature = "curve25519",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
fn assert_encrypted_key_refused(codec: Codec) {
    let plain = random_key(codec);
    let mut encrypted = plain.clone();
    stamp_encrypted(&mut encrypted);

    let attr = ViewBuilder::new(&encrypted).attr().build().unwrap();
    assert!(attr.is_encrypted(), "{codec:?}");

    let kd = ViewBuilder::new(&encrypted).data().build().unwrap();
    assert!(
        kd.key_bytes().is_ok(),
        "the key data stays readable: {codec:?}"
    );
    let refused = kd.secret_bytes();
    let err = refused.unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "the secret bytes did not refuse the encrypted key: {codec:?}: {err}"
    );

    let conv = ViewBuilder::new(&encrypted).conv().build().unwrap();
    let refused = conv.to_public_key();
    let err = refused.unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "the key extraction did not refuse the encrypted key: {codec:?}: {err}"
    );

    let kd = ViewBuilder::new(&plain).data().build().unwrap();
    assert!(
        kd.secret_bytes().is_ok(),
        "the plaintext key loses its secret bytes: {codec:?}"
    );
}

/// an encrypted ML-DSA key refuses its secret bytes
#[cfg(feature = "ml-dsa")]
#[test]
fn test_encrypted_mldsa_secret_bytes_refused() {
    assert_encrypted_key_refused(Codec::MlDsa65Priv);
}

/// an encrypted ML-KEM key refuses its secret bytes
#[cfg(feature = "ml-kem")]
#[test]
fn test_encrypted_mlkem_secret_bytes_refused() {
    assert_encrypted_key_refused(Codec::Mlkem768Priv);
}

/// an encrypted Lamport key refuses its secret bytes
#[cfg(feature = "lamport")]
#[test]
fn test_encrypted_lamport_secret_bytes_refused() {
    assert_encrypted_key_refused(Codec::LamportBlake2B512Priv);
}

/// an encrypted XMSS key refuses its secret bytes
#[cfg(all(feature = "xmss", not(feature = "pqc")))]
#[test]
fn test_encrypted_xmss_secret_bytes_refused() {
    assert_encrypted_key_refused(Codec::XmssSha210256Priv);
}

/// an encrypted FrodoKEM key refuses its secret bytes
#[cfg(feature = "frodokem")]
#[test]
fn test_encrypted_frodokem_secret_bytes_refused() {
    assert_encrypted_key_refused(Codec::FrodoKem640AesPriv);
}

/// an encrypted X25519-FrodoKEM hybrid key refuses its secret bytes
#[cfg(all(feature = "curve25519", feature = "frodokem", not(feature = "pqc")))]
#[test]
fn test_encrypted_hybrid_secret_bytes_refused() {
    assert_encrypted_key_refused(Codec::X25519Frodokem640AesPriv);
}

/// an encrypted Lamport key refuses sign_advance: the advanced key derives
/// from the secret material in the clear and cannot carry the stamp, so the
/// input refuses instead of advancing the ciphertext
#[cfg(feature = "lamport")]
#[test]
fn test_encrypted_lamport_sign_advance_refused() {
    let mut encrypted = random_key(Codec::LamportBlake2B512Priv);
    stamp_encrypted(&mut encrypted);

    let sv = ViewBuilder::new(&encrypted).sign().build().unwrap();
    let err = sv
        .sign_advance(b"an encrypted lamport message", false, None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Key is encrypted"),
        "sign_advance did not refuse the encrypted key: {err}"
    );
}

/// an encrypted merkle-Lamport key refuses sign_advance
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
#[test]
fn test_encrypted_merkle_sign_advance_refused() {
    let mut rng = rand::rng();
    let mut encrypted =
        Builder::new_from_random_bytes_with_depth(Codec::LamportMerkleSha2256Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
    stamp_encrypted(&mut encrypted);

    let sv = ViewBuilder::new(&encrypted).sign().build().unwrap();
    let err = sv
        .sign_advance(b"an encrypted merkle message", false, None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Key is encrypted"),
        "sign_advance did not refuse the encrypted key: {err}"
    );
}

/// an encrypted merkle-Lamport key refuses the depth read of its private state
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
#[test]
fn test_encrypted_merkle_depth_refused() {
    let mut rng = rand::rng();
    let mut encrypted =
        Builder::new_from_random_bytes_with_depth(Codec::LamportMerkleSha2256Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
    stamp_encrypted(&mut encrypted);

    let mv = ViewBuilder::new(&encrypted).merkle_state().build().unwrap();
    let err = mv.depth().unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "depth did not refuse the encrypted key: {err}"
    );
}

// ── MK-18: the FN-DSA encrypted-key refusal must be live ────────────────────
//
// The FN-DSA view answered `is_encrypted() == false` no matter what rode the
// attribute map (the phase-4 probe `p4-B-probes/MK-18.rs`), so the stamp-only
// state (a key the chacha20 path encrypted only once, or a mis-stamped export
// that still carries plaintext key material) signed and published its secret.
// The fixed contract: the view decodes the `KeyIsEncrypted` stamp like every
// other view, `sign`, `to_public_key`, and `to_ssh_private_key` refuse with
// `EncryptedKey`, and a key encrypted once decrypts back to readable text.

/// a key stamped `KeyIsEncrypted` while its readable plaintext key data is
/// intact must refuse every secret-serving path of the FN-DSA view
#[cfg(feature = "fn-dsa")]
fn assert_fndsa_stamped_key_refused(codec: Codec) {
    let plain = random_key(codec);
    let mut encrypted = plain.clone();
    stamp_encrypted(&mut encrypted);

    let attr = ViewBuilder::new(&encrypted).attr().build().unwrap();
    assert!(attr.is_encrypted(), "{codec:?}");

    let kd = ViewBuilder::new(&encrypted).data().build().unwrap();
    assert!(
        kd.key_bytes().is_ok(),
        "the key data stays readable: {codec:?}"
    );
    let err = kd.secret_bytes().unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "the secret bytes did not refuse the key: {codec:?}: {err}"
    );

    let conv = ViewBuilder::new(&encrypted).conv().build().unwrap();
    let err = conv.to_public_key().unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "to_public_key did not refuse the key: {codec:?}: {err}"
    );
    let err = conv.to_ssh_private_key().unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "to_ssh_private_key did not refuse the key: {codec:?}: {err}"
    );

    let sv = ViewBuilder::new(&encrypted).sign().build().unwrap();
    let err = sv
        .sign(b"an encrypted fn-dsa message", false, None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Key is encrypted"),
        "sign did not refuse the key: {codec:?}: {err}"
    );

    // the unstamped twin keeps working
    let kd = ViewBuilder::new(&plain).data().build().unwrap();
    assert!(
        kd.secret_bytes().is_ok(),
        "the plaintext key loses its secret bytes: {codec:?}"
    );
}

/// an encrypted FN-DSA-512 key refuses its secret bytes, public key, SSH
/// private key, and sign
#[cfg(feature = "fn-dsa")]
#[test]
fn test_encrypted_fndsa512_refused() {
    assert_fndsa_stamped_key_refused(Codec::FnDsa512Priv);
}

/// an encrypted FN-DSA-1024 key refuses its secret bytes, public key, SSH
/// private key, and sign
#[cfg(feature = "fn-dsa")]
#[test]
fn test_encrypted_fndsa1024_refused() {
    assert_fndsa_stamped_key_refused(Codec::FnDsa1024Priv);
}

/// a malformed `KeyIsEncrypted` value reads as not encrypted in every view:
/// the unstamped rule must not change with this fix
#[cfg(feature = "fn-dsa")]
#[test]
fn test_fndsa_malformed_stamp_reads_unencrypted() {
    let mut mk = random_key(Codec::FnDsa512Priv);
    mk.attributes
        .insert(AttrId::KeyIsEncrypted, Zeroizing::new(vec![0xFF, 0xFF]));

    let attr = ViewBuilder::new(&mk).attr().build().unwrap();
    assert!(
        !attr.is_encrypted(),
        "a malformed stamp must read as not encrypted"
    );
    let kd = ViewBuilder::new(&mk).data().build().unwrap();
    assert!(
        kd.secret_bytes().is_ok(),
        "the malformed stamp must not fire the refusal"
    );
}

/// a chacha20-encrypted FN-DSA-512 key answers `is_encrypted()` over its own
/// stamp, refuses sign and the public-key extraction, decrypts back to the
/// original secret, and then signs again
#[cfg(all(feature = "fn-dsa", feature = "chacha20", feature = "bcrypt"))]
#[test]
fn test_fndsa512_encrypt_decrypt_roundtrip() {
    let plain = random_key(Codec::FnDsa512Priv);
    let ciphermk = fndsa_derived_cipher_mk();
    let enc = ViewBuilder::new(&plain)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .encrypt()
        .expect("chacha20 encrypt");
    assert!(
        enc.attributes.contains_key(&AttrId::KeyIsEncrypted),
        "the encrypt path did not stamp"
    );

    // MK-18: the FN-DSA view must answer honestly over its own stamp
    let attr = ViewBuilder::new(&enc).attr().build().unwrap();
    assert!(
        attr.is_encrypted(),
        "the encrypted key must report is_encrypted() = true"
    );

    // the encrypted key refuses every secret-serving path
    let sv = ViewBuilder::new(&enc).sign().build().unwrap();
    let err = sv
        .sign(b"before decrypt", false, None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Key is encrypted"),
        "sign must refuse the encrypted key: {err}"
    );
    let conv = ViewBuilder::new(&enc).conv().build().unwrap();
    let err = conv.to_public_key().unwrap_err().to_string();
    assert!(
        err.contains("Key is encrypted"),
        "to_public_key must refuse the encrypted key: {err}"
    );

    // one encryption round: the key decrypts to readable text (the
    // encrypted-once key is never a brick)
    let dec = ViewBuilder::new(&enc)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .decrypt()
        .expect("chacha20 of an encrypted-once key");
    assert!(
        !dec.attributes.contains_key(&AttrId::KeyIsEncrypted),
        "the decrypt path did not clear the stamp"
    );
    let kd = ViewBuilder::new(&dec).data().build().unwrap();
    let original = {
        let kd = ViewBuilder::new(&plain).data().build().unwrap();
        kd.key_bytes().unwrap()
    };
    assert_eq!(
        kd.key_bytes().unwrap().as_slice(),
        original.as_slice(),
        "the decrypt leg must restore the original key bytes"
    );

    // and the decrypted key signs again
    let sv = ViewBuilder::new(&dec).sign().build().unwrap();
    assert!(sv.sign(b"after decrypt", false, None).is_ok());
}

/// a second encryption is refused: encrypting an already-encrypted key must
/// error, not ride the honest answer a second time
#[cfg(all(feature = "fn-dsa", feature = "chacha20", feature = "bcrypt"))]
#[test]
fn test_fndsa512_double_encrypt_refused() {
    let plain = random_key(Codec::FnDsa512Priv);
    let ciphermk = fndsa_derived_cipher_mk();
    let enc = ViewBuilder::new(&plain)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .encrypt()
        .expect("first encrypt");

    let second = ViewBuilder::new(&enc)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .encrypt();
    let err = second
        .err()
        .expect("a second encryption must be refused")
        .to_string();
    assert!(
        err.contains("encrypted already"),
        "the second encryption must refuse with the already-encrypted error: {err}"
    );
}

/// a Chacha20Poly1305 cipher Multikey whose key was derived through the
/// bcrypt KDF leg (the idiom of `tests/security_tests.rs`); the 32-byte
/// symmetric material the cipher leg reads
#[cfg(all(feature = "fn-dsa", feature = "chacha20", feature = "bcrypt"))]
fn fndsa_derived_cipher_mk() -> multi_key::Multikey {
    use multi_key::{cipher, kdf};

    let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
        .with_salt(&[0x5Au8; 32])
        .with_rounds(16)
        .try_build()
        .expect("kdf build");
    let nonce = hex::decode("714e5abf0f7beae8aabbccdd").expect("12-byte nonce hex");
    let mk = cipher::Builder::new(Codec::Chacha20Poly1305)
        .with_nonce(&nonce)
        .try_build()
        .expect("cipher build");
    ViewBuilder::new(&mk)
        .kdf(&kdfmk)
        .build()
        .expect("kdf view")
        .derive_key(b"mk18 encrypted fn-dsa")
        .expect("derive_key")
}
