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
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use multi_key::{AttrId, Builder, ViewBuilder};
#[cfg(any(
    feature = "curve25519",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use multi_util::Varuint;
#[cfg(any(
    feature = "curve25519",
    feature = "frodokem",
    feature = "lamport",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "xmss"
))]
use zeroize::Zeroizing;

#[cfg(any(
    feature = "curve25519",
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
