// SPDX-License-Identifier: Apache-2.0
//! Private-key encryption for every key codec the crate generates.
//!
//! An encrypted private key must report itself encrypted, refuse to hand out
//! its ciphertext as key material or use it for any key operation, and
//! decrypt back to the identical private key.

#![cfg(all(feature = "bcrypt", feature = "chacha20"))]
use multi_codec::Codec;
use multi_key::{Builder, Multikey, ViewBuilder, cipher, kdf};

const MSG: &[u8] = b"multi-key encrypted key test";
const AAD: &[u8] = b"multi-key encrypted key aad";
const PASSPHRASE: &[u8] = b"for great justice, move every zig!";
/// `None` for single-scheme keys, then the three BLS schemes.
const SCHEMES: [Option<u8>; 4] = [None, Some(0), Some(1), Some(2)];

/// Every private key codec `Builder::new_from_random_bytes` generates, one
/// slice per feature set. Codecs whose key generation is slow in a debug
/// build are held behind `slow-tests`.
const CODECS: &[&[Codec]] = &[
    #[cfg(feature = "curve25519")]
    &[Codec::Ed25519Priv, Codec::X25519Priv],
    #[cfg(feature = "p256")]
    &[Codec::P256Priv],
    #[cfg(feature = "p384")]
    &[Codec::P384Priv],
    #[cfg(feature = "p521")]
    &[Codec::P521Priv],
    #[cfg(feature = "secp256k1")]
    &[Codec::Secp256K1Priv],
    #[cfg(feature = "bls12-381")]
    &[Codec::Bls12381G1Priv, Codec::Bls12381G2Priv],
    #[cfg(feature = "fn-dsa")]
    &[Codec::FnDsa512Priv, Codec::FnDsa1024Priv],
    #[cfg(feature = "ml-dsa")]
    &[Codec::MlDsa65Priv, Codec::MlDsa87Priv],
    #[cfg(feature = "mayo")]
    &[
        Codec::Mayo1Priv,
        Codec::Mayo2Priv,
        Codec::Mayo3Priv,
        Codec::Mayo5Priv,
    ],
    #[cfg(feature = "ml-kem")]
    &[Codec::Mlkem768Priv, Codec::Mlkem1024Priv],
    #[cfg(feature = "sntrup")]
    &[
        Codec::Sntrup761Priv,
        Codec::Sntrup857Priv,
        Codec::Sntrup953Priv,
        Codec::Sntrup1013Priv,
        Codec::Sntrup1277Priv,
    ],
    #[cfg(feature = "frodokem")]
    &[
        Codec::FrodoKem640AesPriv,
        Codec::FrodoKem976AesPriv,
        Codec::FrodoKem1344AesPriv,
        Codec::FrodoKem640ShakePriv,
        Codec::FrodoKem976ShakePriv,
        Codec::FrodoKem1344ShakePriv,
    ],
    #[cfg(all(feature = "curve25519", feature = "sntrup"))]
    &[Codec::X25519Sntrup761Priv],
    #[cfg(all(feature = "curve25519", feature = "frodokem"))]
    &[
        Codec::X25519Frodokem640AesPriv,
        Codec::X25519Frodokem640ShakePriv,
    ],
    #[cfg(all(feature = "curve25519", feature = "ml-kem"))]
    &[Codec::X25519Mlkem768Priv],
    #[cfg(all(feature = "curve25519", feature = "mayo"))]
    &[Codec::Ed25519Mayo2Priv],
    #[cfg(all(feature = "curve25519", feature = "ml-dsa"))]
    &[Codec::Ed25519Mldsa65Priv],
    #[cfg(all(feature = "curve25519", feature = "fn-dsa"))]
    &[Codec::Ed25519Fndsa512Priv],
    #[cfg(all(feature = "bls12-381", feature = "ml-dsa"))]
    &[Codec::Bls12381G1Mldsa65Priv],
    #[cfg(all(feature = "bls12-381", feature = "fn-dsa"))]
    &[Codec::Bls12381G1Fndsa512Priv],
    #[cfg(all(feature = "bls12-381", feature = "mayo"))]
    &[Codec::Bls12381G1Mayo1Priv, Codec::Bls12381G1Mayo2Priv],
    #[cfg(feature = "rsa")]
    &[Codec::Rsa2048Priv],
    #[cfg(all(feature = "rsa", feature = "slow-tests"))]
    &[Codec::Rsa3072Priv, Codec::Rsa4096Priv],
    #[cfg(feature = "slh-dsa")]
    &[Codec::SlhDsaSha2128FPriv, Codec::SlhDsaShake128FPriv],
    #[cfg(all(feature = "slh-dsa", feature = "slow-tests"))]
    &[
        Codec::SlhDsaSha2128SPriv,
        Codec::SlhDsaSha2192FPriv,
        Codec::SlhDsaSha2192SPriv,
        Codec::SlhDsaSha2256FPriv,
        Codec::SlhDsaSha2256SPriv,
        Codec::SlhDsaShake128SPriv,
        Codec::SlhDsaShake192FPriv,
        Codec::SlhDsaShake192SPriv,
        Codec::SlhDsaShake256FPriv,
        Codec::SlhDsaShake256SPriv,
    ],
    #[cfg(feature = "lamport")]
    &[
        Codec::LamportSha3256Priv,
        Codec::LamportSha3384Priv,
        Codec::LamportSha3512Priv,
        Codec::LamportSha2256Priv,
        Codec::LamportSha2384Priv,
        Codec::LamportSha2512Priv,
        Codec::LamportBlake2B512Priv,
        Codec::LamportBlake2S256Priv,
        Codec::LamportBlake3256Priv,
        Codec::LamportShake128Priv,
        Codec::LamportShake256Priv,
        Codec::LamportMerkleSha3256Priv,
        Codec::LamportMerkleSha3384Priv,
        Codec::LamportMerkleSha3512Priv,
        Codec::LamportMerkleSha2256Priv,
        Codec::LamportMerkleSha2384Priv,
        Codec::LamportMerkleSha2512Priv,
        Codec::LamportMerkleBlake2B512Priv,
        Codec::LamportMerkleBlake2S256Priv,
        Codec::LamportMerkleBlake3256Priv,
        Codec::LamportMerkleShake128Priv,
        Codec::LamportMerkleShake256Priv,
    ],
    #[cfg(all(feature = "xmss", feature = "slow-tests"))]
    &[Codec::XmssSha210256Priv],
    // Classic McEliece stays covered while its views ship, deprecated or not
    #[cfg(all(feature = "deprecated", feature = "slow-tests"))]
    #[allow(deprecated)]
    &[Codec::Mceliece348864Priv],
    #[cfg(all(feature = "curve25519", feature = "deprecated", feature = "slow-tests"))]
    #[allow(deprecated)]
    &[Codec::X25519Mceliece348864Priv],
];

/// A ChaCha20-Poly1305 key derived from [`PASSPHRASE`] with bcrypt-pbkdf.
fn cipher_key() -> Multikey {
    let mut rng = rand::rng();
    let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
        .with_random_salt(32, &mut rng)
        .with_rounds(10)
        .try_build()
        .unwrap();
    let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
        .with_random_nonce(12, &mut rng)
        .try_build()
        .unwrap();
    ViewBuilder::new(&ciphermk)
        .kdf(&kdfmk)
        .build()
        .unwrap()
        .derive_key(PASSPHRASE)
        .unwrap()
}

fn bytes(mk: &Multikey) -> Vec<u8> {
    mk.clone().into()
}

fn is_encrypted(mk: &Multikey) -> bool {
    ViewBuilder::new(mk).attr().build().unwrap().is_encrypted()
}

fn signs(mk: &Multikey, scheme: Option<u8>) -> bool {
    ViewBuilder::new(mk).sign().build().is_ok_and(|s| {
        s.sign(MSG, false, scheme).is_ok() || s.sign_advance(MSG, false, scheme).is_ok()
    })
}

fn opens(mk: &Multikey, sealed: &[u8], ephemeral: Option<&Multikey>) -> bool {
    ViewBuilder::new(mk)
        .open()
        .build()
        .and_then(|o| o.open(sealed, ephemeral, AAD))
        .is_ok_and(|pt| pt.as_slice() == MSG)
}

fn check(codec: Codec, ciphermk: &Multikey) {
    let mut rng = rand::rng();
    let sk = Builder::new_from_random_bytes(codec, &mut rng)
        .and_then(Builder::try_build)
        .unwrap_or_else(|e| panic!("{codec}: key generation failed: {e}"));
    let pk = ViewBuilder::new(&sk)
        .conv()
        .build()
        .and_then(|c| c.to_public_key())
        .unwrap_or_else(|e| panic!("{codec}: public key failed: {e}"));
    let sealed = ViewBuilder::new(&pk)
        .seal()
        .build()
        .and_then(|s| s.seal(MSG, Codec::Chacha20Poly1305, AAD))
        .ok();

    let enc = ViewBuilder::new(&sk)
        .cipher(ciphermk)
        .build()
        .and_then(|c| c.encrypt())
        .unwrap_or_else(|e| panic!("{codec}: encrypt failed: {e}"));

    assert!(!is_encrypted(&sk), "{codec}: plain key reports encrypted");
    assert!(
        is_encrypted(&enc),
        "{codec}: encrypted key reports plaintext"
    );
    assert!(
        ViewBuilder::new(&enc)
            .data()
            .build()
            .and_then(|d| d.secret_bytes())
            .is_err(),
        "{codec}: secret_bytes handed out ciphertext"
    );
    let conv = ViewBuilder::new(&enc).conv().build().unwrap();
    assert!(
        conv.to_public_key().is_err(),
        "{codec}: derived a public key from ciphertext"
    );
    assert!(
        conv.to_ssh_private_key().is_err(),
        "{codec}: exported ciphertext as an SSH private key"
    );
    for scheme in SCHEMES {
        assert!(
            !signs(&enc, scheme),
            "{codec}: signed under {scheme:?} with ciphertext"
        );
    }
    if let Some((ct, eph)) = &sealed {
        assert!(
            opens(&sk, ct, eph.as_ref()),
            "{codec}: plain key failed to open"
        );
        assert!(
            !opens(&enc, ct, eph.as_ref()),
            "{codec}: opened an envelope with ciphertext"
        );
    }
    assert!(
        ViewBuilder::new(&enc)
            .threshold()
            .build()
            .and_then(|t| t.split(2, 3))
            .is_err(),
        "{codec}: split ciphertext into shares"
    );
    if let Ok(ms) = ViewBuilder::new(&enc).merkle_state().build() {
        assert!(ms.depth().is_err(), "{codec}: read depth from ciphertext");
        assert!(
            ms.next_index().is_err(),
            "{codec}: read the leaf index from ciphertext"
        );
    }
    assert!(
        ViewBuilder::new(&enc)
            .cipher(ciphermk)
            .build()
            .and_then(|c| c.encrypt())
            .is_err(),
        "{codec}: encrypted an already encrypted key"
    );

    let dec = ViewBuilder::new(&enc)
        .cipher(ciphermk)
        .build()
        .and_then(|c| c.decrypt())
        .unwrap_or_else(|e| panic!("{codec}: decrypt failed: {e}"));
    assert_eq!(bytes(&sk), bytes(&dec), "{codec}: decrypted key differs");
}

#[test]
fn encrypted_private_keys_round_trip_for_every_codec() {
    let ciphermk = cipher_key();
    for &codec in CODECS.iter().copied().flatten() {
        check(codec, &ciphermk);
    }
}

/// Mark `mk` encrypted the way `CipherView::encrypt` does. Key shares cannot
/// be encrypted through `encrypt` (they have no `secret_bytes`), but a
/// decoded share can carry the attribute.
#[cfg(any(feature = "bls12-381", feature = "lamport"))]
fn mark_encrypted(mut mk: Multikey) -> Multikey {
    let yes: Vec<u8> = multi_util::Varuint(true).into();
    mk.attributes
        .insert(multi_key::AttrId::KeyIsEncrypted, yes.into());
    mk
}

/// Lamport and merkle-tree Lamport shares sign from their raw key data; an
/// encrypted share must be refused, not signed with.
#[cfg(feature = "lamport")]
#[test]
fn encrypted_lamport_shares_refuse_to_sign() {
    let mut rng = rand::rng();
    for codec in [Codec::LamportSha3256Priv, Codec::LamportMerkleSha3256Priv] {
        let sk = Builder::new_from_random_bytes(codec, &mut rng)
            .and_then(Builder::try_build)
            .unwrap();
        let share = ViewBuilder::new(&sk)
            .threshold()
            .build()
            .and_then(|t| t.split(2, 3))
            .unwrap()
            .remove(0);
        assert!(signs(&share, None), "{codec}: plain share failed to sign");
        let share = mark_encrypted(share);
        assert!(
            !signs(&share, None),
            "{codec}: signed with an encrypted share"
        );
    }
}

/// An encrypted BLS share's key data is ciphertext; the combiner must refuse
/// it instead of folding it into the secret.
#[cfg(feature = "bls12-381")]
#[test]
fn encrypted_bls_share_is_not_combined() {
    let mut rng = rand::rng();
    let sk = Builder::new_from_random_bytes(Codec::Bls12381G1Priv, &mut rng)
        .and_then(Builder::try_build)
        .unwrap();
    let shares = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .and_then(|t| t.split(2, 3))
        .unwrap();
    let combiner = Builder::new(Codec::Bls12381G1Priv).try_build().unwrap();
    let tv = ViewBuilder::new(&combiner).threshold().build().unwrap();
    assert!(tv.add_share(&shares[1]).is_ok());
    assert!(tv.add_share(&mark_encrypted(shares[0].clone())).is_err());
}
