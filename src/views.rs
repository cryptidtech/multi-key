// SPDX-License-Identifier: Apache-2.0
//! View traits and their per-algorithm implementations.
//!
//! A "view" is an abstract, algorithm-specific interface over the attributes
//! and key material of a [`Multikey`]. The traits here
//! cover general, cipher, kdf, and threshold attribute inspection
//! ([`AttrView`], [`CipherAttrView`], [`KdfAttrView`], [`ThresholdAttrView`],
//! [`ThresholdKeyView`]), key data and conversion ([`DataView`],
//! [`ConvView`], [`FingerprintView`]), key operation ([`CipherView`],
//! [`KdfView`], [`SealView`], [`OpenView`], [`SignView`], [`VerifyView`],
//! [`ThresholdView`]), and introspection ([`ThresholdDisclosureView`],
//! [`MerkleStateView`]).
//!
//! Construct views with [`ViewBuilder`](crate::views::builder::ViewBuilder):
//! a fluent kind selector plus optional local-codec factories for custom
//! protocol keys. The marker and threshold metadata helpers are also public:
//! `threshold_marker` (with the `threshold` feature) and [`threshold_meta`].
use crate::{AttrId, Error, Multikey};
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_sig::Multisig;
use multi_trait::TryDecodeFrom;
use multi_util::Varuint;
use zeroize::Zeroizing;

/// Whether `mk` is encrypted: it carries an [`AttrId::KeyIsEncrypted`]
/// attribute that decodes to `true`.
///
/// Every [`AttrView::is_encrypted`] reads this one function, so no view can
/// report an encrypted key as plaintext and hand its ciphertext out as key
/// material.
pub(crate) fn is_encrypted(mk: &Multikey) -> bool {
    mk.attributes
        .get(&AttrId::KeyIsEncrypted)
        .and_then(|v| Varuint::<bool>::try_decode_from(v.as_slice()).ok())
        .is_some_and(|(b, _)| b.to_inner())
}

/// Refuse an encrypted key: its key data is ciphertext, never key material.
#[cfg(any(
    feature = "bls12-381",
    feature = "chacha20",
    feature = "curve25519",
    feature = "deprecated",
    feature = "fn-dsa",
    feature = "frodokem",
    feature = "lamport",
    feature = "mayo",
    feature = "ml-dsa",
    feature = "ml-kem",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "rsa",
    feature = "secp256k1",
    feature = "slh-dsa",
    feature = "sntrup",
    feature = "xmss"
))]
pub(crate) fn ensure_unencrypted(mk: &Multikey) -> Result<(), Error> {
    if is_encrypted(mk) {
        Err(crate::error::AttributesError::EncryptedKey.into())
    } else {
        Ok(())
    }
}

// algorithms implement different sets of view
#[cfg(feature = "bcrypt")]
pub(crate) mod bcrypt;
#[cfg(feature = "bls12-381")]
pub(crate) mod bls12381;
#[cfg(all(feature = "bls12-381", feature = "fn-dsa"))]
pub(crate) mod bls12381_g1_fndsa512;
#[cfg(all(feature = "bls12-381", feature = "mayo"))]
pub(crate) mod bls12381_g1_mayo1;
#[cfg(all(feature = "bls12-381", feature = "mayo"))]
pub(crate) mod bls12381_g1_mayo2;
#[cfg(all(feature = "bls12-381", feature = "ml-dsa"))]
pub(crate) mod bls12381_g1_mldsa65;
#[cfg(all(
    feature = "bls12-381",
    any(feature = "fn-dsa", feature = "mayo", feature = "ml-dsa")
))]
pub(crate) mod bls12381_hybrid;
#[cfg(feature = "chacha20")]
pub(crate) mod chacha20;
#[cfg(feature = "deprecated")]
#[allow(deprecated)]
pub(crate) mod classic_mceliece;
pub(crate) mod dkg_threshold;
#[cfg(feature = "curve25519")]
pub(crate) mod ed25519;
#[cfg(all(feature = "curve25519", feature = "fn-dsa"))]
pub(crate) mod ed25519_fndsa512;
#[cfg(all(feature = "curve25519", feature = "mayo"))]
pub(crate) mod ed25519_mayo2;
#[cfg(all(feature = "curve25519", feature = "ml-dsa"))]
pub(crate) mod ed25519_mldsa65;
#[cfg(feature = "fn-dsa")]
pub(crate) mod fn_dsa;
#[cfg(feature = "frodokem")]
pub(crate) mod frodokem;
#[cfg(feature = "frodokem")]
pub(crate) mod frodokem_helper;
#[cfg(feature = "lamport")]
pub(crate) mod lamport;
#[cfg(feature = "lamport")]
pub(crate) mod lamport_merkle;
#[cfg(feature = "mayo")]
pub(crate) mod mayo;
#[cfg(feature = "ml-dsa")]
pub(crate) mod ml_dsa;
#[cfg(feature = "ml-kem")]
pub(crate) mod ml_kem;
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
pub(crate) mod nist_p;
#[cfg(feature = "rsa")]
pub(crate) mod rsa;
#[cfg(feature = "secp256k1")]
pub(crate) mod secp256k1;
#[cfg(feature = "slh-dsa")]
pub(crate) mod slh_dsa;
#[cfg(feature = "sntrup")]
pub(crate) mod sntrup;
/// Split (Shamir) threshold marker attributes and scheme classifier.
#[cfg(feature = "threshold")]
pub mod threshold_marker;
/// Threshold disclosure modes and encrypted metadata helpers.
pub mod threshold_meta;
/// XEdDSA view: an Ed25519-form signature over an X25519 key (POP-only).
#[cfg(feature = "curve25519")]
pub(crate) mod xeddsa;
pub use threshold_meta::{
    DisclosureView, ThresholdDisclosure, ThresholdDisclosureView, ThresholdMetaCipher,
    ThresholdMetadata, read_threshold_params, stamp_disclosure_attrs,
};
#[cfg(feature = "chacha20")]
pub use threshold_meta::{decrypt_threshold_meta, encrypt_threshold_meta, generate_meta_key};
#[cfg(feature = "curve25519")]
pub(crate) mod x25519;
#[cfg(all(feature = "curve25519", feature = "frodokem"))]
pub(crate) mod x25519_frodokem640;
#[cfg(all(feature = "curve25519", feature = "deprecated"))]
#[allow(deprecated)]
pub(crate) mod x25519_mceliece348864;
#[cfg(all(feature = "curve25519", feature = "ml-kem"))]
pub(crate) mod x25519_mlkem768;
#[cfg(all(feature = "curve25519", feature = "sntrup"))]
pub(crate) mod x25519_sntrup761;
#[cfg(feature = "xmss")]
pub(crate) mod xmss;

// shared dispatch core: every view-kind constructor dispatches on the codec here
pub(crate) mod dispatch;

// builder-pattern view creation (`ViewBuilder`): fluent kind selection,
// optional local-codec factories, and a `.build()` terminal
pub mod builder;

// shared AEAD seal/open helpers for the KEM and ECDH views. Gated on the
// features that call them rather than on `aead`, which alone would leave
// them unused.
#[cfg(any(
    feature = "curve25519",
    feature = "deprecated",
    feature = "frodokem",
    feature = "ml-kem",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "rsa",
    feature = "secp256k1",
    feature = "sntrup"
))]
pub(crate) mod aead;

///
/// Attributes views let you inquire about the Multikey and retrieve data
/// associated with the particular view.
///
/// trait for returning basic, general attributes about a Multikey
pub trait AttrView {
    /// is this key encrypted
    fn is_encrypted(&self) -> bool;
    /// is this key a public key that can be shared? for symmetric encryption
    /// codecs, this is always false. for public key encryption codecs, this
    /// is true if this key is the public key of the key pair.
    fn is_public_key(&self) -> bool;
    /// is this key one that should be kept secret? for symmetric encryption
    /// codecs, this is always true. for public key encryption codecs, this
    /// is true if this key is the secret key of the key pair.
    fn is_secret_key(&self) -> bool;
    /// is this key a share of a split secret key?
    fn is_secret_key_share(&self) -> bool;
}

/// trait for viewing the cipher attributes in a Multikey
pub trait CipherAttrView {
    /// get the cipher codec from the viewed multikey
    fn cipher_codec(&self) -> Result<Codec, Error>;
    /// get the nonce bytes from the viewed multikey
    fn nonce_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error>;
    /// get the key length from the viewed multikey
    fn key_length(&self) -> Result<usize, Error>;
}

/// trait for returning the key data from a Multikey
pub trait DataView {
    /// get the key bytes from the viewed Multikey. this is codec specific.
    fn key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error>;
    /// get the bytes that constitutes the secret. this is codec specific and
    /// must return all of the bytes that should be encrypted to protect the
    /// secret part of the key
    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// trait for viewing the kdf attributes in a Multikey
pub trait KdfAttrView {
    /// get the kdf codec from the viewed multikey
    fn kdf_codec(&self) -> Result<Codec, Error>;
    /// get the salt bytes from the viewed multikey
    fn salt_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error>;
    /// get the number of rounds for the KDF function from the viewed multikey
    fn rounds(&self) -> Result<usize, Error>;
}

/// trait for viewing the threshold key attributes in a Multikey
pub trait ThresholdAttrView {
    /// get the threshold value for the multikey
    fn threshold(&self) -> Result<usize, Error>;
    /// get the limit value for the multikey
    fn limit(&self) -> Result<usize, Error>;
    /// get the share identifier for the multikey
    fn identifier(&self) -> Result<&[u8], Error>;
    /// get the codec-specific threshold data
    fn threshold_data(&self) -> Result<&[u8], Error>;
}

///
/// The following key operations views are functions that generate new
/// Multikeys, Multihashes, or Multisigs from the viewed Multikey (self)
///
/// trait for encrypting and decrypting Multikeys
pub trait CipherView {
    /// decrypt the secret_bytes from the viewed Multikey using the codec and
    /// keys/data in the passed-in Multikey the result is a copy of the viewed
    /// Multikey but with the decrypted bytes stored under the Data attribute.
    fn decrypt(&self) -> Result<Multikey, Error>;
    /// encrypt the secret_bytes from the viewd Multikey using the codec and
    /// keys/data in the passed-in Multikey. the result is a copy of the viewed
    /// Multikey but with the encrypted bytes stored under the Data attribute.
    /// also, the EncryptionCodec and Nonce attributes are set to the values
    /// from the viewed Multikey so that the encrypted Multikey self describes
    /// the encryption cipher used to encrypt it.
    fn encrypt(&self) -> Result<Multikey, Error>;
}

/// trait for converting a Multikey in various ways
pub trait ConvView {
    /// try to create a Multikey from this view that is the public key part of
    /// a key pair. this always fails for symmetric encryption codecs.
    fn to_public_key(&self) -> Result<Multikey, Error>;
    /// try to convert a Multikey to an ssh_key::PublicKey
    fn to_ssh_public_key(&self) -> Result<ssh_key::PublicKey, Error>;
    /// try to convert a Multikey to an ssh_key::PrivateKey
    fn to_ssh_private_key(&self) -> Result<ssh_key::PrivateKey, Error>;
}

/// trait for fingerpringing a Multikey
pub trait FingerprintView {
    /// get the fingerprint of the viewed Multikey using the passed-in hashing
    /// codec. the fingerprint is the hash of the secret key if it is a
    /// symmetric key and the hash of the public key if this key codec is a
    /// public key codec. if this key is the secret key of a public key codec,
    /// the public key will automatically be derived, if possible using a
    /// KeyConversionView, and the fingerprint will be generated from that.
    fn fingerprint(&self, hash: Codec) -> Result<Multihash, Error>;
}

/// trait for doing key derivation functions using a Multikey for the parameters
pub trait KdfView {
    /// derive a key. the result is a copy of the viewed Multikey with the
    /// derived key in the Data attribute. also, the KdfCodec, Salt, and
    /// Rounds attributes are set to the values from the passed-in Multikey.
    fn derive_key(&self, passphrase: &[u8]) -> Result<Multikey, Error>;
}

/// trait for sealing (encrypting) data using a public encryption key
pub trait SealView {
    /// Seal (encrypt) plaintext using the public key and the specified AEAD codec.
    ///
    /// Returns `(sealed_bytes, optional_ephemeral_pub)`.  For ECDH-based schemes
    /// (e.g. X25519) the second element is the sender's ephemeral public key,
    /// which the caller should transmit alongside the sealed blob.  For
    /// unidirectional PQ KEMs (ML-KEM, sntrup761, McEliece, BLS TimeCrypt, and
    /// hybrid schemes) it is `None` because the ephemeral material is already
    /// self-contained inside `sealed_bytes`.
    fn seal(
        &self,
        plaintext: &[u8],
        aead_codec: Codec,
        aad: &[u8],
    ) -> Result<(Vec<u8>, Option<Multikey>), Error>;
}

/// trait for opening (decrypting) data using a private encryption key
pub trait OpenView {
    /// Open (decrypt) a sealed message using the private key.
    ///
    /// `ephemeral` must be `Some(sender_ephemeral_pub)` for ECDH-based schemes
    /// (e.g. X25519) and `None` for PQ KEMs that embed their ephemeral material
    /// inside `sealed_msg`.
    fn open(
        &self,
        sealed_msg: &[u8],
        ephemeral: Option<&Multikey>,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// trait for digially signing data using a multikey
pub trait SignView {
    /// try to create a Multisig by siging the passed-in data with the Multikey
    fn sign(&self, msg: &[u8], combined: bool, scheme: Option<u8>) -> Result<Multisig, Error>;
    /// Sign `msg` with a stateful signature scheme that consumes one leaf (or
    /// equivalent one-time slot) per signature. Returns the Multisig AND the
    /// advanced Multikey. The caller MUST persist the advanced key so the
    /// consumed slot is never reused.
    ///
    /// The default implementation returns an error: stateless schemes sign
    /// with [`SignView::sign`] and do not produce an advanced key.
    fn sign_advance(
        &self,
        msg: &[u8],
        combined: bool,
        scheme: Option<u8>,
    ) -> Result<(Multisig, Multikey), Error> {
        let _ = (msg, combined, scheme);
        Err(Error::UnsupportedAlgorithm(
            "sign_advance requires a stateful signature scheme".into(),
        ))
    }
}

/// trait for doing threshold operations on multikeys
pub trait ThresholdView {
    /// try to split the key into key shares given the threshold and limit
    fn split(&self, threshold: usize, limit: usize) -> Result<Vec<Multikey>, Error>;
    /// Split with a specific disclosure mode for t/n.
    fn split_with_disclosure(
        &self,
        threshold: usize,
        limit: usize,
        mode: ThresholdDisclosure,
        meta_key: Option<&Multikey>,
    ) -> Result<Vec<Multikey>, Error>;
    /// add a new share and return the Multikey with the share added
    fn add_share(&self, share: &Multikey) -> Result<Multikey, Error>;
    /// Add a share with a meta_key for decrypting threshold params.
    fn add_share_with_meta(
        &self,
        share: &Multikey,
        meta_key: Option<&Multikey>,
    ) -> Result<Multikey, Error>;
    /// reconstruct the key from teh shares
    fn combine(&self) -> Result<Multikey, Error>;
    /// Combine with a meta_key for decrypting threshold params.
    fn combine_with_meta(&self, meta_key: Option<&Multikey>) -> Result<Multikey, Error>;
}

/// trait exposing higher-level DKG-shaped read-only metadata on a Multikey
/// that participates in a threshold (t-of-n) key.
///
/// This is intentionally narrower than [`ThresholdAttrView`]: it returns
/// already-decoded values (u16, owning `Vec<u8>`) suitable for direct consumption
/// by application code, and includes `is_threshold_key` for cheap discrimination.
pub trait ThresholdKeyView {
    /// Get the group public key bytes for the t-of-n key.
    fn group_pubkey(&self) -> Result<Vec<u8>, Error>;
    /// Returns `true` if the underlying Multikey is part of a threshold key.
    fn is_threshold_key(&self) -> bool;
    /// Number of participants `n` in the t-of-n scheme.
    fn participant_count(&self) -> Result<u16, Error>;
    /// Threshold `t` in the t-of-n scheme.
    fn threshold(&self) -> Result<u16, Error>;
    /// VLAD bytes of the session owner.
    fn owner_vlad(&self) -> Result<Vec<u8>, Error>;
}

/// trait for verifying digial signatures using a multikey
pub trait VerifyView {
    /// try to verify a Multisig using the Multikey
    fn verify(&self, sig: &Multisig, msg: Option<&[u8]>) -> Result<(), Error>;
}

/// trait exposing merkle-tree state introspection on a Multikey
/// (merkle-tree Lamport views; XMSS may adopt it later).
///
/// Public keys expose [`depth`](MerkleStateView::depth) and
/// [`capacity`](MerkleStateView::capacity); the secret-only fields return an
/// error for public keys.
pub trait MerkleStateView {
    /// Merkle tree depth (leaves = 2^depth).
    fn depth(&self) -> Result<u8, Error>;
    /// Total number of one-time leaves (2^depth).
    fn capacity(&self) -> Result<usize, Error>;
    /// Index of the next leaf that signing will consume (secret keys only).
    fn next_index(&self) -> Result<usize, Error>;
    /// Number of unused leaves (secret keys only).
    fn remaining_signatures(&self) -> Result<usize, Error>;
}
