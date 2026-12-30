// SPDX-License-Identifier: Apache-2.0
#[cfg(feature = "pqc")]
use crate::error::AttributesError;
#[cfg(feature = "lamport")]
use crate::error::ThresholdError;
#[cfg(feature = "bls12-381")]
use crate::views::bls12381;
#[cfg(feature = "fn-dsa")]
use crate::views::fn_dsa;
#[cfg(feature = "frodokem")]
use crate::views::frodokem;
#[cfg(feature = "hqc")]
use crate::views::hqc;
#[cfg(feature = "lamport")]
use crate::views::lamport;
#[cfg(feature = "lamport")]
use crate::views::lamport_merkle;
#[cfg(feature = "ml-dsa")]
use crate::views::ml_dsa;
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
use crate::views::nist_p;
#[cfg(feature = "rsa")]
use crate::views::rsa;
#[cfg(feature = "secp256k1")]
use crate::views::secp256k1;
#[cfg(feature = "slh-dsa")]
use crate::views::slh_dsa;
#[cfg(all(feature = "curve25519", feature = "frodokem"))]
use crate::views::x25519_frodokem640;
#[cfg(feature = "xmss")]
use crate::views::xmss;
use crate::{AttrId, Error, error::ConversionsError, error::SignError, views::threshold_meta};

#[cfg(feature = "fn-dsa")]
use ::fn_dsa::{
    FN_DSA_LOGN_512, FN_DSA_LOGN_1024, KeyPairGenerator, KeyPairGeneratorStandard, sign_key_size,
    vrfy_key_size,
};
#[cfg(feature = "secp256k1")]
use elliptic_curve::Generate;
#[cfg(feature = "p521")]
use elliptic_curve::sec1::ToSec1Point;
use multi_base::Base;
use multi_codec::Codec;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varbytes, Varuint};
use rand_core::CryptoRng;
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
use ssh_key::{EcdsaCurve, private::EcdsaKeypair, public::EcdsaPublicKey};
use ssh_key::{PrivateKey, PublicKey};
#[cfg(any(
    feature = "bls12-381",
    feature = "curve25519",
    feature = "fn-dsa",
    feature = "ml-dsa",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1",
    feature = "slh-dsa"
))]
use ssh_key::{private::KeypairData, public::KeyData};
use std::{collections::BTreeMap, fmt};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// the list of key codecs supported for key generation
#[cfg(not(feature = "pqc"))]
pub const KEY_CODECS: [Codec; 7] = [
    Codec::Ed25519Priv,
    Codec::Secp256K1Priv,
    Codec::Bls12381G1Priv,
    Codec::Bls12381G2Priv,
    Codec::P256Priv,
    Codec::P384Priv,
    Codec::P521Priv,
];

/// the list of key codecs supported for key generation under the `pqc`
/// profile: empty — the list is all classical schemes, and the post-quantum
/// schemes live in their own family lists (ML-DSA, SLH-DSA, FN-DSA, MAYO, …).
#[cfg(feature = "pqc")]
pub const KEY_CODECS: [Codec; 0] = [];

/// The codecs the `pqc` profile rejects on key generation and every view
/// dispatch: the classical schemes (Ed25519, X25519, secp256k1, the NIST
/// curves, RSA, and BLS12-381 incl. its key shares), every classical+PQ
/// hybrid, the 256-bit Lamport and Merkle-Lamport rows, SHAKE128, and every
/// XMSS row (all XMSS codecs use SHA2-256). The post-quantum schemes and the
/// 384/512-bit Lamport / Merkle-Lamport rows stay.
///
/// Mirrors the `pqc_excluded` gate of `multi-sig`, so keys and signatures
/// agree on the digest and scheme policy.
#[cfg(feature = "pqc")]
#[allow(deprecated)]
fn pqc_excluded(codec: Codec) -> bool {
    matches!(
        codec,
        // classical schemes
        Codec::Ed25519Priv
            | Codec::Ed25519Pub
            | Codec::X25519Priv
            | Codec::X25519Pub
            | Codec::Secp256K1Priv
            | Codec::Secp256K1Pub
            | Codec::Bls12381G1Priv
            | Codec::Bls12381G1Pub
            | Codec::Bls12381G2Priv
            | Codec::Bls12381G2Pub
            | Codec::Bls12381G1PrivShare
            | Codec::Bls12381G1PubShare
            | Codec::Bls12381G2PrivShare
            | Codec::Bls12381G2PubShare
            | Codec::P256Priv
            | Codec::P256Pub
            | Codec::P384Priv
            | Codec::P384Pub
            | Codec::P521Priv
            | Codec::P521Pub
            | Codec::Rsa2048Priv
            | Codec::Rsa2048Pub
            | Codec::Rsa3072Priv
            | Codec::Rsa3072Pub
            | Codec::Rsa4096Priv
            | Codec::Rsa4096Pub
            // classical+PQ hybrids
            | Codec::Ed25519Mayo2Priv
            | Codec::Ed25519Mayo2Pub
            | Codec::Ed25519Mldsa65Priv
            | Codec::Ed25519Mldsa65Pub
            | Codec::Ed25519Fndsa512Priv
            | Codec::Ed25519Fndsa512Pub
            | Codec::Bls12381G1Mldsa65Priv
            | Codec::Bls12381G1Mldsa65Pub
            | Codec::Bls12381G1Fndsa512Priv
            | Codec::Bls12381G1Fndsa512Pub
            | Codec::Bls12381G1Mayo1Priv
            | Codec::Bls12381G1Mayo1Pub
            | Codec::Bls12381G1Mayo2Priv
            | Codec::Bls12381G1Mayo2Pub
            | Codec::X25519Sntrup761Priv
            | Codec::X25519Sntrup761Pub
            | Codec::X25519Mlkem768Priv
            | Codec::X25519Mlkem768Pub
            | Codec::X25519Mceliece348864Priv
            | Codec::X25519Mceliece348864Pub
            | Codec::X25519Frodokem640AesPriv
            | Codec::X25519Frodokem640AesPub
            | Codec::X25519Frodokem640ShakePriv
            | Codec::X25519Frodokem640ShakePub
            // 256-bit Lamport rows
            | Codec::LamportSha3256Priv
            | Codec::LamportSha3256Pub
            | Codec::LamportSha3256PrivShare
            | Codec::LamportSha2256Priv
            | Codec::LamportSha2256Pub
            | Codec::LamportSha2256PrivShare
            | Codec::LamportBlake2S256Priv
            | Codec::LamportBlake2S256Pub
            | Codec::LamportBlake2S256PrivShare
            | Codec::LamportBlake3256Priv
            | Codec::LamportBlake3256Pub
            | Codec::LamportBlake3256PrivShare
            | Codec::LamportShake128Priv
            | Codec::LamportShake128Pub
            | Codec::LamportShake128PrivShare
            // 256-bit Merkle-Lamport rows
            | Codec::LamportMerkleSha3256Priv
            | Codec::LamportMerkleSha3256Pub
            | Codec::LamportMerkleSha3256PrivShare
            | Codec::LamportMerkleSha2256Priv
            | Codec::LamportMerkleSha2256Pub
            | Codec::LamportMerkleSha2256PrivShare
            | Codec::LamportMerkleBlake2S256Priv
            | Codec::LamportMerkleBlake2S256Pub
            | Codec::LamportMerkleBlake2S256PrivShare
            | Codec::LamportMerkleBlake3256Priv
            | Codec::LamportMerkleBlake3256Pub
            | Codec::LamportMerkleBlake3256PrivShare
            | Codec::LamportMerkleShake128Priv
            | Codec::LamportMerkleShake128Pub
            | Codec::LamportMerkleShake128PrivShare
            // every XMSS row
            | Codec::XmssSha210256Priv
            | Codec::XmssSha210256Pub
            | Codec::XmssSha216256Priv
            | Codec::XmssSha216256Pub
            | Codec::XmssSha220256Priv
            | Codec::XmssSha220256Pub
    )
}

/// Reject `codec` when the `pqc` profile excludes it, with
/// `AttributesError::UnsupportedCodec`. Without `pqc` the gate passes every
/// codec, so keygen and the dispatch tables keep their full lists and the
/// `pqc` calls compile away; the wrap and the parameter exist only for that
/// profile's build.
#[cfg_attr(
    not(feature = "pqc"),
    allow(unused_variables, clippy::unnecessary_wraps)
)]
pub(crate) fn pqc_gate(codec: Codec) -> Result<(), Error> {
    #[cfg(feature = "pqc")]
    if pqc_excluded(codec) {
        return Err(AttributesError::UnsupportedCodec(codec).into());
    }
    Ok(())
}

/// the list of RSA key codecs supported for key generation
#[cfg(not(feature = "pqc"))]
pub const RSA_KEY_CODECS: [Codec; 3] = [Codec::Rsa2048Priv, Codec::Rsa3072Priv, Codec::Rsa4096Priv];

/// the list of RSA key codecs supported for key generation under the `pqc`
/// profile: empty — RSA is classical.
#[cfg(feature = "pqc")]
pub const RSA_KEY_CODECS: [Codec; 0] = [];

/// the list of FN-DSA key codecs supported for key generation
pub const FN_DSA_KEY_CODECS: [Codec; 2] = [Codec::FnDsa512Priv, Codec::FnDsa1024Priv];

/// the list of ML-DSA key codecs supported for key generation
pub const ML_DSA_KEY_CODECS: [Codec; 2] = [Codec::MlDsa65Priv, Codec::MlDsa87Priv];

/// the list of MAYO key codecs supported for key generation
pub const MAYO_KEY_CODECS: [Codec; 4] = [
    Codec::Mayo1Priv,
    Codec::Mayo2Priv,
    Codec::Mayo3Priv,
    Codec::Mayo5Priv,
];

/// the list of SLH-DSA key codecs (all 12 parameter sets)
pub const SLH_DSA_KEY_CODECS: [Codec; 12] = [
    Codec::SlhDsaSha2128FPriv,
    Codec::SlhDsaSha2128SPriv,
    Codec::SlhDsaSha2192FPriv,
    Codec::SlhDsaSha2192SPriv,
    Codec::SlhDsaSha2256FPriv,
    Codec::SlhDsaSha2256SPriv,
    Codec::SlhDsaShake128FPriv,
    Codec::SlhDsaShake128SPriv,
    Codec::SlhDsaShake192FPriv,
    Codec::SlhDsaShake192SPriv,
    Codec::SlhDsaShake256FPriv,
    Codec::SlhDsaShake256SPriv,
];

/// the list of ML-KEM key codecs supported for key generation
pub const ML_KEM_KEY_CODECS: [Codec; 2] = [Codec::Mlkem768Priv, Codec::Mlkem1024Priv];

/// the list of HQC (FIPS 207 draft) key codecs supported for key generation
pub const HQC_KEY_CODECS: [Codec; 3] = [Codec::Hqc128Priv, Codec::Hqc192Priv, Codec::Hqc256Priv];

/// the list of sntrup key codecs supported for key generation (all sizes)
pub const SNTRUP_KEY_CODECS: [Codec; 5] = [
    Codec::Sntrup761Priv,
    Codec::Sntrup857Priv,
    Codec::Sntrup953Priv,
    Codec::Sntrup1013Priv,
    Codec::Sntrup1277Priv,
];

/// the list of Classic McEliece key codecs supported for key generation
///
/// This constant is deprecated: 2026 structural key-recovery attacks on
/// binary Goppa codes led Germany's BSI to advise against Classic McEliece in
/// new developments. See the crate-level Deprecations section. The McEliece
/// views compile only with the `deprecated` feature.
#[cfg(feature = "deprecated")]
#[deprecated(
    since = "2.0.0",
    note = "Classic McEliece is weakened by 2026 key-recovery attacks and BSI advises against new use; use ML-KEM or FrodoKEM"
)]
#[allow(deprecated)]
pub const MCELIECE_KEY_CODECS: [Codec; 1] = [Codec::Mceliece348864Priv];

/// the list of FrodoKEM key codecs supported for key generation
pub const FRODOKEM_KEY_CODECS: [Codec; 6] = [
    Codec::FrodoKem640AesPriv,
    Codec::FrodoKem976AesPriv,
    Codec::FrodoKem1344AesPriv,
    Codec::FrodoKem640ShakePriv,
    Codec::FrodoKem976ShakePriv,
    Codec::FrodoKem1344ShakePriv,
];

/// the list of X25519 key codecs supported for key generation
#[cfg(not(feature = "pqc"))]
pub const X25519_KEY_CODECS: [Codec; 1] = [Codec::X25519Priv];

/// the list of X25519 key codecs supported for key generation under the
/// `pqc` profile: empty — pure X25519 is classical.
#[cfg(feature = "pqc")]
pub const X25519_KEY_CODECS: [Codec; 0] = [];

/// the list of X25519-sntrup761 hybrid KEM key codecs
#[cfg(not(feature = "pqc"))]
pub const X25519_SNTRUP761_KEY_CODECS: [Codec; 1] = [Codec::X25519Sntrup761Priv];

/// the list of X25519-sntrup761 hybrid KEM key codecs under the `pqc`
/// profile: empty — every hybrid is out of the profile.
#[cfg(feature = "pqc")]
pub const X25519_SNTRUP761_KEY_CODECS: [Codec; 0] = [];

/// the list of X25519-ML-KEM-768 hybrid KEM key codecs
#[cfg(not(feature = "pqc"))]
pub const X25519_MLKEM768_KEY_CODECS: [Codec; 1] = [Codec::X25519Mlkem768Priv];

/// the list of X25519-ML-KEM-768 hybrid KEM key codecs under the `pqc`
/// profile: empty — every hybrid is out of the profile.
#[cfg(feature = "pqc")]
pub const X25519_MLKEM768_KEY_CODECS: [Codec; 0] = [];

/// the list of Ed25519-MAYO2 hybrid signing key codecs
#[cfg(not(feature = "pqc"))]
pub const ED25519_MAYO2_KEY_CODECS: [Codec; 1] = [Codec::Ed25519Mayo2Priv];

/// the list of Ed25519-MAYO2 hybrid signing key codecs under the `pqc`
/// profile: empty — every hybrid is out of the profile.
#[cfg(feature = "pqc")]
pub const ED25519_MAYO2_KEY_CODECS: [Codec; 0] = [];

/// the list of key share codecs supported
#[cfg(not(feature = "pqc"))]
pub const KEY_SHARE_CODECS: [Codec; 16] = [
    Codec::Bls12381G1PubShare,
    Codec::Bls12381G1PrivShare,
    Codec::Bls12381G2PubShare,
    Codec::Bls12381G2PrivShare,
    Codec::LamportMerkleSha3256PrivShare,
    Codec::LamportMerkleSha3384PrivShare,
    Codec::LamportMerkleSha3512PrivShare,
    Codec::LamportMerkleSha2256PrivShare,
    Codec::LamportMerkleSha2384PrivShare,
    Codec::LamportMerkleSha2512PrivShare,
    Codec::LamportMerkleBlake2B512PrivShare,
    Codec::LamportMerkleBlake2S256PrivShare,
    Codec::LamportMerkleBlake3256PrivShare,
    Codec::LamportMerkleBlake3512PrivShare,
    Codec::LamportMerkleShake128PrivShare,
    Codec::LamportMerkleShake256PrivShare, /*
                                           Codec::LamportSha3256PrivShare,
                                           Codec::LamportSha3384PrivShare,
                                           Codec::LamportSha3512PrivShare,
                                           */
];

/// the number of key-share codecs [`KEY_SHARE_CODECS`] keeps under the `pqc`
/// profile: zero without the `lamport` feature, or with it the seven
/// 384/512-bit and BLAKE3-512 Merkle-Lamport share rows (the classical
/// BLS12-381 share rows are out, and the plain-Lamport share rows stay
/// inactive, as in the default list).
#[cfg(feature = "pqc")]
const PQC_KEY_SHARE_COUNT: usize = if cfg!(feature = "lamport") { 7 } else { 0 };

/// the list of key share codecs supported by the `pqc` profile: the
/// 384/512-bit and BLAKE3-512 Merkle-Lamport share rows.
#[cfg(feature = "pqc")]
pub const KEY_SHARE_CODECS: [Codec; PQC_KEY_SHARE_COUNT] = [
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3512PrivShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3384PrivShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2512PrivShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2384PrivShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake2B512PrivShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleShake256PrivShare,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake3512PrivShare,
];

/// the list of merkle-tree Lamport public and private key codecs
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
pub const LAMPORT_MERKLE_KEY_CODECS: [Codec; 24] = [
    Codec::LamportMerkleSha3512Pub,
    Codec::LamportMerkleSha3512Priv,
    Codec::LamportMerkleSha3384Pub,
    Codec::LamportMerkleSha3384Priv,
    Codec::LamportMerkleSha3256Pub,
    Codec::LamportMerkleSha3256Priv,
    Codec::LamportMerkleSha2512Pub,
    Codec::LamportMerkleSha2512Priv,
    Codec::LamportMerkleSha2384Pub,
    Codec::LamportMerkleSha2384Priv,
    Codec::LamportMerkleSha2256Pub,
    Codec::LamportMerkleSha2256Priv,
    Codec::LamportMerkleBlake2B512Pub,
    Codec::LamportMerkleBlake2B512Priv,
    Codec::LamportMerkleBlake2S256Pub,
    Codec::LamportMerkleBlake2S256Priv,
    Codec::LamportMerkleBlake3256Pub,
    Codec::LamportMerkleBlake3256Priv,
    Codec::LamportMerkleBlake3512Pub,
    Codec::LamportMerkleBlake3512Priv,
    Codec::LamportMerkleShake128Pub,
    Codec::LamportMerkleShake128Priv,
    Codec::LamportMerkleShake256Pub,
    Codec::LamportMerkleShake256Priv,
];

/// the number of merkle-tree Lamport key codecs [`LAMPORT_MERKLE_KEY_CODECS`]
/// keeps under the `pqc` profile: zero without the `lamport` feature, or with
/// it the seven 384/512-bit and BLAKE3-512 public/private pairs (the 256-bit
/// rows and SHAKE128 are out).
#[cfg(feature = "pqc")]
const PQC_LAMPORT_MERKLE_KEY_COUNT: usize = if cfg!(feature = "lamport") { 14 } else { 0 };

/// the list of merkle-tree Lamport public and private key codecs supported by
/// the `pqc` profile: the 384/512-bit rows and BLAKE3-512.
#[cfg(feature = "pqc")]
pub const LAMPORT_MERKLE_KEY_CODECS: [Codec; PQC_LAMPORT_MERKLE_KEY_COUNT] = [
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3512Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3512Priv,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3384Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha3384Priv,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2512Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2512Priv,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2384Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleSha2384Priv,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake2B512Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake2B512Priv,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleShake256Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleShake256Priv,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake3512Pub,
    #[cfg(feature = "lamport")]
    Codec::LamportMerkleBlake3512Priv,
];

/// the list of merkle-tree Lamport private-key-share codecs
#[cfg(all(feature = "lamport", not(feature = "pqc")))]
pub const LAMPORT_MERKLE_KEY_SHARE_CODECS: [Codec; 12] = [
    Codec::LamportMerkleSha3512PrivShare,
    Codec::LamportMerkleSha3384PrivShare,
    Codec::LamportMerkleSha3256PrivShare,
    Codec::LamportMerkleSha2512PrivShare,
    Codec::LamportMerkleSha2384PrivShare,
    Codec::LamportMerkleSha2256PrivShare,
    Codec::LamportMerkleBlake2B512PrivShare,
    Codec::LamportMerkleBlake2S256PrivShare,
    Codec::LamportMerkleBlake3256PrivShare,
    Codec::LamportMerkleBlake3512PrivShare,
    Codec::LamportMerkleShake128PrivShare,
    Codec::LamportMerkleShake256PrivShare,
];

/// the number of merkle-tree Lamport private-key-share codecs
/// [`LAMPORT_MERKLE_KEY_SHARE_CODECS`] keeps under the `pqc` profile.
#[cfg(all(feature = "lamport", feature = "pqc"))]
const PQC_LAMPORT_MERKLE_KEY_SHARE_COUNT: usize = 7;

/// the list of merkle-tree Lamport private-key-share codecs supported by the
/// `pqc` profile: the 384/512-bit rows and BLAKE3-512.
#[cfg(all(feature = "lamport", feature = "pqc"))]
pub const LAMPORT_MERKLE_KEY_SHARE_CODECS: [Codec; PQC_LAMPORT_MERKLE_KEY_SHARE_COUNT] = [
    Codec::LamportMerkleSha3512PrivShare,
    Codec::LamportMerkleSha3384PrivShare,
    Codec::LamportMerkleSha2512PrivShare,
    Codec::LamportMerkleSha2384PrivShare,
    Codec::LamportMerkleBlake2B512PrivShare,
    Codec::LamportMerkleShake256PrivShare,
    Codec::LamportMerkleBlake3512PrivShare,
];

/// the multicodec sigil for multikey
pub const SIGIL: Codec = Codec::Multikey;

/// Maximum number of attributes a single decoded [`Multikey`] will accept.
///
/// Every legitimate multikey carries at most a handful of attributes (key
/// data, threshold metadata, cipher info, …). The 256 ceiling comfortably
/// covers every codec this crate emits while bounding the work a crafted
/// input can force the decoder to perform (mitigates CWE-400).
pub const MAX_ATTRIBUTES: usize = 256;

/// Maximum total decoded size (in bytes) a single [`Multikey`] will accept
/// when decoding from untrusted wire data.
///
/// The 16 MiB ceiling comfortably exceeds every legitimate multikey payload
/// in this stack while bounding the worst-case allocation an attacker can
/// trigger with a crafted length prefix. Each `Varbytes` attribute payload
/// is also individually capped by `multi_util::varbytes::MAX_DECODED_SIZE`
/// via the `Varbytes::try_decode_from` path. Mitigates CWE-400.
pub const MAX_DECODED_SIZE: usize = 16 * 1024 * 1024;

/// A base encoded Multikey structure
pub type EncodedMultikey = BaseEncoded<Multikey>;

/// The Multikey attributes type
pub type Attributes = BTreeMap<AttrId, Zeroizing<Vec<u8>>>;

/// The main multikey structure
#[derive(Clone, Default)]
pub struct Multikey {
    /// key codec
    pub(crate) codec: Codec,
    /// the comment for the key
    ///
    /// # Zeroization
    ///
    /// The comment is **not** zeroized on drop. It is stored as a plain
    /// [`String`] so it can be serialized, compared, and surfaced in SSH/key
    /// output without the deref-coercion friction a [`Zeroizing<String>`]
    /// wrapper would introduce across the ~120 call sites that read it. If a
    /// caller places sensitive material in the comment, they must zeroize that
    /// material themselves before it leaves scope; the key *material* (in
    /// `attributes`) is wrapped in [`Zeroizing`] and is zeroized on drop. See
    /// the security audit finding R6 for the rationale.
    pub comment: String,
    /// codec-specific attributes, sorted by key
    pub attributes: Attributes,
}

impl CodecInfo for Multikey {
    /// Return that we are a Multikey object
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Return the key coded for the Multikey
    fn codec(&self) -> Codec {
        self.codec
    }
}

impl EncodingInfo for Multikey {
    /// Return the preferred string encoding
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    /// Same
    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

/// Constant-time equality for [`Multikey`] (R7, MK-21).
///
/// Equality is implemented over the existing [`ConstantTimeEq`] compare
/// instead of the former derived compare. The derived [`PartialEq`]
/// short-circuited on the first differing byte, which leaks timing
/// information when key material (or metadata derived from it) is compared in
/// a security-sensitive context. This impl compares the canonical wire
/// encoding (`sigil || codec || comment || attributes`) in constant time so
/// callers that need a side-channel-resistant comparison (e.g. comparing two
/// fingerprints or two secret keys) can use `mk1.ct_eq(&mk2)` directly, and
/// `mk1 == mk2` carries the same constant-time answer.
impl ConstantTimeEq for Multikey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        // Compare the canonical wire encoding byte-for-byte in constant time.
        // the encodings carry secret key bytes, so wipe them when done
        let a = Zeroizing::new(Vec::<u8>::from(self));
        let b = Zeroizing::new(Vec::<u8>::from(other));
        a.ct_eq(&b)
    }
}

/// Equality runs the constant-time wire compare, so `==` cannot leak timing
/// over secret bytes (MK-21).
impl PartialEq for Multikey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl From<Multikey> for Vec<u8> {
    fn from(mk: Multikey) -> Self {
        Self::from(&mk)
    }
}

/// Encode a borrowed multikey without cloning its comment or attributes
impl From<&Multikey> for Vec<u8> {
    fn from(mk: &Multikey) -> Self {
        // the payloads plus a generous allowance for the varint prefixes
        let payload: usize = mk.attributes.values().map(|a| a.len() + 12).sum();
        let mut v = Self::with_capacity(32 + mk.comment.len() + payload);
        // varints are written straight into `v`, with no per-field allocation
        // add in the sigil
        u64::from(SIGIL).encode_into_buffer(&mut v);
        // add in the key codec
        u64::from(mk.codec).encode_into_buffer(&mut v);
        // add in the comment
        encode_varbytes_into(&mut v, mk.comment.as_bytes());
        // add in the number of codec-specific attributes
        mk.attributes.len().encode_into_buffer(&mut v);
        // add in the codec-specific attributes
        for (id, attr) in &mk.attributes {
            u8::from(*id).encode_into_buffer(&mut v);
            // a payload attribute rides the active payload form on the
            // wire: the sigil, size, and body bytes of the multiformats
            // payload form, or the sealed message of its schema
            if let Some(sigil) = crate::payload::attr_sigil(mk.codec, *id) {
                let wrapped = crate::payload::wrap_payload(sigil, attr);
                encode_varbytes_into(&mut v, &Zeroizing::new(wrapped));
            } else {
                encode_varbytes_into(&mut v, attr);
            }
        }
        v
    }
}

/// Append `data` in the `Varbytes` wire form (varint length, then the
/// bytes) without first copying it into a `Varbytes`
pub(crate) fn encode_varbytes_into(out: &mut Vec<u8>, data: &[u8]) {
    data.len().encode_into_buffer(out);
    out.extend_from_slice(data);
}

/// The codec of the signature artifact this `Multikey` can produce. Signing
/// key codecs (including private-key shares, which produce signature shares)
/// map their built-in signature codec; keys that cannot sign, such as the
/// KEM keys, fail with `SignError::NotSigningKey`. multi-vlad consumes this
/// to tag the signature algorithm next to a provenance-log entry.
///
/// The hash-based families (Lamport, Merkle-Lamport, XMSS) and the NIST
/// curve keys map through their built-in view helpers; every other signing
/// family mirrors the `ms::Builder::new(codec)` site of its view below.
pub fn signature_codec(mk: &Multikey) -> Result<Codec, Error> {
    match mk.codec {
        #[cfg(feature = "xmss")]
        Codec::XmssSha210256Priv | Codec::XmssSha216256Priv | Codec::XmssSha220256Priv => {
            xmss::msig_codec(mk.codec)
        }
        #[cfg(feature = "lamport")]
        Codec::LamportSha3256Priv
        | Codec::LamportSha3384Priv
        | Codec::LamportSha3512Priv
        | Codec::LamportSha2256Priv
        | Codec::LamportSha2384Priv
        | Codec::LamportSha2512Priv
        | Codec::LamportBlake2B512Priv
        | Codec::LamportBlake2S256Priv
        | Codec::LamportBlake3256Priv
        | Codec::LamportBlake3512Priv
        | Codec::LamportShake128Priv
        | Codec::LamportShake256Priv => lamport::sig_codec(mk.codec),
        #[cfg(feature = "lamport")]
        Codec::LamportSha3256PrivShare
        | Codec::LamportSha3384PrivShare
        | Codec::LamportSha3512PrivShare
        | Codec::LamportSha2256PrivShare
        | Codec::LamportSha2384PrivShare
        | Codec::LamportSha2512PrivShare
        | Codec::LamportBlake2B512PrivShare
        | Codec::LamportBlake2S256PrivShare
        | Codec::LamportBlake3256PrivShare
        | Codec::LamportBlake3512PrivShare
        | Codec::LamportShake128PrivShare
        | Codec::LamportShake256PrivShare => lamport::share_sig_codec(mk.codec),
        #[cfg(feature = "lamport")]
        Codec::LamportMerkleSha3256Priv
        | Codec::LamportMerkleSha3384Priv
        | Codec::LamportMerkleSha3512Priv
        | Codec::LamportMerkleSha2256Priv
        | Codec::LamportMerkleSha2384Priv
        | Codec::LamportMerkleSha2512Priv
        | Codec::LamportMerkleBlake2B512Priv
        | Codec::LamportMerkleBlake2S256Priv
        | Codec::LamportMerkleBlake3256Priv
        | Codec::LamportMerkleBlake3512Priv
        | Codec::LamportMerkleShake128Priv
        | Codec::LamportMerkleShake256Priv => lamport_merkle::sig_codec(mk.codec),
        #[cfg(feature = "lamport")]
        Codec::LamportMerkleSha3256PrivShare
        | Codec::LamportMerkleSha3384PrivShare
        | Codec::LamportMerkleSha3512PrivShare
        | Codec::LamportMerkleSha2256PrivShare
        | Codec::LamportMerkleSha2384PrivShare
        | Codec::LamportMerkleSha2512PrivShare
        | Codec::LamportMerkleBlake2B512PrivShare
        | Codec::LamportMerkleBlake2S256PrivShare
        | Codec::LamportMerkleBlake3256PrivShare
        | Codec::LamportMerkleBlake3512PrivShare
        | Codec::LamportMerkleShake128PrivShare
        | Codec::LamportMerkleShake256PrivShare => lamport_merkle::share_sig_codec(mk.codec),
        #[cfg(feature = "p256")]
        Codec::P256Pub | Codec::P256Priv => Ok(nist_p::msig_codec(mk.codec)),
        #[cfg(feature = "p384")]
        Codec::P384Pub | Codec::P384Priv => Ok(nist_p::msig_codec(mk.codec)),
        #[cfg(feature = "p521")]
        Codec::P521Pub | Codec::P521Priv => Ok(nist_p::msig_codec(mk.codec)),
        #[cfg(feature = "curve25519")]
        Codec::Ed25519Priv => Ok(Codec::EddsaMsig),
        #[cfg(feature = "curve25519")]
        Codec::X25519Priv => Ok(Codec::XeddsaMsig),
        #[cfg(feature = "secp256k1")]
        Codec::Secp256K1Priv => Ok(Codec::Es256KMsig),
        #[cfg(feature = "bls12-381")]
        Codec::Bls12381G1Priv => Ok(Codec::Bls12381G1Msig),
        #[cfg(feature = "bls12-381")]
        Codec::Bls12381G2Priv => Ok(Codec::Bls12381G2Msig),
        #[cfg(feature = "bls12-381")]
        Codec::Bls12381G1PrivShare => Ok(Codec::Bls12381G1ShareMsig),
        #[cfg(feature = "bls12-381")]
        Codec::Bls12381G2PrivShare => Ok(Codec::Bls12381G2ShareMsig),
        #[cfg(feature = "rsa")]
        Codec::Rsa2048Priv | Codec::Rsa3072Priv | Codec::Rsa4096Priv => Ok(Codec::Rs256Msig),
        #[cfg(feature = "fn-dsa")]
        Codec::FnDsa512Priv => Ok(Codec::FnDsa512Msig),
        #[cfg(feature = "fn-dsa")]
        Codec::FnDsa1024Priv => Ok(Codec::FnDsa1024Msig),
        #[cfg(feature = "ml-dsa")]
        Codec::MlDsa65Priv => Ok(Codec::MlDsa65Msig),
        #[cfg(feature = "ml-dsa")]
        Codec::MlDsa87Priv => Ok(Codec::MlDsa87Msig),
        #[cfg(feature = "mayo")]
        Codec::Mayo1Priv => Ok(Codec::Mayo1Msig),
        #[cfg(feature = "mayo")]
        Codec::Mayo2Priv => Ok(Codec::Mayo2Msig),
        #[cfg(feature = "mayo")]
        Codec::Mayo3Priv => Ok(Codec::Mayo3Msig),
        #[cfg(feature = "mayo")]
        Codec::Mayo5Priv => Ok(Codec::Mayo5Msig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaSha2128FPriv => Ok(Codec::SlhDsaSha2128FMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaSha2128SPriv => Ok(Codec::SlhDsaSha2128SMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaSha2192FPriv => Ok(Codec::SlhDsaSha2192FMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaSha2192SPriv => Ok(Codec::SlhDsaSha2192SMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaSha2256FPriv => Ok(Codec::SlhDsaSha2256FMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaSha2256SPriv => Ok(Codec::SlhDsaSha2256SMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaShake128FPriv => Ok(Codec::SlhDsaShake128FMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaShake128SPriv => Ok(Codec::SlhDsaShake128SMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaShake192FPriv => Ok(Codec::SlhDsaShake192FMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaShake192SPriv => Ok(Codec::SlhDsaShake192SMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaShake256FPriv => Ok(Codec::SlhDsaShake256FMsig),
        #[cfg(feature = "slh-dsa")]
        Codec::SlhDsaShake256SPriv => Ok(Codec::SlhDsaShake256SMsig),
        #[cfg(all(feature = "curve25519", feature = "mayo"))]
        Codec::Ed25519Mayo2Priv => Ok(Codec::Ed25519Mayo2Msig),
        #[cfg(all(feature = "curve25519", feature = "ml-dsa"))]
        Codec::Ed25519Mldsa65Priv => Ok(Codec::Ed25519Mldsa65Msig),
        #[cfg(all(feature = "curve25519", feature = "fn-dsa"))]
        Codec::Ed25519Fndsa512Priv => Ok(Codec::Ed25519Fndsa512Msig),
        #[cfg(all(feature = "bls12-381", feature = "ml-dsa"))]
        Codec::Bls12381G1Mldsa65Priv => Ok(Codec::Bls12381G1Mldsa65Msig),
        #[cfg(all(feature = "bls12-381", feature = "fn-dsa"))]
        Codec::Bls12381G1Fndsa512Priv => Ok(Codec::Bls12381G1Fndsa512Msig),
        #[cfg(all(feature = "bls12-381", feature = "mayo"))]
        Codec::Bls12381G1Mayo1Priv => Ok(Codec::Bls12381G1Mayo1Msig),
        #[cfg(all(feature = "bls12-381", feature = "mayo"))]
        Codec::Bls12381G1Mayo2Priv => Ok(Codec::Bls12381G1Mayo2Msig),
        _ => Err(SignError::NotSigningKey.into()),
    }
}

impl<'a> TryFrom<&'a [u8]> for Multikey {
    type Error = Error;

    /// Decode exactly one whole Multikey from `s`: trailing bytes after
    /// the wire body reject with [`Error::TrailingBytes`] instead of
    /// staying unread. The stream form [`Multikey::try_decode_from`]
    /// keeps its tail handback for framed multi-value reads.
    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (mk, rest) = Self::try_decode_from(s)?;
        if !rest.is_empty() {
            return Err(Error::TrailingBytes(rest.len()));
        }
        Ok(mk)
    }
}

impl<'a> TryDecodeFrom<'a> for Multikey {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // Track total consumed bytes to enforce MAX_DECODED_SIZE (CWE-400).
        let start_len = bytes.len();

        // decode the sigil
        let (sigil, ptr) = crate::payload::codec_split_body(bytes)?;
        if sigil != SIGIL {
            return Err(Error::MissingSigil);
        }
        // decode the key codec
        let (codec, ptr) = crate::payload::codec_split_body(ptr)?;
        // decode the comment
        let (comment, ptr) = Varbytes::try_decode_from(ptr)?;
        let comment = String::from_utf8(comment.to_inner())?;
        // decode the number of codec-specific attributes
        let (num_attr, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        // reject attribute counts that exceed the configured maximum to bound
        // the work a crafted input can force the decoder to perform (CWE-400)
        if *num_attr > MAX_ATTRIBUTES {
            return Err(Error::TooManyAttributes(*num_attr, MAX_ATTRIBUTES));
        }
        // decode the codec-specific values
        let (attributes, ptr) = match *num_attr {
            0 => (Attributes::default(), ptr),
            _ => {
                let mut attributes = Attributes::new();
                let mut p = ptr;
                for _ in 0..*num_attr {
                    let (id, ptr) = AttrId::try_decode_from(p)?;
                    let (attr, ptr) = Varbytes::try_decode_from(ptr)?;
                    // a payload attribute on the wire carries the active
                    // payload form around the body; strip it, so the
                    // in-memory value is the plain body again
                    // Per-attribute size is already capped by Varbytes'
                    // MAX_DECODED_SIZE (16 MiB) before the payload body is
                    // unwrapped, so the unwrap re-slices within the cap.
                    // The total decoded-size cap below provides a second
                    // layer of protection.
                    let attr = match crate::payload::attr_sigil(codec, id) {
                        Some(sigil) => {
                            Zeroizing::new(crate::payload::unwrap_body(&attr, sigil)?.to_vec())
                        }
                        None => attr.to_inner().into(),
                    };
                    if attributes.insert(id, attr).is_some() {
                        return Err(Error::DuplicateAttribute(id.code()));
                    }
                    // Enforce total decoded size cap
                    let consumed = start_len - ptr.len();
                    if consumed > MAX_DECODED_SIZE {
                        return Err(Error::InputTooLarge {
                            claimed: consumed,
                            max: MAX_DECODED_SIZE,
                        });
                    }
                    p = ptr;
                }
                (attributes, p)
            }
        };
        Ok((
            Self {
                codec,
                comment,
                attributes,
            },
            ptr,
        ))
    }
}

impl Null for Multikey {
    fn null() -> Self {
        Self::default()
    }

    fn is_null(&self) -> bool {
        *self == Self::null()
    }
}

impl fmt::Debug for Multikey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // get an attributes view on the key
        let attr = crate::views::dispatch::dispatch_attr_view(self).map_err(|_| fmt::Error)?;

        write!(
            f,
            "{:?} - {:?} - Encrypted: {}",
            SIGIL,
            self.codec(),
            if attr.is_encrypted() { "true" } else { "false" }
        )
    }
}

/// Multikey builder constructs private keys only. If you need a public key you
/// must first generate a priate key and then get the public key from that.
#[derive(Clone, Default)]
pub struct Builder {
    codec: Codec,
    comment: Option<String>,
    base_encoding: Option<Base>,
    attributes: Option<Attributes>,
    shares: Option<Vec<Multikey>>,
}

impl Builder {
    /// create a new multikey with the given codec
    pub fn new(codec: Codec) -> Self {
        Builder {
            codec,
            ..Default::default()
        }
    }

    /// new builder from random bytes source
    pub fn new_from_random_bytes(codec: Codec, rng: &mut impl CryptoRng) -> Result<Self, Error> {
        // under the `pqc` profile the classical schemes and the hybrids are
        // rejected here and at every view dispatch
        pqc_gate(codec)?;
        // the tuple carries the parameters into the arms, so a build whose features
        // gate every arm out still uses them
        let key_bytes: Zeroizing<Vec<u8>> = match (codec, rng) {
            #[cfg(feature = "curve25519")]
            (Codec::Ed25519Priv, rng) => {
                Zeroizing::new(ed25519_dalek::SigningKey::generate(rng).to_bytes().to_vec())
            }
            #[cfg(feature = "p256")]
            (Codec::P256Priv, rng) => Zeroizing::new(
                EcdsaKeypair::random(rng, EcdsaCurve::NistP256)
                    .map_err(|e| ConversionsError::Ssh(e.into()))?
                    .private_key_bytes()
                    .to_vec(),
            ),
            #[cfg(feature = "p384")]
            (Codec::P384Priv, rng) => Zeroizing::new(
                EcdsaKeypair::random(rng, EcdsaCurve::NistP384)
                    .map_err(|e| ConversionsError::Ssh(e.into()))?
                    .private_key_bytes()
                    .to_vec(),
            ),
            #[cfg(feature = "p521")]
            (Codec::P521Priv, rng) => Zeroizing::new(
                EcdsaKeypair::random(rng, EcdsaCurve::NistP521)
                    .map_err(|e| ConversionsError::Ssh(e.into()))?
                    .private_key_bytes()
                    .to_vec(),
            ),
            #[cfg(feature = "secp256k1")]
            (Codec::Secp256K1Priv, rng) => {
                Zeroizing::new(k256::SecretKey::generate_from_rng(rng).to_bytes().to_vec())
            }
            #[cfg(feature = "bls12-381")]
            (Codec::Bls12381G1Priv, rng) => Zeroizing::new(
                blsful::Bls12381G1::random_secret_key(&mut *rng)
                    .to_be_bytes()
                    .to_vec(),
            ),
            #[cfg(feature = "bls12-381")]
            (Codec::Bls12381G2Priv, rng) => Zeroizing::new(
                blsful::Bls12381G2::random_secret_key(&mut *rng)
                    .to_be_bytes()
                    .to_vec(),
            ),
            #[cfg(feature = "fn-dsa")]
            (Codec::FnDsa512Priv, rng) => {
                let mut kg = KeyPairGeneratorStandard::default();
                let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
                let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                // Bridge the caller's generator to fn-dsa's rand_core 0.6
                // interface.
                let mut csprng = crate::rng::fn_dsa_csrng(rng);
                kg.keygen(FN_DSA_LOGN_512, &mut csprng, &mut sign_key, &mut vrfy_key);
                Zeroizing::new(sign_key)
            }
            #[cfg(feature = "fn-dsa")]
            (Codec::FnDsa1024Priv, rng) => {
                let mut kg = KeyPairGeneratorStandard::default();
                let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
                let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
                // Bridge the caller's generator to fn-dsa's rand_core 0.6
                // interface.
                let mut csprng = crate::rng::fn_dsa_csrng(rng);
                kg.keygen(FN_DSA_LOGN_1024, &mut csprng, &mut sign_key, &mut vrfy_key);
                Zeroizing::new(sign_key)
            }
            #[cfg(feature = "ml-dsa")]
            (Codec::MlDsa65Priv | Codec::MlDsa87Priv, rng) => {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "mayo")]
            (Codec::Mayo1Priv | Codec::Mayo2Priv, rng) => {
                let mut seed = [0u8; 24];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "mayo")]
            (Codec::Mayo3Priv, rng) => {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "mayo")]
            (Codec::Mayo5Priv, rng) => {
                let mut seed = [0u8; 40];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "ml-kem")]
            (Codec::Mlkem768Priv | Codec::Mlkem1024Priv, rng) => {
                // 64-byte seed: d (32) || z (32)
                let mut seed = [0u8; 64];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "sntrup")]
            (
                Codec::Sntrup761Priv
                | Codec::Sntrup857Priv
                | Codec::Sntrup953Priv
                | Codec::Sntrup1013Priv
                | Codec::Sntrup1277Priv,
                rng,
            ) => {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "deprecated")]
            #[allow(deprecated)]
            (Codec::Mceliece348864Priv, rng) => {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(feature = "frodokem")]
            (
                Codec::FrodoKem640AesPriv
                | Codec::FrodoKem976AesPriv
                | Codec::FrodoKem1344AesPriv
                | Codec::FrodoKem640ShakePriv
                | Codec::FrodoKem976ShakePriv
                | Codec::FrodoKem1344ShakePriv,
                _,
            ) => frodokem::generate_private_key(codec)?,
            #[cfg(feature = "hqc")]
            (Codec::Hqc128Priv | Codec::Hqc192Priv | Codec::Hqc256Priv, rng) => {
                // the full decapsulation key, which embeds the public key
                hqc::generate_private_key(codec, rng)?
            }
            #[cfg(feature = "curve25519")]
            (Codec::X25519Priv, rng) => {
                let mut secret = [0u8; 32];
                rng.fill_bytes(&mut secret);
                Zeroizing::new(secret.to_vec())
            }
            #[cfg(all(feature = "curve25519", feature = "sntrup"))]
            (Codec::X25519Sntrup761Priv, rng) => {
                // x25519_seed (32) || sntrup761_seed (32) = 64 bytes
                let mut seed = [0u8; 64];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(all(feature = "curve25519", feature = "deprecated"))]
            #[allow(deprecated)]
            (Codec::X25519Mceliece348864Priv, rng) => {
                // x25519_seed (32) || mceliece_seed (32) = 64 bytes
                let mut seed = [0u8; 64];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(all(feature = "curve25519", feature = "frodokem"))]
            (Codec::X25519Frodokem640AesPriv | Codec::X25519Frodokem640ShakePriv, _) => {
                // x25519_seed (32) || frodokem full secret key
                x25519_frodokem640::generate_private_key(codec)?
            }
            #[cfg(all(feature = "curve25519", feature = "ml-kem"))]
            (Codec::X25519Mlkem768Priv, rng) => {
                // x25519_seed (32) || ml_kem_d (32) || ml_kem_z (32) = 96 bytes
                let mut seed = [0u8; 96];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(all(feature = "curve25519", feature = "mayo"))]
            (Codec::Ed25519Mayo2Priv, rng) => {
                // ed25519_seed (32) || mayo2_seed (24) = 56 bytes
                let mut seed = [0u8; 56];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(all(feature = "curve25519", feature = "ml-dsa"))]
            (Codec::Ed25519Mldsa65Priv, rng) => {
                // ed25519_seed (32) || ml_dsa_seed (32) = 64 bytes
                let mut seed = [0u8; 64];
                rng.fill_bytes(&mut seed);
                Zeroizing::new(seed.to_vec())
            }
            #[cfg(all(feature = "bls12-381", feature = "ml-dsa"))]
            (Codec::Bls12381G1Mldsa65Priv, rng) => {
                // bls_g1_secret (32) || ml_dsa_65_seed (32) = 64 bytes
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(
                    &blsful::Bls12381G1::random_secret_key(&mut *rng).to_be_bytes(),
                );
                let mut mldsa_seed = [0u8; 32];
                rng.fill_bytes(&mut mldsa_seed);
                out.extend_from_slice(&mldsa_seed);
                Zeroizing::new(out)
            }
            #[cfg(all(feature = "bls12-381", feature = "fn-dsa"))]
            (Codec::Bls12381G1Fndsa512Priv, rng) => {
                // bls_g1_secret (32) || fn_dsa_512_signing_key
                let mut out = Vec::new();
                out.extend_from_slice(
                    &blsful::Bls12381G1::random_secret_key(&mut *rng).to_be_bytes(),
                );
                let mut kg = KeyPairGeneratorStandard::default();
                let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
                let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                // Bridge the caller's generator to fn-dsa's rand_core 0.6
                // interface.
                let mut csprng = crate::rng::fn_dsa_csrng(rng);
                kg.keygen(FN_DSA_LOGN_512, &mut csprng, &mut sign_key, &mut vrfy_key);
                out.extend_from_slice(&sign_key);
                Zeroizing::new(out)
            }
            #[cfg(all(feature = "bls12-381", feature = "mayo"))]
            (Codec::Bls12381G1Mayo1Priv | Codec::Bls12381G1Mayo2Priv, rng) => {
                // bls_g1_secret (32) || mayo_seed (24) = 56 bytes
                let mut out = Vec::with_capacity(56);
                out.extend_from_slice(
                    &blsful::Bls12381G1::random_secret_key(&mut *rng).to_be_bytes(),
                );
                let mut mayo_seed = [0u8; 24];
                rng.fill_bytes(&mut mayo_seed);
                out.extend_from_slice(&mayo_seed);
                Zeroizing::new(out)
            }
            #[cfg(all(feature = "curve25519", feature = "fn-dsa"))]
            (Codec::Ed25519Fndsa512Priv, rng) => {
                // ed25519_seed (32) || fn_dsa_512_signing_key
                let mut ed_seed = [0u8; 32];
                rng.fill_bytes(&mut ed_seed);
                let mut kg = KeyPairGeneratorStandard::default();
                let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
                let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                // Bridge the caller's generator to fn-dsa's rand_core 0.6
                // interface.
                let mut csprng = crate::rng::fn_dsa_csrng(rng);
                kg.keygen(FN_DSA_LOGN_512, &mut csprng, &mut sign_key, &mut vrfy_key);
                let mut out = Vec::with_capacity(32 + sign_key.len());
                out.extend_from_slice(&ed_seed);
                out.extend_from_slice(&sign_key);
                Zeroizing::new(out)
            }
            #[cfg(feature = "rsa")]
            (Codec::Rsa2048Priv, _) => {
                // Probe the OS RNG up front so an entropy failure surfaces as an
                // error instead of a panic inside UnwrapErr during keygen.
                rsa::OsRng::check_entropy()
                    .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?;
                let key =
                    ::sad_rsa::RsaPrivateKey::new(&mut rand_core::UnwrapErr(rsa::OsRng), 2048)
                        .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?;
                Zeroizing::new(
                    ::sad_rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&key)
                        .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?
                        .as_bytes()
                        .to_vec(),
                )
            }
            #[cfg(feature = "rsa")]
            (Codec::Rsa3072Priv, _) => {
                rsa::OsRng::check_entropy()
                    .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?;
                let key =
                    ::sad_rsa::RsaPrivateKey::new(&mut rand_core::UnwrapErr(rsa::OsRng), 3072)
                        .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?;
                Zeroizing::new(
                    ::sad_rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&key)
                        .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?
                        .as_bytes()
                        .to_vec(),
                )
            }
            #[cfg(feature = "rsa")]
            (Codec::Rsa4096Priv, _) => {
                rsa::OsRng::check_entropy()
                    .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?;
                let key =
                    ::sad_rsa::RsaPrivateKey::new(&mut rand_core::UnwrapErr(rsa::OsRng), 4096)
                        .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?;
                Zeroizing::new(
                    ::sad_rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&key)
                        .map_err(|e| ConversionsError::SecretKeyFailure(e.to_string()))?
                        .as_bytes()
                        .to_vec(),
                )
            }
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaSha2128FPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Sha2_128f>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaSha2128SPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Sha2_128s>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaSha2192FPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Sha2_192f>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaSha2192SPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Sha2_192s>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaSha2256FPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Sha2_256f>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaSha2256SPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Sha2_256s>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaShake128FPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Shake128f>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaShake128SPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Shake128s>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaShake192FPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Shake192f>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaShake192SPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Shake192s>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaShake256FPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Shake256f>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "slh-dsa")]
            (Codec::SlhDsaShake256SPriv, _) => Zeroizing::new(
                slh_dsa::gen_slh_dsa_key::<::slh_dsa::Shake256s>()
                    .map_err(ConversionsError::SecretKeyFailure)?,
            ),
            #[cfg(feature = "lamport")]
            (
                Codec::LamportSha3256Priv
                | Codec::LamportSha3384Priv
                | Codec::LamportSha3512Priv
                | Codec::LamportSha2256Priv
                | Codec::LamportSha2384Priv
                | Codec::LamportSha2512Priv
                | Codec::LamportBlake2B512Priv
                | Codec::LamportBlake2S256Priv
                | Codec::LamportBlake3256Priv
                | Codec::LamportBlake3512Priv
                | Codec::LamportShake128Priv
                | Codec::LamportShake256Priv,
                rng,
            ) => lamport::generate_private_key(codec, rng)?,
            #[cfg(feature = "lamport")]
            (
                Codec::LamportMerkleSha3256Priv
                | Codec::LamportMerkleSha3384Priv
                | Codec::LamportMerkleSha3512Priv
                | Codec::LamportMerkleSha2256Priv
                | Codec::LamportMerkleSha2384Priv
                | Codec::LamportMerkleSha2512Priv
                | Codec::LamportMerkleBlake2B512Priv
                | Codec::LamportMerkleBlake2S256Priv
                | Codec::LamportMerkleBlake3256Priv
                | Codec::LamportMerkleBlake3512Priv
                | Codec::LamportMerkleShake128Priv
                | Codec::LamportMerkleShake256Priv,
                rng,
            ) => lamport_merkle::generate_private_key_with_depth(codec, 1, rng)?,
            #[cfg(feature = "xmss")]
            (
                Codec::XmssSha210256Priv | Codec::XmssSha216256Priv | Codec::XmssSha220256Priv,
                rng,
            ) => xmss::generate_private_key(codec, rng)?,
            // `Err(..)?` rather than `return Err(..)`: when no key feature is
            // enabled this is the only arm, and a diverging `return` would
            // make everything after the match unreachable
            _ => Err(ConversionsError::UnsupportedCodec(codec))?,
        };
        let mut attributes = Attributes::new();
        attributes.insert(AttrId::KeyData, key_bytes);
        // Merkle-tree Lamport keys embed a mandatory depth byte; a depth-1
        // (capacity 2) tree is the default here, mirroring
        // `new_from_random_bytes_with_depth`.
        #[cfg(feature = "lamport")]
        if Self::lamport_merkle_codec(codec) {
            attributes.insert(AttrId::Depth, Zeroizing::new(vec![1]));
        }
        Ok(Builder {
            codec,
            attributes: Some(attributes),
            ..Default::default()
        })
    }

    /// True when `codec` is a merkle-tree Lamport private key codec.
    #[cfg(feature = "lamport")]
    fn lamport_merkle_codec(codec: Codec) -> bool {
        matches!(
            codec,
            Codec::LamportMerkleSha3256Priv
                | Codec::LamportMerkleSha3384Priv
                | Codec::LamportMerkleSha3512Priv
                | Codec::LamportMerkleSha2256Priv
                | Codec::LamportMerkleSha2384Priv
                | Codec::LamportMerkleSha2512Priv
                | Codec::LamportMerkleBlake2B512Priv
                | Codec::LamportMerkleBlake2S256Priv
                | Codec::LamportMerkleBlake3256Priv
                | Codec::LamportMerkleBlake3512Priv
                | Codec::LamportMerkleShake128Priv
                | Codec::LamportMerkleShake256Priv
        )
    }

    /// new builder for a merkle-tree Lamport key of the given depth (1..=3)
    ///
    /// The depth is validated against the scheme's limit and stamped as the
    /// `depth` attribute on the built key. The tree mint draws its entropy
    /// from `rng`, so two calls with identically-seeded generators produce
    /// the same key.
    #[cfg(feature = "lamport")]
    pub fn new_from_random_bytes_with_depth(
        codec: Codec,
        depth: u8,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        // under the `pqc` profile the 256-bit Merkle-Lamport rows are rejected
        pqc_gate(codec)?;
        if !(1..=3).contains(&depth) {
            return Err(ThresholdError::InvalidThresholdLimit(depth as usize, 3).into());
        }
        let key_bytes = match codec {
            Codec::LamportMerkleSha3256Priv
            | Codec::LamportMerkleSha3384Priv
            | Codec::LamportMerkleSha3512Priv
            | Codec::LamportMerkleSha2256Priv
            | Codec::LamportMerkleSha2384Priv
            | Codec::LamportMerkleSha2512Priv
            | Codec::LamportMerkleBlake2B512Priv
            | Codec::LamportMerkleBlake2S256Priv
            | Codec::LamportMerkleBlake3256Priv
            | Codec::LamportMerkleBlake3512Priv
            | Codec::LamportMerkleShake128Priv
            | Codec::LamportMerkleShake256Priv => {
                lamport_merkle::generate_private_key_with_depth(codec, depth, rng)?
            }
            _ => return Err(ConversionsError::UnsupportedCodec(codec).into()),
        };
        let mut attributes = Attributes::new();
        attributes.insert(AttrId::KeyData, key_bytes);
        attributes.insert(AttrId::Depth, Zeroizing::new(vec![depth]));
        Ok(Builder {
            codec,
            attributes: Some(attributes),
            ..Default::default()
        })
    }

    /// new builder from ssh_key::PublicKey source
    pub fn new_from_ssh_public_key(sshkey: &PublicKey) -> Result<Self, Error> {
        use ssh_key::Algorithm::*;
        match sshkey.algorithm() {
            #[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
            Ecdsa { curve } => {
                use EcdsaCurve::*;
                // SSH stores uncompressed SEC1 points; we store compressed internally
                let (key_bytes, codec) = match curve {
                    #[cfg(feature = "p256")]
                    NistP256 => {
                        if let KeyData::Ecdsa(EcdsaPublicKey::NistP256(point)) = sshkey.key_data() {
                            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes())
                                .map_err(|e| {
                                ConversionsError::PublicKeyFailure(e.to_string())
                            })?;
                            (vk.to_sec1_bytes().to_vec(), Codec::P256Pub)
                        } else {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    }
                    #[cfg(feature = "p384")]
                    NistP384 => {
                        if let KeyData::Ecdsa(EcdsaPublicKey::NistP384(point)) = sshkey.key_data() {
                            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes())
                                .map_err(|e| {
                                ConversionsError::PublicKeyFailure(e.to_string())
                            })?;
                            (vk.to_sec1_bytes().to_vec(), Codec::P384Pub)
                        } else {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    }
                    #[cfg(feature = "p521")]
                    NistP521 => {
                        if let KeyData::Ecdsa(EcdsaPublicKey::NistP521(point)) = sshkey.key_data() {
                            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes())
                                .map_err(|e| {
                                ConversionsError::PublicKeyFailure(e.to_string())
                            })?;
                            let ep = vk.as_affine().to_sec1_point(true);
                            (ep.as_bytes().to_vec(), Codec::P521Pub)
                        } else {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    }
                    #[cfg(not(all(feature = "p256", feature = "p384", feature = "p521")))]
                    _ => {
                        return Err(ConversionsError::UnsupportedAlgorithm(
                            sshkey.algorithm().to_string(),
                        )
                        .into());
                    }
                };
                let mut attributes = Attributes::new();
                attributes.insert(AttrId::KeyData, key_bytes.into());
                Ok(Builder {
                    codec,
                    comment: Some(sshkey.comment().to_string()),
                    attributes: Some(attributes),
                    ..Default::default()
                })
            }
            Other(name) => match name.as_str() {
                #[cfg(feature = "secp256k1")]
                secp256k1::ALGORITHM_NAME => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::Secp256K1Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G1 => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G1Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G1_SHARE => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let key_share = bls12381::KeyShare::try_from(key_bytes.as_ref())?;
                    let identifier: Vec<u8> = key_share.0.0.to_be_bytes().into();
                    let threshold: Vec<u8> = Varuint(key_share.1).into();
                    let limit: Vec<u8> = Varuint(key_share.2).into();
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::ShareIdentifier, identifier.into());
                    attributes.insert(AttrId::Threshold, threshold.into());
                    attributes.insert(AttrId::Limit, limit.into());
                    attributes.insert(AttrId::KeyData, key_share.3.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G1PubShare,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G2 => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G2Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G2_SHARE => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let key_share = bls12381::KeyShare::try_from(key_bytes.as_ref())?;
                    let identifier: Vec<u8> = key_share.0.0.to_be_bytes().into();
                    let threshold: Vec<u8> = Varuint(key_share.1).into();
                    let limit: Vec<u8> = Varuint(key_share.2).into();
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::ShareIdentifier, identifier.into());
                    attributes.insert(AttrId::Threshold, threshold.into());
                    attributes.insert(AttrId::Limit, limit.into());
                    attributes.insert(AttrId::KeyData, key_share.3.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G2PubShare,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                // ML-DSA public keys
                #[cfg(feature = "ml-dsa")]
                ml_dsa::ALGORITHM_NAME_65 => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::MlDsa65Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "ml-dsa")]
                ml_dsa::ALGORITHM_NAME_87 => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::MlDsa87Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                // FN-DSA public keys
                #[cfg(feature = "fn-dsa")]
                fn_dsa::ALGORITHM_NAME_512 => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::FnDsa512Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "fn-dsa")]
                fn_dsa::ALGORITHM_NAME_1024 => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::FnDsa1024Pub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                // SLH-DSA public keys
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_128F => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2128FPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_128S => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2128SPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_192F => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2192FPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_192S => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2192SPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_256F => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2256FPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_256S => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2256SPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_128F => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake128FPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_128S => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake128SPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_192F => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake192FPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_192S => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake192SPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_256F => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake256FPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_256S => {
                    let key_bytes = match sshkey.key_data() {
                        KeyData::Other(pk) => pk.key.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake256SPub,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                s => Err(ConversionsError::UnsupportedAlgorithm(s.to_string()).into()),
            },
            #[cfg(feature = "curve25519")]
            Ed25519 => {
                let key_bytes = match sshkey.key_data() {
                    KeyData::Ed25519(e) => e.0.to_vec(),
                    _ => {
                        return Err(ConversionsError::UnsupportedAlgorithm(
                            sshkey.algorithm().to_string(),
                        )
                        .into());
                    }
                };
                let mut attributes = Attributes::new();
                attributes.insert(AttrId::KeyData, key_bytes.into());
                Ok(Builder {
                    codec: Codec::Ed25519Pub,
                    comment: Some(sshkey.comment().to_string()),
                    attributes: Some(attributes),
                    ..Default::default()
                })
            }
            _ => Err(ConversionsError::UnsupportedAlgorithm(sshkey.algorithm().to_string()).into()),
        }
    }

    /// new builder from ssh_key::PrivateKey source
    pub fn new_from_ssh_private_key(sshkey: &PrivateKey) -> Result<Self, Error> {
        use ssh_key::Algorithm::*;
        match sshkey.algorithm() {
            #[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
            Ecdsa { curve } => {
                use EcdsaCurve::*;
                let (key_bytes, codec) = match curve {
                    #[cfg(feature = "p256")]
                    NistP256 => {
                        if let KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) =
                            sshkey.key_data()
                        {
                            (private.as_slice().to_vec(), Codec::P256Priv)
                        } else {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    }
                    #[cfg(feature = "p384")]
                    NistP384 => {
                        if let KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) =
                            sshkey.key_data()
                        {
                            (private.as_slice().to_vec(), Codec::P384Priv)
                        } else {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    }
                    #[cfg(feature = "p521")]
                    NistP521 => {
                        if let KeypairData::Ecdsa(EcdsaKeypair::NistP521 { private, .. }) =
                            sshkey.key_data()
                        {
                            (private.as_slice().to_vec(), Codec::P521Priv)
                        } else {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    }
                    #[cfg(not(all(feature = "p256", feature = "p384", feature = "p521")))]
                    _ => {
                        return Err(ConversionsError::UnsupportedAlgorithm(
                            sshkey.algorithm().to_string(),
                        )
                        .into());
                    }
                };
                let mut attributes = Attributes::new();
                attributes.insert(AttrId::KeyData, key_bytes.into());
                Ok(Builder {
                    codec,
                    comment: Some(sshkey.comment().to_string()),
                    attributes: Some(attributes),
                    ..Default::default()
                })
            }
            Other(name) => match name.as_str() {
                #[cfg(feature = "secp256k1")]
                secp256k1::ALGORITHM_NAME => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::Secp256K1Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G1 => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G1Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G1_SHARE => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let key_share = bls12381::KeyShare::try_from(key_bytes.as_ref())?;
                    let identifier: Vec<u8> = key_share.0.0.to_be_bytes().into();
                    let threshold: Vec<u8> = Varuint(key_share.1).into();
                    let limit: Vec<u8> = Varuint(key_share.2).into();
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::ShareIdentifier, identifier.into());
                    attributes.insert(AttrId::Threshold, threshold.into());
                    attributes.insert(AttrId::Limit, limit.into());
                    attributes.insert(AttrId::KeyData, key_share.3.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G1PrivShare,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G2 => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G2Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "bls12-381")]
                bls12381::ALGORITHM_NAME_G2_SHARE => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let key_share = bls12381::KeyShare::try_from(key_bytes.as_ref())?;
                    let identifier: Vec<u8> = key_share.0.0.to_be_bytes().into();
                    let threshold: Vec<u8> = Varuint(key_share.1).into();
                    let limit: Vec<u8> = Varuint(key_share.2).into();
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::ShareIdentifier, identifier.into());
                    attributes.insert(AttrId::Threshold, threshold.into());
                    attributes.insert(AttrId::Limit, limit.into());
                    attributes.insert(AttrId::KeyData, key_share.3.into());
                    Ok(Builder {
                        codec: Codec::Bls12381G2PrivShare,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                // ML-DSA private keys
                #[cfg(feature = "ml-dsa")]
                ml_dsa::ALGORITHM_NAME_65 => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::MlDsa65Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "ml-dsa")]
                ml_dsa::ALGORITHM_NAME_87 => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::MlDsa87Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                // FN-DSA private keys
                #[cfg(feature = "fn-dsa")]
                fn_dsa::ALGORITHM_NAME_512 => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::FnDsa512Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "fn-dsa")]
                fn_dsa::ALGORITHM_NAME_1024 => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::FnDsa1024Priv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                // SLH-DSA private keys
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_128F => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2128FPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_128S => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2128SPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_192F => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2192FPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_192S => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2192SPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_256F => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2256FPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHA2_256S => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaSha2256SPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_128F => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake128FPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_128S => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake128SPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_192F => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake192FPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_192S => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake192SPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_256F => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake256FPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                #[cfg(feature = "slh-dsa")]
                slh_dsa::ALGORITHM_NAME_SHAKE_256S => {
                    let key_bytes = match sshkey.key_data() {
                        KeypairData::Other(kp) => kp.private.as_ref().to_vec(),
                        _ => {
                            return Err(ConversionsError::UnsupportedAlgorithm(
                                sshkey.algorithm().to_string(),
                            )
                            .into());
                        }
                    };
                    let mut attributes = Attributes::new();
                    attributes.insert(AttrId::KeyData, key_bytes.into());
                    Ok(Builder {
                        codec: Codec::SlhDsaShake256SPriv,
                        comment: Some(sshkey.comment().to_string()),
                        attributes: Some(attributes),
                        ..Default::default()
                    })
                }
                s => Err(ConversionsError::UnsupportedAlgorithm(s.to_string()).into()),
            },
            #[cfg(feature = "curve25519")]
            Ed25519 => {
                let key_bytes = match sshkey.key_data() {
                    KeypairData::Ed25519(e) => e.private.to_bytes().to_vec(),
                    _ => {
                        return Err(ConversionsError::UnsupportedAlgorithm(
                            sshkey.algorithm().to_string(),
                        )
                        .into());
                    }
                };
                let mut attributes = Attributes::new();
                attributes.insert(AttrId::KeyData, key_bytes.into());
                Ok(Builder {
                    codec: Codec::Ed25519Priv,
                    comment: Some(sshkey.comment().to_string()),
                    attributes: Some(attributes),
                    ..Default::default()
                })
            }
            _ => Err(ConversionsError::UnsupportedAlgorithm(sshkey.algorithm().to_string()).into()),
        }
    }

    /// Create a new [Multikey] from a seed.
    ///
    /// Currently only supports [Codec::Ed25519Priv] seeds.
    pub fn new_from_seed(codec: Codec, seed: &[u8]) -> Result<Self, Error> {
        // the tuple carries the parameters into the arms, so a build whose features
        // gate every arm out still uses them
        match (codec, seed) {
            #[cfg(feature = "curve25519")]
            (Codec::Ed25519Priv, seed) => {
                let keypair =
                    ssh_key::private::Ed25519Keypair::from_seed(seed.try_into().map_err(|_| {
                        ConversionsError::UnsupportedAlgorithm(
                            "Ed25519 seed must be 32 bytes long".to_string(),
                        )
                    })?);
                let private_key = PrivateKey::try_from(KeypairData::Ed25519(keypair))
                    .map_err(|e| ConversionsError::Ssh(e.into()))?;
                Self::new_from_ssh_private_key(&private_key)
            }
            (codec, _) => Err(ConversionsError::UnsupportedCodec(codec).into()),
        }
    }

    /// add an encoding
    pub fn with_base_encoding(mut self, base: Base) -> Self {
        self.base_encoding = Some(base);
        self
    }

    /// add a comment
    pub fn with_comment(mut self, comment: &str) -> Self {
        self.comment = Some(comment.to_string());
        self
    }

    fn with_attribute(mut self, attr: AttrId, data: Vec<u8>) -> Self {
        let mut attributes = self.attributes.unwrap_or_default();
        attributes.insert(attr, data.into());
        self.attributes = Some(attributes);
        self
    }

    /// add in the key bytes directly
    pub fn with_key_bytes(self, bytes: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.with_attribute(AttrId::KeyData, bytes.as_ref().to_vec())
    }

    /// Set the algorithm name attribute of a custom protocol key.
    ///
    /// Stores `name` as UTF-8 bytes under [`AttrId::AlgorithmName`] (code 27).
    /// A sigil-0 custom protocol key (the [`multi_codec::Codec::Identity`]
    /// codec, carrying `AlgorithmName` and `KeyType` per
    /// provenance-specifications#4) has no built-in views, so the
    /// [`crate::views::builder::ViewBuilder`] local-codec factories identify
    /// the key's protocol through this attribute.
    ///
    /// The name is stored as given and the empty string is accepted:
    /// validation of custom-key semantics is future spec work.
    pub fn with_algorithm_name(self, name: &str) -> Self {
        self.with_attribute(AttrId::AlgorithmName, name.as_bytes().to_vec())
    }

    /// Set the key type attribute of a custom protocol key.
    ///
    /// Stores `key_type` as one raw byte under [`AttrId::KeyType`] (code 28).
    /// The byte convention from provenance-specifications#4: absent or 0
    /// means public, 1 means secret.
    ///
    /// The byte is stored unvalidated: validation of custom-key semantics is
    /// future spec work.
    pub fn with_key_type(self, key_type: u8) -> Self {
        self.with_attribute(AttrId::KeyType, vec![key_type])
    }

    /// add in the merkle-tree depth value (one raw byte, 1..=3)
    pub fn with_depth(self, depth: u8) -> Self {
        self.with_attribute(AttrId::Depth, vec![depth])
    }

    /// add in the threshold value
    pub fn with_threshold(self, threshold: usize) -> Self {
        self.with_attribute(AttrId::Threshold, Varuint(threshold).into())
    }

    /// add in the limit value
    pub fn with_limit(self, limit: usize) -> Self {
        self.with_attribute(AttrId::Limit, Varuint(limit).into())
    }

    /// add in the share identifier value
    pub fn with_identifier(self, identifier: &impl AsRef<[u8]>) -> Self {
        self.with_attribute(AttrId::ShareIdentifier, identifier.as_ref().to_vec())
    }

    /// add in the threshold data
    pub fn with_threshold_data(self, tdata: &impl AsRef<[u8]>) -> Self {
        self.with_attribute(AttrId::ThresholdData, tdata.as_ref().to_vec())
    }

    /// Set the disclosure mode for a threshold share being built.
    ///
    /// In `ThresholdDisclosure::Full` mode, t and n are stored as plaintext
    /// attributes (same as `with_threshold()`/`with_limit()`).
    /// In `ThresholdDisclosure::Partial` mode, t is encrypted and n is plaintext.
    /// In `ThresholdDisclosure::FullConfidential` mode, both t and n are encrypted.
    ///
    /// `meta_key` is required for Partial/FullConfidential modes.
    ///
    /// # Errors
    ///
    /// Returns every rejection of the stamp: a threshold or limit above
    /// `multi_sig::MAX_THRESHOLD_PARTICIPANTS` in any mode, a missing meta key
    /// for an encrypted mode, an unavailable meta encryption without the
    /// `chacha20` feature, and an AEAD seal failure. A failed call leaves the
    /// attributes as they were.
    pub fn with_disclosure(
        self,
        mode: threshold_meta::ThresholdDisclosure,
        meta_key: Option<&Multikey>,
        threshold: usize,
        limit: usize,
    ) -> Result<Self, Error> {
        let mut attributes = self.attributes.unwrap_or_default();
        threshold_meta::stamp_disclosure_attrs(&mut attributes, mode, threshold, limit, meta_key)?;
        Ok(Self {
            attributes: Some(attributes),
            ..self
        })
    }

    /// Stamp pre-encrypted threshold metadata directly (advanced use).
    ///
    /// This bypasses the encryption step — the caller has already encrypted the
    /// metadata and provides the ciphertext + cipher info directly.
    pub fn with_encrypted_threshold_meta(
        self,
        mode: threshold_meta::ThresholdDisclosure,
        encrypted_meta: Vec<u8>,
        cipher_info: threshold_meta::ThresholdMetaCipher,
        plaintext_limit: Option<usize>,
    ) -> Self {
        let mut attributes = self.attributes.unwrap_or_default();
        attributes.remove(&AttrId::Threshold);
        attributes.remove(&AttrId::Limit);
        attributes.remove(&AttrId::EncryptedThresholdMeta);
        attributes.remove(&AttrId::ThresholdMetaCipher);
        attributes.remove(&AttrId::ThresholdDisclosure);

        if let Some(n) = plaintext_limit {
            let n_bytes: Vec<u8> = Varuint(n).into();
            attributes.insert(AttrId::Limit, n_bytes.into());
        }
        attributes.insert(AttrId::EncryptedThresholdMeta, encrypted_meta.into());
        attributes.insert(
            AttrId::ThresholdMetaCipher,
            cipher_info.encode_body().into(),
        );
        attributes.insert(
            AttrId::ThresholdDisclosure,
            Zeroizing::new(threshold_meta::ThresholdDisclosure::encode_into(&mode)),
        );
        Self {
            attributes: Some(attributes),
            ..self
        }
    }

    /// add a key share
    pub fn add_key_share(mut self, share: &Multikey) -> Self {
        let mut shares = self.shares.unwrap_or_default();
        shares.push(share.clone());
        self.shares = Some(shares);
        self
    }

    /// build a base encoded multikey
    pub fn try_build_encoded(self) -> Result<EncodedMultikey, Error> {
        let encoded = BaseEncoded::new(
            self.base_encoding
                .unwrap_or_else(Multikey::preferred_encoding),
            self.try_build()?,
        )
        .map_err(multi_util::Error::from)
        .map_err(Error::from)?;
        Ok(encoded)
    }

    /// build a key using key bytes
    pub fn try_build(self) -> Result<Multikey, Error> {
        let codec = self.codec;
        let comment = self.comment.unwrap_or_default();
        let attributes = self.attributes.unwrap_or_default();
        let mut mk = Multikey {
            codec,
            comment,
            attributes,
        };
        if let Some(shares) = self.shares {
            for share in &shares {
                mk = {
                    let tv = crate::views::dispatch::dispatch_threshold_view(&mk)?;
                    tv.add_share(share)?
                };
            }
            Ok(mk)
        } else {
            Ok(mk)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── MK-21 ───────────────────────────────────────────────────────────────

    /// `==` and `ct_eq` agree on equal keys, and on keys that differ in
    /// codec, comment, or one attribute (MK-21)
    #[test]
    fn test_multikey_equality_matches_ct_eq() {
        let a = Builder::new(Codec::Identity)
            .with_comment("mk21 equality")
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();

        // equal keys: both comparisons answer true
        assert_eq!(a, a.clone(), "equal keys compare equal");
        assert!(
            bool::from(a.ct_eq(&a.clone())),
            "ct_eq agrees on equal keys"
        );

        // keys that differ in the codec
        let mut b = a.clone();
        b.codec = Codec::Nonce;
        assert_ne!(a, b, "keys that differ in codec compare unequal");
        assert!(
            !bool::from(a.ct_eq(&b)),
            "ct_eq agrees on keys that differ in codec"
        );

        // keys that differ in the comment
        let mut c = a.clone();
        c.comment = "other".to_string();
        assert_ne!(a, c, "keys that differ in comment compare unequal");
        assert!(
            !bool::from(a.ct_eq(&c)),
            "ct_eq agrees on keys that differ in comment"
        );

        // keys that differ in one attribute
        let mut d = a.clone();
        d.attributes
            .insert(AttrId::Threshold, Zeroizing::new(Varuint(3usize).into()));
        assert_ne!(a, d, "keys that differ in one attribute compare unequal");
        assert!(
            !bool::from(a.ct_eq(&d)),
            "ct_eq agrees on keys that differ in one attribute"
        );
    }

    /// the allocation-free encoder produces exactly the bytes of the
    /// field-by-field `Vec` encoding, including multi-byte varint lengths
    #[test]
    fn test_encode_matches_reference_layout() {
        let comment = "c".repeat(200);
        let mk = Builder::new(Codec::Identity)
            .with_comment(&comment)
            .with_key_bytes(&[7u8; 300])
            .with_algorithm_name("reference-layout")
            .try_build()
            .unwrap();
        let mut want: Vec<u8> = crate::payload::codec_body(SIGIL);
        want.extend(crate::payload::codec_body(mk.codec));
        want.extend(Vec::<u8>::from(
            Varbytes::try_new(comment.into_bytes()).expect("the comment is within the default cap"),
        ));
        want.extend(Vec::<u8>::from(Varuint(mk.attributes.len())));
        for (id, attr) in &mk.attributes {
            want.extend(Vec::<u8>::from(*id));
            want.extend(Vec::<u8>::from(
                Varbytes::try_new(attr.to_vec()).expect("the attribute is within the default cap"),
            ));
        }
        assert_eq!(Vec::<u8>::from(&mk), want);
        assert_eq!(Multikey::try_from(want.as_slice()).unwrap(), mk);
    }
    #[cfg(any(
        feature = "bls12-381",
        feature = "curve25519",
        feature = "fn-dsa",
        feature = "ml-dsa",
        all(feature = "slh-dsa", feature = "slow-tests")
    ))]
    use crate::ViewBuilder;
    #[cfg(any(
        feature = "bls12-381",
        feature = "fn-dsa",
        feature = "ml-dsa",
        all(feature = "slh-dsa", feature = "slow-tests")
    ))]
    use multi_sig::EncodedMultisig;
    #[cfg(all(feature = "curve25519", not(feature = "pqc")))]
    use ssh_key::private::Ed25519Keypair;

    #[cfg(feature = "fn-dsa")]
    #[test]
    fn test_fn_dsa_random() {
        for codec in FN_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_comment("test key")
                .try_build()
                .unwrap();
            let (vpk, epk) = {
                let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                let pk = conv.to_public_key().unwrap();
                (
                    Vec::<u8>::from(&pk),
                    EncodedMultikey::new(Base::Base16Lower, pk)
                        .expect("Base16Lower is representable"),
                )
            };
            println!("encoded pubkey: {}: {}", codec, epk);
            println!("encoded pubkey v: {}: {}", codec, hex::encode(vpk));
            println!(
                "encoded privkey v: {}: {}",
                codec,
                hex::encode(Vec::<u8>::from(&mk))
            );
            println!(
                "encoded privkey: {}: {}",
                codec,
                EncodedMultikey::new(Base::Base16Lower, mk).expect("Base16Lower is representable")
            );
        }
    }

    #[cfg(feature = "fn-dsa")]
    #[test]
    fn test_fn_dsa_encoded_random() {
        for codec in FN_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_base_encoding(Base::Base32Lower)
                .with_comment("test key")
                .try_build_encoded()
                .unwrap();
            let s = mk.to_string();
            assert_eq!(mk, EncodedMultikey::try_from(s.as_str()).unwrap());
        }
    }

    #[cfg(feature = "fn-dsa")]
    #[test]
    fn test_fn_dsa_signing_detached_roundtrip() {
        for codec in FN_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_comment("test key")
                .try_build()
                .unwrap();

            let attr = ViewBuilder::new(&mk).attr().build().unwrap();
            assert!(!attr.is_encrypted());
            assert!(!attr.is_public_key());
            assert!(attr.is_secret_key());
            let kd = ViewBuilder::new(&mk).data().build().unwrap();
            assert!(kd.key_bytes().is_ok());
            assert!(kd.secret_bytes().is_ok());
            let conv = ViewBuilder::new(&mk).conv().build().unwrap();
            let pk = EncodedMultikey::new(Base::Base16Lower, conv.to_public_key().unwrap())
                .expect("Base16Lower is representable");
            println!("{} pubkey: {}", codec, pk);

            let msg = b"for great justice, move every zig!";

            let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
            let signature = signmk.sign(msg, false, None).unwrap();
            let sig = EncodedMultisig::new(Base::Base16Lower, signature.clone())
                .expect("Base16Lower is representable");
            println!("signature: {}", sig);

            let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
            assert!(verifymk.verify(&signature, Some(msg.as_slice())).is_ok());
        }
    }

    #[cfg(feature = "fn-dsa")]
    #[test]
    fn test_fn_dsa_signing_merged_roundtrip() {
        for codec in FN_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_comment("test key")
                .try_build()
                .unwrap();

            let attr = ViewBuilder::new(&mk).attr().build().unwrap();
            assert!(!attr.is_encrypted());
            assert!(!attr.is_public_key());
            assert!(attr.is_secret_key());
            let kd = ViewBuilder::new(&mk).data().build().unwrap();
            assert!(kd.key_bytes().is_ok());
            assert!(kd.secret_bytes().is_ok());

            let msg =
                hex::decode("8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682")
                    .unwrap();

            let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
            let signature = signmk.sign(&msg, true, None).unwrap();

            // make sure the message is stored correctly in the signature
            assert_eq!(signature.message, msg);

            let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
            assert!(verifymk.verify(&signature, None).is_ok());
        }
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn test_ml_dsa_random() {
        for codec in ML_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_comment("test key")
                .try_build()
                .unwrap();
            let (vpk, epk) = {
                let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                let pk = conv.to_public_key().unwrap();
                (
                    Vec::<u8>::from(&pk),
                    EncodedMultikey::new(Base::Base16Lower, pk)
                        .expect("Base16Lower is representable"),
                )
            };
            println!("encoded pubkey: {}: {}", codec, epk);
            println!("encoded pubkey v: {}: {}", codec, hex::encode(vpk));
            println!(
                "encoded privkey v: {}: {}",
                codec,
                hex::encode(Vec::<u8>::from(&mk))
            );
            println!(
                "encoded privkey: {}: {}",
                codec,
                EncodedMultikey::new(Base::Base16Lower, mk).expect("Base16Lower is representable")
            );
        }
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn test_ml_dsa_encoded_random() {
        for codec in ML_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_base_encoding(Base::Base32Lower)
                .with_comment("test key")
                .try_build_encoded()
                .unwrap();
            let s = mk.to_string();
            assert_eq!(mk, EncodedMultikey::try_from(s.as_str()).unwrap());
        }
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn test_ml_dsa_signing_detached_roundtrip() {
        // ML-DSA signing allocates large key/signature buffers on the stack;
        // run on a 16 MiB stack to avoid overflowing the default test-thread
        // stack (matches `test_slh_dsa_signing_codec`).
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                for codec in ML_DSA_KEY_CODECS {
                    let mut rng = rand::rng();
                    let mk = Builder::new_from_random_bytes(codec, &mut rng)
                        .unwrap()
                        .with_comment("test key")
                        .try_build()
                        .unwrap();

                    let attr = ViewBuilder::new(&mk).attr().build().unwrap();
                    assert!(!attr.is_encrypted());
                    assert!(!attr.is_public_key());
                    assert!(attr.is_secret_key());
                    let kd = ViewBuilder::new(&mk).data().build().unwrap();
                    assert!(kd.key_bytes().is_ok());
                    assert!(kd.secret_bytes().is_ok());
                    let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                    let pk = EncodedMultikey::new(Base::Base16Lower, conv.to_public_key().unwrap())
                        .expect("Base16Lower is representable");
                    println!("{} pubkey: {}", codec, pk);

                    let msg = b"for great justice, move every zig!";

                    let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
                    let signature = signmk.sign(msg, false, None).unwrap();
                    let sig = EncodedMultisig::new(Base::Base16Lower, signature.clone())
                        .expect("Base16Lower is representable");
                    println!("signature: {}", sig);

                    let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
                    assert!(verifymk.verify(&signature, Some(msg.as_slice())).is_ok());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn test_ml_dsa_signing_merged_roundtrip() {
        // ML-DSA signing allocates large key/signature buffers on the stack;
        // run on a 16 MiB stack to avoid overflowing the default test-thread
        // stack (matches `test_slh_dsa_signing_codec`).
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                for codec in ML_DSA_KEY_CODECS {
                    let mut rng = rand::rng();
                    let mk = Builder::new_from_random_bytes(codec, &mut rng)
                        .unwrap()
                        .with_comment("test key")
                        .try_build()
                        .unwrap();

                    let attr = ViewBuilder::new(&mk).attr().build().unwrap();
                    assert!(!attr.is_encrypted());
                    assert!(!attr.is_public_key());
                    assert!(attr.is_secret_key());
                    let kd = ViewBuilder::new(&mk).data().build().unwrap();
                    assert!(kd.key_bytes().is_ok());
                    assert!(kd.secret_bytes().is_ok());

                    let msg = hex::decode(
                        "8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682",
                    )
                    .unwrap();

                    let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
                    let signature = signmk.sign(&msg, true, None).unwrap();

                    // make sure the message is stored correctly in the signature
                    assert_eq!(signature.message, msg);

                    let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
                    assert!(verifymk.verify(&signature, None).is_ok());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(all(feature = "slh-dsa", feature = "slow-tests"))]
    #[test]
    fn test_slh_dsa_random() {
        for codec in SLH_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_comment("test key")
                .try_build()
                .unwrap();
            let (vpk, epk) = {
                let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                let pk = conv.to_public_key().unwrap();
                (
                    Vec::<u8>::from(&pk),
                    EncodedMultikey::new(Base::Base16Lower, pk)
                        .expect("Base16Lower is representable"),
                )
            };
            println!("encoded pubkey: {}: {}", codec, epk);
            println!("encoded pubkey v: {}: {}", codec, hex::encode(vpk));
            println!(
                "encoded privkey v: {}: {}",
                codec,
                hex::encode(Vec::<u8>::from(&mk))
            );
            println!(
                "encoded privkey: {}: {}",
                codec,
                EncodedMultikey::new(Base::Base16Lower, mk).expect("Base16Lower is representable")
            );
        }
    }

    #[cfg(all(feature = "slh-dsa", feature = "slow-tests"))]
    #[test]
    fn test_slh_dsa_encoded_random() {
        for codec in SLH_DSA_KEY_CODECS {
            let mut rng = rand::rng();
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .with_base_encoding(Base::Base32Lower)
                .with_comment("test key")
                .try_build_encoded()
                .unwrap();
            let s = mk.to_string();
            assert_eq!(mk, EncodedMultikey::try_from(s.as_str()).unwrap());
        }
    }

    #[cfg(all(feature = "slh-dsa", feature = "slow-tests"))]
    #[test]
    fn test_slh_dsa_signing_detached_roundtrip() {
        // SLH-DSA signing uses large stack buffers internally (Merkle trees, WOTS+).
        // Spawn a thread with a larger stack to avoid overflow.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                for codec in SLH_DSA_KEY_CODECS {
                    let mut rng = rand::rng();
                    let mk = Builder::new_from_random_bytes(codec, &mut rng)
                        .unwrap()
                        .with_comment("test key")
                        .try_build()
                        .unwrap();

                    let attr = ViewBuilder::new(&mk).attr().build().unwrap();
                    assert!(!attr.is_encrypted());
                    assert!(!attr.is_public_key());
                    assert!(attr.is_secret_key());
                    let kd = ViewBuilder::new(&mk).data().build().unwrap();
                    assert!(kd.key_bytes().is_ok());
                    assert!(kd.secret_bytes().is_ok());
                    let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                    let pk = EncodedMultikey::new(Base::Base16Lower, conv.to_public_key().unwrap())
                        .expect("Base16Lower is representable");
                    println!("{} pubkey: {}", codec, pk);

                    let msg = b"for great justice, move every zig!";

                    let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
                    let signature = signmk.sign(msg, false, None).unwrap();
                    let sig = EncodedMultisig::new(Base::Base16Lower, signature.clone())
                        .expect("Base16Lower is representable");
                    println!("signature: {}", sig);

                    let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
                    assert!(verifymk.verify(&signature, Some(msg.as_slice())).is_ok());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(all(feature = "slh-dsa", feature = "slow-tests"))]
    #[test]
    fn test_slh_dsa_signing_merged_roundtrip() {
        // SLH-DSA signing uses large stack buffers internally (Merkle trees, WOTS+).
        // Spawn a thread with a larger stack to avoid overflow.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                for codec in SLH_DSA_KEY_CODECS {
                    let mut rng = rand::rng();
                    let mk = Builder::new_from_random_bytes(codec, &mut rng)
                        .unwrap()
                        .with_comment("test key")
                        .try_build()
                        .unwrap();

                    let attr = ViewBuilder::new(&mk).attr().build().unwrap();
                    assert!(!attr.is_encrypted());
                    assert!(!attr.is_public_key());
                    assert!(attr.is_secret_key());
                    let kd = ViewBuilder::new(&mk).data().build().unwrap();
                    assert!(kd.key_bytes().is_ok());
                    assert!(kd.secret_bytes().is_ok());

                    let msg = hex::decode(
                        "8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682",
                    )
                    .unwrap();

                    let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
                    let signature = signmk.sign(&msg, true, None).unwrap();

                    // make sure the message is stored correctly in the signature
                    assert_eq!(signature.message, msg);

                    let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
                    assert!(verifymk.verify(&signature, None).is_ok());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "bls12-381")]
    #[test]
    fn test_bls_key_combine() {
        let mut rng = rand::rng();
        let mk1 = Builder::new_from_random_bytes(Codec::Bls12381G1Priv, &mut rng)
            .unwrap()
            .with_comment("test key")
            .try_build()
            .unwrap();
        assert_eq!("test key".to_string(), mk1.comment);

        let tv = ViewBuilder::new(&mk1).threshold().build().unwrap();
        let shares = tv.split(3, 4).unwrap();
        assert_eq!(4, shares.len());
        for share in &shares {
            assert_eq!("test key".to_string(), share.comment);
        }

        let msg = hex::decode("8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682")
            .unwrap();

        let signmk = ViewBuilder::new(&shares[0]).sign().build().unwrap();
        let signature = signmk.sign(&msg, false, Some(2_u8)).unwrap();
        let ms: EncodedMultisig =
            BaseEncoded::new(Base::Base32Z, signature).expect("Base32Z is representable");
        let s = ms.to_string();
        println!("Bls Sig Share: {}", s);

        let mut builder = Builder::new(Codec::Bls12381G1Priv).with_comment("test key");
        for share in &shares {
            builder = builder.add_key_share(share);
        }
        let mk2 = builder.try_build().unwrap();
        assert_eq!("test key".to_string(), mk2.comment);

        let av = ViewBuilder::new(&mk2).threshold_attr().build().unwrap();
        assert_eq!(3, av.threshold().unwrap());
        assert_eq!(4, av.limit().unwrap());

        let tv = ViewBuilder::new(&mk2).threshold().build().unwrap();
        let mk3 = tv.combine().unwrap();
        assert_eq!("test key".to_string(), mk3.comment);

        assert_eq!(mk1, mk3);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "bls12-381")]
    #[test]
    fn test_bls_share_ssh_key_roundtrip() {
        let mut rng = rand::rng();
        let mk = Builder::new_from_random_bytes(Codec::Bls12381G1Priv, &mut rng)
            .unwrap()
            .with_comment("test key")
            .try_build()
            .unwrap();
        let tv = ViewBuilder::new(&mk).threshold().build().unwrap();
        let sk1 = { tv.split(3, 4).unwrap()[0].clone() };

        assert_eq!(Codec::Bls12381G1PrivShare, sk1.codec);
        let cv = ViewBuilder::new(&sk1).conv().build().unwrap();
        let public_key = cv.to_ssh_public_key().unwrap();
        let private_key = cv.to_ssh_private_key().unwrap();

        let pk1 = cv.to_public_key().unwrap();
        let cv = ViewBuilder::new(&pk1).conv().build().unwrap();
        assert_eq!(public_key, cv.to_ssh_public_key().unwrap());

        let sk2 = Builder::new_from_ssh_private_key(&private_key)
            .unwrap()
            .try_build()
            .unwrap();
        assert_eq!(sk1, sk2);
        let pk2 = Builder::new_from_ssh_public_key(&public_key)
            .unwrap()
            .try_build()
            .unwrap();
        assert_eq!(pk1, pk2);
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_from_ssh_pubkey() {
        let mut rng = rand::rng();
        let kp = KeypairData::Ed25519(Ed25519Keypair::random(&mut rng));
        let sk = PrivateKey::new(kp, "test key").unwrap();

        // build a multikey from the public key
        let mk = Builder::new_from_ssh_public_key(sk.public_key())
            .unwrap()
            .try_build()
            .unwrap();

        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec, Codec::Ed25519Pub);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(attr.is_public_key());
        assert!(!attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_err()); // public key
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_from_ssh_privkey() {
        let mut rng = rand::rng();
        let kp = KeypairData::Ed25519(Ed25519Keypair::random(&mut rng));
        let sk = PrivateKey::new(kp, "test key").unwrap();

        let mk = Builder::new_from_ssh_private_key(&sk)
            .unwrap()
            .try_build()
            .unwrap();

        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec(), Codec::Ed25519Priv);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(!attr.is_public_key());
        assert!(attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_ok());
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_pub_from_string() {
        let s = "fba24ed010874657374206b6579010120f9ddcd5118319cc69e6985ef3f4ee3b6c591d46255e1ae5569c8662111b7d3c2".to_string();
        let mk = EncodedMultikey::try_from(s.as_str()).unwrap();
        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec(), Codec::Ed25519Pub);
        assert_eq!(mk.encoding(), Base::Base16Lower);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(attr.is_public_key());
        assert!(!attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_err()); // public key
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_priv_from_string() {
        let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04".to_string();
        let mk = EncodedMultikey::try_from(s.as_str()).unwrap();
        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec(), Codec::Ed25519Priv);
        assert_eq!(mk.encoding(), Base::Base16Lower);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(!attr.is_public_key());
        assert!(attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_ok());
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_pub_from_vec() {
        let b = hex::decode("ba24ed010874657374206b6579010120f9ddcd5118319cc69e6985ef3f4ee3b6c591d46255e1ae5569c8662111b7d3c2").unwrap();
        let mk = Multikey::try_from(b.as_slice()).unwrap();
        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec(), Codec::Ed25519Pub);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(attr.is_public_key());
        assert!(!attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_err()); // public key
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_priv_from_vec() {
        let b = hex::decode("ba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04").unwrap();
        let mk = Multikey::try_from(b.as_slice()).unwrap();
        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec(), Codec::Ed25519Priv);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(!attr.is_public_key());
        assert!(attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_ok());
    }

    #[test]
    fn test_null() {
        let mk1 = Multikey::null();
        assert!(mk1.is_null());
        let mk2 = Multikey::default();
        assert_eq!(mk1, mk2);
        assert!(mk2.is_null());
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn test_from_seed() {
        let seed = hex::decode("f9ddcd5118319cc69e6985ef3f4ee3b6c591d46255e1ae5569c8662111b7d3c2")
            .unwrap();
        let mk = Builder::new_from_seed(Codec::Ed25519Priv, seed.as_slice())
            .unwrap()
            .with_comment("test key")
            .try_build()
            .unwrap();
        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert_eq!(mk.codec(), Codec::Ed25519Priv);
        assert_eq!(mk.comment, "test key".to_string());
        assert!(!attr.is_encrypted());
        assert!(!attr.is_public_key());
        assert!(attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_ok());
    }

    #[cfg(feature = "curve25519")]
    #[test]
    fn test_too_many_attributes_rejected() {
        use multi_trait::EncodeInto;
        // Craft a multikey that claims more than MAX_ATTRIBUTES attributes.
        let mut bad = Vec::new();
        let sigil_bytes: Vec<u8> = crate::payload::codec_body(Codec::Multikey);
        bad.extend(sigil_bytes); // sigil
        let codec_bytes: Vec<u8> = crate::payload::codec_body(Codec::Ed25519Priv);
        bad.extend(codec_bytes); // codec
        let msg =
            Varbytes::try_new(Vec::new()).expect("the empty vector is within the default cap");
        bad.extend(msg.encode_into()); // empty comment
        bad.extend(Varuint(MAX_ATTRIBUTES + 1).encode_into()); // too many attrs

        let result = Multikey::try_from(bad.as_slice());
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::TooManyAttributes(n, max) => {
                assert_eq!(n, MAX_ATTRIBUTES + 1);
                assert_eq!(max, MAX_ATTRIBUTES);
            }
            e => panic!("Expected TooManyAttributes, got: {e:?}"),
        }
    }

    #[cfg(feature = "curve25519")]
    #[test]
    fn test_valid_roundtrip_with_caps() {
        // Sanity: a well-formed multikey still round-trips with the caps.
        let mk = Builder::new(Codec::Ed25519Pub)
            .with_key_bytes(&[0u8; 32])
            .try_build()
            .unwrap();
        let v = Vec::<u8>::from(&mk);
        let mk2 = Multikey::try_from(v.as_slice()).unwrap();
        assert_eq!(mk, mk2);
    }

    /// tests that walk every key codec in [`KEY_CODECS`]
    #[cfg(all(
        feature = "bls12-381",
        feature = "curve25519",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "secp256k1"
    ))]
    mod key_codecs {
        use super::*;
        #[cfg(all(feature = "bcrypt", feature = "chacha20"))]
        #[test]
        fn test_encryption_roundtrip() {
            use crate::{cipher, kdf};
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk1 = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();

                let attr = ViewBuilder::new(&mk1).attr().build().unwrap();
                assert!(!attr.is_encrypted());
                assert!(!attr.is_public_key());
                assert!(attr.is_secret_key());
                let kd = ViewBuilder::new(&mk1).data().build().unwrap();
                assert!(kd.key_bytes().is_ok());
                assert!(kd.secret_bytes().is_ok());

                let mk2 = {
                    let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
                        .with_random_salt(kdf::SALT_LENGTH, &mut rng)
                        .with_rounds(16)
                        .try_build()
                        .unwrap();
                    let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
                        .with_random_nonce(::chacha20::Nonce::default().len(), &mut rng)
                        .try_build()
                        .unwrap();
                    // get the kdf view on the cipher multikey so we can generate a
                    // new cipher multikey with the same parameters and the generated key
                    let kdf = ViewBuilder::new(&ciphermk).kdf(&kdfmk).build().unwrap();
                    // derive a key from the passphrase and add it to the cipher multikey
                    let ciphermk = kdf
                        .derive_key(b"for great justice, move every zig!")
                        .unwrap();
                    // get the cipher view on the unencrypted ed25519 secret key so
                    // that we can create a new ed25519 secret key with an encrypted
                    // key and the kdf and cipher attributes and data
                    let cipher = ViewBuilder::new(&mk1).cipher(&ciphermk).build().unwrap();
                    // encrypt the multikey using the cipher

                    cipher.encrypt().unwrap()
                };

                let attr = ViewBuilder::new(&mk2).attr().build().unwrap();
                assert!(attr.is_encrypted());
                assert!(!attr.is_public_key());
                assert!(attr.is_secret_key());
                let kd = ViewBuilder::new(&mk2).data().build().unwrap();
                assert!(kd.key_bytes().is_ok());
                assert!(kd.secret_bytes().is_err()); // encrypted key

                let mk3 = {
                    let kdfmk = kdf::Builder::default()
                        .try_from_multikey(&mk2)
                        .unwrap()
                        .try_build()
                        .unwrap();
                    let ciphermk = cipher::Builder::default()
                        .try_from_multikey(&mk2)
                        .unwrap()
                        .try_build()
                        .unwrap();
                    // get the kdf view
                    let kdf = ViewBuilder::new(&ciphermk).kdf(&kdfmk).build().unwrap();
                    // derive a key from the passphrase and add it to the cipher multikey
                    let ciphermk = kdf
                        .derive_key(b"for great justice, move every zig!")
                        .unwrap();
                    // get the cipher view
                    let cipher = ViewBuilder::new(&mk2).cipher(&ciphermk).build().unwrap();
                    // decrypt the multikey using the cipher

                    cipher.decrypt().unwrap()
                };

                let attr = ViewBuilder::new(&mk3).attr().build().unwrap();
                assert!(!attr.is_encrypted());
                assert!(!attr.is_public_key());
                assert!(attr.is_secret_key());
                let kd = ViewBuilder::new(&mk3).data().build().unwrap();
                assert!(kd.key_bytes().is_ok());
                assert!(kd.secret_bytes().is_ok());

                // ensure the round trip worked
                assert_eq!(mk1, mk3);
            }
        }

        #[test]
        fn test_random() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();
                let (vpk, epk) = {
                    let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                    let pk = conv.to_public_key().unwrap();
                    (
                        Vec::<u8>::from(&pk),
                        EncodedMultikey::new(Base::Base16Lower, pk)
                            .expect("Base16Lower is representable"),
                    )
                };
                println!("encoded pubkey: {}: {}", codec, epk);
                println!("encoded pubkey v: {}: {}", codec, hex::encode(vpk));
                println!(
                    "encoded privkey v: {}: {}",
                    codec,
                    hex::encode(Vec::<u8>::from(&mk))
                );
                println!(
                    "encoded privkey: {}: {}",
                    codec,
                    EncodedMultikey::new(Base::Base16Lower, mk)
                        .expect("Base16Lower is representable")
                );
            }
        }
        #[test]
        fn test_encoded_random() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_base_encoding(Base::Base32Lower)
                    .with_comment("test key")
                    .try_build_encoded()
                    .unwrap();
                let s = mk.to_string();
                assert_eq!(mk, EncodedMultikey::try_from(s.as_str()).unwrap());
            }
        }
        #[test]
        fn test_random_public_ssh_key_roundtrip() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();
                let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                let pk = conv.to_public_key().unwrap();
                let ssh_key = conv.to_ssh_public_key().unwrap();
                let mk2 = Builder::new_from_ssh_public_key(&ssh_key)
                    .unwrap()
                    .try_build()
                    .unwrap();
                assert_eq!(pk, mk2);
            }
        }
        #[test]
        fn test_random_private_ssh_key_roundtrip() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();
                let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                let ssh_key = conv.to_ssh_private_key().unwrap();
                let mk2 = Builder::new_from_ssh_private_key(&ssh_key)
                    .unwrap()
                    .try_build()
                    .unwrap();
                assert_eq!(mk, mk2);
            }
        }
        #[test]
        fn test_ssh_key_roundtrip() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let sk1 = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();
                let cv = ViewBuilder::new(&sk1).conv().build().unwrap();
                let public_key = cv.to_ssh_public_key().unwrap();
                let private_key = cv.to_ssh_private_key().unwrap();

                let pk1 = cv.to_public_key().unwrap();
                let cv = ViewBuilder::new(&pk1).conv().build().unwrap();
                assert_eq!(public_key, cv.to_ssh_public_key().unwrap());

                let sk2 = Builder::new_from_ssh_private_key(&private_key)
                    .unwrap()
                    .try_build()
                    .unwrap();
                assert_eq!(sk1, sk2);
                let pk2 = Builder::new_from_ssh_public_key(&public_key)
                    .unwrap()
                    .try_build()
                    .unwrap();
                assert_eq!(pk1, pk2);
            }
        }
        #[test]
        fn test_signing_detached_roundtrip() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();

                let attr = ViewBuilder::new(&mk).attr().build().unwrap();
                assert!(!attr.is_encrypted());
                assert!(!attr.is_public_key());
                assert!(attr.is_secret_key());
                let kd = ViewBuilder::new(&mk).data().build().unwrap();
                assert!(kd.key_bytes().is_ok());
                assert!(kd.secret_bytes().is_ok());
                let conv = ViewBuilder::new(&mk).conv().build().unwrap();
                let pk = EncodedMultikey::new(Base::Base16Lower, conv.to_public_key().unwrap())
                    .expect("Base16Lower is representable");
                println!("{} pubkey: {}", codec, pk);

                let msg = b"for great justice, move every zig!";

                let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
                let signature = if codec == Codec::Bls12381G1Priv || codec == Codec::Bls12381G2Priv
                {
                    signmk.sign(msg, false, Some(2_u8)).unwrap()
                } else {
                    signmk.sign(msg, false, None).unwrap()
                };
                let sig = EncodedMultisig::new(Base::Base16Lower, signature.clone())
                    .expect("Base16Lower is representable");
                println!("signature: {}", sig);

                let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
                assert!(verifymk.verify(&signature, Some(msg.as_slice())).is_ok());
            }
        }
        #[test]
        fn test_signing_merged_roundtrip() {
            for codec in KEY_CODECS {
                let mut rng = rand::rng();
                let mk = Builder::new_from_random_bytes(codec, &mut rng)
                    .unwrap()
                    .with_comment("test key")
                    .try_build()
                    .unwrap();

                let attr = ViewBuilder::new(&mk).attr().build().unwrap();
                assert!(!attr.is_encrypted());
                assert!(!attr.is_public_key());
                assert!(attr.is_secret_key());
                let kd = ViewBuilder::new(&mk).data().build().unwrap();
                assert!(kd.key_bytes().is_ok());
                assert!(kd.secret_bytes().is_ok());

                let msg =
                    hex::decode("8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682")
                        .unwrap();

                let signmk = ViewBuilder::new(&mk).sign().build().unwrap();
                let signature = if codec == Codec::Bls12381G1Priv || codec == Codec::Bls12381G2Priv
                {
                    signmk.sign(&msg, true, Some(2_u8)).unwrap()
                } else {
                    signmk.sign(&msg, true, None).unwrap()
                };

                // make sure the message is stored correctly in the signature
                assert_eq!(signature.message, msg);

                let verifymk = ViewBuilder::new(&mk).verify().build().unwrap();
                assert!(verifymk.verify(&signature, None).is_ok());
            }
        }
    }

    /// Under the `pqc` profile key generation rejects every excluded codec
    /// with `AttributesError::UnsupportedCodec`, a classical key's views
    /// refuse to dispatch, and the post-quantum schemes with the
    /// 384/512-bit hash-based families still generate.
    #[cfg(feature = "pqc")]
    #[test]
    fn test_pqc_rejects_excluded_codecs() {
        let banned = pqc_banned_keygen_codecs();
        for codec in banned {
            let mut rng = rand::rng();
            let Some(err) = Builder::new_from_random_bytes(codec, &mut rng).err() else {
                panic!("{codec} must reject under the pqc profile")
            };
            assert!(
                matches!(err, Error::Attributes(AttributesError::UnsupportedCodec(_))),
                "{codec} must reject with UnsupportedCodec under pqc, got {err:?}"
            );
        }

        // view dispatch refuses a classical key too: build one from raw
        // bytes (the builder itself is not gated) and dispatch every view
        let mk = Builder::new(Codec::Ed25519Priv)
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();
        assert!(ViewBuilder::new(&mk).attr().build().is_err());
        assert!(ViewBuilder::new(&mk).data().build().is_err());
        assert!(ViewBuilder::new(&mk).conv().build().is_err());
        assert!(ViewBuilder::new(&mk).fingerprint().build().is_err());
        assert!(ViewBuilder::new(&mk).sign().build().is_err());
        assert!(ViewBuilder::new(&mk).threshold().build().is_err());
        assert!(ViewBuilder::new(&mk).verify().build().is_err());
        assert!(ViewBuilder::new(&mk).merkle_state().build().is_err());

        // a deserialized fixture key refuses the seal and open views too, and
        // the gate runs first: the not-encryption-key fallback of those arms
        // never fires, so the `UnsupportedCodec` error surfaces unchanged. The
        // X25519 fixtures carry the RFC 7748 Alice test vectors; the KEM
        // hybrid material is fixture filler at the scheme key length because
        // the refusal never parses the key
        for (codec, material) in [
            (
                Codec::X25519Pub,
                hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                    .unwrap(),
            ),
            (
                Codec::X25519Priv,
                hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                    .unwrap(),
            ),
            // the ML-KEM 768 hybrid public key: 32 X25519 + 1184 ML-KEM bytes
            (Codec::X25519Mlkem768Pub, vec![7u8; 1216]),
            // the FrodoKEM 640 AES hybrid public key: 32 X25519 + 9616 bytes
            (Codec::X25519Frodokem640AesPub, vec![7u8; 9648]),
        ] {
            let wire = fixture_wire_bytes(codec, &material);
            let (mk, rest) = Multikey::try_decode_from(wire.as_slice()).unwrap();
            assert!(rest.is_empty(), "{codec}: stray fixture bytes");
            let seal = ViewBuilder::new(&mk).seal().build().err().unwrap();
            assert!(
                matches!(
                    seal,
                    Error::Attributes(AttributesError::UnsupportedCodec(err_codec))
                        if err_codec == codec
                ),
                "{codec}: seal must refuse with the gate's error, got {seal:?}"
            );
            let open = ViewBuilder::new(&mk).open().build().err().unwrap();
            assert!(
                matches!(
                    open,
                    Error::Attributes(AttributesError::UnsupportedCodec(err_codec))
                        if err_codec == codec
                ),
                "{codec}: open must refuse with the gate's error, got {open:?}"
            );
        }

        // the post-quantum schemes and the 384/512-bit Lamport rows go on
        for codec in [
            Codec::MlDsa65Priv,
            Codec::FnDsa512Priv,
            Codec::Mayo2Priv,
            Codec::SlhDsaSha2128FPriv,
            Codec::LamportBlake3512Priv,
        ] {
            let mut rng = rand::rng();
            Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .try_build()
                .unwrap();
        }
        let mut rng = rand::rng();
        Builder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3512Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
    }

    /// MK-08: the whole-value decode rejects trailing bytes after the
    /// first Multikey wire body instead of silently dropping them; the
    /// stream decoder keeps handing back the unread tail.
    #[test]
    fn test_try_from_rejects_trailing_bytes() {
        // the raw-material builder stays key-codec agnostic: it validates no
        // length and needs no keygen feature, so the whole-value decode
        // contract is testable in every feature set
        let mk = Builder::new(Codec::Ed25519Priv)
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();
        let wire = Vec::<u8>::from(&mk);

        // the whole body decodes to the same value
        assert_eq!(Multikey::try_from(wire.as_slice()).unwrap(), mk);

        // a byte of trailing tampering rejects
        let mut tampered = wire.clone();
        tampered.push(0xab);
        let err = Multikey::try_from(tampered.as_slice()).unwrap_err();
        assert!(
            matches!(err, Error::TrailingBytes(1)),
            "one trailing byte must reject as TrailingBytes, got {err:?}"
        );

        // the stream decoder keeps its tail handback contract
        let (_, rest) = Multikey::try_decode_from(tampered.as_slice()).unwrap();
        assert_eq!(rest, [0xabu8].as_slice());
        let (_, tail) = Multikey::try_decode_from(wire.as_slice()).unwrap();
        assert_eq!(
            tail,
            Vec::<u8>::new(),
            "the canonical wire must decode with no tail handback"
        );
    }

    /// the multikey wire bytes of a plain fixture key: the canonical encoding
    /// of a key with the hardcoded key material in one `KeyData` attribute and
    /// no comment, for tests that decode a key instead of generating one
    #[cfg(feature = "pqc")]
    fn fixture_wire_bytes(codec: Codec, key: &[u8]) -> Vec<u8> {
        let mk = Multikey {
            codec,
            comment: String::new(),
            attributes: std::iter::once((AttrId::KeyData, Zeroizing::new(key.to_vec()))).collect(),
        };
        Vec::from(&mk)
    }

    /// Every codec the `pqc` profile excludes from key generation,
    /// feature-conditioned.
    #[cfg(feature = "pqc")]
    fn pqc_banned_keygen_codecs() -> Vec<Codec> {
        let mut v = vec![
            Codec::Ed25519Priv,
            Codec::X25519Priv,
            Codec::Secp256K1Priv,
            Codec::Bls12381G1Priv,
            Codec::Bls12381G2Priv,
            Codec::Bls12381G1PrivShare,
            Codec::Bls12381G2PrivShare,
            Codec::P256Priv,
            Codec::P384Priv,
            Codec::P521Priv,
            Codec::Rsa2048Priv,
            Codec::Rsa3072Priv,
            Codec::Rsa4096Priv,
            Codec::Ed25519Mayo2Priv,
            Codec::Ed25519Mldsa65Priv,
            Codec::Ed25519Fndsa512Priv,
            Codec::Bls12381G1Mldsa65Priv,
            Codec::Bls12381G1Fndsa512Priv,
            Codec::Bls12381G1Mayo1Priv,
            Codec::Bls12381G1Mayo2Priv,
            Codec::X25519Sntrup761Priv,
            Codec::X25519Mlkem768Priv,
            Codec::X25519Frodokem640AesPriv,
            Codec::X25519Frodokem640ShakePriv,
        ];
        #[cfg(feature = "lamport")]
        v.extend([
            Codec::LamportSha3256Priv,
            Codec::LamportSha2256Priv,
            Codec::LamportBlake2S256Priv,
            Codec::LamportBlake3256Priv,
            Codec::LamportShake128Priv,
            Codec::LamportMerkleSha3256Priv,
            Codec::LamportMerkleSha2256Priv,
            Codec::LamportMerkleBlake2S256Priv,
            Codec::LamportMerkleBlake3256Priv,
            Codec::LamportMerkleShake128Priv,
        ]);
        #[cfg(feature = "xmss")]
        v.extend([
            Codec::XmssSha210256Priv,
            Codec::XmssSha216256Priv,
            Codec::XmssSha220256Priv,
        ]);
        v
    }

    /// `signature_codec` maps every signing key codec — through the
    /// per-view helpers or the direct arms — and rejects keys that cannot
    /// sign (the KEM families) with `NotSigningKey`.
    #[test]
    fn test_signature_codec_maps_signing_codecs() {
        let mut rng = rand::rng();

        // classical schemes and RSA key generation. The list rows gate on the
        // `pqc` profile only, while every row mints only under its own
        // key-generation feature in new_from_random_bytes, so the loop skips
        // the rows whose feature this build lacks: a feature-poor build
        // (std,serde,multiformats,chacha20) would otherwise mint
        // Codec::Ed25519Priv with `curve25519` off and panic on the unwrap.
        #[cfg(not(feature = "pqc"))]
        for codec in KEY_CODECS.iter().copied().chain(RSA_KEY_CODECS) {
            // each arm gates its codec by its own minting feature, which
            // matches! cannot express per arm (a single matches! would drop
            // the feature conditions), so the match-shaped lint is silenced
            #[allow(clippy::match_like_matches_macro)]
            let mints = match codec {
                Codec::Ed25519Priv => cfg!(feature = "curve25519"),
                Codec::Secp256K1Priv => cfg!(feature = "secp256k1"),
                Codec::Bls12381G1Priv | Codec::Bls12381G2Priv => cfg!(feature = "bls12-381"),
                Codec::P256Priv => cfg!(feature = "p256"),
                Codec::P384Priv => cfg!(feature = "p384"),
                Codec::P521Priv => cfg!(feature = "p521"),
                Codec::Rsa2048Priv | Codec::Rsa3072Priv | Codec::Rsa4096Priv => {
                    cfg!(feature = "rsa")
                }
                _ => false,
            };
            if !mints {
                continue;
            }
            let mk = Builder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .try_build()
                .unwrap();
            assert!(
                signature_codec(&mk).is_ok(),
                "{codec} must map to a signature codec"
            );
        }
        // every merkle-Lamport private-key row maps
        #[cfg(feature = "lamport")]
        for codec in LAMPORT_MERKLE_KEY_CODECS {
            if !codec.to_string().ends_with("-priv") {
                continue;
            }
            let mk = Builder::new_from_random_bytes_with_depth(codec, 1, &mut rng)
                .unwrap()
                .try_build()
                .unwrap();
            assert!(
                signature_codec(&mk).is_ok(),
                "{codec} must map to a signature codec"
            );
        }
        // representatives of the direct arms map to their signature codecs
        #[cfg(feature = "curve25519")]
        {
            #[cfg(not(feature = "pqc"))]
            {
                assert_eq!(
                    signature_codec(
                        &Builder::new(Codec::Ed25519Priv)
                            .with_key_bytes(&[9u8; 32])
                            .try_build()
                            .unwrap()
                    )
                    .unwrap(),
                    Codec::EddsaMsig
                );
            }
            #[cfg(feature = "ml-kem")]
            assert!(
                signature_codec(
                    &Builder::new(Codec::Mlkem768Priv)
                        .with_key_bytes(&[9u8; 32])
                        .try_build()
                        .unwrap()
                )
                .is_err(),
                "a KEM key cannot sign"
            );
        }
        #[cfg(feature = "xmss")]
        assert_eq!(
            signature_codec(
                &Builder::new(Codec::XmssSha216256Priv)
                    .with_key_bytes(&[9u8; 32])
                    .try_build()
                    .unwrap()
            )
            .unwrap(),
            Codec::XmssSha216256Msig
        );
        #[cfg(feature = "lamport")]
        {
            assert_eq!(
                signature_codec(
                    &Builder::new_from_random_bytes(Codec::LamportBlake3512Priv, &mut rng)
                        .unwrap()
                        .try_build()
                        .unwrap()
                )
                .unwrap(),
                Codec::LamportBlake3512Sig
            );
            assert_eq!(
                signature_codec(
                    &Builder::new_from_random_bytes_with_depth(
                        Codec::LamportMerkleBlake3512Priv,
                        1,
                        &mut rng
                    )
                    .unwrap()
                    .try_build()
                    .unwrap()
                )
                .unwrap(),
                Codec::LamportMerkleBlake3512Sig
            );
        }
        #[cfg(feature = "ml-dsa")]
        assert_eq!(
            signature_codec(
                &Builder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rng)
                    .unwrap()
                    .try_build()
                    .unwrap()
            )
            .unwrap(),
            Codec::MlDsa65Msig
        );
        #[cfg(feature = "frodokem")]
        assert!(
            signature_codec(
                &Builder::new_from_random_bytes(Codec::FrodoKem640AesPriv, &mut rng)
                    .unwrap()
                    .try_build()
                    .unwrap()
            )
            .is_err(),
            "a KEM key cannot sign"
        );
    }
}
