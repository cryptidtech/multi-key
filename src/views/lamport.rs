// SPDX-License-Identifier: Apache-2.0
//! Lamport one-time hash-based signature multikey view
//! (SHA3/SHA2/BLAKE2/BLAKE3 digest families).
//!
//! ⚠️ Lamport keys are ONE-TIME: signing two messages with the same key leaks
//! the secret key. This view signs at the byte level and does not itself enforce
//! single use; the provenance-log / keystore layer must reject a second
//! signature by the same Lamport public key.

use crate::views::dispatch::{dispatch_attr_view, dispatch_data_view, public_form};
use crate::{
    AttrId, AttrView, Builder, ConvView, DataView, Error, FingerprintView, Multikey, SignView,
    ThresholdView, VerifyView,
    error::{AttributesError, ConversionsError, SignError, ThresholdError, VerifyError},
};
use blake2::{Blake2b512, Blake2s256};
use lamport_signature_plus::{
    LamportDigest, LamportExtendableDigest, LamportFixedDigest, Signature, SigningKey,
    SigningKeyShare, VerifyingKey, generate_keys,
};
use multi_codec::Codec;
use multi_hash::{Multihash, mh};
use multi_sig::{ViewBuilder, ms};
use multi_trait::TryDecodeFrom;
use multi_util::Varuint;
use rand_core::CryptoRng;
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use shake::{Shake128, Shake256};
use zeroize::Zeroizing;

// ---- Inlined bs-lamport wrapper logic ----
// These generic functions replicate the bs-lamport crate's macro-generated
// wrappers, calling lamport_signature_plus directly.

pub(crate) type Sha3_256Digest = LamportFixedDigest<Sha3_256>;
pub(crate) type Sha3_384Digest = LamportFixedDigest<Sha3_384>;
pub(crate) type Sha3_512Digest = LamportFixedDigest<Sha3_512>;
pub(crate) type Sha2_256Digest = LamportFixedDigest<Sha256>;
pub(crate) type Sha2_384Digest = LamportFixedDigest<Sha384>;
pub(crate) type Sha2_512Digest = LamportFixedDigest<Sha512>;
pub(crate) type Blake2b512Digest = LamportFixedDigest<Blake2b512>;
pub(crate) type Blake2s256Digest = LamportFixedDigest<Blake2s256>;
pub(crate) type Shake128Digest = LamportExtendableDigest<Shake128>;
pub(crate) type Shake256Digest = LamportExtendableDigest<Shake256>;

#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Blake3_256Digest;

impl LamportDigest for Blake3_256Digest {
    fn digest_size_in_bits() -> usize {
        256
    }
    fn digest(data: &[u8]) -> Vec<u8> {
        blake3::hash(data).as_bytes().to_vec()
    }
}

/// BLAKE3 squeezed to the full 64-byte width; the 512-bit member of the
/// BLAKE3 Lamport families. The 256-bit default output is too short to meet
/// the 384/512-bit post-quantum margin this profile keeps.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Blake3_512Digest;

impl LamportDigest for Blake3_512Digest {
    fn digest_size_in_bits() -> usize {
        512
    }
    fn digest(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        blake3::Hasher::new()
            .update(data)
            .finalize_xof()
            .fill(&mut out);
        out
    }
}

mod lamport_wrapper {
    use super::{
        Blake2b512Digest, Blake2s256Digest, Blake3_256Digest, Blake3_512Digest, LamportDigest,
        Sha2_256Digest, Sha2_384Digest, Sha2_512Digest, Sha3_256Digest, Sha3_384Digest,
        Sha3_512Digest, Shake128Digest, Shake256Digest, Signature, SigningKey, SigningKeyShare,
        VerifyingKey, Zeroizing, generate_keys,
    };
    use rand_core::CryptoRng;

    pub fn keypair<T: LamportDigest>(rng: &mut impl CryptoRng) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (sk, pk) = generate_keys::<T, _>(&mut *rng);
        (pk.to_bytes(), Zeroizing::new(sk.to_bytes()))
    }

    pub fn public_from_private<T: LamportDigest>(
        secret_key_bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let sk = SigningKey::<T>::from_bytes(secret_key_bytes).map_err(|e| e.to_string())?;
        Ok(VerifyingKey::from(&sk).to_bytes())
    }

    pub fn verify<T: LamportDigest>(
        public_key_bytes: &[u8],
        signature_bytes: &[u8],
        msg: &[u8],
    ) -> Result<(), String> {
        let pk = VerifyingKey::<T>::from_bytes(public_key_bytes).map_err(|e| e.to_string())?;
        let sig = Signature::<T>::from_bytes(signature_bytes).map_err(|e| e.to_string())?;
        pk.verify(&sig, msg).map_err(|e| e.to_string())
    }

    pub fn split<T: LamportDigest>(
        secret_key_bytes: &[u8],
        threshold: usize,
        limit: usize,
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        let sk = SigningKey::<T>::from_bytes(secret_key_bytes).map_err(|e| e.to_string())?;
        let shares = sk.split(threshold, limit, rng).map_err(|e| e.to_string())?;
        Ok(shares
            .iter()
            .map(|s| Zeroizing::new(s.to_bytes()))
            .collect())
    }

    /// Sign and return the signature together with the advanced (spent)
    /// secret-key bytes: the signing consumes the key, so the caller can
    /// persist the spent form.
    pub fn sign_advance<T: LamportDigest>(
        secret_key_bytes: &[u8],
        msg: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut sk = SigningKey::<T>::from_bytes(secret_key_bytes).map_err(|e| e.to_string())?;
        let signature = sk.sign(msg).map_err(|e| e.to_string())?.to_bytes();
        Ok((signature, sk.to_bytes()))
    }

    /// Sign and return the signature share together with the advanced (spent)
    /// share bytes.
    pub fn share_sign_advance<T: LamportDigest>(
        share_bytes: &[u8],
        msg: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut share = SigningKeyShare::<T>::from_bytes(share_bytes).map_err(|e| e.to_string())?;
        let signature = share.sign(msg).map_err(|e| e.to_string())?.to_bytes();
        Ok((signature, share.to_bytes()))
    }

    /// Whether the secret key's one-time signature is consumed.
    pub fn is_used<T: LamportDigest>(secret_key_bytes: &[u8]) -> Result<bool, String> {
        let sk = SigningKey::<T>::from_bytes(secret_key_bytes).map_err(|e| e.to_string())?;
        Ok(sk.used())
    }

    /// Whether the share's one-time signature is consumed. `from_bytes`
    /// validates the share wire; the used flag rides as its third byte
    /// (identifier, threshold, used).
    pub fn share_is_used<T: LamportDigest>(share_bytes: &[u8]) -> Result<bool, String> {
        SigningKeyShare::<T>::from_bytes(share_bytes).map_err(|e| e.to_string())?;
        match share_bytes.get(2) {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err("invalid share used byte".to_string()),
        }
    }

    macro_rules! variant {
        ($digest:ty, $kp:ident, $pfp:ident, $verify:ident, $split:ident) => {
            pub fn $kp(rng: &mut impl CryptoRng) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
                keypair::<$digest>(rng)
            }
            pub fn $pfp(s: &[u8]) -> Result<Vec<u8>, String> {
                public_from_private::<$digest>(s)
            }
            pub fn $verify(p: &[u8], s: &[u8], m: &[u8]) -> Result<(), String> {
                verify::<$digest>(p, s, m)
            }
            pub fn $split(
                s: &[u8],
                t: usize,
                l: usize,
                rng: &mut dyn CryptoRng,
            ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
                split::<$digest>(s, t, l, rng)
            }
        };
    }

    variant!(
        Sha3_256Digest,
        keypair_256,
        public_from_private_256,
        verify_256,
        split_256
    );
    variant!(
        Sha3_384Digest,
        keypair_384,
        public_from_private_384,
        verify_384,
        split_384
    );
    variant!(
        Sha3_512Digest,
        keypair_512,
        public_from_private_512,
        verify_512,
        split_512
    );
    variant!(
        Sha2_256Digest,
        keypair_sha2_256,
        public_from_private_sha2_256,
        verify_sha2_256,
        split_sha2_256
    );
    variant!(
        Sha2_384Digest,
        keypair_sha2_384,
        public_from_private_sha2_384,
        verify_sha2_384,
        split_sha2_384
    );
    variant!(
        Sha2_512Digest,
        keypair_sha2_512,
        public_from_private_sha2_512,
        verify_sha2_512,
        split_sha2_512
    );
    variant!(
        Blake2b512Digest,
        keypair_blake2b_512,
        public_from_private_blake2b_512,
        verify_blake2b_512,
        split_blake2b_512
    );
    variant!(
        Blake2s256Digest,
        keypair_blake2s_256,
        public_from_private_blake2s_256,
        verify_blake2s_256,
        split_blake2s_256
    );
    variant!(
        Blake3_256Digest,
        keypair_blake3_256,
        public_from_private_blake3_256,
        verify_blake3_256,
        split_blake3_256
    );
    variant!(
        Blake3_512Digest,
        keypair_blake3_512,
        public_from_private_blake3_512,
        verify_blake3_512,
        split_blake3_512
    );
    variant!(
        Shake128Digest,
        keypair_shake_128,
        public_from_private_shake_128,
        verify_shake_128,
        split_shake_128
    );
    variant!(
        Shake256Digest,
        keypair_shake_256,
        public_from_private_shake_256,
        verify_shake_256,
        split_shake_256
    );
}

fn is_lamport_priv(codec: Codec) -> bool {
    matches!(
        codec,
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
            | Codec::LamportShake256Priv
    )
}

fn is_lamport_pub(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::LamportSha3256Pub
            | Codec::LamportSha3384Pub
            | Codec::LamportSha3512Pub
            | Codec::LamportSha2256Pub
            | Codec::LamportSha2384Pub
            | Codec::LamportSha2512Pub
            | Codec::LamportBlake2B512Pub
            | Codec::LamportBlake2S256Pub
            | Codec::LamportBlake3256Pub
            | Codec::LamportBlake3512Pub
            | Codec::LamportShake128Pub
            | Codec::LamportShake256Pub
    )
}

fn public_codec(codec: Codec) -> Result<Codec, Error> {
    match codec {
        Codec::LamportSha3256Priv => Ok(Codec::LamportSha3256Pub),
        Codec::LamportSha3384Priv => Ok(Codec::LamportSha3384Pub),
        Codec::LamportSha3512Priv => Ok(Codec::LamportSha3512Pub),
        Codec::LamportSha2256Priv => Ok(Codec::LamportSha2256Pub),
        Codec::LamportSha2384Priv => Ok(Codec::LamportSha2384Pub),
        Codec::LamportSha2512Priv => Ok(Codec::LamportSha2512Pub),
        Codec::LamportBlake2B512Priv => Ok(Codec::LamportBlake2B512Pub),
        Codec::LamportBlake2S256Priv => Ok(Codec::LamportBlake2S256Pub),
        Codec::LamportBlake3256Priv => Ok(Codec::LamportBlake3256Pub),
        Codec::LamportBlake3512Priv => Ok(Codec::LamportBlake3512Pub),
        Codec::LamportShake128Priv => Ok(Codec::LamportShake128Pub),
        Codec::LamportShake256Priv => Ok(Codec::LamportShake256Pub),
        _ => Err(ConversionsError::SecretKeyFailure("not a Lamport private key".into()).into()),
    }
}

pub(crate) fn sig_codec(codec: Codec) -> Result<Codec, Error> {
    match codec {
        Codec::LamportSha3256Priv => Ok(Codec::LamportSha3256Sig),
        Codec::LamportSha3384Priv => Ok(Codec::LamportSha3384Sig),
        Codec::LamportSha3512Priv => Ok(Codec::LamportSha3512Sig),
        Codec::LamportSha2256Priv => Ok(Codec::LamportSha2256Sig),
        Codec::LamportSha2384Priv => Ok(Codec::LamportSha2384Sig),
        Codec::LamportSha2512Priv => Ok(Codec::LamportSha2512Sig),
        Codec::LamportBlake2B512Priv => Ok(Codec::LamportBlake2B512Sig),
        Codec::LamportBlake2S256Priv => Ok(Codec::LamportBlake2S256Sig),
        Codec::LamportBlake3256Priv => Ok(Codec::LamportBlake3256Sig),
        Codec::LamportBlake3512Priv => Ok(Codec::LamportBlake3512Sig),
        Codec::LamportShake128Priv => Ok(Codec::LamportShake128Sig),
        Codec::LamportShake256Priv => Ok(Codec::LamportShake256Sig),
        _ => Err(SignError::NotSigningKey.into()),
    }
}

fn public_from_private(codec: Codec, secret: &[u8]) -> Result<Vec<u8>, Error> {
    match codec {
        Codec::LamportSha3256Priv => lamport_wrapper::public_from_private_256(secret),
        Codec::LamportSha3384Priv => lamport_wrapper::public_from_private_384(secret),
        Codec::LamportSha3512Priv => lamport_wrapper::public_from_private_512(secret),
        Codec::LamportSha2256Priv => lamport_wrapper::public_from_private_sha2_256(secret),
        Codec::LamportSha2384Priv => lamport_wrapper::public_from_private_sha2_384(secret),
        Codec::LamportSha2512Priv => lamport_wrapper::public_from_private_sha2_512(secret),
        Codec::LamportBlake2B512Priv => lamport_wrapper::public_from_private_blake2b_512(secret),
        Codec::LamportBlake2S256Priv => lamport_wrapper::public_from_private_blake2s_256(secret),
        Codec::LamportBlake3256Priv => lamport_wrapper::public_from_private_blake3_256(secret),
        Codec::LamportBlake3512Priv => lamport_wrapper::public_from_private_blake3_512(secret),
        Codec::LamportShake128Priv => lamport_wrapper::public_from_private_shake_128(secret),
        Codec::LamportShake256Priv => lamport_wrapper::public_from_private_shake_256(secret),
        _ => {
            return Err(
                ConversionsError::SecretKeyFailure("not a Lamport private key".into()).into(),
            );
        }
    }
    .map_err(|e| ConversionsError::SecretKeyFailure(e).into())
}

fn keypair(codec: Codec, rng: &mut impl CryptoRng) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    match codec {
        Codec::LamportSha3256Priv => Ok(lamport_wrapper::keypair_256(rng)),
        Codec::LamportSha3384Priv => Ok(lamport_wrapper::keypair_384(rng)),
        Codec::LamportSha3512Priv => Ok(lamport_wrapper::keypair_512(rng)),
        Codec::LamportSha2256Priv => Ok(lamport_wrapper::keypair_sha2_256(rng)),
        Codec::LamportSha2384Priv => Ok(lamport_wrapper::keypair_sha2_384(rng)),
        Codec::LamportSha2512Priv => Ok(lamport_wrapper::keypair_sha2_512(rng)),
        Codec::LamportBlake2B512Priv => Ok(lamport_wrapper::keypair_blake2b_512(rng)),
        Codec::LamportBlake2S256Priv => Ok(lamport_wrapper::keypair_blake2s_256(rng)),
        Codec::LamportBlake3256Priv => Ok(lamport_wrapper::keypair_blake3_256(rng)),
        Codec::LamportBlake3512Priv => Ok(lamport_wrapper::keypair_blake3_512(rng)),
        Codec::LamportShake128Priv => Ok(lamport_wrapper::keypair_shake_128(rng)),
        Codec::LamportShake256Priv => Ok(lamport_wrapper::keypair_shake_256(rng)),
        _ => Err(ConversionsError::SecretKeyFailure("not a Lamport private key".into()).into()),
    }
}

fn verify_bytes(codec: Codec, pub_bytes: &[u8], sig: &[u8], msg: &[u8]) -> Result<(), Error> {
    match codec {
        Codec::LamportSha3256Pub => lamport_wrapper::verify_256(pub_bytes, sig, msg),
        Codec::LamportSha3384Pub => lamport_wrapper::verify_384(pub_bytes, sig, msg),
        Codec::LamportSha3512Pub => lamport_wrapper::verify_512(pub_bytes, sig, msg),
        Codec::LamportSha2256Pub => lamport_wrapper::verify_sha2_256(pub_bytes, sig, msg),
        Codec::LamportSha2384Pub => lamport_wrapper::verify_sha2_384(pub_bytes, sig, msg),
        Codec::LamportSha2512Pub => lamport_wrapper::verify_sha2_512(pub_bytes, sig, msg),
        Codec::LamportBlake2B512Pub => lamport_wrapper::verify_blake2b_512(pub_bytes, sig, msg),
        Codec::LamportBlake2S256Pub => lamport_wrapper::verify_blake2s_256(pub_bytes, sig, msg),
        Codec::LamportBlake3256Pub => lamport_wrapper::verify_blake3_256(pub_bytes, sig, msg),
        Codec::LamportBlake3512Pub => lamport_wrapper::verify_blake3_512(pub_bytes, sig, msg),
        Codec::LamportShake128Pub => lamport_wrapper::verify_shake_128(pub_bytes, sig, msg),
        Codec::LamportShake256Pub => lamport_wrapper::verify_shake_256(pub_bytes, sig, msg),
        _ => return Err(VerifyError::BadSignature("not a Lamport public key".into()).into()),
    }
    .map_err(|e| VerifyError::BadSignature(e).into())
}

fn is_lamport_priv_share(codec: Codec) -> bool {
    matches!(
        codec,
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
            | Codec::LamportShake256PrivShare
    )
}

/// Map a Lamport signing key/key-share codec to its signature-share codec.
pub(crate) fn share_sig_codec(codec: Codec) -> Result<Codec, Error> {
    match codec {
        Codec::LamportSha3256PrivShare => Ok(Codec::LamportSha3256SigShare),
        Codec::LamportSha3384PrivShare => Ok(Codec::LamportSha3384SigShare),
        Codec::LamportSha3512PrivShare => Ok(Codec::LamportSha3512SigShare),
        Codec::LamportSha2256PrivShare => Ok(Codec::LamportSha2256SigShare),
        Codec::LamportSha2384PrivShare => Ok(Codec::LamportSha2384SigShare),
        Codec::LamportSha2512PrivShare => Ok(Codec::LamportSha2512SigShare),
        Codec::LamportBlake2B512PrivShare => Ok(Codec::LamportBlake2B512SigShare),
        Codec::LamportBlake2S256PrivShare => Ok(Codec::LamportBlake2S256SigShare),
        Codec::LamportBlake3256PrivShare => Ok(Codec::LamportBlake3256SigShare),
        Codec::LamportBlake3512PrivShare => Ok(Codec::LamportBlake3512SigShare),
        Codec::LamportShake128PrivShare => Ok(Codec::LamportShake128SigShare),
        Codec::LamportShake256PrivShare => Ok(Codec::LamportShake256SigShare),
        _ => Err(SignError::NotSigningKey.into()),
    }
}

/// Map a Lamport private key codec to its private-key-share codec.
fn priv_share_codec(codec: Codec) -> Result<Codec, Error> {
    match codec {
        Codec::LamportSha3256Priv => Ok(Codec::LamportSha3256PrivShare),
        Codec::LamportSha3384Priv => Ok(Codec::LamportSha3384PrivShare),
        Codec::LamportSha3512Priv => Ok(Codec::LamportSha3512PrivShare),
        Codec::LamportSha2256Priv => Ok(Codec::LamportSha2256PrivShare),
        Codec::LamportSha2384Priv => Ok(Codec::LamportSha2384PrivShare),
        Codec::LamportSha2512Priv => Ok(Codec::LamportSha2512PrivShare),
        Codec::LamportBlake2B512Priv => Ok(Codec::LamportBlake2B512PrivShare),
        Codec::LamportBlake2S256Priv => Ok(Codec::LamportBlake2S256PrivShare),
        Codec::LamportBlake3256Priv => Ok(Codec::LamportBlake3256PrivShare),
        Codec::LamportBlake3512Priv => Ok(Codec::LamportBlake3512PrivShare),
        Codec::LamportShake128Priv => Ok(Codec::LamportShake128PrivShare),
        Codec::LamportShake256Priv => Ok(Codec::LamportShake256PrivShare),
        _ => Err(ThresholdError::NotASecretKey.into()),
    }
}

fn split_bytes(
    codec: Codec,
    secret: &[u8],
    t: usize,
    n: usize,
    rng: &mut dyn CryptoRng,
) -> Result<Vec<Zeroizing<Vec<u8>>>, Error> {
    match codec {
        Codec::LamportSha3256Priv => lamport_wrapper::split_256(secret, t, n, rng),
        Codec::LamportSha3384Priv => lamport_wrapper::split_384(secret, t, n, rng),
        Codec::LamportSha3512Priv => lamport_wrapper::split_512(secret, t, n, rng),
        Codec::LamportSha2256Priv => lamport_wrapper::split_sha2_256(secret, t, n, rng),
        Codec::LamportSha2384Priv => lamport_wrapper::split_sha2_384(secret, t, n, rng),
        Codec::LamportSha2512Priv => lamport_wrapper::split_sha2_512(secret, t, n, rng),
        Codec::LamportBlake2B512Priv => lamport_wrapper::split_blake2b_512(secret, t, n, rng),
        Codec::LamportBlake2S256Priv => lamport_wrapper::split_blake2s_256(secret, t, n, rng),
        Codec::LamportBlake3256Priv => lamport_wrapper::split_blake3_256(secret, t, n, rng),
        Codec::LamportBlake3512Priv => lamport_wrapper::split_blake3_512(secret, t, n, rng),
        Codec::LamportShake128Priv => lamport_wrapper::split_shake_128(secret, t, n, rng),
        Codec::LamportShake256Priv => lamport_wrapper::split_shake_256(secret, t, n, rng),
        _ => return Err(ThresholdError::NotASecretKey.into()),
    }
    .map_err(|e| ThresholdError::ShareCombineFailed(e).into())
}

/// Sign with the one-time key and return the signature together with the
/// advanced (spent) secret-key bytes: the caller persists the spent form.
fn sign_advance_bytes(
    codec: Codec,
    secret: &[u8],
    msg: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    match codec {
        Codec::LamportSha3256Priv => lamport_wrapper::sign_advance::<Sha3_256Digest>(secret, msg),
        Codec::LamportSha3384Priv => lamport_wrapper::sign_advance::<Sha3_384Digest>(secret, msg),
        Codec::LamportSha3512Priv => lamport_wrapper::sign_advance::<Sha3_512Digest>(secret, msg),
        Codec::LamportSha2256Priv => lamport_wrapper::sign_advance::<Sha2_256Digest>(secret, msg),
        Codec::LamportSha2384Priv => lamport_wrapper::sign_advance::<Sha2_384Digest>(secret, msg),
        Codec::LamportSha2512Priv => lamport_wrapper::sign_advance::<Sha2_512Digest>(secret, msg),
        Codec::LamportBlake2B512Priv => {
            lamport_wrapper::sign_advance::<Blake2b512Digest>(secret, msg)
        }
        Codec::LamportBlake2S256Priv => {
            lamport_wrapper::sign_advance::<Blake2s256Digest>(secret, msg)
        }
        Codec::LamportBlake3256Priv => {
            lamport_wrapper::sign_advance::<Blake3_256Digest>(secret, msg)
        }
        Codec::LamportBlake3512Priv => {
            lamport_wrapper::sign_advance::<Blake3_512Digest>(secret, msg)
        }
        Codec::LamportShake128Priv => lamport_wrapper::sign_advance::<Shake128Digest>(secret, msg),
        Codec::LamportShake256Priv => lamport_wrapper::sign_advance::<Shake256Digest>(secret, msg),
        _ => return Err(SignError::NotSigningKey.into()),
    }
    .map_err(|e| SignError::SigningFailed(e).into())
}

/// Sign with the one-time key share and return the signature share together
/// with the advanced (spent) share bytes: the caller persists the spent form.
fn share_sign_advance_bytes(
    codec: Codec,
    share: &[u8],
    msg: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    match codec {
        Codec::LamportSha3256PrivShare => {
            lamport_wrapper::share_sign_advance::<Sha3_256Digest>(share, msg)
        }
        Codec::LamportSha3384PrivShare => {
            lamport_wrapper::share_sign_advance::<Sha3_384Digest>(share, msg)
        }
        Codec::LamportSha3512PrivShare => {
            lamport_wrapper::share_sign_advance::<Sha3_512Digest>(share, msg)
        }
        Codec::LamportSha2256PrivShare => {
            lamport_wrapper::share_sign_advance::<Sha2_256Digest>(share, msg)
        }
        Codec::LamportSha2384PrivShare => {
            lamport_wrapper::share_sign_advance::<Sha2_384Digest>(share, msg)
        }
        Codec::LamportSha2512PrivShare => {
            lamport_wrapper::share_sign_advance::<Sha2_512Digest>(share, msg)
        }
        Codec::LamportBlake2B512PrivShare => {
            lamport_wrapper::share_sign_advance::<Blake2b512Digest>(share, msg)
        }
        Codec::LamportBlake2S256PrivShare => {
            lamport_wrapper::share_sign_advance::<Blake2s256Digest>(share, msg)
        }
        Codec::LamportBlake3256PrivShare => {
            lamport_wrapper::share_sign_advance::<Blake3_256Digest>(share, msg)
        }
        Codec::LamportBlake3512PrivShare => {
            lamport_wrapper::share_sign_advance::<Blake3_512Digest>(share, msg)
        }
        Codec::LamportShake128PrivShare => {
            lamport_wrapper::share_sign_advance::<Shake128Digest>(share, msg)
        }
        Codec::LamportShake256PrivShare => {
            lamport_wrapper::share_sign_advance::<Shake256Digest>(share, msg)
        }
        _ => return Err(SignError::NotSigningKey.into()),
    }
    .map_err(|e| SignError::SigningFailed(e).into())
}

/// Whether the one-time key already signed.
fn is_used_bytes(codec: Codec, secret: &[u8]) -> Result<bool, Error> {
    match codec {
        Codec::LamportSha3256Priv => lamport_wrapper::is_used::<Sha3_256Digest>(secret),
        Codec::LamportSha3384Priv => lamport_wrapper::is_used::<Sha3_384Digest>(secret),
        Codec::LamportSha3512Priv => lamport_wrapper::is_used::<Sha3_512Digest>(secret),
        Codec::LamportSha2256Priv => lamport_wrapper::is_used::<Sha2_256Digest>(secret),
        Codec::LamportSha2384Priv => lamport_wrapper::is_used::<Sha2_384Digest>(secret),
        Codec::LamportSha2512Priv => lamport_wrapper::is_used::<Sha2_512Digest>(secret),
        Codec::LamportBlake2B512Priv => lamport_wrapper::is_used::<Blake2b512Digest>(secret),
        Codec::LamportBlake2S256Priv => lamport_wrapper::is_used::<Blake2s256Digest>(secret),
        Codec::LamportBlake3256Priv => lamport_wrapper::is_used::<Blake3_256Digest>(secret),
        Codec::LamportBlake3512Priv => lamport_wrapper::is_used::<Blake3_512Digest>(secret),
        Codec::LamportShake128Priv => lamport_wrapper::is_used::<Shake128Digest>(secret),
        Codec::LamportShake256Priv => lamport_wrapper::is_used::<Shake256Digest>(secret),
        _ => return Err(SignError::NotSigningKey.into()),
    }
    .map_err(|e| SignError::SigningFailed(e).into())
}

/// Whether the one-time key share already signed.
fn is_share_used_bytes(codec: Codec, share: &[u8]) -> Result<bool, Error> {
    match codec {
        Codec::LamportSha3256PrivShare => lamport_wrapper::share_is_used::<Sha3_256Digest>(share),
        Codec::LamportSha3384PrivShare => lamport_wrapper::share_is_used::<Sha3_384Digest>(share),
        Codec::LamportSha3512PrivShare => lamport_wrapper::share_is_used::<Sha3_512Digest>(share),
        Codec::LamportSha2256PrivShare => lamport_wrapper::share_is_used::<Sha2_256Digest>(share),
        Codec::LamportSha2384PrivShare => lamport_wrapper::share_is_used::<Sha2_384Digest>(share),
        Codec::LamportSha2512PrivShare => lamport_wrapper::share_is_used::<Sha2_512Digest>(share),
        Codec::LamportBlake2B512PrivShare => {
            lamport_wrapper::share_is_used::<Blake2b512Digest>(share)
        }
        Codec::LamportBlake2S256PrivShare => {
            lamport_wrapper::share_is_used::<Blake2s256Digest>(share)
        }
        Codec::LamportBlake3256PrivShare => {
            lamport_wrapper::share_is_used::<Blake3_256Digest>(share)
        }
        Codec::LamportBlake3512PrivShare => {
            lamport_wrapper::share_is_used::<Blake3_512Digest>(share)
        }
        Codec::LamportShake128PrivShare => lamport_wrapper::share_is_used::<Shake128Digest>(share),
        Codec::LamportShake256PrivShare => lamport_wrapper::share_is_used::<Shake256Digest>(share),
        _ => return Err(SignError::NotSigningKey.into()),
    }
    .map_err(|e| SignError::SigningFailed(e).into())
}

pub(crate) struct View<'a> {
    mk: &'a Multikey,
}

impl<'a> TryFrom<&'a Multikey> for View<'a> {
    type Error = Error;

    fn try_from(mk: &'a Multikey) -> Result<Self, Self::Error> {
        Ok(Self { mk })
    }
}

impl<'a> AttrView for View<'a> {
    fn is_encrypted(&self) -> bool {
        if let Some(v) = self.mk.attributes.get(&AttrId::KeyIsEncrypted)
            && let Ok((b, _)) = Varuint::<bool>::try_decode_from(v.as_slice())
        {
            return b.to_inner();
        }
        false
    }
    fn is_secret_key(&self) -> bool {
        is_lamport_priv(self.mk.codec)
    }
    fn is_public_key(&self) -> bool {
        is_lamport_pub(self.mk.codec)
    }
    fn is_secret_key_share(&self) -> bool {
        is_lamport_priv_share(self.mk.codec)
    }
}

impl<'a> DataView for View<'a> {
    fn key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = self
            .mk
            .attributes
            .get(&AttrId::KeyData)
            .ok_or(AttributesError::MissingKey)?;
        Ok(key.clone())
    }
    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !self.is_secret_key() {
            return Err(AttributesError::NotSecretKey(self.mk.codec).into());
        }
        if self.is_encrypted() {
            return Err(AttributesError::EncryptedKey.into());
        }
        self.key_bytes()
    }
}

impl<'a> ConvView for View<'a> {
    fn to_public_key(&self) -> Result<Multikey, Error> {
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.secret_bytes()?
        };
        let pub_bytes = public_from_private(self.mk.codec, secret_bytes.as_slice())?;
        Builder::new(public_codec(self.mk.codec)?)
            .with_comment(&self.mk.comment)
            .with_key_bytes(&pub_bytes)
            .try_build()
    }

    fn to_ssh_public_key(&self) -> Result<ssh_key::PublicKey, Error> {
        Err(ConversionsError::UnsupportedAlgorithm(
            "Lamport not supported in SSH key format".into(),
        )
        .into())
    }
    fn to_ssh_private_key(&self) -> Result<ssh_key::PrivateKey, Error> {
        Err(ConversionsError::UnsupportedAlgorithm(
            "Lamport not supported in SSH key format".into(),
        )
        .into())
    }
}

impl<'a> FingerprintView for View<'a> {
    fn fingerprint(&self, codec: Codec) -> Result<Multihash, Error> {
        let pub_bytes = if self.is_secret_key() {
            let pk = self.to_public_key()?;
            let dv = dispatch_data_view(&pk)?;
            dv.key_bytes()?
        } else {
            self.key_bytes()?
        };
        let mut b = mh::Builder::new(codec)?;
        b.update(pub_bytes.as_slice());
        b.output_len(32);
        Ok(b.try_build()?)
    }
}

impl<'a> SignView for View<'a> {
    /// Not supported for plain Lamport keys: every key is ONE-TIME. Signing
    /// through `sign` cannot hand back the spent state, so a caller that kept
    /// only the signature could collect two signatures under one key. Use
    /// [`SignView::sign_advance`], which returns the signature and the
    /// advanced (spent) key together.
    fn sign(
        &self,
        _msg: &[u8],
        _combined: bool,
        _scheme: Option<u8>,
    ) -> Result<ms::Multisig, Error> {
        Err(Error::UnsupportedAlgorithm(
            "plain Lamport keys are one-time; use sign_advance to sign and persist the spent \
             key state"
                .into(),
        ))
    }

    /// Sign `msg` with the one-time key, returning the Multisig AND the
    /// advanced (spent) Multikey. The caller MUST persist the advanced key so
    /// the one-time key is never reused. A persisted spent key — full key or
    /// share — rejects further advances with a structured error. An encrypted
    /// key refuses: the advanced key derives from the secret material in the
    /// clear and cannot carry the stamp. Shares advance too, so the encrypted
    /// check reads the attribute directly and the share state rides
    /// `key_bytes`.
    fn sign_advance(
        &self,
        msg: &[u8],
        combined: bool,
        _scheme: Option<u8>,
    ) -> Result<(ms::Multisig, Multikey), Error> {
        let codec = self.mk.codec;
        if dispatch_attr_view(self.mk)?.is_encrypted() {
            return Err(AttributesError::EncryptedKey.into());
        }
        let key_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.key_bytes()?
        };
        // A private-key SHARE is itself one-time: it signs its own one-time
        // values and returns the share with its used flag set, which the
        // caller MUST persist.
        let (sig, out_codec, advanced) = if is_lamport_priv_share(codec) {
            if is_share_used_bytes(codec, key_bytes.as_slice())? {
                return Err(SignError::SpentSigningKey.into());
            }
            let (sig, advanced) = share_sign_advance_bytes(codec, key_bytes.as_slice(), msg)?;
            (sig, share_sig_codec(codec)?, advanced)
        } else if is_lamport_priv(codec) {
            if is_used_bytes(codec, key_bytes.as_slice())? {
                return Err(SignError::SpentSigningKey.into());
            }
            let (sig, advanced) = sign_advance_bytes(codec, key_bytes.as_slice(), msg)?;
            (sig, sig_codec(codec)?, advanced)
        } else {
            return Err(SignError::NotSigningKey.into());
        };
        let mut msb = ms::Builder::new(out_codec).with_signature_bytes(&sig);
        if combined {
            msb = msb.with_message_bytes(&msg);
        }
        let advanced_mk = Builder::new(codec)
            .with_comment(&self.mk.comment)
            .with_key_bytes(&advanced)
            .try_build()?;
        Ok((msb.try_build()?, advanced_mk))
    }
}

impl<'a> VerifyView for View<'a> {
    fn verify(&self, multisig: &ms::Multisig, msg: Option<&[u8]>) -> Result<(), Error> {
        let msg_bytes = if let Some(m) = msg {
            m
        } else if !multisig.message.is_empty() {
            multisig.message.as_slice()
        } else {
            return Err(VerifyError::MissingMessage.into());
        };

        let pubmk = public_form(self.mk)?;
        let key_bytes = {
            let kd = dispatch_data_view(&pubmk)?;
            kd.key_bytes()?
        };
        let sv = ViewBuilder::new(multisig).data().build()?;
        let sig = sv.sig_bytes().map_err(|_| VerifyError::MissingSignature)?;
        verify_bytes(pubmk.codec, key_bytes.as_slice(), &sig, msg_bytes)
    }
}

impl<'a> View<'a> {
    /// The split body of the trait's [`split`](ThresholdView::split) and
    /// [`split_with_rng`](ThresholdView::split_with_rng): `split` runs it with
    /// the ambient generator, `split_with_rng` with the caller's generator.
    fn split_key(
        &self,
        threshold: usize,
        limit: usize,
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<Multikey>, Error> {
        if !dispatch_attr_view(self.mk)?.is_secret_key() {
            return Err(ThresholdError::NotASecretKey.into());
        }
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.secret_bytes()?
        };
        let share_codec = priv_share_codec(self.mk.codec)?;
        let shares = split_bytes(
            self.mk.codec,
            secret_bytes.as_slice(),
            threshold,
            limit,
            rng,
        )?;
        shares
            .into_iter()
            .map(|share| {
                Builder::new(share_codec)
                    .with_comment(&self.mk.comment)
                    .with_key_bytes(&share)
                    .try_build()
            })
            .collect()
    }
}

impl<'a> ThresholdView for View<'a> {
    /// Split a Lamport signing key into `threshold`-of-`limit` key shares. Each
    /// returned Multikey is a `Lamport*PrivShare` whose key data is a GF(256)
    /// Shamir share that can sign independently to a signature share.
    fn split(&self, threshold: usize, limit: usize) -> Result<Vec<Multikey>, Error> {
        let mut rng = crate::rng::seed_os_csrng()
            .map_err(|m| ConversionsError::SecretKeyFailure(format!("share mint: {m}")))?;
        self.split_key(threshold, limit, &mut rng)
    }

    /// Split with the caller's generator: every random choice of the Shamir
    /// share mint draws from `rng`, so two calls with identically-seeded
    /// generators produce identical shares.
    fn split_with_rng(
        &self,
        threshold: usize,
        limit: usize,
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<Multikey>, Error> {
        self.split_key(threshold, limit, rng)
    }

    /// Not supported: Lamport threshold signing never reconstructs the signing
    /// key. Combine signature shares on the multisig instead.
    fn add_share(&self, _share: &Multikey) -> Result<Multikey, Error> {
        Err(ThresholdError::ShareCombineFailed(
            "Lamport threshold signing does not reconstruct the signing key; combine signature \
             shares instead"
                .into(),
        )
        .into())
    }

    /// Not supported: see [`add_share`](Self::add_share).
    fn combine(&self) -> Result<Multikey, Error> {
        Err(ThresholdError::ShareCombineFailed(
            "Lamport threshold signing does not reconstruct the signing key; combine signature \
             shares instead"
                .into(),
        )
        .into())
    }

    /// Lamport does not use encrypted threshold params; delegate to [`split`](Self::split).
    fn split_with_disclosure(
        &self,
        threshold: usize,
        limit: usize,
        _mode: crate::views::ThresholdDisclosure,
        _meta_key: Option<&Multikey>,
    ) -> Result<Vec<Multikey>, Error> {
        self.split(threshold, limit)
    }

    /// Lamport does not use encrypted threshold params; delegate to [`add_share`](Self::add_share).
    fn add_share_with_meta(
        &self,
        share: &Multikey,
        _meta_key: Option<&Multikey>,
    ) -> Result<Multikey, Error> {
        self.add_share(share)
    }

    /// Lamport does not use encrypted threshold params; delegate to [`combine`](Self::combine).
    fn combine_with_meta(&self, _meta_key: Option<&Multikey>) -> Result<Multikey, Error> {
        self.combine()
    }
}

pub(crate) fn generate_private_key(
    codec: Codec,
    rng: &mut impl CryptoRng,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (_pk, sk) = keypair(codec, rng)?;
    Ok(sk)
}

#[cfg(all(test, not(feature = "pqc")))]
mod tests {
    use super::*;
    use crate::Builder as MkBuilder;
    use crate::ViewBuilder;

    #[test]
    fn test_lamport_sign_verify_roundtrip() {
        let mut rng = rand::rng();
        for codec in [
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
        ] {
            let sk = MkBuilder::new_from_random_bytes(codec, &mut rng)
                .unwrap()
                .try_build()
                .unwrap();
            let pk = ViewBuilder::new(&sk)
                .conv()
                .build()
                .unwrap()
                .to_public_key()
                .unwrap();

            let msg = b"lamport multikey message";
            let (ms, _spent) = ViewBuilder::new(&sk)
                .sign()
                .build()
                .unwrap()
                .sign_advance(msg, false, None)
                .unwrap();
            ViewBuilder::new(&pk)
                .verify()
                .build()
                .unwrap()
                .verify(&ms, Some(msg))
                .unwrap();
            assert!(
                ViewBuilder::new(&pk)
                    .verify()
                    .build()
                    .unwrap()
                    .verify(&ms, Some(b"tampered"))
                    .is_err()
            );
        }
    }

    /// MK-01: a plain Lamport key is ONE-TIME. The plain `sign` surface
    /// refuses — signing through it cannot hand back the spent state, so a
    /// caller could collect two signatures under one key. The only signing
    /// path is `sign_advance`, which returns the signature and the advanced
    /// (spent) key in one unit, and a persisted spent key rejects further
    /// advances.
    #[test]
    fn test_plain_lamport_sign_refuses_and_sign_advances() {
        let mut rng = rand::rng();
        let sk = MkBuilder::new_from_random_bytes(Codec::LamportSha3512Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = ViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let msg = b"one-time lamport message";

        // `sign` refuses the one-time key
        let err = ViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(msg, false, None)
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::UnsupportedAlgorithm(_)),
            "plain Lamport sign must refuse, got: {err}"
        );

        // `sign_advance` signs and returns the spent key in one unit
        let (ms, advanced) = ViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign_advance(msg, false, None)
            .unwrap();
        ViewBuilder::new(&pk)
            .verify()
            .build()
            .unwrap()
            .verify(&ms, Some(msg))
            .unwrap();

        // the persisted spent key rejects further advances
        let err = ViewBuilder::new(&advanced)
            .sign()
            .build()
            .unwrap()
            .sign_advance(msg, false, None)
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::Sign(SignError::SpentSigningKey)),
            "an advanced plain Lamport key is spent, got: {err}"
        );

        // the share surface refuses, advances, and spends the same way
        let shares = ViewBuilder::new(&sk)
            .threshold()
            .build()
            .unwrap()
            .split(2, 3)
            .unwrap();
        let err = ViewBuilder::new(&shares[0])
            .sign()
            .build()
            .unwrap()
            .sign(msg, false, None)
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::UnsupportedAlgorithm(_)),
            "plain Lamport share sign must refuse, got: {err}"
        );
        let advanced_share = ViewBuilder::new(&shares[1])
            .sign()
            .build()
            .unwrap()
            .sign_advance(msg, false, None)
            .unwrap()
            .1;
        let err = ViewBuilder::new(&advanced_share)
            .sign()
            .build()
            .unwrap()
            .sign_advance(msg, false, None)
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::Sign(SignError::SpentSigningKey)),
            "an advanced plain Lamport share is spent, got: {err}"
        );
    }

    #[test]
    fn test_lamport_threshold_sign_combine() {
        use multi_sig::ViewBuilder as SigViewBuilder;
        use multi_util::CodecInfo as _;

        let mut rng = rand::rng();
        let sk = MkBuilder::new_from_random_bytes(Codec::LamportSha3256Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = ViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let msg = b"threshold lamport message";

        // split the signing key into 2-of-3 key shares
        let shares = ViewBuilder::new(&sk)
            .threshold()
            .build()
            .unwrap()
            .split(2, 3)
            .unwrap();
        assert_eq!(shares.len(), 3);
        assert!(
            ViewBuilder::new(&shares[0])
                .attr()
                .build()
                .unwrap()
                .is_secret_key_share()
        );

        // any two shareholders each produce a signature share; each signing
        // consumes its share's one-time values, so both advance
        let (share_sig_a, _spent_a) = ViewBuilder::new(&shares[0])
            .sign()
            .build()
            .unwrap()
            .sign_advance(msg, false, None)
            .unwrap();
        let (share_sig_c, _spent_c) = ViewBuilder::new(&shares[2])
            .sign()
            .build()
            .unwrap()
            .sign_advance(msg, false, None)
            .unwrap();
        assert_eq!(share_sig_a.codec(), Codec::LamportSha3256SigShare);

        // accumulate the signature shares and combine into a full signature
        let acc = ms::Builder::new(Codec::LamportSha3256Sig)
            .try_build()
            .unwrap();
        let acc = SigViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share_sig_a)
            .unwrap();
        let acc = SigViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .add_share(&share_sig_c)
            .unwrap();
        let combined = SigViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .combine()
            .unwrap();
        assert_eq!(combined.codec(), Codec::LamportSha3256Sig);

        // the combined signature verifies under the ORIGINAL public key
        ViewBuilder::new(&pk)
            .verify()
            .build()
            .unwrap()
            .verify(&combined, Some(msg))
            .unwrap();
    }

    /// MK-11: the lamport-family keygen arms route the caller rng through,
    /// so identically-seeded generators mint identical keys. With the
    /// defect, each arm ignores the rng and draws from the thread rng, so
    /// the same seed yields different keys and no seed contract holds.
    #[test]
    fn test_keygen_honors_a_seeded_rng() {
        use rand::SeedableRng;

        // plain Lamport: one sha3-256 chain set
        let mut a = rand::rngs::StdRng::seed_from_u64(7);
        let mut b = rand::rngs::StdRng::seed_from_u64(7);
        let ka = MkBuilder::new_from_random_bytes(Codec::LamportSha3256Priv, &mut a)
            .unwrap()
            .try_build()
            .unwrap();
        let kb = MkBuilder::new_from_random_bytes(Codec::LamportSha3256Priv, &mut b)
            .unwrap()
            .try_build()
            .unwrap();
        let wa = Vec::<u8>::from(&ka);
        let wb = Vec::<u8>::from(&kb);
        assert!(
            wa == wb,
            "identically-seeded sha3-256 lamport keygen must mint one key \
             ({} vs {} bytes)",
            wa.len(),
            wb.len()
        );

        // merkle Lamport: depth-1 default tree
        let mut a = rand::rngs::StdRng::seed_from_u64(7);
        let mut b = rand::rngs::StdRng::seed_from_u64(7);
        let ka = MkBuilder::new_from_random_bytes(Codec::LamportMerkleSha3256Priv, &mut a)
            .unwrap()
            .try_build()
            .unwrap();
        let kb = MkBuilder::new_from_random_bytes(Codec::LamportMerkleSha3256Priv, &mut b)
            .unwrap()
            .try_build()
            .unwrap();
        let wa = Vec::<u8>::from(&ka);
        let wb = Vec::<u8>::from(&kb);
        assert!(
            wa == wb,
            "identically-seeded merkle-lamport keygen must mint one key \
             ({} vs {} bytes)",
            wa.len(),
            wb.len()
        );
    }

    /// MK-11, XMSS probe: the stateful keygen arm ignores the caller rng
    /// exactly like the plain arm — KeyPair::generate draws the thread rng.
    /// Merging both mints into one assert keeps the (slow) second mint on
    /// the seeded path only after a first failure would have sunk the test.
    #[cfg(all(feature = "xmss", not(feature = "pqc")))]
    #[test]
    fn test_keygen_honors_a_seeded_rng_xmss() {
        use rand::SeedableRng;

        let mut a = rand::rngs::StdRng::seed_from_u64(7);
        let mut b = rand::rngs::StdRng::seed_from_u64(7);
        let ka = MkBuilder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut a)
            .unwrap()
            .try_build()
            .unwrap();
        let kb = MkBuilder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut b)
            .unwrap()
            .try_build()
            .unwrap();
        let wa = Vec::<u8>::from(&ka);
        let wb = Vec::<u8>::from(&kb);
        assert!(
            wa == wb,
            "identically-seeded XMSS-SHA2_10_256 keygen must mint one key \
             ({} vs {} bytes)",
            wa.len(),
            wb.len()
        );
    }
}
