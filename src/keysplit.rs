// SPDX-License-Identifier: Apache-2.0
//! Split a private [`Multikey`] into `n` threshold-`t` verifiable shares and
//! recombine them. This only splits/recombines static key material — it does
//! not perform threshold signing.
//!
//! Scheme selection per key family:
//! * **Feldman VSS over the curve scalar field** (verifiable, with commitments)
//!   for single-scalar keys: secp256k1, P-256, P-384, P-521, and BLS12-381
//!   G1/G2 — so every elliptic-curve key, BLS included, produces commitment-
//!   verifiable shares uniformly.
//! * **gf256 byte-sharing** for RSA and the post-quantum families (ML-DSA,
//!   ML-KEM, SLH-DSA, FN-DSA, MAYO, SNTRUP, FrodoKEM, Classic McEliece) and the
//!   hybrids — opaque byte secrets that round-trip exactly.
//! * **Dual** for Ed25519/X25519: a gf256 share of the 32-byte seed (exact,
//!   functional restore) plus a Feldman scalar share with commitments (mirrors
//!   the ECC keys, threshold-signing-ready). Both are stored per share.
//!
//! A share is a `Codec::KeySplitShare` `Multikey` whose `AttrId::KeyData` is
//! the BARE body of the share payload, so shares serialize through the two
//! wire forms of the crate: the multiformats form carries the share payload
//! in the sigil, size, and body bytes of the multiformats payload form, and
//! the sealed VBARE form carries it as the sealed message of the
//! `keysplit_share_payload` schema.

use crate::mk::{Attributes, encode_varbytes_into};
use crate::{AttrId, Builder, Error, Multikey};
use multi_codec::Codec;
use multi_trait::{EncodeIntoBuffer, TryDecodeFrom};
use multi_util::{CodecInfo, Varbytes, Varuint};
use rand_core::CryptoRng;
use std::fmt;
use subtle::{Choice, ConstantTimeEq};
use vsss_rs::Gf256;
use zeroize::Zeroizing;

fn err<E: core::fmt::Display>(e: E) -> Error {
    Error::KeySplit(e.to_string())
}

/// Sharing scheme tag stored in each share payload.
///
/// On the wire the tag is the BARE `uint` of the `keysplit_scheme` schema:
/// the code of the scheme as a varuint. The standalone sealed form of the
/// tag is `Scheme`'s `VbareValue` impl (the `vbare` feature), and with the
/// `multiformats` form the standalone wrap is [`scheme_multiformats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Feldman VSS over the scalar field of the key curve: verifiable, with
    /// commitments.
    Feldman,
    /// gf256 byte sharing: opaque byte secrets that round-trip exactly.
    Gf256,
}

impl Scheme {
    /// The scheme code of the Feldman scheme, as the share payload and the
    /// `keysplit_scheme` schema write it
    pub const FELDMAN_CODE: u64 = 0;

    /// The scheme code of the gf256 scheme, as the share payload and the
    /// `keysplit_scheme` schema write it
    pub const GF256_CODE: u64 = 1;
}

impl From<Scheme> for u64 {
    fn from(scheme: Scheme) -> Self {
        match scheme {
            Scheme::Feldman => Scheme::FELDMAN_CODE,
            Scheme::Gf256 => Scheme::GF256_CODE,
        }
    }
}

impl TryFrom<u64> for Scheme {
    type Error = Error;

    fn try_from(code: u64) -> Result<Self, Self::Error> {
        match code {
            Self::FELDMAN_CODE => Ok(Scheme::Feldman),
            Self::GF256_CODE => Ok(Scheme::Gf256),
            other => Err(err(format!("unknown share scheme code {other:#x}"))),
        }
    }
}

/// The body of a share scheme: the code of the scheme as one BARE `uint`
/// varuint
///
/// The body is the BARE `uint` of the `keysplit_scheme` schema: in a build
/// with `vbare` and without `multiformats` the sealed form is the one wire
/// form, and the standalone body codec is absent with it.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub(crate) fn scheme_body(scheme: Scheme) -> Vec<u8> {
    let mut v = Vec::new();
    u64::from(scheme).encode_into_buffer(&mut v);
    v
}

/// The share scheme of one scheme body
///
/// # Errors
///
/// Returns [`Error::KeySplit`] when the varuint does not decode, trails
/// bytes, or names an unknown code.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub(crate) fn scheme_from_body(bytes: &[u8]) -> Result<Scheme, Error> {
    let (code, rest) = u64::try_decode_from(bytes).map_err(err)?;
    if !rest.is_empty() {
        return Err(err(format!(
            "the scheme body carries {} trailing bytes",
            rest.len()
        )));
    }
    Scheme::try_from(code)
}

/// The Feldman scalar share carried alongside an Ed25519/X25519 gf256 seed share.
///
/// The body of the value is the BARE framing of the `keysplit_dual_payload`
/// schema: the standalone sealed form is `DualPayload`'s `VbareValue` impl
/// (the `vbare` feature), and with the `multiformats` form the standalone
/// wrap is [`dual_payload_multiformats`].
#[derive(Clone)]
pub struct DualPayload {
    /// the share identifier of the Feldman share, as the big-endian scalar
    /// representation bytes
    pub identifier: Vec<u8>,
    /// the Feldman share value, the secret scalar representation bytes
    pub value: Zeroizing<Vec<u8>>,
    /// the Feldman commitment set, one group-element byte string per
    /// polynomial coefficient
    pub verifiers: Vec<Vec<u8>>,
}

impl fmt::Debug for DualPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualPayload")
            .field(
                "identifier",
                &format_args!("[REDACTED {} bytes]", self.identifier.len()),
            )
            .field(
                "value",
                &format_args!("[REDACTED {} bytes]", self.value.len()),
            )
            .field("verifiers", &self.verifiers.len())
            .finish()
    }
}

impl ConstantTimeEq for DualPayload {
    /// Compares two Feldman duals through their bodies, in constant time
    /// (MK-07).
    ///
    /// The derived [`PartialEq`] short-circuits on the first differing
    /// byte, which leaks timing information when the secret scalar share
    /// bytes are compared in a security-sensitive context. The body
    /// carries the same bytes both wire forms of the crate seal: the
    /// length-prefixed identifier and value, and the commitment list.
    fn ct_eq(&self, other: &Self) -> Choice {
        let a = Zeroizing::new(dual_payload_body(self));
        let b = Zeroizing::new(dual_payload_body(other));
        a.ct_eq(&b)
    }
}

/// The payload stored in a `Codec::KeySplitShare` Multikey's key data.
#[derive(Clone)]
pub struct SharePayload {
    /// the original (split) key's codec, as its multicodec code
    pub codec: u64,
    /// the threshold of the split
    pub threshold: u16,
    /// the number of shares the split produced
    pub limit: u16,
    /// the sharing scheme of the share bytes
    pub scheme: Scheme,
    /// the share identifier, as the representation bytes of the identifier
    /// scalar, or the one gf256 identifier byte
    pub identifier: Vec<u8>,
    /// the share value, the secret bytes of the share
    pub value: Zeroizing<Vec<u8>>,
    /// the Feldman commitment set, present for the Feldman scheme only
    pub verifiers: Option<Vec<Vec<u8>>>,
    /// the Feldman dual of an Ed25519/X25519 seed share, present only when
    /// the scheme is gf256 and the split key is one of those two codecs
    pub dual: Option<DualPayload>,
}

impl fmt::Debug for SharePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharePayload")
            .field("codec", &self.codec)
            .field("threshold", &self.threshold)
            .field("limit", &self.limit)
            .field("scheme", &self.scheme)
            .field(
                "identifier",
                &format_args!("[REDACTED {} bytes]", self.identifier.len()),
            )
            .field(
                "value",
                &format_args!("[REDACTED {} bytes]", self.value.len()),
            )
            .field("verifiers", &self.verifiers.as_ref().map(Vec::len))
            .field("dual", &self.dual)
            .finish()
    }
}

impl ConstantTimeEq for SharePayload {
    /// Compares two share payloads through their sealed bodies, in
    /// constant time (MK-07).
    ///
    /// The derived [`PartialEq`] short-circuits on the first differing
    /// byte, which leaks timing information when the share value is
    /// compared in a security-sensitive context. The body carries the
    /// same bytes both wire forms of the crate seal, so comparing the
    /// bodies is comparing the payloads.
    ///
    /// # The compare and clone contract of a share payload
    ///
    /// Compare two payloads only through this impl — the type carries no
    /// [`PartialEq`] to short-circuit on, and the crate compares its whole
    /// keys the same way (the [`ConstantTimeEq`] impl of
    /// [`Multikey`](crate::Multikey), R7). The fields this impl reaches sit
    /// in [`Zeroizing`] buffers, but the *comment* metadata of the wrapped
    /// key kind is a plain `String` the crate does not zeroize on drop
    /// (see the `Multikey::comment` docs, audit R6): a caller that puts
    /// sensitive material there zeroizes it before it leaves scope.
    ///
    /// [`Clone`] copies the secret bytes into fresh [`Zeroizing`] buffers
    /// and wipes them on its own drop, so a clone is an independent key
    /// with its own lifetime: keep it, compare it with this impl, or drop
    /// it — but never assume the wipe of the original covers the copy.
    /// The Debug of the type prints field lengths, never bytes, so logs
    /// stay free of the material as well (MK-16).
    fn ct_eq(&self, other: &Self) -> Choice {
        let a = Zeroizing::new(share_payload_body(self));
        let b = Zeroizing::new(share_payload_body(other));
        a.ct_eq(&b)
    }
}

/// The dual payload body: the length-prefixed identifier and value bytes and
/// the commitment list
pub(crate) fn dual_payload_body(payload: &DualPayload) -> Vec<u8> {
    let mut v = Vec::new();
    encode_varbytes_into(&mut v, &payload.identifier);
    encode_varbytes_into(&mut v, &payload.value);
    payload.verifiers.len().encode_into_buffer(&mut v);
    for verifier in &payload.verifiers {
        encode_varbytes_into(&mut v, verifier);
    }
    v
}

/// The dual payload of one dual payload body
///
/// # Errors
///
/// Returns [`Error::KeySplit`] when a field or the commitment list does not
/// decode, or the body carries trailing bytes.
pub(crate) fn dual_payload_from_body(bytes: &[u8]) -> Result<DualPayload, Error> {
    let (identifier, ptr) = Varbytes::try_decode_from(bytes).map_err(err)?;
    let (value, ptr) = Varbytes::try_decode_from(ptr).map_err(err)?;
    let (count, ptr) = Varuint::<usize>::try_decode_from(ptr).map_err(err)?;
    let mut verifiers = Vec::with_capacity((*count).min(16));
    let mut ptr = ptr;
    for _ in 0..*count {
        let (verifier, next) = Varbytes::try_decode_from(ptr).map_err(err)?;
        verifiers.push(verifier.to_inner());
        ptr = next;
    }
    if !ptr.is_empty() {
        return Err(err(format!(
            "the dual payload body carries {} trailing bytes",
            ptr.len()
        )));
    }
    Ok(DualPayload {
        identifier: identifier.to_inner(),
        value: Zeroizing::new(value.to_inner()),
        verifiers,
    })
}

/// The multiformats form of a share scheme: the `keysplit_scheme` sigil, the
/// size of the body, and the body
///
/// The body is the BARE `uint` of the `keysplit_scheme` schema: the same
/// bytes the sealed message carries, so the two wire forms of the value
/// differ only in their wrapper. In a build with `vbare` and without
/// `multiformats` the sealed form is the one wire form, and the wrap is
/// absent with it.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub fn scheme_multiformats(scheme: Scheme) -> Vec<u8> {
    crate::payload::wrap_multiformats(crate::payload::KEYSPLIT_SCHEME_SIGIL, &scheme_body(scheme))
}

/// The share scheme of either standalone wire form: the multiformats wrap
/// (the `keysplit_scheme` sigil, the size of the body, and the body) or the
/// sealed message of the `keysplit_scheme` schema
///
/// # Errors
///
/// Returns [`Error::PayloadForm`] when the bytes carry neither wrapper,
/// another sigil, a body size that truncates or trails bytes, or a body that
/// does not decode as one scheme code.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub fn scheme_from_multiformats(bytes: &[u8]) -> Result<Scheme, Error> {
    let body = crate::payload::unwrap_body(bytes, crate::payload::KEYSPLIT_SCHEME_SIGIL)?;
    scheme_from_body(body)
}

/// The multiformats form of a dual payload: the `keysplit_dual_payload`
/// sigil, the size of the body, and the body
///
/// The body is the BARE framing of the `keysplit_dual_payload` schema: the
/// same bytes the sealed message carries, so the two wire forms of the value
/// differ only in their wrapper. In a build with `vbare` and without
/// `multiformats` the sealed form is the one wire form, and the wrap is
/// absent with it.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub fn dual_payload_multiformats(payload: &DualPayload) -> Vec<u8> {
    crate::payload::wrap_multiformats(
        crate::payload::KEYSPLIT_DUAL_PAYLOAD_SIGIL,
        &dual_payload_body(payload),
    )
}

/// The dual payload of either standalone wire form: the multiformats wrap
/// (the `keysplit_dual_payload` sigil, the size of the body, and the body)
/// or the sealed message of the `keysplit_dual_payload` schema
///
/// # Errors
///
/// Returns [`Error::PayloadForm`] when the bytes carry neither wrapper,
/// another sigil, a body size that truncates or trails bytes, or a body that
/// does not decode, and [`Error::KeySplit`] when a field or the commitment
/// list does not decode.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub fn dual_payload_from_multiformats(bytes: &[u8]) -> Result<DualPayload, Error> {
    let body = crate::payload::unwrap_body(bytes, crate::payload::KEYSPLIT_DUAL_PAYLOAD_SIGIL)?;
    dual_payload_from_body(body)
}

/// Stamps the Feldman dual of a seed share key: the BARE body of `dual` as
/// the key's [`AttrId::ShareDual`] attribute
///
/// On the wire the attribute rides the payload attribute framing: the
/// multiformats form carries the `keysplit_dual_payload` sigil, the size of
/// the body, and the body, and the sealed form carries the sealed message of
/// the `keysplit_dual_payload` schema.
pub fn set_share_dual(mk: &mut Multikey, dual: &DualPayload) {
    mk.attributes
        .insert(AttrId::ShareDual, dual_payload_body(dual).into());
}

/// The Feldman dual of a seed share key, from its [`AttrId::ShareDual`]
/// attribute
///
/// # Errors
///
/// Returns [`Error::KeySplit`] when the attribute carries a body that does
/// not decode.
pub fn share_dual(mk: &Multikey) -> Result<Option<DualPayload>, Error> {
    let Some(attr) = mk.attributes.get(&AttrId::ShareDual) else {
        return Ok(None);
    };
    dual_payload_from_body(attr).map(Some)
}

/// The share payload body: the varuints of the codec, threshold, limit, and
/// scheme code, the length-prefixed identifier and value bytes, and one
/// optional field per present option, each a presence byte then the value
///
/// The body is the BARE framing of the `keysplit_share_payload` schema:
/// `codec`, `threshold`, `limit`, and `scheme` are `uint` varints,
/// `identifier` and `value` are `data`, and `verifiers` and `dual` are
/// `optional` fields whose presence is one byte, `0x00` absent and `0x01`
/// present.
pub(crate) fn share_payload_body(payload: &SharePayload) -> Vec<u8> {
    let mut v = Vec::new();
    // codec, threshold, limit, scheme
    payload.codec.encode_into_buffer(&mut v);
    u64::from(payload.threshold).encode_into_buffer(&mut v);
    u64::from(payload.limit).encode_into_buffer(&mut v);
    u64::from(payload.scheme).encode_into_buffer(&mut v);
    encode_varbytes_into(&mut v, &payload.identifier);
    encode_varbytes_into(&mut v, &payload.value);
    match &payload.verifiers {
        None => v.push(0x00),
        Some(verifiers) => {
            v.push(0x01);
            verifiers.len().encode_into_buffer(&mut v);
            for verifier in verifiers {
                encode_varbytes_into(&mut v, verifier);
            }
        }
    }
    match &payload.dual {
        None => v.push(0x00),
        Some(dual) => {
            v.push(0x01);
            v.extend_from_slice(&dual_payload_body(dual));
        }
    }
    v
}

/// The share payload of one share payload body, the inverse of
/// [`share_payload_body`]
///
/// # Errors
///
/// Returns [`Error::KeySplit`] when a field, an optional field, or the
/// scheme code does not decode, or the body carries trailing bytes.
pub(crate) fn share_payload_from_body(bytes: &[u8]) -> Result<SharePayload, Error> {
    let (codec, ptr) = Varuint::<u64>::try_decode_from(bytes).map_err(err)?;
    let (threshold, ptr) = Varuint::<u16>::try_decode_from(ptr).map_err(err)?;
    let (limit, ptr) = Varuint::<u16>::try_decode_from(ptr).map_err(err)?;
    let (scheme, ptr) = Varuint::<u64>::try_decode_from(ptr).map_err(err)?;
    let (identifier, ptr) = Varbytes::try_decode_from(ptr).map_err(err)?;
    let (value, ptr) = Varbytes::try_decode_from(ptr).map_err(err)?;
    let (present, ptr) = Varuint::<u8>::try_decode_from(ptr).map_err(err)?;
    let (verifiers, ptr) = match *present {
        0 => (None, ptr),
        1 => {
            let (count, ptr) = Varuint::<usize>::try_decode_from(ptr).map_err(err)?;
            let mut verifiers = Vec::with_capacity((*count).min(16));
            let mut ptr = ptr;
            for _ in 0..*count {
                let (verifier, next) = Varbytes::try_decode_from(ptr).map_err(err)?;
                verifiers.push(verifier.to_inner());
                ptr = next;
            }
            (Some(verifiers), ptr)
        }
        other => {
            return Err(err(format!(
                "the verifiers optional carries the invalid presence byte {other}"
            )));
        }
    };
    let (present, ptr) = Varuint::<u8>::try_decode_from(ptr).map_err(err)?;
    let dual = match *present {
        0 => {
            if !ptr.is_empty() {
                return Err(err(format!(
                    "the share payload body carries {} trailing bytes",
                    ptr.len()
                )));
            }
            None
        }
        1 => Some(dual_payload_from_body(ptr)?),
        other => {
            return Err(err(format!(
                "the dual optional carries the invalid presence byte {other}"
            )));
        }
    };
    let scheme = Scheme::try_from(*scheme)?;
    if *threshold == 0 {
        return Err(err("the share payload threshold is zero"));
    }
    if *limit == 0 {
        return Err(err("the share payload limit is zero"));
    }
    if *threshold > *limit {
        return Err(err(format!(
            "the share payload threshold {} exceeds the limit {}",
            *threshold, *limit
        )));
    }
    Ok(SharePayload {
        codec: *codec,
        threshold: *threshold,
        limit: *limit,
        scheme,
        identifier: identifier.to_inner(),
        value: Zeroizing::new(value.to_inner()),
        verifiers,
        dual,
    })
}

// ---- per-curve Feldman (monomorphized to avoid ShareVerifier ambiguity) -----

/// `(shares as (id, value) pairs, shared verifier commitment set)`.
type EccShares = (Vec<(Vec<u8>, Vec<u8>)>, Vec<Vec<u8>>);

/// Feldman VSS over the elliptic curves: scalar decoding plus one
/// split/combine/verify triple per enabled curve feature.
#[cfg(any(
    feature = "bls12-381",
    feature = "curve25519",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1"
))]
mod curves {
    use super::{EccShares, Error, err};
    #[cfg(feature = "bls12-381")]
    use blsful::inner_types::{G1Projective, G2Projective, Scalar as BlsScalar};
    #[cfg(feature = "curve25519")]
    use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar as DalekScalar};
    use elliptic_curve::{ff::PrimeField, group::GroupEncoding};
    use rand_core::CryptoRng;
    use vsss_rs::{
        DefaultShare, FeldmanVerifierSet, IdentifierPrimeField, ReadableShareSet,
        ShareVerifierGroup, ValueGroup, feldman,
    };

    type Ds<F> = DefaultShare<IdentifierPrimeField<F>, IdentifierPrimeField<F>>;

    /// Decode a canonical scalar repr into a field element.
    pub(super) fn scalar<F: PrimeField>(bytes: &[u8]) -> Result<F, Error> {
        let mut repr = F::Repr::default();
        let r = repr.as_mut();
        if bytes.len() != r.len() {
            return Err(err("wrong scalar length"));
        }
        r.copy_from_slice(bytes);
        Option::<F>::from(F::from_repr(repr)).ok_or_else(|| err("non-canonical scalar"))
    }

    /// BLS scalars are big-endian in multikey but little-endian in `bls12_381_plus`.
    #[cfg(feature = "bls12-381")]
    pub(super) fn bls_scalar_from_be(be: &[u8]) -> Result<BlsScalar, Error> {
        let mut le = be.to_vec();
        le.reverse();
        scalar::<BlsScalar>(&le)
    }

    /// The inverse of [`bls_scalar_from_be`]: little-endian scalar bytes to
    /// the big-endian form multikey stores.
    #[cfg(feature = "bls12-381")]
    pub(super) fn bls_to_be(mut le: Vec<u8>) -> Vec<u8> {
        le.reverse();
        le
    }

    #[cfg(feature = "curve25519")]
    pub(super) fn wrapped_from_seed(secret: &[u8]) -> Result<DalekScalar, Error> {
        let seed: [u8; 32] = secret
            .try_into()
            .map_err(|_| err("ed25519/x25519 seed must be 32 bytes"))?;
        Ok(DalekScalar::from_bytes_mod_order(seed))
    }

    macro_rules! feldman_curve {
        ($split:ident, $combine:ident, $verify:ident, $f:ty, $g:ty) => {
            pub(super) fn $split(
                secret: $f,
                threshold: usize,
                limit: usize,
                rng: impl CryptoRng,
            ) -> Result<EccShares, Error> {
                let (shares, verifiers) = feldman::split_secret::<Ds<$f>, ShareVerifierGroup<$g>>(
                    threshold,
                    limit,
                    &IdentifierPrimeField(secret),
                    None,
                    rng,
                )
                .map_err(err)?;
                let vbytes: Vec<Vec<u8>> = verifiers
                    .iter()
                    .map(|v| AsRef::<[u8]>::as_ref(&<$g as GroupEncoding>::to_bytes(&v.0)).to_vec())
                    .collect();
                let pairs = shares
                    .iter()
                    .map(|s| {
                        let id = <$f as PrimeField>::to_repr(&s.identifier.0);
                        let val = <$f as PrimeField>::to_repr(&s.value.0);
                        (
                            AsRef::<[u8]>::as_ref(&id).to_vec(),
                            AsRef::<[u8]>::as_ref(&val).to_vec(),
                        )
                    })
                    .collect();
                Ok((pairs, vbytes))
            }

            pub(super) fn $combine(pairs: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<u8>, Error> {
                let ds: Vec<Ds<$f>> = pairs
                    .iter()
                    .map(|(i, v)| {
                        Ok::<_, Error>(DefaultShare {
                            identifier: IdentifierPrimeField(scalar::<$f>(i)?),
                            value: IdentifierPrimeField(scalar::<$f>(v)?),
                        })
                    })
                    .collect::<Result<_, _>>()?;
                let secret: IdentifierPrimeField<$f> = ds.combine().map_err(err)?;
                let repr = <$f as PrimeField>::to_repr(&secret.0);
                Ok(AsRef::<[u8]>::as_ref(&repr).to_vec())
            }

            pub(super) fn $verify(id: &[u8], val: &[u8], vb: &[Vec<u8>]) -> Result<(), Error> {
                let share: Ds<$f> = DefaultShare {
                    identifier: IdentifierPrimeField(scalar::<$f>(id)?),
                    value: IdentifierPrimeField(scalar::<$f>(val)?),
                };
                let verifiers: Vec<ShareVerifierGroup<$g>> = vb
                    .iter()
                    .map(|b| {
                        let mut repr = <$g as GroupEncoding>::Repr::default();
                        if AsRef::<[u8]>::as_ref(&repr).len() != b.len() {
                            return Err(err("bad verifier length"));
                        }
                        AsMut::<[u8]>::as_mut(&mut repr).copy_from_slice(b);
                        Option::<$g>::from(<$g as GroupEncoding>::from_bytes(&repr))
                            .map(ValueGroup)
                            .ok_or_else(|| err("bad verifier"))
                    })
                    .collect::<Result<_, _>>()?;
                verifiers
                    .verify_share(&share)
                    .map_err(|_| err("feldman verification failed"))
            }
        };
    }

    #[cfg(feature = "secp256k1")]
    feldman_curve!(
        split_k256,
        combine_k256,
        verify_k256,
        k256::Scalar,
        k256::ProjectivePoint
    );
    #[cfg(feature = "p256")]
    feldman_curve!(
        split_p256,
        combine_p256,
        verify_p256,
        p256::Scalar,
        p256::ProjectivePoint
    );
    #[cfg(feature = "p384")]
    feldman_curve!(
        split_p384,
        combine_p384,
        verify_p384,
        p384::Scalar,
        p384::ProjectivePoint
    );
    #[cfg(feature = "p521")]
    feldman_curve!(
        split_p521,
        combine_p521,
        verify_p521,
        p521::Scalar,
        p521::ProjectivePoint
    );
    #[cfg(feature = "curve25519")]
    feldman_curve!(
        split_25519,
        combine_25519,
        verify_25519,
        DalekScalar,
        RistrettoPoint
    );
    #[cfg(feature = "bls12-381")]
    feldman_curve!(
        split_blsg1,
        combine_blsg1,
        verify_blsg1,
        BlsScalar,
        G1Projective
    );
    #[cfg(feature = "bls12-381")]
    feldman_curve!(
        split_blsg2,
        combine_blsg2,
        verify_blsg2,
        BlsScalar,
        G2Projective
    );
}

fn is_feldman_codec(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::Secp256K1Priv
            | Codec::P256Priv
            | Codec::P384Priv
            | Codec::P521Priv
            | Codec::Ed25519Priv
            | Codec::X25519Priv
            | Codec::Bls12381G1Priv
            | Codec::Bls12381G2Priv
    )
}

fn ecc_split(
    codec: Codec,
    secret: &[u8],
    t: usize,
    n: usize,
    rng: impl CryptoRng,
) -> Result<EccShares, Error> {
    // the tuple carries the parameters into the arms, so a build whose features
    // gate every arm out still uses them
    match (codec, secret, t, n, rng) {
        #[cfg(feature = "secp256k1")]
        (Codec::Secp256K1Priv, secret, t, n, rng) => {
            curves::split_k256(curves::scalar::<k256::Scalar>(secret)?, t, n, rng)
        }
        #[cfg(feature = "p256")]
        (Codec::P256Priv, secret, t, n, rng) => {
            curves::split_p256(curves::scalar::<p256::Scalar>(secret)?, t, n, rng)
        }
        #[cfg(feature = "p384")]
        (Codec::P384Priv, secret, t, n, rng) => {
            curves::split_p384(curves::scalar::<p384::Scalar>(secret)?, t, n, rng)
        }
        #[cfg(feature = "p521")]
        (Codec::P521Priv, secret, t, n, rng) => {
            curves::split_p521(curves::scalar::<p521::Scalar>(secret)?, t, n, rng)
        }
        #[cfg(feature = "curve25519")]
        (Codec::Ed25519Priv | Codec::X25519Priv, secret, t, n, rng) => {
            curves::split_25519(curves::wrapped_from_seed(secret)?, t, n, rng)
        }
        #[cfg(feature = "bls12-381")]
        (Codec::Bls12381G1Priv, secret, t, n, rng) => {
            curves::split_blsg1(curves::bls_scalar_from_be(secret)?, t, n, rng)
        }
        #[cfg(feature = "bls12-381")]
        (Codec::Bls12381G2Priv, secret, t, n, rng) => {
            curves::split_blsg2(curves::bls_scalar_from_be(secret)?, t, n, rng)
        }
        _ => Err(err("unsupported curve codec")),
    }
}

fn ecc_combine(codec: Codec, pairs: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<u8>, Error> {
    // the tuple carries the parameters into the arms, so a build whose features
    // gate every arm out still uses them
    match (codec, pairs) {
        #[cfg(feature = "secp256k1")]
        (Codec::Secp256K1Priv, pairs) => curves::combine_k256(pairs),
        #[cfg(feature = "p256")]
        (Codec::P256Priv, pairs) => curves::combine_p256(pairs),
        #[cfg(feature = "p384")]
        (Codec::P384Priv, pairs) => curves::combine_p384(pairs),
        #[cfg(feature = "p521")]
        (Codec::P521Priv, pairs) => curves::combine_p521(pairs),
        #[cfg(feature = "curve25519")]
        (Codec::Ed25519Priv | Codec::X25519Priv, pairs) => curves::combine_25519(pairs),
        #[cfg(feature = "bls12-381")]
        (Codec::Bls12381G1Priv, pairs) => curves::combine_blsg1(pairs).map(curves::bls_to_be),
        #[cfg(feature = "bls12-381")]
        (Codec::Bls12381G2Priv, pairs) => curves::combine_blsg2(pairs).map(curves::bls_to_be),
        _ => Err(err("unsupported curve codec")),
    }
}

fn ecc_verify(codec: Codec, id: &[u8], val: &[u8], vb: &[Vec<u8>]) -> Result<(), Error> {
    // the tuple carries the parameters into the arms, so a build whose features
    // gate every arm out still uses them
    match (codec, id, val, vb) {
        #[cfg(feature = "secp256k1")]
        (Codec::Secp256K1Priv, id, val, vb) => curves::verify_k256(id, val, vb),
        #[cfg(feature = "p256")]
        (Codec::P256Priv, id, val, vb) => curves::verify_p256(id, val, vb),
        #[cfg(feature = "p384")]
        (Codec::P384Priv, id, val, vb) => curves::verify_p384(id, val, vb),
        #[cfg(feature = "p521")]
        (Codec::P521Priv, id, val, vb) => curves::verify_p521(id, val, vb),
        #[cfg(feature = "curve25519")]
        (Codec::Ed25519Priv | Codec::X25519Priv, id, val, vb) => curves::verify_25519(id, val, vb),
        #[cfg(feature = "bls12-381")]
        (Codec::Bls12381G1Priv, id, val, vb) => curves::verify_blsg1(id, val, vb),
        #[cfg(feature = "bls12-381")]
        (Codec::Bls12381G2Priv, id, val, vb) => curves::verify_blsg2(id, val, vb),
        _ => Err(err("unsupported curve codec")),
    }
}

// ---- gf256 byte path --------------------------------------------------------

fn gf256_split(
    secret: &[u8],
    t: usize,
    n: usize,
    rng: impl CryptoRng,
) -> Result<Vec<(u8, Vec<u8>)>, Error> {
    let raw = Gf256::split_array(t, n, secret, rng).map_err(err)?;
    raw.into_iter()
        .map(|inner| {
            let (id, val) = inner
                .split_first()
                .ok_or_else(|| err("empty gf256 share"))?;
            Ok((*id, val.to_vec()))
        })
        .collect()
}

fn gf256_combine(rows: &[(u8, Vec<u8>)]) -> Result<Vec<u8>, Error> {
    let full: Vec<Vec<u8>> = rows
        .iter()
        .map(|(id, val)| {
            let mut r = Vec::with_capacity(1 + val.len());
            r.push(*id);
            r.extend_from_slice(val);
            r
        })
        .collect();
    Gf256::combine_array(&full).map_err(err)
}

// ---- payload construction / share wrapping ----------------------------------

fn build_payloads(
    codec: Codec,
    secret: &[u8],
    t: usize,
    n: usize,
    mut rng: impl CryptoRng,
) -> Result<Vec<SharePayload>, Error> {
    let ccode: u64 = codec.into();
    if matches!(codec, Codec::Ed25519Priv | Codec::X25519Priv) {
        // dual: gf256 seed share (exact restore) + Feldman scalar share
        let seed = gf256_split(secret, t, n, &mut rng)?;
        let (pairs, verifiers) = ecc_split(codec, secret, t, n, &mut rng)?;
        Ok(seed
            .into_iter()
            .zip(pairs)
            .map(|((id, val), (fid, fval))| SharePayload {
                codec: ccode,
                threshold: t as u16,
                limit: n as u16,
                scheme: Scheme::Gf256,
                identifier: vec![id],
                value: val.into(),
                verifiers: None,
                dual: Some(DualPayload {
                    identifier: fid,
                    value: fval.into(),
                    verifiers: verifiers.clone(),
                }),
            })
            .collect())
    } else if is_feldman_codec(codec) {
        let (pairs, verifiers) = ecc_split(codec, secret, t, n, rng)?;
        Ok(pairs
            .into_iter()
            .map(|(id, val)| SharePayload {
                codec: ccode,
                threshold: t as u16,
                limit: n as u16,
                scheme: Scheme::Feldman,
                identifier: id,
                value: val.into(),
                verifiers: Some(verifiers.clone()),
                dual: None,
            })
            .collect())
    } else {
        let rows = gf256_split(secret, t, n, rng)?;
        Ok(rows
            .into_iter()
            .map(|(id, val)| SharePayload {
                codec: ccode,
                threshold: t as u16,
                limit: n as u16,
                scheme: Scheme::Gf256,
                identifier: vec![id],
                value: val.into(),
                verifiers: None,
                dual: None,
            })
            .collect())
    }
}

fn wrap_share(orig: &Multikey, payload: &SharePayload) -> Multikey {
    let mut attributes = Attributes::new();
    attributes.insert(AttrId::KeyData, Zeroizing::new(share_payload_body(payload)));
    Multikey {
        codec: Codec::KeySplitShare,
        comment: orig.comment.clone(),
        attributes,
    }
}

fn unwrap_share(mk: &Multikey) -> Result<SharePayload, Error> {
    if mk.codec() != Codec::KeySplitShare {
        return Err(err("not a key-split share"));
    }
    let kd = mk
        .attributes
        .get(&AttrId::KeyData)
        .ok_or_else(|| err("share missing key data"))?;
    share_payload_from_body(kd.as_slice())
}

// ---- public API -------------------------------------------------------------

/// Split a private [`Multikey`] into `limit` shares, any `threshold` of which
/// recombine it. Returns one `Codec::KeySplitShare` Multikey per share.
pub fn split(
    mk: &Multikey,
    threshold: usize,
    limit: usize,
    rng: impl CryptoRng,
) -> Result<Vec<Multikey>, Error> {
    if threshold < 2 || threshold > limit || limit > 255 {
        return Err(err("need 2 <= threshold <= limit <= 255"));
    }
    let codec = mk.codec();
    let secret = crate::views::dispatch::dispatch_data_view(mk)?.secret_bytes()?;
    let payloads = build_payloads(codec, &secret, threshold, limit, rng)?;
    Ok(payloads.iter().map(|p| wrap_share(mk, p)).collect())
}

/// Verify a single share's Feldman commitments (Feldman scheme, or the dual of
/// an Ed25519/X25519 seed share). gf256-only shares have nothing to verify.
pub fn verify_share(share: &Multikey) -> Result<(), Error> {
    let p = unwrap_share(share)?;
    let codec = Codec::try_from(p.codec).map_err(err)?;
    match p.scheme {
        Scheme::Feldman => {
            let vb = p
                .verifiers
                .as_deref()
                .ok_or_else(|| err("missing verifiers"))?;
            ecc_verify(codec, &p.identifier, &p.value, vb)
        }
        Scheme::Gf256 => {
            if let Some(d) = &p.dual {
                ecc_verify(codec, &d.identifier, &d.value, &d.verifiers)?;
            }
            Ok(())
        }
    }
}

/// Recombine `Codec::KeySplitShare` shares into the original private key. At
/// least `threshold` shares for the same key are required; Feldman shares are
/// verified before combining.
pub fn combine(shares: &[Multikey]) -> Result<Multikey, Error> {
    if shares.is_empty() {
        return Err(err("no shares supplied"));
    }
    let payloads: Vec<SharePayload> = shares.iter().map(unwrap_share).collect::<Result<_, _>>()?;
    let first = &payloads[0];

    // MK-03: one recombination takes one contract. Every share carries the
    // same key codec, scheme, threshold, limit, and verifier set: shares of
    // two different splits recombine into no key at all, so the mismatch
    // rejects before any arithmetic runs.
    if payloads.iter().any(|p| {
        p.codec != first.codec
            || p.scheme != first.scheme
            || p.threshold != first.threshold
            || p.limit != first.limit
            || p.verifiers != first.verifiers
    }) {
        return Err(err("shares describe different keys"));
    }
    let codec = Codec::try_from(first.codec).map_err(err)?;

    // MK-03: the identifier of a share selects its Lagrange weight, so a
    // duplicated identifier would weight one share twice.
    {
        let mut seen = std::collections::BTreeSet::new();
        for p in &payloads {
            if !seen.insert(p.identifier.as_slice()) {
                return Err(err("duplicate share identifier"));
            }
        }
    }

    // MK-03: the recombination of fewer shares than the threshold of the
    // contract is not the key of the split: reject instead of recombining
    // whatever the short set interpolates to.
    if payloads.len() < usize::from(first.threshold) {
        return Err(err(format!(
            "the share count {} is below the threshold {}",
            payloads.len(),
            first.threshold
        )));
    }

    let secret: Zeroizing<Vec<u8>> = match first.scheme {
        Scheme::Feldman => {
            for p in &payloads {
                let vb = p
                    .verifiers
                    .as_deref()
                    .ok_or_else(|| err("missing verifiers"))?;
                ecc_verify(codec, &p.identifier, &p.value, vb)?;
            }
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = payloads
                .iter()
                .map(|p| (p.identifier.clone(), p.value.to_vec()))
                .collect();
            Zeroizing::new(ecc_combine(codec, &pairs)?)
        }
        Scheme::Gf256 => {
            // MK-03: the gf256 share of a seed key (Ed25519Priv and
            // X25519Priv) binds to its Feldman dual. The dual carries the
            // verifiable scalar share and its commitments, so a stripped
            // dual leaves the recombination unverifiable; the opaque
            // post-quantum families stay verifier-free in this release and
            // re-check in a later one (audit Appendix D).
            if matches!(codec, Codec::Ed25519Priv | Codec::X25519Priv) {
                for p in &payloads {
                    if p.dual.is_none() {
                        return Err(err("the gf256 share carries no Feldman dual"));
                    }
                }
            }
            for p in &payloads {
                if let Some(d) = &p.dual {
                    ecc_verify(codec, &d.identifier, &d.value, &d.verifiers)?;
                }
            }
            let rows: Vec<(u8, Vec<u8>)> = payloads
                .iter()
                .map(|p| {
                    Ok::<_, Error>((
                        *p.identifier.first().ok_or_else(|| err("bad gf256 id"))?,
                        p.value.to_vec(),
                    ))
                })
                .collect::<Result<_, _>>()?;
            Zeroizing::new(gf256_combine(&rows)?)
        }
    };

    Builder::new(codec)
        .with_key_bytes(&secret.as_slice())
        .try_build()
}

#[cfg(all(
    test,
    any(
        feature = "curve25519",
        feature = "deprecated",
        feature = "fn-dsa",
        feature = "frodokem",
        feature = "hqc",
        feature = "mayo",
        feature = "ml-dsa",
        feature = "ml-kem",
        feature = "p256",
        feature = "rsa",
        feature = "sntrup",
        all(feature = "slh-dsa", feature = "slow-tests"),
        not(feature = "pqc")
    )
))]
mod tests {
    use super::*;
    use crate::ViewBuilder;

    fn gen_key(codec: Codec) -> Multikey {
        Builder::new_from_random_bytes(codec, &mut rand::rng())
            .unwrap_or_else(|e| panic!("{codec:?} keygen: {e}"))
            .try_build()
            .unwrap_or_else(|e| panic!("{codec:?} build: {e}"))
    }

    fn secret(mk: &Multikey) -> Vec<u8> {
        ViewBuilder::new(mk)
            .data()
            .build()
            .unwrap()
            .secret_bytes()
            .unwrap()
            .to_vec()
    }

    /// split → verify → combine round trips, one test per key family
    #[cfg(any(
        feature = "curve25519",
        feature = "deprecated",
        feature = "fn-dsa",
        feature = "frodokem",
        feature = "hqc",
        feature = "mayo",
        feature = "ml-dsa",
        feature = "ml-kem",
        feature = "rsa",
        feature = "sntrup",
        all(feature = "slh-dsa", feature = "slow-tests")
    ))]
    mod roundtrip {
        use super::*;

        /// Split → verify every share → combine a non-contiguous subset → assert the
        /// reconstructed key is byte-identical to the original. Run for both 2-of-3
        /// and 3-of-5 with disjoint/non-contiguous subsets.
        fn assert_roundtrip(codec: Codec) {
            let mk = gen_key(codec);
            let original = secret(&mk);

            // 2-of-3
            let shares = split(&mk, 2, 3, rand::rng())
                .unwrap_or_else(|e| panic!("{codec:?} split 2/3: {e}"));
            assert_eq!(shares.len(), 3, "{codec:?} share count");
            for s in &shares {
                assert_eq!(s.codec(), Codec::KeySplitShare, "{codec:?} share codec");
                verify_share(s).unwrap_or_else(|e| panic!("{codec:?} verify_share: {e}"));
            }
            // combine the non-contiguous subset {0, 2}
            let got = combine(&[shares[0].clone(), shares[2].clone()])
                .unwrap_or_else(|e| panic!("{codec:?} combine 2/3: {e}"));
            assert_eq!(secret(&got), original, "{codec:?} 2-of-3 exact roundtrip");
            assert_eq!(got.codec(), codec, "{codec:?} reconstructed codec");

            // 3-of-5 with the non-contiguous subset {1, 3, 4}
            let shares5 = split(&mk, 3, 5, rand::rng())
                .unwrap_or_else(|e| panic!("{codec:?} split 3/5: {e}"));
            assert_eq!(shares5.len(), 5, "{codec:?} share count 5");
            let got5 = combine(&[shares5[1].clone(), shares5[3].clone(), shares5[4].clone()])
                .unwrap_or_else(|e| panic!("{codec:?} combine 3/5: {e}"));
            assert_eq!(secret(&got5), original, "{codec:?} 3-of-5 exact roundtrip");
        }

        fn assert_all(codecs: &[Codec]) {
            for &c in codecs {
                assert_roundtrip(c);
            }
        }

        // ── Elliptic-curve + Ed25519 (KEY_CODECS = ed25519, secp256k1, bls-g1,
        //    bls-g2, p256, p384, p521). Ed25519 restores exactly via the dual. ──
        #[cfg(all(
            feature = "bls12-381",
            feature = "curve25519",
            feature = "p256",
            feature = "p384",
            feature = "p521",
            feature = "secp256k1"
        ))]
        #[test]
        fn roundtrip_key_codecs() {
            assert_all(&crate::mk::KEY_CODECS);
        }

        #[cfg(feature = "curve25519")]
        #[test]
        fn roundtrip_x25519() {
            assert_all(&crate::mk::X25519_KEY_CODECS);
        }

        // ── RSA ──
        #[cfg(feature = "rsa")]
        #[test]
        fn roundtrip_rsa() {
            assert_all(&crate::mk::RSA_KEY_CODECS);
        }

        // ── Post-quantum signatures ──
        #[cfg(feature = "ml-dsa")]
        #[test]
        fn roundtrip_ml_dsa() {
            assert_all(&crate::mk::ML_DSA_KEY_CODECS);
        }

        #[cfg(feature = "fn-dsa")]
        #[test]
        fn roundtrip_fn_dsa() {
            assert_all(&crate::mk::FN_DSA_KEY_CODECS);
        }

        #[cfg(feature = "mayo")]
        #[test]
        fn roundtrip_mayo() {
            assert_all(&crate::mk::MAYO_KEY_CODECS);
        }

        #[cfg(all(feature = "slh-dsa", feature = "slow-tests"))]
        #[test]
        fn roundtrip_slh_dsa() {
            assert_all(&crate::mk::SLH_DSA_KEY_CODECS);
        }

        // ── Post-quantum KEMs ──
        #[cfg(feature = "ml-kem")]
        #[test]
        fn roundtrip_ml_kem() {
            assert_all(&crate::mk::ML_KEM_KEY_CODECS);
        }

        #[cfg(feature = "sntrup")]
        #[test]
        fn roundtrip_sntrup() {
            assert_all(&crate::mk::SNTRUP_KEY_CODECS);
        }

        #[cfg(feature = "deprecated")]
        #[allow(deprecated)]
        #[test]
        fn roundtrip_mceliece() {
            assert_all(&crate::mk::MCELIECE_KEY_CODECS);
        }

        #[cfg(feature = "frodokem")]
        #[test]
        fn roundtrip_frodokem() {
            assert_all(&crate::mk::FRODOKEM_KEY_CODECS);
        }

        #[cfg(feature = "hqc")]
        #[test]
        fn roundtrip_hqc() {
            assert_all(&crate::mk::HQC_KEY_CODECS);
        }

        // ── Hybrid (classical + post-quantum) keys → gf256 byte path ──
        #[cfg(all(
            feature = "curve25519",
            feature = "mayo",
            feature = "ml-kem",
            feature = "sntrup"
        ))]
        #[test]
        fn roundtrip_hybrids() {
            assert_all(&crate::mk::X25519_SNTRUP761_KEY_CODECS);
            assert_all(&crate::mk::X25519_MLKEM768_KEY_CODECS);
            assert_all(&crate::mk::ED25519_MAYO2_KEY_CODECS);
        }
    }

    // ── Scheme/property checks ──
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn ed25519_x25519_carry_verifiable_dual() {
        for &codec in &[Codec::Ed25519Priv, Codec::X25519Priv] {
            let shares = split(&gen_key(codec), 2, 4, rand::rng()).unwrap();
            for s in &shares {
                let p = unwrap_share(s).unwrap();
                assert_eq!(p.scheme, Scheme::Gf256, "{codec:?} primary is gf256 seed");
                let d = p.dual.as_ref().expect("dual present");
                assert!(!d.verifiers.is_empty(), "{codec:?} dual has commitments");
            }
        }
    }

    #[cfg(all(
        feature = "bls12-381",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "secp256k1"
    ))]
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn feldman_curves_emit_commitments() {
        for &codec in &[
            Codec::Secp256K1Priv,
            Codec::P256Priv,
            Codec::P384Priv,
            Codec::P521Priv,
            Codec::Bls12381G1Priv,
            Codec::Bls12381G2Priv,
        ] {
            let shares = split(&gen_key(codec), 2, 3, rand::rng()).unwrap();
            let p = unwrap_share(&shares[0]).unwrap();
            assert_eq!(p.scheme, Scheme::Feldman, "{codec:?}");
            assert!(p.verifiers.is_some(), "{codec:?} has Feldman commitments");
        }
    }

    // ── Serialization: a KeySplitShare is a Multikey; CBOR + JSON round-trip ──
    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "p256", feature = "serde"))]
    #[test]
    fn share_survives_cbor_and_json() {
        let mk = gen_key(Codec::P256Priv);
        let original = secret(&mk);
        let shares = split(&mk, 2, 3, rand::rng()).unwrap();

        let cbor: Vec<Vec<u8>> = shares
            .iter()
            .map(|s| {
                let mut buf = Vec::new();
                ciborium::into_writer(s, &mut buf).unwrap();
                buf
            })
            .collect();
        let from_cbor: Vec<Multikey> = shares
            .iter()
            .zip(&cbor)
            .map(|(_, bytes)| ciborium::from_reader(bytes.as_slice()).unwrap())
            .collect();
        assert_eq!(
            secret(&combine(&from_cbor[0..2]).unwrap()),
            original,
            "cbor roundtrip"
        );

        let json: Vec<Vec<u8>> = shares
            .iter()
            .map(|s| serde_json::to_vec(&crate::serde::export_readable(s)).unwrap())
            .collect();
        let from_json: Vec<Multikey> = json
            .iter()
            .map(|b| serde_json::from_slice(b).unwrap())
            .collect();
        assert_eq!(
            secret(&combine(&from_json[0..2]).unwrap()),
            original,
            "json roundtrip"
        );
    }

    // ── Negative tests ──
    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "p256")]
    #[test]
    fn tampered_feldman_share_fails_verify() {
        let mk = gen_key(Codec::P256Priv);
        let shares = split(&mk, 2, 3, rand::rng()).unwrap();
        let mut p = unwrap_share(&shares[0]).unwrap();
        p.value[0] ^= 0xff;
        let bad = wrap_share(&mk, &p);
        assert!(
            verify_share(&bad).is_err(),
            "tampered Feldman share must fail"
        );
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "curve25519")]
    #[test]
    fn tampered_dual_fails_verify() {
        let mk = gen_key(Codec::Ed25519Priv);
        let shares = split(&mk, 2, 3, rand::rng()).unwrap();
        let mut p = unwrap_share(&shares[0]).unwrap();
        p.dual.as_mut().unwrap().value[0] ^= 0xff;
        let bad = wrap_share(&mk, &p);
        assert!(verify_share(&bad).is_err(), "tampered dual must fail");
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "p256")]
    #[test]
    fn below_threshold_does_not_recover() {
        let mk = gen_key(Codec::P256Priv);
        let shares = split(&mk, 3, 5, rand::rng()).unwrap();
        let err = combine(&shares[0..2]).unwrap_err().to_string();
        assert!(
            err.contains("below the threshold"),
            "an under-threshold recombination is not the structured share-count rejection: {err}"
        );
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(all(feature = "p256", feature = "secp256k1"))]
    #[test]
    fn mixed_and_empty_and_public_rejected() {
        let a = split(&gen_key(Codec::P256Priv), 2, 3, rand::rng()).unwrap();
        let b = split(&gen_key(Codec::Secp256K1Priv), 2, 3, rand::rng()).unwrap();
        assert!(
            combine(&[a[0].clone(), b[0].clone()]).is_err(),
            "mixed codecs"
        );
        assert!(combine(&[]).is_err(), "empty set");
        let pk = ViewBuilder::new(&gen_key(Codec::P256Priv))
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        assert!(split(&pk, 2, 3, rand::rng()).is_err(), "public key");
    }

    #[cfg(not(feature = "pqc"))]
    #[cfg(feature = "p256")]
    #[test]
    fn invalid_params_rejected() {
        let mk = gen_key(Codec::P256Priv);
        assert!(split(&mk, 1, 3, rand::rng()).is_err(), "threshold < 2");
        assert!(split(&mk, 4, 3, rand::rng()).is_err(), "threshold > limit");
    }

    // ── MK-03: one recombination takes one contract ──────────────────────

    /// a share Multikey rewrapped around a mutated payload body
    #[cfg(all(feature = "curve25519", not(feature = "pqc")))]
    fn rewrapped(share: &Multikey, mutate: impl FnOnce(&mut SharePayload)) -> Multikey {
        let mut payload = unwrap_share(share).unwrap();
        mutate(&mut payload);
        let mut attributes = Attributes::new();
        attributes.insert(
            AttrId::KeyData,
            Zeroizing::new(share_payload_body(&payload)),
        );
        Multikey {
            codec: Codec::KeySplitShare,
            comment: share.comment.clone(),
            attributes,
        }
    }

    /// combine a single 2-of-3 share: the share count sits below the
    /// threshold the shares describe, so the recombination rejects
    #[cfg(all(feature = "curve25519", not(feature = "pqc")))]
    #[test]
    fn test_combine_requires_a_threshold_count_of_shares() {
        let mk = gen_key(Codec::Ed25519Priv);
        let shares = split(&mk, 2, 3, rand::rng()).unwrap();
        let err = combine(&[shares[0].clone()]).unwrap_err().to_string();
        assert!(
            err.contains("below the threshold"),
            "one 2-of-3 share recombines the key without its threshold count: {err}"
        );
    }

    /// shares that describe different split contracts (the same key at a
    /// 2-of-3 and a 3-of-5 split) recombine under no single contract, so
    /// the recombination rejects
    #[cfg(all(feature = "curve25519", not(feature = "pqc")))]
    #[test]
    fn test_combine_rejects_shares_of_a_different_split_contract() {
        let mk = gen_key(Codec::Ed25519Priv);
        let shares23 = split(&mk, 2, 3, rand::rng()).unwrap();
        let shares35 = split(&mk, 3, 5, rand::rng()).unwrap();
        let err = combine(&[shares23[0].clone(), shares35[0].clone()])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("shares describe different keys"),
            "shares of a 2-of-3 and a 3-of-5 split share one recombination: {err}"
        );
    }

    /// two shares whose identifiers agree pick the same Lagrange weight:
    /// the recombination of a duplicated identifier rejects
    #[cfg(all(feature = "curve25519", not(feature = "pqc")))]
    #[test]
    fn test_combine_rejects_duplicate_share_identifiers() {
        let mk = gen_key(Codec::Ed25519Priv);
        let shares = split(&mk, 2, 3, rand::rng()).unwrap();
        let identifier = unwrap_share(&shares[0]).unwrap().identifier;
        let duplicate = rewrapped(&shares[1], move |payload| payload.identifier = identifier);
        let err = combine(&[shares[0].clone(), duplicate])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("duplicate share identifier"),
            "a duplicated share identifier recombines twice: {err}"
        );
    }

    /// the decoded share payload rejects a threshold above the limit: no
    /// payload of `t`-of-`n` with `t > n` decodes
    #[test]
    fn test_share_payload_decode_rejects_a_threshold_above_the_limit() {
        let payload = SharePayload {
            codec: u64::from(Codec::P256Priv),
            threshold: 3,
            limit: 2,
            scheme: Scheme::Gf256,
            identifier: vec![0x01],
            value: Zeroizing::new(vec![0x02; 32]),
            verifiers: None,
            dual: None,
        };
        let body = Zeroizing::new(share_payload_body(&payload));
        let err = share_payload_from_body(body.as_slice())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("exceeds the limit"),
            "a 3-of-2 share payload decodes: {err}"
        );
    }

    /// the sealed VBARE decode of the share payload carries the same
    /// threshold-above-the-limit rejection
    #[cfg(feature = "vbare")]
    #[test]
    fn test_the_sealed_share_payload_decodes_no_threshold_above_the_limit() {
        use multi_util::serde::vbare::VbareValue;

        let payload = SharePayload {
            codec: u64::from(Codec::P256Priv),
            threshold: 3,
            limit: 2,
            scheme: Scheme::Gf256,
            identifier: vec![0x01],
            value: Zeroizing::new(vec![0x02; 32]),
            verifiers: None,
            dual: None,
        };
        let sealed = VbareValue::seal(&payload).unwrap();
        let err = SharePayload::open(&sealed).unwrap_err().to_string();
        assert!(
            err.contains("exceeds the limit"),
            "a 3-of-2 share payload decodes through its sealed form: {err}"
        );
    }

    /// the gf256 share of a seed key binds to its Feldman dual: a share
    /// without the dual carries no verifier, so the recombination rejects
    /// instead of restoring over an unverified share
    #[cfg(all(feature = "curve25519", not(feature = "pqc")))]
    #[test]
    fn test_combine_requires_a_feldman_dual_on_a_seed_share() {
        let mk = gen_key(Codec::Ed25519Priv);
        let shares = split(&mk, 2, 3, rand::rng()).unwrap();
        let stripped = [
            rewrapped(&shares[0], |payload| payload.dual = None),
            rewrapped(&shares[1], |payload| payload.dual = None),
        ];
        let err = combine(&stripped).unwrap_err().to_string();
        assert!(
            err.contains("carries no Feldman dual"),
            "dual-less gf256 shares recombine without their verifier: {err}"
        );
    }

    // ── MK-16: the secret payloads never print their bytes ───────────────

    /// a share payload the Debug assertions build
    fn debug_share_payload() -> SharePayload {
        SharePayload {
            codec: u64::from(Codec::P256Priv),
            threshold: 2,
            limit: 3,
            scheme: Scheme::Feldman,
            identifier: vec![0x01; 32],
            value: Zeroizing::new(vec![0x02; 32]),
            verifiers: Some(vec![vec![0x03; 33]]),
            dual: None,
        }
    }

    /// the Debug of a share payload redacts the share material: the
    /// identifier and the share value print their lengths, never their
    /// bytes
    #[test]
    fn test_share_payload_debug_redacts_the_share_material() {
        let dbg = format!("{:?}", debug_share_payload());
        assert!(
            dbg.contains("[REDACTED"),
            "the share payload debug prints unredacted share material: {dbg}"
        );
        assert!(
            !dbg.contains("[1, 1"),
            "the share payload debug prints the identifier bytes: {dbg}"
        );
        assert!(
            !dbg.contains("[2, 2"),
            "the share payload debug prints the share value bytes: {dbg}"
        );
    }

    /// the Debug of a Feldman dual payload redacts the scalar material:
    /// the identifier and the scalar share print their lengths, never
    /// their bytes, and the commitments print their count
    #[test]
    fn test_dual_payload_debug_redacts_the_scalar_material() {
        let dual = DualPayload {
            identifier: vec![0x04; 32],
            value: Zeroizing::new(vec![0x05; 32]),
            verifiers: vec![vec![0x06; 33]],
        };
        let dbg = format!("{dual:?}");
        assert!(
            dbg.contains("[REDACTED"),
            "the dual payload debug prints unredacted scalar material: {dbg}"
        );
        assert!(
            !dbg.contains("[4, 4"),
            "the dual payload debug prints the identifier bytes: {dbg}"
        );
        assert!(
            !dbg.contains("[5, 5"),
            "the dual payload debug prints the scalar share bytes: {dbg}"
        );
    }
    /// the constant-time equality of two share payloads compares them
    /// through their sealed bodies and never short-circuits on the first
    /// unequal byte of the secret material
    #[test]
    fn test_share_payload_ct_eq_compares_through_the_body() {
        use subtle::ConstantTimeEq;

        let payload = debug_share_payload();
        let same = payload.clone();
        assert!(
            bool::from(payload.ct_eq(&same)),
            "two equal share payloads ct-compare unequal"
        );
        let mut other = payload.clone();
        other.value = Zeroizing::new(vec![0x09; 32]);
        assert!(
            !bool::from(payload.ct_eq(&other)),
            "two unequal share payloads ct-compare equal"
        );
    }

    /// the constant-time equality of two Feldman duals compares them
    /// through their bodies and never short-circuits on the secret scalar
    /// share bytes
    #[test]
    fn test_dual_payload_ct_eq_compares_through_the_body() {
        use subtle::ConstantTimeEq;

        let dual = DualPayload {
            identifier: vec![0x04; 32],
            value: Zeroizing::new(vec![0x05; 32]),
            verifiers: vec![vec![0x06; 33]],
        };
        let same = dual.clone();
        assert!(
            bool::from(dual.ct_eq(&same)),
            "two equal duals ct-compare unequal"
        );
        let mut other = dual.clone();
        other.value = Zeroizing::new(vec![0x09; 32]);
        assert!(
            !bool::from(dual.ct_eq(&other)),
            "two unequal duals ct-compare equal"
        );
    }
}
