// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE wire forms of [`crate::Multikey`], [`crate::Nonce`],
//! and the payload values
//!
//! Present only with the `vbare` feature. One sealed message is the schema
//! version as a little-endian `u16` of two bytes, and then the BARE body
//! that the schema of [`generated`] writes for the value. Every schema sits
//! at `v1.bare` alone, so one header carries the forms.
//!
//! On a `Multikey` the payload attributes stay sealed inside the sealed
//! message: the body of the `multikey` schema holds the attribute values,
//! and a payload body carries the schema version header and the body of its
//! own schema. The share collection of the `ThresholdData` attribute is the
//! exception: its attribute body rides the unpacked form of the
//! multiformats form inside the sealed message, and the sealed message of
//! the share map is the standalone [`seal`](VbareValue::seal) and
//! [`open`](VbareValue::open) of the value. In the one-form build (`vbare`
//! without `multiformats`) the outer wire of
//! [`crate::Multikey::try_decode_from`] and of the binary serde form
//! carries the same sealed bytes, so one sealed message matches the
//! attribute of the outer form.
//!
//! The participant registry of a threshold marker rides the
//! `ThresholdParticipants` attribute as a map keyed by the share-identifier
//! bytes of every participant, and the crate keeps that map as its domain
//! value. The standalone sealed form of the registry is behind
//! [`seal_participants`] and [`open_participants`], which seal and open the
//! bytes the `threshold_participants` schema writes; the sealed bytes carry
//! one list entry per participant, and the entries carry the same bytes the
//! attribute body writes.
//!
//! The [`VbareValue`] trait gives the values their sealed forms:
//! [`seal`](VbareValue::seal) writes the bytes of [`SCHEMA_VERSION`] and
//! the body, and [`open`](VbareValue::open) reads them back.
//!
//! # Examples
//!
//! Sealing a nonce value: the body carries the length-prefixed content.
//!
//! ```
//! # #[cfg(feature = "vbare")] {
//! use multi_key::Nonce;
//! use multi_trait::Null;
//! use multi_util::serde::vbare::VbareValue;
//!
//! let nonce = Nonce::null();
//! let sealed = nonce.seal().unwrap();
//! // the schema version of two bytes, then the length-prefixed content
//! assert_eq!(sealed[0..2], [0x01, 0x00]);
//! let opened = Nonce::open(&sealed).unwrap();
//! assert_eq!(opened, nonce);
//! # }
//! ```

use ::vbare::{Bytes, DecodeError, Wire};
use anyhow::anyhow;
use multi_codec::Codec;
use multi_util::serde::vbare::VbareValue;
use zeroize::Zeroizing;

#[cfg(feature = "threshold")]
use crate::keysplit::{DualPayload, Scheme, SharePayload};
#[cfg(feature = "threshold")]
use crate::views::threshold_marker::ThresholdParticipant;
use crate::{AttrId, Multikey, Nonce};

#[cfg(feature = "bls12-381")]
use crate::views::bls12381::ThresholdData;

pub use multi_util::serde::vbare::WireError;

mod versioned;

pub use versioned::{
    DualPayloadVersioned, MultikeyVersioned, NonceVersioned, SchemeVersioned,
    SharePayloadVersioned, ThresholdDataVersioned, ThresholdParticipantVersioned,
    ThresholdParticipantsVersioned,
};

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on the eight envelopes come from it
pub use ::vbare::Versioned;

/// The schema modules the build script writes into `OUT_DIR`, one module per
/// schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents, clippy flags parts of it,
/// and the `Wire` impls of the runtime are unsafe, so the allow list is
/// scoped to it.
#[allow(missing_docs, unsafe_code, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `multikey` folder: the key value
/// itself
pub use generated::multikey_v1;

/// The generated schema module of the `nonce` folder: the nonce value itself
pub use generated::nonce_v1;

/// The generated schema module of the `threshold_participant` folder: one
/// participant record of a threshold marker
pub use generated::threshold_participant_v1;

/// The generated schema module of the `threshold_participants` folder: the
/// participant registry of a threshold marker
pub use generated::threshold_participants_v1;

/// The generated schema module of the `keysplit_scheme` folder: the share
/// scheme tag
pub use generated::keysplit_scheme_v1;

/// The generated schema module of the `keysplit_dual_payload` folder: the
/// Feldman dual of a seed-based share
pub use generated::keysplit_dual_payload_v1;

/// The generated schema module of the `keysplit_share_payload` folder: the
/// share payload of a split share
pub use generated::keysplit_share_payload_v1;

/// The generated schema module of the `bls12_381_key_threshold_data` folder:
/// the BLS key share collection
pub use generated::bls12_381_key_threshold_data_v1;

/// The schema version of the sealed form: the `v1.bare` schema of every
/// folder
///
/// [`SCHEMA_VERSION`] names the same version the payload wrappers of
/// [`crate::payload`] carry.
pub const SCHEMA_VERSION: u16 = 1;

/// The BARE wire values of the schema bodies, from the domain values
pub(crate) mod wire_body {
    use ::vbare::Bytes;

    use super::generated;
    #[cfg(feature = "threshold")]
    use crate::keysplit::{DualPayload, Scheme, SharePayload};
    #[cfg(feature = "bls12-381")]
    use crate::views::bls12381::ThresholdData;
    #[cfg(feature = "threshold")]
    use crate::views::threshold_marker::ThresholdParticipant;
    use crate::{Multikey, Nonce};

    /// The [`generated::multikey_v1::Multikey`] of the domain value
    pub(crate) fn multikey(value: &Multikey) -> generated::multikey_v1::Multikey {
        let mut attributes = ::std::collections::BTreeMap::new();
        for (id, attr) in &value.attributes {
            let bytes = match super::sigil_of(value.codec, *id) {
                Some(_) => crate::payload::wrap_sealed(attr),
                None => attr.clone().to_vec(),
            };
            attributes.insert(u64::from(id.code()), Bytes::copy_from_slice(&bytes));
        }
        generated::multikey_v1::Multikey {
            codec: u64::from(value.codec),
            comment: Bytes::copy_from_slice(value.comment.as_bytes()),
            attributes,
        }
    }

    /// The [`generated::nonce_v1::Nonce`] of the domain value
    pub(crate) fn nonce(value: &Nonce) -> generated::nonce_v1::Nonce {
        generated::nonce_v1::Nonce {
            content: Bytes::copy_from_slice(&value.nonce),
        }
    }

    /// The [`generated::threshold_participant_v1::ThresholdParticipant`] of
    /// the domain value
    #[cfg(feature = "threshold")]
    pub(crate) fn threshold_participant(
        value: &ThresholdParticipant,
    ) -> generated::threshold_participant_v1::ThresholdParticipant {
        generated::threshold_participant_v1::ThresholdParticipant {
            vlad: Bytes::copy_from_slice(&value.vlad),
            public_share: Bytes::copy_from_slice(&value.public_share),
        }
    }

    /// The [`generated::threshold_participants_v1::ThresholdParticipants`]
    /// of the domain map: one entry per participant, in the key order of the
    /// domain map
    ///
    /// The entry carries the share-identifier bytes as the key and the
    /// participant body as the value, so the key and value concatenated are
    /// the entry of the attribute body: the list of the pairs carries the
    /// participant map of the attribute body byte for byte.
    #[cfg(feature = "threshold")]
    pub(crate) fn threshold_participants(
        value: &std::collections::BTreeMap<Vec<u8>, ThresholdParticipant>,
    ) -> generated::threshold_participants_v1::ThresholdParticipants {
        generated::threshold_participants_v1::ThresholdParticipants {
            entries: value
                .iter()
                .map(
                    |(key, participant)| generated::threshold_participants_v1::ParticipantEntry {
                        key: Bytes::copy_from_slice(key),
                        value: generated::threshold_participant_v1::ThresholdParticipant {
                            vlad: Bytes::copy_from_slice(&participant.vlad),
                            public_share: Bytes::copy_from_slice(&participant.public_share),
                        },
                    },
                )
                .collect(),
        }
    }

    /// The [`generated::keysplit_scheme_v1::Scheme`] of the domain value:
    /// the code of the scheme
    #[cfg(feature = "threshold")]
    pub(crate) fn scheme(value: Scheme) -> generated::keysplit_scheme_v1::Scheme {
        u64::from(value)
    }

    /// The [`generated::keysplit_dual_payload_v1::DualPayload`] of the
    /// domain value
    #[cfg(feature = "threshold")]
    pub(crate) fn dual_payload(
        value: &DualPayload,
    ) -> generated::keysplit_dual_payload_v1::DualPayload {
        generated::keysplit_dual_payload_v1::DualPayload {
            identifier: Bytes::copy_from_slice(&value.identifier),
            value: Bytes::copy_from_slice(&value.value),
            verifiers: value
                .verifiers
                .iter()
                .map(|v| Bytes::copy_from_slice(v))
                .collect(),
        }
    }

    /// The [`generated::keysplit_share_payload_v1::SharePayload`] of the
    /// domain value
    #[cfg(feature = "threshold")]
    pub(crate) fn share_payload(
        value: &SharePayload,
    ) -> generated::keysplit_share_payload_v1::SharePayload {
        generated::keysplit_share_payload_v1::SharePayload {
            codec: value.codec,
            threshold: u64::from(value.threshold),
            limit: u64::from(value.limit),
            scheme: u64::from(value.scheme),
            identifier: Bytes::copy_from_slice(&value.identifier),
            value: Bytes::copy_from_slice(&value.value),
            verifiers: value.verifiers.as_ref().map(|verifiers| {
                verifiers
                    .iter()
                    .map(|v| Bytes::copy_from_slice(v))
                    .collect()
            }),
            dual: value.dual.as_ref().map(|dual| {
                generated::keysplit_share_payload_v1::DualPayload {
                    identifier: Bytes::copy_from_slice(&dual.identifier),
                    value: Bytes::copy_from_slice(&dual.value),
                    verifiers: dual
                        .verifiers
                        .iter()
                        .map(|v| Bytes::copy_from_slice(v))
                        .collect(),
                }
            }),
        }
    }

    /// The [`generated::bls12_381_key_threshold_data_v1::ThresholdData`] of
    /// the domain value: one entry of the share map per share, in the key
    /// order of the domain map
    ///
    /// The entry carries the 32-byte share identifier as the key and the
    /// share payload bytes as the value, so the key and value concatenated
    /// are the share entry of the attribute body: the share map of the
    /// schema carries the shares of the attribute body byte for byte, and
    /// the map framing adds the length prefixes of the two `data` fields
    /// around them.
    #[cfg(feature = "bls12-381")]
    pub(crate) fn threshold_data(
        value: &ThresholdData,
    ) -> generated::bls12_381_key_threshold_data_v1::ThresholdData {
        let shares = value
            .0
            .values()
            .map(|share| {
                // the identifier of the share is the 32-byte big-endian
                // prefix of the share entry, the share payload bytes the
                // rest of it
                let mut entry: Vec<u8> = share.clone().into();
                let rest = entry.split_off(32);
                generated::bls12_381_key_threshold_data_v1::ShareEntry {
                    key: Bytes::copy_from_slice(&entry),
                    value: Bytes::from(rest),
                }
            })
            .collect();
        generated::bls12_381_key_threshold_data_v1::ThresholdData { shares }
    }
}

/// The domain value of one generated body, in the error shape of the
/// sealed envelope
pub(crate) mod domain_body {
    #[cfg(any(feature = "threshold", feature = "bls12-381"))]
    use ::vbare::Bytes;
    #[cfg(any(feature = "threshold", feature = "bls12-381"))]
    use multi_trait::TryDecodeFrom;
    use zeroize::Zeroizing;

    use super::{WireError, generated, rejection};
    #[cfg(feature = "threshold")]
    use crate::keysplit::{DualPayload, Scheme, SharePayload};
    #[cfg(feature = "bls12-381")]
    use crate::views::bls12381::ThresholdData;
    #[cfg(feature = "threshold")]
    use crate::views::threshold_marker::ThresholdParticipant;
    use crate::{AttrId, Multikey, Nonce};
    use multi_codec::Codec;

    /// The `Multikey` of one generated body
    ///
    /// # Errors
    ///
    /// Returns a rejection when an attribute code is above the range of
    /// `u8` or unknown to the crate, the attribute registry is above the
    /// crate cap, the comment does not decode as UTF-8, a payload
    /// attribute carries neither of its two wrapper forms, or an attribute
    /// code is a duplicate. The payload decoder accepts the sealed form and
    /// the multiformats form, so a payload attribute of either form reads.
    pub(crate) fn multikey(body: generated::multikey_v1::Multikey) -> Result<Multikey, WireError> {
        let codec = Codec::try_from(body.codec)
            .map_err(|e| rejection(&format!("unknown key codec {:#x}: {e}", body.codec)))?;
        if body.attributes.len() > crate::mk::MAX_ATTRIBUTES {
            return Err(rejection(&format!(
                "the attribute registry carries {} attributes, above the maximum {}",
                body.attributes.len(),
                crate::mk::MAX_ATTRIBUTES
            )));
        }

        let comment = String::from_utf8(body.comment.to_vec())
            .map_err(|_| rejection("the comment does not decode as UTF-8"))?;

        let mut attributes = crate::mk::Attributes::new();
        for (code, value) in body.attributes {
            let code = u8::try_from(code)
                .map_err(|_| rejection("an attribute code is above the range of u8"))?;
            let id = AttrId::try_from(code).map_err(|e| rejection(&e.to_string()))?;
            let value = match crate::payload::attr_sigil(codec, id) {
                Some(sigil) => crate::payload::unwrap_body(&value, sigil)
                    .map_err(|e| rejection(&e.to_string()))?
                    .to_vec(),
                None => value.to_vec(),
            };
            if attributes.insert(id, Zeroizing::new(value)).is_some() {
                return Err(rejection("a duplicate attribute code"));
            }
        }

        Ok(Multikey {
            codec,
            comment,
            attributes,
        })
    }

    /// The `Nonce` of one generated body
    pub(crate) fn nonce(body: generated::nonce_v1::Nonce) -> Nonce {
        Nonce {
            nonce: body.content.to_vec(),
        }
    }

    /// The [`crate::views::threshold_marker::ThresholdParticipant`] of one
    /// generated body
    #[cfg(feature = "threshold")]
    pub(crate) fn threshold_participant(
        body: generated::threshold_participant_v1::ThresholdParticipant,
    ) -> ThresholdParticipant {
        ThresholdParticipant {
            vlad: body.vlad.to_vec(),
            public_share: body.public_share.to_vec(),
        }
    }

    /// The participant registry of one generated body, keyed by the
    /// share-identifier bytes every entry carries
    ///
    /// The registry accepts at most
    /// [`crate::views::threshold_marker::MAX_THRESHOLD_PARTICIPANTS`]
    /// participants.
    ///
    /// # Errors
    ///
    /// Returns a rejection when the registry exceeds the participant cap
    /// or carries a key the reader cannot re-key by identifier order, and
    /// every rejection a share identifier above the scalar range carries.
    #[cfg(feature = "threshold")]
    pub(crate) fn threshold_participants(
        body: generated::threshold_participants_v1::ThresholdParticipants,
    ) -> Result<std::collections::BTreeMap<Vec<u8>, ThresholdParticipant>, WireError> {
        let mut map = std::collections::BTreeMap::<Vec<u8>, ThresholdParticipant>::new();
        for entry in body.entries {
            if map
                .insert(
                    entry.key.to_vec(),
                    ThresholdParticipant {
                        vlad: entry.value.vlad.to_vec(),
                        public_share: entry.value.public_share.to_vec(),
                    },
                )
                .is_some()
            {
                return Err(rejection("a duplicate share identifier"));
            }
        }
        if map.len() > crate::views::threshold_marker::MAX_THRESHOLD_PARTICIPANTS {
            return Err(rejection(&format!(
                "the participant registry carries {} participants, above the maximum {}",
                map.len(),
                crate::views::threshold_marker::MAX_THRESHOLD_PARTICIPANTS
            )));
        }
        Ok(map)
    }

    /// The [`crate::keysplit::Scheme`] of one generated code
    ///
    /// # Errors
    ///
    /// Returns a rejection when the code is not a scheme the crate knows.
    #[cfg(feature = "threshold")]
    pub(crate) fn scheme(code: generated::keysplit_scheme_v1::Scheme) -> Result<Scheme, WireError> {
        Scheme::try_from(code).map_err(|e| rejection(&e.to_string()))
    }

    /// The [`crate::keysplit::DualPayload`] of one generated body
    #[cfg(feature = "threshold")]
    pub(crate) fn dual_payload(
        body: generated::keysplit_dual_payload_v1::DualPayload,
    ) -> DualPayload {
        DualPayload {
            identifier: body.identifier.to_vec(),
            value: zeroize_bytes(body.value),
            verifiers: body.verifiers.iter().map(|v| v.to_vec()).collect(),
        }
    }

    /// The [`crate::keysplit::SharePayload`] of one generated body
    ///
    /// # Errors
    ///
    /// Returns a rejection when the scheme code is unknown to the crate, a
    /// threshold or limit value is above the range of `u16` or zero, or a
    /// codec the crate does not know.
    #[cfg(feature = "threshold")]
    pub(crate) fn share_payload(
        body: generated::keysplit_share_payload_v1::SharePayload,
    ) -> Result<SharePayload, WireError> {
        let scheme = Scheme::try_from(body.scheme).map_err(|e| rejection(&e.to_string()))?;
        let threshold = u16::try_from(body.threshold)
            .map_err(|_| rejection("a threshold value is above the range of u16"))?;
        let limit = u16::try_from(body.limit)
            .map_err(|_| rejection("a limit value is above the range of u16"))?;
        if threshold == 0 {
            return Err(rejection("the share payload threshold is zero"));
        }
        if limit == 0 {
            return Err(rejection("the share payload limit is zero"));
        }
        if threshold > limit {
            return Err(rejection(&format!(
                "the share payload threshold {threshold} exceeds the limit {limit}"
            )));
        }
        Codec::try_from(body.codec)
            .map_err(|e| rejection(&format!("unknown key codec {:#x}: {e}", body.codec)))?;
        Ok(SharePayload {
            codec: body.codec,
            threshold,
            limit,
            scheme,
            identifier: body.identifier.to_vec(),
            value: zeroize_bytes(body.value),
            verifiers: body
                .verifiers
                .map(|verifiers| verifiers.iter().map(|v| v.to_vec()).collect()),
            dual: body.dual.map(|dual| DualPayload {
                identifier: dual.identifier.to_vec(),
                value: zeroize_bytes(dual.value),
                verifiers: dual.verifiers.iter().map(|v| v.to_vec()).collect(),
            }),
        })
    }

    /// The [`crate::views::bls12381::ThresholdData`] of one generated body
    ///
    /// The attribute body of the crate carries the shares as the unpacked
    /// entries of the multiformats form, so the share map reads back
    /// through it: one body entry per map entry, the 32-byte identifier and
    /// the share payload bytes the key and value carry, then the checks of
    /// the attribute decoder. The key of every entry is the identifier of
    /// its share by the framing, so the map carries one share per key of
    /// the domain map.
    ///
    /// # Errors
    ///
    /// Returns a rejection when a share map key is not a 32-byte
    /// identifier, and every rejection of the attribute body: a threshold
    /// or limit value above the participant cap, a share identifier that is
    /// not a valid scalar, and a truncated share entry.
    #[cfg(feature = "bls12-381")]
    pub(crate) fn threshold_data(
        body: generated::bls12_381_key_threshold_data_v1::ThresholdData,
    ) -> Result<ThresholdData, WireError> {
        for entry in &body.shares {
            if entry.key.len() != 32 {
                return Err(rejection(&format!(
                    "a share map key of {} bytes is not a 32-byte identifier",
                    entry.key.len()
                )));
            }
        }

        // the attribute body, rebuilt from the share map: the entries of
        // the body in the order of the map
        let mut flat = Vec::with_capacity(1 + body.shares.len() * 64);
        let count: Vec<u8> = multi_util::Varuint(body.shares.len()).into();
        flat.extend_from_slice(&count);
        for entry in &body.shares {
            flat.extend_from_slice(&entry.key);
            flat.extend_from_slice(&entry.value);
        }
        let (data, rest) =
            ThresholdData::try_decode_from(&flat).map_err(|e| rejection(&e.to_string()))?;
        if !rest.is_empty() {
            return Err(rejection("trailing bytes behind the share entries"));
        }
        Ok(data)
    }

    /// The zeroized bytes of one generated `data` field
    #[cfg(feature = "threshold")]
    fn zeroize_bytes(bytes: Bytes) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(bytes.to_vec())
    }
}

/// The sigil of a payload attribute of a key codec, or `None` for an
/// attribute that carries no payload value
///
/// The direct form of [`crate::payload::attr_sigil`], at the call sites of
/// this module.
fn sigil_of(codec: Codec, attr: AttrId) -> Option<u64> {
    crate::payload::attr_sigil(codec, attr)
}

/// The rejection of a body the wire rules accept but the crate does not
fn rejection(message: &str) -> WireError {
    WireError::Decode(DecodeError::conversion(anyhow!("{message}")))
}

/// The sealed bytes of a [`Multikey`], exactly as the binary serde form
/// writes them
///
/// The encoding carries the secret key bytes of the attributes, so the
/// returned buffer wipes itself when the caller is done with it (MK-07).
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Multikey) -> Result<Zeroizing<Vec<u8>>, WireError> {
    seal_multikey(value)
}

/// The sealed bytes of a [`Multikey`], exactly as the binary serde form
/// writes them
///
/// The sealed encoding carries the secret key bytes of the attributes, so
/// the returned buffer wipes itself when the caller is done with it (MK-07,
/// MK-16). This is the standalone form of [`VbareValue::seal`] the sealed
/// multikey the crate hands out goes through.
///
/// # Errors
///
/// Returns the errors of [`VbareValue::seal`] for [`Multikey`]: none, the
/// encoding of every field of the schema cannot fail at the newest schema
/// version.
pub fn seal_multikey(value: &Multikey) -> Result<Zeroizing<Vec<u8>>, WireError> {
    VbareValue::seal(value).map(Zeroizing::new)
}

/// The sealed bytes of the payload of a key-split share, exactly as the
/// binary serde form writes them
///
/// The sealed encoding carries the share value bytes, so the returned buffer
/// wipes itself when the caller is done with it (MK-07, MK-16). This is the
/// standalone form of [`VbareValue::seal`] for [`SharePayload`].
///
/// # Errors
///
/// Returns the errors of [`VbareValue::seal`] for [`SharePayload`]: none,
/// the encoding of every field of the schema cannot fail at the newest
/// schema version.
#[cfg(feature = "threshold")]
pub fn seal_share_payload(value: &SharePayload) -> Result<Zeroizing<Vec<u8>>, WireError> {
    VbareValue::seal(value).map(Zeroizing::new)
}

/// The sealed bytes of the Feldman dual of a seed-based key-split share,
/// exactly as the binary serde form writes them
///
/// The sealed encoding carries the scalar share value bytes, so the returned
/// buffer wipes itself when the caller is done with it (MK-07, MK-16). This
/// is the standalone form of [`VbareValue::seal`] for [`DualPayload`].
///
/// # Errors
///
/// Returns the errors of [`VbareValue::seal`] for [`DualPayload`]: none, the
/// encoding of every field of the schema cannot fail at the newest schema
/// version.
#[cfg(feature = "threshold")]
pub fn seal_dual_payload(value: &DualPayload) -> Result<Zeroizing<Vec<u8>>, WireError> {
    VbareValue::seal(value).map(Zeroizing::new)
}

/// The [`Multikey`] of one sealed message, exactly as the binary serde form
/// reads it
///
/// # Errors
///
/// Returns the errors of [`VbareValue::open`].
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Multikey, crate::Error> {
    VbareValue::open(bytes).map_err(crate::Error::Wire)
}

/// The sealed bytes of a [`Nonce`], exactly as the binary serde form writes
/// them
#[cfg(feature = "serde")]
pub(crate) fn to_wire_nonce(value: &Nonce) -> Result<Vec<u8>, WireError> {
    VbareValue::seal(value)
}

/// The [`Nonce`] of one sealed message, exactly as the binary serde form
/// reads it
///
/// # Errors
///
/// Returns the errors of [`VbareValue::open`].
#[cfg(feature = "serde")]
pub(crate) fn from_wire_nonce(bytes: &[u8]) -> Result<Nonce, crate::Error> {
    VbareValue::open(bytes).map_err(crate::Error::Wire)
}

impl VbareValue for Multikey {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::multikey(self);
        let mut sealed = Vec::with_capacity(MultikeyVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        // The encoding of every field of the schema cannot fail, so the
        // seal at the newest schema version cannot fail with it.
        <multikey_v1::MultikeyWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a `Multikey`
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing: a truncated header,
    /// a version the framing does not support, trailing bytes, a body that
    /// breaks the rules of the schema, an unknown attribute code, the crate
    /// attribute caps, and a payload attribute that carries neither of its
    /// two wrapper forms. The payload decoder accepts the sealed form and
    /// the multiformats form, so a payload attribute of either form reads.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = MultikeyVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::multikey(body)
    }
}

impl VbareValue for Nonce {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::nonce(self);
        let mut sealed = Vec::with_capacity(NonceVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <nonce_v1::NonceWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a `Nonce`
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing: a truncated header, a
    /// version the framing does not support, trailing bytes, and a body
    /// that breaks the rules of the schema.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = NonceVersioned::decode(Bytes::copy_from_slice(bytes))?;
        Ok(domain_body::nonce(body))
    }
}

/// Seals a threshold marker participant value into its standalone sealed
/// VBARE form
#[cfg(feature = "threshold")]
impl VbareValue for ThresholdParticipant {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::threshold_participant(self);
        let mut sealed = Vec::with_capacity(ThresholdParticipantVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <threshold_participant_v1::ThresholdParticipantWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a threshold marker participant value
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing. Every body the
    /// framing accepts decodes, so no value of the body rejects.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = ThresholdParticipantVersioned::decode(Bytes::copy_from_slice(bytes))?;
        Ok(domain_body::threshold_participant(body))
    }
}

/// The sealed VBARE form of a threshold marker participant registry
///
/// The sealed message of the participant map of the `v1.bare` schema: the
/// schema version header, then one list entry per participant, the
/// share-identifier bytes of the participant as the key and the participant
/// body as the value. The key and value of one entry concatenated are the
/// entry of the attribute body the map over the same entries in the same
/// order writes, so the sealed list carries the participant map of the
/// attribute body byte for byte.
///
/// The domain value of the registry is the
/// `BTreeMap<Vec<u8>, ThresholdParticipant>` the marker helpers read and
/// write, so the sealed form rides these two functions instead of the
/// [`VbareValue`] trait: the crate cannot impl a foreign trait on a
/// `BTreeMap` key type it does not own.
///
/// The attribute value of a `Multikey` is not for these functions; the
/// attribute readers strip the payload form around the registry body alone.
#[cfg(feature = "threshold")]
pub fn seal_participants(
    value: &std::collections::BTreeMap<Vec<u8>, ThresholdParticipant>,
) -> Vec<u8> {
    let body = wire_body::threshold_participants(value);
    let mut sealed = Vec::with_capacity(ThresholdParticipantsVersioned::sealed_len(&body));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    <threshold_participants_v1::ThresholdParticipantsWire as Wire>::encode(&body, &mut sealed);
    sealed
}

/// Opens the sealed VBARE bytes of a threshold marker participant registry
///
/// The inverse of [`seal_participants`], into the domain map the marker
/// helpers read and write.
///
/// # Errors
///
/// Returns every rejection of the sealed framing, a duplicate share
/// identifier, and a registry above the participant cap.
#[cfg(feature = "threshold")]
pub fn open_participants(
    bytes: &[u8],
) -> Result<std::collections::BTreeMap<Vec<u8>, ThresholdParticipant>, WireError> {
    let body = ThresholdParticipantsVersioned::decode(Bytes::copy_from_slice(bytes))?;
    domain_body::threshold_participants(body)
}

/// The sealed VBARE form of the share scheme tag of a key-split share
///
/// The sealed message of the scheme code: the schema version header, then
/// the varuint of the scheme code, `0x00` for the Feldman scheme and `0x01`
/// for the gf256 scheme.
#[cfg(feature = "threshold")]
impl VbareValue for Scheme {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::scheme(*self);
        let mut sealed = Vec::with_capacity(SchemeVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <keysplit_scheme_v1::SchemeWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a share scheme tag
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing and a code the crate
    /// does not name.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = SchemeVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::scheme(body)
    }
}

/// The sealed VBARE form of the Feldman dual of a seed-based key-split share
#[cfg(feature = "threshold")]
impl VbareValue for DualPayload {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::dual_payload(self);
        let mut sealed = Vec::with_capacity(DualPayloadVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <keysplit_dual_payload_v1::DualPayloadWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a Feldman dual payload
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing. Every body the
    /// framing accepts decodes, so no value of the body rejects.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = DualPayloadVersioned::decode(Bytes::copy_from_slice(bytes))?;
        Ok(domain_body::dual_payload(body))
    }
}

/// The sealed VBARE form of the payload of a key-split share
#[cfg(feature = "threshold")]
impl VbareValue for SharePayload {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::share_payload(self);
        let mut sealed = Vec::with_capacity(SharePayloadVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <keysplit_share_payload_v1::SharePayloadWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a key-split share payload
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing, a scheme code the
    /// crate does not name, a threshold or limit value above the range of
    /// `u16` or zero, and a key codec the crate does not know.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = SharePayloadVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::share_payload(body)
    }
}

/// The sealed VBARE form of the BLS key threshold share collection
///
/// The sealed message of the share map of the `v1.bare` schema: the schema
/// version header, then one map entry per share, the 32-byte identifier of
/// the share as the key and the share payload bytes as the value. The key
/// and value of one entry concatenated are the share entry of the attribute
/// body the multiformats form carries, so the share map carries the shares
/// of the attribute body byte for byte. The attribute body itself rides the
/// unpacked form inside every outer wire form.
#[cfg(feature = "bls12-381")]
impl VbareValue for ThresholdData {
    fn seal(&self) -> Result<Vec<u8>, WireError> {
        let value = wire_body::threshold_data(self);
        let mut sealed = Vec::with_capacity(ThresholdDataVersioned::sealed_len(&value));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        <bls12_381_key_threshold_data_v1::ThresholdDataWire as Wire>::encode(&value, &mut sealed);
        Ok(sealed)
    }

    /// Opens the sealed VBARE bytes of a threshold share collection
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing, a share map key that
    /// is not a 32-byte identifier, and the attribute-body rejections of
    /// [`domain_body::threshold_data`].
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        let body = ThresholdDataVersioned::decode(Bytes::copy_from_slice(bytes))?;
        domain_body::threshold_data(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The standalone seal helpers seal the same bytes as the trait seal
    /// of each value: one helper per secret-bearing value, every returned
    /// buffer wiped when the caller is done with it
    #[cfg(feature = "threshold")]
    #[test]
    fn test_the_seal_helpers_seal_the_trait_form() {
        let mk = Multikey {
            codec: Codec::Ed25519Priv,
            comment: String::new(),
            attributes: crate::mk::Attributes::new(),
        };
        let sealed = seal_multikey(&mk).unwrap();
        assert_eq!(
            &sealed[..],
            &seal_multikey(&mk).unwrap()[..],
            "the multikey seal helper is deterministic"
        );
        assert_eq!(
            &sealed[..],
            &mk.seal().unwrap()[..],
            "the multikey seal helper seals the trait form"
        );

        let payload = SharePayload {
            codec: u64::from(Codec::Ed25519Priv),
            threshold: 2,
            limit: 3,
            scheme: Scheme::Feldman,
            identifier: vec![0x01; 32],
            value: Zeroizing::new(vec![0x02; 32]),
            verifiers: Some(vec![vec![0x03; 33]]),
            dual: None,
        };
        let sealed_share = seal_share_payload(&payload).unwrap();
        assert_eq!(
            &sealed_share[..],
            &payload.seal().unwrap()[..],
            "the share payload helper seals the trait form"
        );

        let dual = DualPayload {
            identifier: vec![0x04; 32],
            value: Zeroizing::new(vec![0x05; 32]),
            verifiers: vec![vec![0x06; 33]],
        };
        let sealed_dual = seal_dual_payload(&dual).unwrap();
        assert_eq!(
            &sealed_dual[..],
            &dual.seal().unwrap()[..],
            "the dual payload helper seals the trait form"
        );
    }
}
