// SPDX-License-Identifier: Apache-2.0
//! The two wire forms of the payload values of a [`Multikey`]
//!
//! Six values of a `Multikey` or of its payloads carry structured
//! payloads, and six multicodec sigils of the multi-codec table name
//! them:
//!
//! | Value | Where it rides | Sigil |
//! |-------|----------------|-------|
//! | [`ThresholdParticipant`] | a participant record | `0xd04034` |
//! | the marker participant registry | the `ThresholdParticipants` attribute | `0xd04035` |
//! | the share [`Scheme`](crate::keysplit::Scheme) | a share payload field | `0xd04036` |
//! | the Feldman dual payload | the `ShareDual` attribute of a seed-share key, or inside a seed-share payload | `0xd04037` |
//! | the share payload | the `KeyData` attribute of a `KeySplitShare` key | `0xd04038` |
//! | [`ThresholdData`](crate::views::bls12381::ThresholdData) | the `ThresholdData` attribute | `0xd04039` |
//!
//! A payload attribute always has the form of the value that holds it (the
//! rules R-payload-form records in the plan). The attribute bytes of a
//! `Multikey` in memory, and the body of every wire form the encoders
//! write, are the value's BARE body: the bytes that the attribute helpers
//! (`From<ThresholdData> for Vec<u8>`, the participant body writers)
//! produce. The two wire forms differ only in the wrapper around that
//! body:
//!
//! - The multiformats payload form is the sigil as a varuint, then the body
//!   size as a varuint, then the body. The multiformats encoder of a
//!   `Multikey` writes every payload attribute in that form.
//! - The VBARE payload form is a sealed message of its schema: the schema
//!   version as a little-endian `u16`, then the body. The sealed VBARE
//!   encoder of a `Multikey` (`serde::vbare`) writes every payload
//!   attribute in that form, and the sealed form of a standalone payload
//!   value is behind its `seal` and `open` methods.
//!
//! In a build with both forms (which selects no `serde` form), a payload
//! decoder accepts both payload forms: a VBARE payload starts with the
//! version header `01 00`, and a multiformats payload starts with a sigil
//! varuint whose first byte is `0x80` or more, because every sigil is
//! `0xd04034` or more. In a build with one form the decoder of the
//! `Multikey` accepts both forms as well, so the bytes of a value in one
//! form read in every build that has that form.
//!
//! The multi-codec sigil allocation of the payloads runs `0xd04034` to
//! `0xd04039`: `0xd04034` a threshold participant, `0xd04035` the marker
//! participant registry, `0xd04036` a share scheme, `0xd04037` a key-split
//! dual payload, `0xd04038` the key-split share payload, and `0xd04039`
//! the BLS share collection. Every sigil of the block carries its constant
//! below, and every payload value carries both forms of its envelope: the
//! sealed standalone form through `seal` and `open`, and the multiformats
//! standalone form through the wrap and unwrap of the value's module
//! (`keysplit::scheme_multiformats` and
//! `keysplit::dual_payload_multiformats`,
//! `views::threshold_marker::participant_multiformats`, each with the
//! `*_from_multiformats` decoder that reads either wrapper). Four of the
//! payloads carry a `Multikey` attribute wrapped: the registry carries
//! `AttrId::ThresholdParticipants`, the share payload carries the `KeyData`
//! attribute of a `Codec::KeySplitShare` key, the BLS share collection
//! carries `AttrId::ThresholdData`, and the dual payload carries the
//! `ShareDual` attribute of a `Codec::KeySplitShare` key. The participant
//! record and the scheme carry an attribute of their own in no build: the
//! participant record rides the entries of the registry attribute body, and
//! the scheme rides the scheme field of the share payload body, in the same
//! bytes in either outer form.
//!
//! The attribute payloads of this table are the marker registry, the
//! `KeySplitShare` key data, the BLS share collection, and the `ShareDual`
//! dual payload. The registry bodies are hand-rolled in
//! [`crate::views::threshold_marker`], the share payload and dual payload
//! bodies in [`crate::keysplit`], because their domain types live behind
//! the `threshold` feature and the wrappers of this module run in every
//! build: the sigil framing of an attribute needs no domain type.

use crate::{AttrId, Error};
use multi_codec::Codec;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::Varuint;

/// The varuint body of a codec, as the byte value the codec attributes and
/// the multiformats outer framing carry
#[cfg(any(feature = "bcrypt", feature = "chacha20", test))]
pub(crate) fn codec_body(codec: Codec) -> Vec<u8> {
    u64::from(codec).encode_into()
}

/// The codec of exactly one varuint and nothing else, as the attribute
/// value the cipher and KDF views read
///
/// # Errors
///
/// Returns [`Error::Multicodec`] when the varuint does not decode, trails
/// bytes, or names an unknown code.
pub(crate) fn codec_from_body(bytes: &[u8]) -> Result<Codec, Error> {
    let (code, rest) = u64::try_decode_from(bytes).map_err(Error::Multitrait)?;
    if !rest.is_empty() {
        return Err(multi_codec::Error::TrailingData {
            consumed: bytes.len() - rest.len(),
            remaining: rest.len(),
        }
        .into());
    }
    Codec::try_from(code).map_err(Error::from)
}

/// The codec of a leading varuint and the bytes after it, as the outer
/// framing reads the sigil and the key codec
///
/// # Errors
///
/// Returns [`Error::Multicodec`] when the varuint does not decode or names
/// an unknown code.
pub(crate) fn codec_split_body(bytes: &[u8]) -> Result<(Codec, &[u8]), Error> {
    let (code, rest) = u64::try_decode_from(bytes).map_err(Error::Multitrait)?;
    let codec = Codec::try_from(code).map_err(Error::from)?;
    Ok((codec, rest))
}

/// The sigil of a threshold marker participant payload, from the
/// multi-codec table
///
/// In a build with `vbare` and without `multiformats` the sealed form is the
/// one wire form, and the sigil of the multiformats form is absent with it.
#[cfg(all(
    not(all(feature = "vbare", not(feature = "multiformats"))),
    any(feature = "threshold", test)
))]
pub(crate) const THRESHOLD_PARTICIPANT_SIGIL: u64 = 0x00d0_4034;

/// The sigil of the marker participant registry payload, from the
/// multi-codec table
pub(crate) const THRESHOLD_PARTICIPANTS_SIGIL: u64 = 0x00d0_4035;

/// The sigil of the key-split scheme payload, from the multi-codec table
///
/// In a build with `vbare` and without `multiformats` the sealed form is the
/// one wire form, and the sigil of the multiformats form is absent with it.
#[cfg(all(
    not(all(feature = "vbare", not(feature = "multiformats"))),
    any(feature = "threshold", test)
))]
pub(crate) const KEYSPLIT_SCHEME_SIGIL: u64 = 0x00d0_4036;

/// The sigil of the key-split dual payload, from the multi-codec table
pub(crate) const KEYSPLIT_DUAL_PAYLOAD_SIGIL: u64 = 0x00d0_4037;

/// The sigil of the key-split share payload, from the multi-codec table
pub(crate) const KEYSPLIT_SHARE_PAYLOAD_SIGIL: u64 = 0x00d0_4038;

/// The sigil of the BLS key threshold data payload, from the multi-codec
/// table
pub(crate) const THRESHOLD_DATA_SIGIL: u64 = 0x00d0_4039;

/// The sealed VBARE framing header at schema version 1: the schema version
/// as a little-endian `u16`
///
/// The `serde::vbare` module keeps its `SCHEMA_VERSION` at the same value;
/// a test keeps the two in sync.
pub(crate) const SEALED_HEADER: [u8; 2] = [0x01, 0x00];

/// The sigil of a payload attribute of a key codec, or `None` for an
/// attribute that carries no payload value
///
/// The `KeyData` attribute of a `Codec::KeySplitShare` key carries the
/// share payload and its `ShareDual` attribute carries the dual payload of
/// the seed share; on every other key codec the `KeyData` attribute carries
/// the raw key bytes and rides no form.
pub(crate) fn attr_sigil(codec: Codec, attr: AttrId) -> Option<u64> {
    match (codec, attr) {
        (Codec::KeySplitShare, AttrId::KeyData) => Some(KEYSPLIT_SHARE_PAYLOAD_SIGIL),
        (Codec::KeySplitShare, AttrId::ShareDual) => Some(KEYSPLIT_DUAL_PAYLOAD_SIGIL),
        (_, AttrId::ThresholdData) => Some(THRESHOLD_DATA_SIGIL),
        (_, AttrId::ThresholdParticipants) => Some(THRESHOLD_PARTICIPANTS_SIGIL),
        _ => None,
    }
}

/// The multiformats form of a payload attribute: the sigil as a varuint, the
/// body size as a varuint, then the body
///
/// Present in every build without the `vbare`-without-`multiformats`
/// feature set. In a build with the `vbare` feature and without the
/// `multiformats` feature the one wire form is the sealed form, so this
/// function is absent; in a build with neither form feature the attribute
/// writers carry this form too.
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub(crate) fn wrap_multiformats(sigil: u64, body: &[u8]) -> Vec<u8> {
    let size = body.len().encode_into();
    let mut v = Vec::with_capacity(2 + sigil.encode_into().len() + size.len() + body.len());
    v.extend_from_slice(&sigil.encode_into());
    v.extend_from_slice(&size);
    v.extend_from_slice(body);
    v
}

/// The sealed VBARE form of a payload attribute: the schema version as a
/// little-endian `u16`, then the body
///
/// The body alone already carries no form marker, so no form check runs on
/// it; the schema compiler of every sealed encoder reads it once more.
#[cfg(feature = "vbare")]
pub(crate) fn wrap_sealed(body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(SEALED_HEADER.len() + body.len());
    v.extend_from_slice(&SEALED_HEADER);
    v.extend_from_slice(body);
    v
}

/// The payload form of the build: the wrapper that the outer encoders write
/// around a payload attribute body
///
/// In a build with `vbare` and without `multiformats` the sealed form is the
/// one wire form, so every outer form wraps it sealed. Every other build
/// wraps the multiformats payload form; the sealed form is still available
/// there through the sealed encoders of `serde::vbare`.
#[cfg(all(feature = "vbare", not(feature = "multiformats")))]
pub(crate) fn wrap_payload(_sigil: u64, body: &[u8]) -> Vec<u8> {
    // the sigil is the form marker of the multiformats payload form; the
    // one wire form of this build is the sealed message
    wrap_sealed(body)
}

/// The active payload form of a payload body, in every other build
#[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
pub(crate) fn wrap_payload(sigil: u64, body: &[u8]) -> Vec<u8> {
    wrap_multiformats(sigil, body)
}

/// The body of a payload attribute, from either wire form
///
/// The bytes carry exactly one form: the sealed VBARE form (the two-byte
/// schema version header, then the body) or the multiformats form (the sigil
/// varuint of `sigil`, the body size as a varuint, then exactly that many
/// body bytes). The returned slice borrows the body.
///
/// # Errors
///
/// Returns [`Error::PayloadForm`] when the bytes carry neither form, another
/// sigil, or a body size that truncates or trails bytes, and a decoding
/// error when a varuint does not decode.
pub(crate) fn unwrap_body(bytes: &[u8], sigil: u64) -> Result<&[u8], Error> {
    if bytes.len() >= SEALED_HEADER.len()
        && bytes[0] == SEALED_HEADER[0]
        && bytes[1] == SEALED_HEADER[1]
    {
        return Ok(&bytes[SEALED_HEADER.len()..]);
    }

    let (found, ptr) = Varuint::<u64>::try_decode_from(bytes)?;
    let found = *found;
    if found != sigil {
        return Err(Error::PayloadForm(format!(
            "payload sigil {found:#x} is not the expected {sigil:#x}"
        )));
    }
    let (size, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
    let size = *size;
    if size > ptr.len() {
        return Err(Error::PayloadForm(format!(
            "payload body size {size} exceeds the remaining {} bytes",
            ptr.len()
        )));
    }
    if size < ptr.len() {
        return Err(Error::PayloadForm(format!(
            "payload body size {size} carries {} trailing bytes",
            ptr.len() - size
        )));
    }
    Ok(&ptr[..size])
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_codec::Codec;

    /// The threshold participant record sigil matches its multi-codec table
    /// row `threshold-participant` 0xd04034.
    #[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
    #[test]
    fn threshold_participant_sigil_matches_table_row() {
        assert_eq!(
            THRESHOLD_PARTICIPANT_SIGIL,
            Codec::ThresholdParticipant.code()
        );
    }

    /// The marker participant registry sigil matches its multi-codec table
    /// row `threshold-participants` 0xd04035.
    #[test]
    fn threshold_participants_sigil_matches_table_row() {
        assert_eq!(
            THRESHOLD_PARTICIPANTS_SIGIL,
            Codec::ThresholdParticipants.code()
        );
    }

    /// The key-split scheme sigil matches its multi-codec table row
    /// `keysplit-scheme` 0xd04036.
    #[cfg(not(all(feature = "vbare", not(feature = "multiformats"))))]
    #[test]
    fn keysplit_scheme_sigil_matches_table_row() {
        assert_eq!(KEYSPLIT_SCHEME_SIGIL, Codec::KeysplitScheme.code());
    }

    /// The key-split dual payload sigil matches its multi-codec table row
    /// `keysplit-dual-payload` 0xd04037.
    #[test]
    fn keysplit_dual_payload_sigil_matches_table_row() {
        assert_eq!(
            KEYSPLIT_DUAL_PAYLOAD_SIGIL,
            Codec::KeysplitDualPayload.code()
        );
    }

    /// The key-split share payload sigil matches its multi-codec table row
    /// `keysplit-share-payload` 0xd04038.
    #[test]
    fn keysplit_share_payload_sigil_matches_table_row() {
        assert_eq!(
            KEYSPLIT_SHARE_PAYLOAD_SIGIL,
            Codec::KeysplitSharePayload.code()
        );
    }

    /// The BLS key threshold data sigil matches its multi-codec table row
    /// `bls12_381-key-threshold-data` 0xd04039.
    #[test]
    fn threshold_data_sigil_matches_table_row() {
        assert_eq!(THRESHOLD_DATA_SIGIL, Codec::Bls12381KeyThresholdData.code());
    }
}
