// SPDX-License-Identifier: Apache-2.0
//! The versioned envelopes of the multi-key schemas: one enum per top-level
//! schema type, with one variant per schema version
//!
//! Every schema of the crate sits at `v1.bare` alone, so every envelope
//! carries one variant and rejects every other version, the way
//! multi-codec envelopes its codec. The sealed framing and the rejection
//! rules come from the [`Versioned`] trait.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned, Wire};

use super::generated::{
    bls12_381_key_threshold_data_v1, keysplit_dual_payload_v1, keysplit_scheme_v1,
    keysplit_share_payload_v1, multikey_v1, nonce_v1, threshold_participant_v1,
    threshold_participants_v1,
};

/// The length of the little-endian version header of the sealed framing.
const HEADER_LEN: usize = 2;

/// The `Multikey` value, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MultikeyVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(multikey_v1::Multikey),
}

impl Versioned for MultikeyVersioned {
    type Latest = multikey_v1::Multikey;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<multikey_v1::MultikeyWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <multikey_v1::MultikeyWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <multikey_v1::MultikeyWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <multikey_v1::MultikeyWire as Wire>::encoded_len(value)
    }
}

/// The `Nonce` value, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NonceVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(nonce_v1::Nonce),
}

impl Versioned for NonceVersioned {
    type Latest = nonce_v1::Nonce;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<nonce_v1::NonceWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <nonce_v1::NonceWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <nonce_v1::NonceWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <nonce_v1::NonceWire as Wire>::encoded_len(value)
    }
}

/// The participant record of a threshold marker, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ThresholdParticipantVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(threshold_participant_v1::ThresholdParticipant),
}

impl Versioned for ThresholdParticipantVersioned {
    type Latest = threshold_participant_v1::ThresholdParticipant;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<threshold_participant_v1::ThresholdParticipantWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <threshold_participant_v1::ThresholdParticipantWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <threshold_participant_v1::ThresholdParticipantWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN
            + <threshold_participant_v1::ThresholdParticipantWire as Wire>::encoded_len(value)
    }
}

/// The participant registry of a threshold marker, at one schema version.
///
/// The value has no domain type of its own: the registry rides the
/// `ThresholdParticipants` attribute of a `Multikey` as a
/// `BTreeMap<Vec<u8>, ThresholdParticipant>`, and this envelope carries the
/// generated registry body of the `v1.bare` schema, the same bytes the
/// attribute body writes, behind the version header. One entry of the list
/// carries the share identifier bytes of the participant as its key and the
/// participant body as its value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ThresholdParticipantsVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(threshold_participants_v1::ThresholdParticipants),
}

impl Versioned for ThresholdParticipantsVersioned {
    type Latest = threshold_participants_v1::ThresholdParticipants;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<threshold_participants_v1::ThresholdParticipantsWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <threshold_participants_v1::ThresholdParticipantsWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <threshold_participants_v1::ThresholdParticipantsWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN
            + <threshold_participants_v1::ThresholdParticipantsWire as Wire>::encoded_len(value)
    }
}

/// The share scheme tag of a key-split share payload, at one schema
/// version.
///
/// The value is the code itself: [`keysplit_scheme_v1::Scheme`] is the BARE
/// `uint` of the `v1.bare` schema. The envelope decodes and encodes the
/// body through the varint marker [`keysplit_scheme_v1::SchemeWire`],
/// because the runtime `Body` of `u64` would write the fixed 8-byte form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SchemeVersioned {
    /// The code, as the `v1.bare` schema writes it.
    V1(keysplit_scheme_v1::Scheme),
}

impl Versioned for SchemeVersioned {
    type Latest = keysplit_scheme_v1::Scheme;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(code) => Ok(code),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    ///
    /// See [`SchemeVersioned`] for why the body goes through the varint
    /// marker.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<keysplit_scheme_v1::SchemeWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    ///
    /// See [`SchemeVersioned`] for why the body goes through the varint
    /// marker.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <keysplit_scheme_v1::SchemeWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    ///
    /// See [`SchemeVersioned`] for why the body goes through the varint
    /// marker.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <keysplit_scheme_v1::SchemeWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the varint of the code.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <keysplit_scheme_v1::SchemeWire as Wire>::encoded_len(value)
    }
}

/// The Feldman dual of a seed-based key-split share, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DualPayloadVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(keysplit_dual_payload_v1::DualPayload),
}

impl Versioned for DualPayloadVersioned {
    type Latest = keysplit_dual_payload_v1::DualPayload;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<keysplit_dual_payload_v1::DualPayloadWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <keysplit_dual_payload_v1::DualPayloadWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <keysplit_dual_payload_v1::DualPayloadWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <keysplit_dual_payload_v1::DualPayloadWire as Wire>::encoded_len(value)
    }
}

/// The payload of a key-split share, at one schema version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SharePayloadVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(keysplit_share_payload_v1::SharePayload),
}

impl Versioned for SharePayloadVersioned {
    type Latest = keysplit_share_payload_v1::SharePayload;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<keysplit_share_payload_v1::SharePayloadWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <keysplit_share_payload_v1::SharePayloadWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <keysplit_share_payload_v1::SharePayloadWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN + <keysplit_share_payload_v1::SharePayloadWire as Wire>::encoded_len(value)
    }
}

/// The share collection of the BLS key threshold payload, at one schema
/// version.
///
/// The value is crate-internal: the standalone value seals and opens
/// through this envelope in its
/// [`VbareValue`](multi_util::serde::vbare::VbareValue) impl, and the
/// `ThresholdData` attribute of a `Multikey` rides the unpacked attribute
/// body inside every outer wire form. One entry of the share map carries
/// the varint prefix of the share identifier as its key and the threshold,
/// limit, and length-prefixed share bytes as its value, and the key and
/// value of one entry concatenated are the share entry of the attribute
/// body, so the share map and the attribute body carry the same shares
/// byte for byte.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ThresholdDataVersioned {
    /// The value, as the `v1.bare` schema writes it.
    V1(bls12_381_key_threshold_data_v1::ThresholdData),
}

impl Versioned for ThresholdDataVersioned {
    type Latest = bls12_381_key_threshold_data_v1::ThresholdData;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }

    /// Decodes a body at `version`, with no header.
    fn decode_body(body: Bytes, version: u16) -> Result<Self::Latest, DecodeError> {
        if version != Self::LATEST {
            return Err(DecodeError::with_detail(
                DecodeErrorKind::UnsupportedVersion,
                0,
                format!("version {version}, latest is {}", Self::LATEST),
            ));
        }
        vbare::decode::<bls12_381_key_threshold_data_v1::ThresholdDataWire>(&body)
    }

    /// Encodes the value at `version`, with no header.
    fn encode_body<S: Sink>(
        value: &Self::Latest,
        version: u16,
        out: &mut S,
    ) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        <bls12_381_key_threshold_data_v1::ThresholdDataWire as Wire>::encode(value, out);
        Ok(())
    }

    /// Writes the version header and the value at `version`.
    fn seal<S: Sink>(value: &Self::Latest, version: u16, out: &mut S) -> Result<(), EncodeError> {
        if version != Self::LATEST {
            return Err(EncodeError::UnsupportedVersion(version));
        }
        out.put_u16_le(version);
        <bls12_381_key_threshold_data_v1::ThresholdDataWire as Wire>::encode(value, out);
        Ok(())
    }

    /// The exact length of the sealed form of `value` at the latest
    /// version: the header plus the body.
    fn sealed_len(value: &Self::Latest) -> usize {
        HEADER_LEN
            + <bls12_381_key_threshold_data_v1::ThresholdDataWire as Wire>::encoded_len(value)
    }
}
