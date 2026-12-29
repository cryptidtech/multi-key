// SPDX-License-Identifier: Apache-2.0
//! The serde `Deserialize` impls of the multikey types
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multikey`] and a [`Nonce`] carry the outer wire of the
//! build, the multiformats form or the sealed VBARE form. The human-readable
//! forms carry the name-readable struct of the type.

use crate::{
    AttrId, Multikey, Nonce,
    mk::{self, Attributes},
    nonce,
};
use core::fmt;
use multi_codec::Codec;
use multi_util::EncodedVarbytes;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use zeroize::Zeroizing;

/// Visitor for the non-human-readable `Deserialize` path of a [`Nonce`]. It
/// decodes the value straight from the input bytes, so it works with
/// deserializers that lend borrowed slices and with reader-based ones that
/// hand over an owned buffer.
struct NonceByteBufVisitor;

impl Visitor<'_> for NonceByteBufVisitor {
    type Value = Nonce;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("byte buffer")
    }

    // serde's default `visit_borrowed_bytes` forwards here
    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        super::wire::from_wire_nonce(v).map_err(|e| E::custom(e.to_string()))
    }

    fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.visit_bytes(v.as_slice())
    }
}

/// Visitor for the non-human-readable `Deserialize` path of a
/// [`Multikey`]. It decodes the value straight from the input bytes, so it
/// works with deserializers that lend borrowed slices and with reader-based
/// ones that hand over an owned buffer. An owned buffer is zeroized after
/// decoding because a `Multikey` can carry secret key bytes.
struct MultikeyByteBufVisitor;

impl Visitor<'_> for MultikeyByteBufVisitor {
    type Value = Multikey;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("byte buffer")
    }

    // serde's default `visit_borrowed_bytes` forwards here
    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        super::wire::from_wire(v).map_err(|e| E::custom(e.to_string()))
    }

    fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        let v = Zeroizing::new(v);
        self.visit_bytes(&v)
    }
}

/// Deserialize instance of [`crate::Nonce`]
impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["nonce"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Nonce,
        }

        struct NonceVisitor;

        impl<'de> Visitor<'de> for NonceVisitor {
            type Value = Nonce;

            fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
                write!(fmt, "struct Nonce")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Nonce, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut nonce = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Nonce => {
                            if nonce.is_some() {
                                return Err(Error::duplicate_field("nonce"));
                            }
                            let vb: EncodedVarbytes = map.next_value()?;
                            nonce = Some(vb.to_inner().to_inner());
                        }
                    }
                }
                let nonce = nonce.ok_or_else(|| Error::missing_field("hash"))?;
                Ok(Self::Value { nonce })
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(nonce::SIGIL.as_str(), FIELDS, NonceVisitor)
        } else {
            deserializer.deserialize_byte_buf(NonceByteBufVisitor)
        }
    }
}

/// Deserialize instance of [`crate::AttrId`]
impl<'de> Deserialize<'de> for AttrId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AttrVisitor;

        impl<'de> Visitor<'de> for AttrVisitor {
            type Value = AttrId;

            fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
                write!(fmt, "borrowed str, str, String, or u8")
            }

            fn visit_u8<E>(self, c: u8) -> Result<Self::Value, E>
            where
                E: Error,
            {
                AttrId::try_from(c).map_err(E::custom)
            }

            // formats that widen integers (e.g. serde's value deserializers)
            // hand the code back as a `u64`; serde's default `visit_u16` and
            // `visit_u32` forward here
            fn visit_u64<E>(self, c: u64) -> Result<Self::Value, E>
            where
                E: Error,
            {
                self.visit_u8(u8::try_from(c).map_err(E::custom)?)
            }

            // serde's default `visit_borrowed_str` and `visit_string`
            // forward here
            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: Error,
            {
                s.parse().map_err(E::custom)
            }
        }

        // non-self-describing formats such as postcard do not support
        // `deserialize_any`, so ask for the type the serializer wrote
        if deserializer.is_human_readable() {
            deserializer.deserialize_str(AttrVisitor)
        } else {
            deserializer.deserialize_u8(AttrVisitor)
        }
    }
}

/// Deserialize instance of [`crate::Multikey`]
impl<'de> Deserialize<'de> for Multikey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["codec", "comment", "attributes"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Codec,
            Comment,
            Attributes,
        }

        struct MultikeyVisitor;

        impl<'de> Visitor<'de> for MultikeyVisitor {
            type Value = Multikey;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct Multikey")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut codec = None;
                let mut comment = None;
                let mut attributes = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Codec => {
                            if codec.is_some() {
                                return Err(Error::duplicate_field("codec"));
                            }
                            let c: Codec = map.next_value()?;
                            codec = Some(c);
                        }
                        Field::Comment => {
                            if comment.is_some() {
                                return Err(Error::duplicate_field("comment"));
                            }
                            let c: String = map.next_value()?;
                            comment = Some(c);
                        }
                        Field::Attributes => {
                            if attributes.is_some() {
                                return Err(Error::duplicate_field("attributes"));
                            }
                            let attr: Vec<(AttrId, EncodedVarbytes)> = map.next_value()?;
                            let mut a = Attributes::new();
                            attr.into_iter()
                                .try_for_each(|(i, attr)| -> Result<(), V::Error> {
                                    let v: Zeroizing<Vec<u8>> = attr.to_inner().to_inner().into();
                                    if a.insert(i, v).is_some() {
                                        return Err(Error::duplicate_field(
                                            "duplicate attribute id",
                                        ));
                                    }
                                    Ok(())
                                })?;
                            attributes = Some(a);
                        }
                    }
                }
                let codec = codec.ok_or_else(|| Error::missing_field("codec"))?;
                let comment = comment.ok_or_else(|| Error::missing_field("comment"))?;
                let attributes = attributes.ok_or_else(|| Error::missing_field("attributes"))?;

                Ok(Self::Value {
                    codec,
                    comment,
                    attributes,
                })
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(mk::SIGIL.as_str(), FIELDS, MultikeyVisitor)
        } else {
            deserializer.deserialize_byte_buf(MultikeyByteBufVisitor)
        }
    }
}
