// SPDX-License-Identifier: Apache-2.0
//! The serde `Serialize` impls of the multikey types
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multikey`] and a [`Nonce`] carry the outer wire of the
//! build, the multiformats form or the sealed VBARE form. The
//! human-readable forms carry the name-readable struct of the type.

use crate::{AttrId, Multikey, Nonce, mk, nonce};
use multi_codec::Codec;
use multi_util::{EncodedVarbytes, EncodingInfo, Varbytes};
use serde::ser::{self, SerializeStruct};
use zeroize::Zeroizing;

/// Serialize instance of [`crate::Nonce`]
impl ser::Serialize for Nonce {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let v = Varbytes::encoded_new(self.encoding(), self.nonce.clone())
                .map_err(|e| ser::Error::custom(e.to_string()))?;
            let mut ss = serializer.serialize_struct(nonce::SIGIL.as_str(), 1)?;
            ss.serialize_field("nonce", &v)?;
            ss.end()
        } else {
            #[cfg(feature = "vbare")]
            let w: Zeroizing<Vec<u8>> = Zeroizing::new(
                super::wire::to_wire_nonce(self).map_err(|e| ser::Error::custom(e.to_string()))?,
            );
            #[cfg(not(feature = "vbare"))]
            let w: Zeroizing<Vec<u8>> = Zeroizing::new(super::wire::to_wire_nonce(self));
            serializer.serialize_bytes(w.as_slice())
        }
    }
}

/// Serialize instance of [`crate::AttrId`]
impl ser::Serialize for AttrId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.as_str())
        } else {
            serializer.serialize_u8(self.code())
        }
    }
}

/// The readable struct of a [`Multikey`]: the codec, the comment, and every
/// attribute as its encoded varbytes.
fn serialize_readable<S>(mk: &Multikey, serializer: S) -> Result<S::Ok, S::Error>
where
    S: ser::Serializer,
{
    let attributes: Vec<(String, EncodedVarbytes)> = mk
        .attributes
        .iter()
        .map(|(id, attr)| {
            Ok((
                id.to_string(),
                Varbytes::encoded_new(mk.encoding(), attr.to_vec())
                    .map_err(|e| ser::Error::custom(e.to_string()))?,
            ))
        })
        .collect::<Result<Vec<_>, S::Error>>()?;

    let mut ss = serializer.serialize_struct(mk::SIGIL.as_str(), 3)?;
    ss.serialize_field("codec", &mk.codec)?;
    ss.serialize_field("comment", &mk.comment)?;
    ss.serialize_field("attributes", &attributes)?;
    ss.end()
}

/// The wire bytes of a [`Multikey`] through the one wire form the build
/// enables, wiped when the caller is done with them.
fn serialize_wire<S>(mk: &Multikey, serializer: S) -> Result<S::Ok, S::Error>
where
    S: ser::Serializer,
{
    #[cfg(feature = "vbare")]
    let v = super::wire::to_wire(mk).map_err(|e| ser::Error::custom(e.to_string()))?;
    #[cfg(not(feature = "vbare"))]
    let v = super::wire::to_wire(mk);
    serializer.serialize_bytes(v.as_slice())
}

/// Whether the readable struct of a [`Multikey`] carries its secret bytes
/// (MK-13).
///
/// The key-split share payload and every key scheme attribute view whose
/// scheme rides a secret key carry secret material in their attributes. A
/// wrapper codec and a null key carry none.
fn readable_secret(mk: &Multikey) -> bool {
    mk.codec == Codec::KeySplitShare
        || crate::views::dispatch::dispatch_attr_view(mk).is_ok_and(|view| view.is_secret_key())
}

/// The explicit opt-in of the readable forms of a secret key (MK-13).
///
/// A [`Multikey`] that is a secret key refuses to serialize through the
/// human-readable forms — their struct of the type carries the secret key
/// bytes in the clear — unless the caller wraps it in this view with
/// [`export_readable`]. The binary forms carry the wire of the build as
/// before, and the readable struct this view writes is byte for byte the
/// struct the plain serializer carries for every non-secret key, so the
/// deserialization of an exported form reads the plain [`Multikey`] back.
#[derive(Debug)]
pub struct ExportReadableSecret<'a>(&'a Multikey);

impl ser::Serialize for ExportReadableSecret<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            serialize_readable(self.0, serializer)
        } else {
            serialize_wire(self.0, serializer)
        }
    }
}

/// Declares that the [`Multikey`] serializes through the human-readable
/// forms even when it is a secret key (MK-13).
///
/// # Examples
///
/// ```no_run
/// # fn main() -> Result<(), serde_json::Error> {
/// # use multi_key::{Multikey, serde::export_readable};
/// # use multi_trait::Null;
/// # let mk = Multikey::null();
/// // a secret key refuses the readable forms; the plain serialization of
/// // a null key carries no secret bytes and goes through
/// let exported = serde_json::to_string(&export_readable(&mk))?;
/// # let _ = exported;
/// # Ok(())
/// # }
/// ```
pub fn export_readable(key: &Multikey) -> ExportReadableSecret<'_> {
    ExportReadableSecret(key)
}

/// Serialize instance of [`crate::Multikey`]
impl ser::Serialize for Multikey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            // MK-13: the readable struct of a secret key carries its secret
            // bytes in the clear, so the serializer refuses unless the
            // caller exports the key explicitly.
            if readable_secret(self) {
                return Err(ser::Error::custom(
                    "a secret key does not serialize through a readable form: serialize through a binary format or export it explicitly with multi_key::serde::export_readable",
                ));
            }
            serialize_readable(self, serializer)
        } else {
            serialize_wire(self, serializer)
        }
    }
}
