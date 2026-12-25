// SPDX-License-Identifier: Apache-2.0
//! The serde `Serialize` impls of the multikey types
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multikey`] and a [`Nonce`] carry the outer wire of the
//! build, the multiformats form or the sealed VBARE form. The
//! human-readable forms carry the name-readable struct of the type.

use crate::{AttrId, Multikey, Nonce, mk, nonce};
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
            let mut ss = serializer.serialize_struct(nonce::SIGIL.as_str(), 1)?;
            ss.serialize_field(
                "nonce",
                &Varbytes::encoded_new(self.encoding(), self.nonce.clone())
                    .expect("nonce is within the default cap"),
            )?;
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

/// Serialize instance of [`crate::Multikey`]
impl ser::Serialize for Multikey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let attributes: Vec<(String, EncodedVarbytes)> = self
                .attributes
                .iter()
                .map(|(id, attr)| {
                    (
                        id.to_string(),
                        Varbytes::encoded_new(self.encoding(), attr.to_vec())
                            .expect("attribute is within the default cap"),
                    )
                })
                .collect();

            let mut ss = serializer.serialize_struct(mk::SIGIL.as_str(), 3)?;
            ss.serialize_field("codec", &self.codec)?;
            ss.serialize_field("comment", &self.comment)?;
            ss.serialize_field("attributes", &attributes)?;
            ss.end()
        } else {
            // the encoding carries secret key bytes, so wipe it when done
            // the encoding carries secret key bytes, so wipe it when done
            #[cfg(feature = "vbare")]
            let v: Zeroizing<Vec<u8>> = Zeroizing::new(
                super::wire::to_wire(self).map_err(|e| ser::Error::custom(e.to_string()))?,
            );
            #[cfg(not(feature = "vbare"))]
            let v: Zeroizing<Vec<u8>> = Zeroizing::new(super::wire::to_wire(self));
            serializer.serialize_bytes(v.as_slice())
        }
    }
}
