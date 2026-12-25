// SPDX-License-Identifier: Apache-2.0
//! The multiformats wire form of a [`Multikey`](crate::Multikey) and of a
//! [`Nonce`](crate::Nonce)
//!
//! The outer wire of a `Multikey` is the multiformats form of the crate:
//! the key sigil, the key codec, the length-prefixed comment, the count and
//! varuint codes of the attributes, and each attribute as the
//! length-prefixed bytes of its value; the outer wire of a `Nonce` is the
//! nonce sigil and the length-prefixed content. On the wire, a payload
//! attribute carries the sigil, size, and body bytes of its payload form;
//! in memory and in this form the body alone is what the attribute helpers
//! write.
//!
//! The conversions of the type carry the bytes: [`From<&Multikey> for
//! Vec<u8>`] and [`TryDecodeFrom`](multi_trait::TryDecodeFrom) write and
//! read the wrapped attributes, and the binary serde form of the
//! `multiformats` build goes through them.

#[cfg(feature = "serde")]
use zeroize::Zeroizing;

/// The multiformats wire bytes of a [`Multikey`], exactly as the binary serde
/// form writes them
///
/// The encoding carries the secret key bytes of the attributes, so the
/// returned buffer wipes itself when the caller is done with it (MK-07).
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &crate::Multikey) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(value.into())
}

/// The multiformats wire bytes of a `Nonce`, exactly as the binary serde
/// form writes them
#[cfg(feature = "serde")]
pub(crate) fn to_wire_nonce(value: &crate::Nonce) -> Vec<u8> {
    value.into()
}

/// The `Multikey` of one multiformats byte string, exactly as the binary
/// serde form reads it
///
/// # Errors
///
/// Returns the errors of [`TryDecodeFrom`](multi_trait::TryDecodeFrom): a
/// missing or foreign sigil, an attribute that does not decode, a payload
/// attribute that carries neither of its two wrapper forms, and the size
/// caps of the crate.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<crate::Multikey, crate::Error> {
    crate::Multikey::try_from(bytes)
}

/// The `Nonce` of one multiformats byte string, exactly as the binary serde
/// form reads it
///
/// # Errors
///
/// Returns the errors of the nonce decoder: a missing or foreign sigil and
/// a content length that does not decode.
#[cfg(feature = "serde")]
pub(crate) fn from_wire_nonce(bytes: &[u8]) -> Result<crate::Nonce, crate::Error> {
    crate::Nonce::try_from(bytes)
}
