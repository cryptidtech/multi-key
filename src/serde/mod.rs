// SPDX-License-Identifier: Apache-2.0
//! The wire forms and the serde traits of [`crate::Multikey`] and
//! [`crate::Nonce`]
//!
//! Each wire form lives in its own module, behind its own feature:
//!
//! - `multiformats` (the `multiformats` feature): the multiformats outer
//!   wire of a `Multikey` and of a `Nonce` (the attribute helpers of
//!   [`crate::mk`] and [`crate::nonce`] write them), and with it the sigil,
//!   size, and body wrappers of the payload attributes that the
//!   `crate::payload` module carries.
//! - `vbare` (the `vbare` feature): the sealed VBARE outer wire of a
//!   `Multikey` and of a `Nonce`, and of the payload values, with their
//!   `seal` and `open`.
//!
//! A build with `multiformats` and `vbare` together carries both wire
//! forms, but it carries no `serde` form: the `Serialize` and
//! `Deserialize` impls (the `serde` feature) need exactly one wire form, so
//! a build with `serde` and neither or both of `multiformats` and `vbare`
//! does not compile.
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables, and human-readable formats carry the name-readable struct of
//! the type. The `Multikey` attribute values are opaque byte strings in
//! every form, so the payload wrappers appear only where one wire form
//! carries them.

#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

/// The multiformats wire forms
#[cfg(feature = "multiformats")]
pub mod multiformats;

/// The sealed VBARE wire forms
#[cfg(feature = "vbare")]
pub mod vbare;

/// The seal helpers of the sealed VBARE form: the sealed multikey body
/// carries the secret key bytes, so the buffers they return wipe themselves
/// when the caller is done with them (MK-07, MK-16).
#[cfg(feature = "vbare")]
pub use self::vbare::seal_multikey;

#[cfg(all(feature = "vbare", feature = "threshold"))]
pub use self::vbare::{seal_dual_payload, seal_share_payload};

#[cfg(all(feature = "serde", feature = "multiformats", not(feature = "vbare")))]
use self::multiformats as wire;

#[cfg(all(feature = "serde", feature = "vbare", not(feature = "multiformats")))]
use self::vbare as wire;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod de;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod ser;

/// The explicit opt-in of the readable forms of a secret key (MK-13): the
/// readable serializer refuses a secret key unless the caller wraps it in
/// this view.
#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
pub use self::ser::{ExportReadableSecret, export_readable};
