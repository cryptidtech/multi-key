// SPDX-License-Identifier: Apache-2.0
//! MK-26 wire tests: `Builder::with_disclosure` refuses, rather than silently
//! proceeding
//!
//! The MK-26 defect: a
//! `Partial` disclosure without a meta key built `Ok` with zero disclosure
//! attributes and read back as `Full`, and a `FullConfidential` disclosure
//! with values over the metadata encoding truncated `(65539, 65537)` to
//! `(3, 1)` mod 65536. The fixed contract: `with_disclosure` returns
//! `Result<Self, Error>`, a threshold or limit above the participant cap
//! rejects in every mode, the exact limit 1024 still accepts, and a failed
//! call leaves the caller's attribute map untouched (that property is
//! asserted in the unit tests of `src/views/threshold_meta.rs`, where the
//! stamp runs on a caller-held map).
//!
//! This target needs the `threshold`, `chacha20`, and `curve25519`
//! features; the `pqc` profile rejects the Ed25519 keys it builds.

#![cfg(all(
    feature = "threshold",
    feature = "chacha20",
    feature = "curve25519",
    not(feature = "pqc")
))]

use multi_codec::Codec;
use multi_key::{
    Builder, Multikey, ThresholdDisclosure, generate_meta_key, read_threshold_params,
    threshold_meta,
};

/// the base key the disclosure stamps ride: a plain Ed25519 private Multikey
fn base_key(comment: &str) -> Builder {
    Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rand::rng())
        .expect("random key build")
        .with_comment(comment)
}

/// a ChaCha20 meta key Multikey wrapping a fresh 32-byte symmetric key (the
/// `make_meta_key` idiom of `src/views/threshold_meta.rs`)
fn meta_key_mk() -> Multikey {
    let key = generate_meta_key().expect("RNG failure");
    Builder::new(Codec::Chacha20Poly1305)
        .with_key_bytes(&key.as_slice())
        .try_build()
        .expect("meta key build")
}

/// an encrypted mode without a meta key is refused at the API surface
#[test]
fn mk26_partial_without_meta_key_is_refused() {
    let refused =
        base_key("mk26 partial no meta").with_disclosure(ThresholdDisclosure::Partial, None, 3, 5);
    let err = refused
        .err()
        .expect("the missing meta key must reach the caller");
    assert!(
        err.to_string().contains("Missing threshold metadata key"),
        "the refusal must name the missing meta key: {err}"
    );
}

/// FullConfidential without a meta key is refused the same way
#[test]
fn mk26_fullconfidential_without_meta_key_is_refused() {
    let refused = base_key("mk26 fullconfidential no meta").with_disclosure(
        ThresholdDisclosure::FullConfidential,
        None,
        3,
        5,
    );
    let err = refused
        .err()
        .expect("the missing meta key must reach the caller");
    assert!(
        err.to_string().contains("Missing threshold metadata key"),
        "the refusal must name the missing meta key: {err}"
    );
}

/// a threshold above the participant cap rejects in the Full mode too
#[test]
fn mk26_full_over_cap_threshold_is_refused() {
    let refused =
        base_key("mk26 full over cap").with_disclosure(ThresholdDisclosure::Full, None, 65539, 5);
    let err = refused
        .err()
        .expect("the over-cap threshold must reach the caller");
    assert!(
        err.to_string()
            .contains("participant count 65539 exceeds maximum 1024"),
        "the refusal must be the participant-cap error: {err}"
    );
}

/// a threshold over the cap rejects in FullConfidential before any trust
#[test]
fn mk26_fullconfidential_over_cap_threshold_is_refused() {
    let meta = meta_key_mk();
    let refused = base_key("mk26 fullconfidential over cap t").with_disclosure(
        ThresholdDisclosure::FullConfidential,
        Some(&meta),
        65539,
        5,
    );
    let err = refused
        .err()
        .expect("the over-cap threshold must reach the caller");
    assert!(
        err.to_string()
            .contains("participant count 65539 exceeds maximum 1024"),
        "the refusal must be the participant-cap error: {err}"
    );
}

/// a limit over the cap rejects in FullConfidential
#[test]
fn mk26_fullconfidential_over_cap_limit_is_refused() {
    let meta = meta_key_mk();
    let refused = base_key("mk26 fullconfidential over cap n").with_disclosure(
        ThresholdDisclosure::FullConfidential,
        Some(&meta),
        3,
        65537,
    );
    let err = refused
        .err()
        .expect("the over-cap limit must reach the caller");
    assert!(
        err.to_string()
            .contains("participant count 65537 exceeds maximum 1024"),
        "the refusal must be the participant-cap error: {err}"
    );
}

/// a limit over the cap rejects in Partial, whose limit rides the plaintext:
/// the cap applies in every mode
#[test]
fn mk26_partial_over_cap_limit_is_refused() {
    let meta = meta_key_mk();
    let refused = base_key("mk26 partial over cap n").with_disclosure(
        ThresholdDisclosure::Partial,
        Some(&meta),
        3,
        65537,
    );
    let err = refused
        .err()
        .expect("the over-cap limit must reach the caller");
    assert!(
        err.to_string()
            .contains("participant count 65537 exceeds maximum 1024"),
        "the refusal must be the participant-cap error: {err}"
    );
}

/// the exact participant cap still accepts in both forms: the encrypted
/// metadata encodes 1024, and the round trip reads it back
#[test]
fn mk26_limit_1024_is_accepted() {
    let meta = meta_key_mk();

    let full = base_key("mk26 cap full")
        .with_disclosure(ThresholdDisclosure::Full, None, 1024, 1024)
        .expect("the exact cap must accept in Full")
        .try_build()
        .expect("key build");
    let (t, n) = read_threshold_params(&full, None).expect("the Full read");
    assert_eq!((t, n), (1024, 1024));

    let confidential = base_key("mk26 cap confidential")
        .with_disclosure(
            ThresholdDisclosure::FullConfidential,
            Some(&meta),
            1024,
            1024,
        )
        .expect("the exact cap must accept in FullConfidential")
        .try_build()
        .expect("key build");
    let (t, n) =
        read_threshold_params(&confidential, Some(&meta)).expect("the encrypted read at the cap");
    assert_eq!((t, n), (1024, 1024));
}

/// a real meta key stamps the Partial
/// shape and reads back (threshold, limit) unchanged
#[test]
fn mk26_control_with_meta_key_roundtrips() {
    let meta = meta_key_mk();
    let control = base_key("mk26 control")
        .with_disclosure(ThresholdDisclosure::Partial, Some(&meta), 3, 5)
        .expect("the control stamps")
        .try_build()
        .expect("key build");

    let mode = threshold_meta::disclosure_mode(&control).expect("mode read");
    assert_eq!(mode, ThresholdDisclosure::Partial);
    let (t, n) = read_threshold_params(&control, Some(&meta)).expect("the control reads back");
    assert_eq!((t, n), (3, 5), "the control rides the (3, 5) round trip");
}

/// the same call after an over-cap rejection still stamps cleanly: a failed
/// call refuses and the next call works from the same builder input unchanged
#[test]
fn mk26_failed_call_then_valid_call() {
    let meta = meta_key_mk();
    let refused = base_key("mk26 then valid").with_disclosure(
        ThresholdDisclosure::FullConfidential,
        Some(&meta),
        65539,
        5,
    );
    assert!(refused.is_err(), "the over-cap call must refuse");

    let ok = base_key("mk26 then valid")
        .with_disclosure(ThresholdDisclosure::FullConfidential, Some(&meta), 3, 5)
        .expect("the valid call stamps")
        .try_build()
        .expect("key build");
    let (t, n) = read_threshold_params(&ok, Some(&meta)).expect("the read back");
    assert_eq!((t, n), (3, 5));
}
