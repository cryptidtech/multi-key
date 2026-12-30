// SPDX-License-Identifier: Apache-2.0
//! X1: under-size, 1-byte and over-size secret keys must be rejected with a
//! length error before any slice of the key bytes, for the NIST P-256,
//! P-384, P-521 and secp256k1 views, across the public-key, sign and open
//! (recipient-side ECDH) operations. An over-size key must be rejected, not
//! truncated.
//!
//! The matrix rejects any code that slices `&secret_bytes[..LEN]`: short
//! keys panic, over-size keys are silently truncated. The secp256k1 public-key and sign paths already
//! carry the length guard and act as reference controls; the seal path
//! parses a public key (never the secret) and acts as the ECDH
//! encapsulation control.

#![cfg(all(
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1",
    not(feature = "pqc")
))]

use multi_codec::Codec;
use multi_key::error::{ConversionsError, SealError};
use multi_key::{Builder, Error, Multikey, ViewBuilder};
use multi_sig::Multisig;

const MSG: &[u8] = b"x1 boundary message";
const AAD: &[u8] = b"x1 aad";

/// (private codec, public codec, secret-key length in bytes).
const CURVES: [(Codec, Codec, usize); 4] = [
    (Codec::P256Priv, Codec::P256Pub, 32),
    (Codec::P384Priv, Codec::P384Pub, 48),
    (Codec::P521Priv, Codec::P521Pub, 66),
    (Codec::Secp256K1Priv, Codec::Secp256K1Pub, 32),
];

/// A secret Multikey of exactly `len` key bytes.
fn corrupt_secret(codec: Codec, len: usize) -> Multikey {
    Builder::new(codec)
        .with_key_bytes(&vec![0x11u8; len])
        .try_build()
        .expect("built")
}

/// A well-formed secret Multikey.
fn good_secret(codec: Codec) -> Multikey {
    Builder::new_from_random_bytes(codec, &mut rand::rng())
        .expect("well-formed secret multikey generated")
        .try_build()
        .expect("built")
}

/// A well-formed public Multikey of the matching public codec.
fn good_public(codec: Codec) -> Multikey {
    let good = good_secret(codec);
    multi_key::ConvView::to_public_key(
        ViewBuilder::new(&good)
            .conv()
            .build()
            .expect("conv view")
            .as_ref(),
    )
    .expect("public key derived")
}

/// Seal one plaintext with a well-formed public key and return
/// (ephemeral, sealed) for the open cases.
fn sealed_from(codec: Codec) -> (Multikey, Vec<u8>) {
    let public = good_public(codec);
    let sealer = ViewBuilder::new(&public)
        .seal()
        .build()
        .expect("seal view builds");
    let (sealed, ephemeral) = sealer
        .seal(MSG, Codec::Chacha20Poly1305, AAD)
        .expect("seal basis for open");
    (
        ephemeral.expect("ECIES seal yields an ephemeral public key"),
        sealed,
    )
}

/// Assert the result is `ConversionsError::SecretKeyFailure` mentioning the
/// expected length.
fn expect_secret_key_failure<T>(result: Result<T, Error>, expected: usize, op: &str) {
    let err = result.err().unwrap_or_else(|| {
        panic!("{op} succeeded; want SecretKeyFailure(expected {expected} bytes)")
    });
    match err {
        Error::Conversions(ConversionsError::SecretKeyFailure(m)) => {
            assert!(
                m.contains(&format!("expected {expected} bytes")),
                "{op}: error lacks expected length {expected}: {m}"
            );
        }
        other => panic!("{op}: unexpected error shape (want SecretKeyFailure): {other:?}"),
    }
}

/// Assert opening fails with `DecapsulationFailed` naming the expected
/// length (open maps the length failure to DecapsulationFailed).
fn expect_open_length_error(result: Result<zeroize::Zeroizing<Vec<u8>>, Error>, expected: usize) {
    let err = result.err().unwrap_or_else(|| {
        panic!("open succeeded; want DecapsulationFailed(expected {expected} bytes)")
    });
    match err {
        Error::Seal(SealError::DecapsulationFailed(m)) => {
            assert!(
                m.contains(&format!("expected {expected} bytes")),
                "open: error lacks expected length {expected}: {m}"
            );
        }
        other => panic!("open: unexpected error shape (want DecapsulationFailed): {other:?}"),
    }
}

/// One X1 boundary case on the public-key derivation path.
fn case_public_key(codec: Codec, len: usize, expected: usize) {
    let bad = corrupt_secret(codec, len);
    expect_secret_key_failure(
        multi_key::ConvView::to_public_key(
            ViewBuilder::new(&bad)
                .conv()
                .build()
                .expect("conv view")
                .as_ref(),
        ),
        expected,
        "to_public_key",
    );
}

/// One X1 boundary case on the sign path.
fn case_sign(codec: Codec, len: usize, expected: usize) {
    let bad = corrupt_secret(codec, len);
    expect_secret_key_failure(
        ViewBuilder::new(&bad)
            .sign()
            .build()
            .expect("sign view builds for a malformed key")
            .sign(MSG, false, None),
        expected,
        "sign",
    );
}

/// One X1 boundary case on the open (recipient-side ECDH) path.
fn case_open(codec: Codec, len: usize, expected: usize) {
    let (ephemeral, sealed) = sealed_from(codec);
    let bad = corrupt_secret(codec, len);
    let opener = ViewBuilder::new(&bad)
        .open()
        .build()
        .expect("open view builds for a malformed key");
    expect_open_length_error(opener.open(&sealed, Some(&ephemeral), AAD), expected);
}

macro_rules! x1_boundary_case {
    // (name, priv_codec, pub_codec, secret_len, boundary_len, op)
    ($name:ident, $priv:expr, $pub:expr, $secret_len:expr, $len:expr, public_key) => {
        #[test]
        fn $name() {
            case_public_key($priv, $len, $secret_len);
        }
    };
    ($name:ident, $priv:expr, $pub:expr, $secret_len:expr, $len:expr, sign) => {
        #[test]
        fn $name() {
            case_sign($priv, $len, $secret_len);
        }
    };
    ($name:ident, $priv:expr, $pub:expr, $secret_len:expr, $len:expr, open) => {
        #[test]
        fn $name() {
            case_open($priv, $len, $secret_len);
        }
    };
}

// ── P-256: empty, 1-byte, one-too-many ──────────────────────────────────────
x1_boundary_case!(
    x1_p256_empty_public_key,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    0,
    public_key
);
x1_boundary_case!(
    x1_p256_1byte_public_key,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    1,
    public_key
);
x1_boundary_case!(
    x1_p256_overlong_public_key,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    33,
    public_key
);
x1_boundary_case!(
    x1_p256_empty_sign,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    0,
    sign
);
x1_boundary_case!(
    x1_p256_1byte_sign,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    1,
    sign
);
x1_boundary_case!(
    x1_p256_overlong_sign,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    33,
    sign
);
x1_boundary_case!(
    x1_p256_empty_open,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    0,
    open
);
x1_boundary_case!(
    x1_p256_1byte_open,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    1,
    open
);
x1_boundary_case!(
    x1_p256_overlong_open,
    Codec::P256Priv,
    Codec::P256Pub,
    32,
    33,
    open
);

// ── P-384 ───────────────────────────────────────────────────────────────────
x1_boundary_case!(
    x1_p384_empty_public_key,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    0,
    public_key
);
x1_boundary_case!(
    x1_p384_1byte_public_key,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    1,
    public_key
);
x1_boundary_case!(
    x1_p384_overlong_public_key,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    49,
    public_key
);
x1_boundary_case!(
    x1_p384_empty_sign,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    0,
    sign
);
x1_boundary_case!(
    x1_p384_1byte_sign,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    1,
    sign
);
x1_boundary_case!(
    x1_p384_overlong_sign,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    49,
    sign
);
x1_boundary_case!(
    x1_p384_empty_open,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    0,
    open
);
x1_boundary_case!(
    x1_p384_1byte_open,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    1,
    open
);
x1_boundary_case!(
    x1_p384_overlong_open,
    Codec::P384Priv,
    Codec::P384Pub,
    48,
    49,
    open
);

// ── P-521 ───────────────────────────────────────────────────────────────────
x1_boundary_case!(
    x1_p521_empty_public_key,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    0,
    public_key
);
x1_boundary_case!(
    x1_p521_1byte_public_key,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    1,
    public_key
);
x1_boundary_case!(
    x1_p521_overlong_public_key,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    67,
    public_key
);
x1_boundary_case!(
    x1_p521_empty_sign,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    0,
    sign
);
x1_boundary_case!(
    x1_p521_1byte_sign,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    1,
    sign
);
x1_boundary_case!(
    x1_p521_overlong_sign,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    67,
    sign
);
x1_boundary_case!(
    x1_p521_empty_open,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    0,
    open
);
x1_boundary_case!(
    x1_p521_1byte_open,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    1,
    open
);
x1_boundary_case!(
    x1_p521_overlong_open,
    Codec::P521Priv,
    Codec::P521Pub,
    66,
    67,
    open
);

// ── secp256k1 ───────────────────────────────────────────────────────────────
x1_boundary_case!(
    x1_secp256k1_empty_public_key,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    0,
    public_key
);
x1_boundary_case!(
    x1_secp256k1_1byte_public_key,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    1,
    public_key
);
x1_boundary_case!(
    x1_secp256k1_overlong_public_key,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    33,
    public_key
);
x1_boundary_case!(
    x1_secp256k1_empty_sign,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    0,
    sign
);
x1_boundary_case!(
    x1_secp256k1_1byte_sign,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    1,
    sign
);
x1_boundary_case!(
    x1_secp256k1_overlong_sign,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    33,
    sign
);
x1_boundary_case!(
    x1_secp256k1_empty_open,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    0,
    open
);
x1_boundary_case!(
    x1_secp256k1_1byte_open,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    1,
    open
);
x1_boundary_case!(
    x1_secp256k1_overlong_open,
    Codec::Secp256K1Priv,
    Codec::Secp256K1Pub,
    32,
    33,
    open
);

// ── Controls: already-rejecting paths stay green; well-formed flows work ───

/// The ECDH encapsulation path (seal) parses a *public* key and rejects
/// wrong-length key bytes for all four curves; it must keep rejecting.
#[test]
fn x1_control_seal_rejects_wrong_length_public_keys() {
    for (private, public, secret_len) in CURVES {
        let _ = private;
        for len in [0usize, 1, secret_len * 2] {
            let bad_pub = Builder::new(public)
                .with_key_bytes(&vec![0x02u8; len])
                .try_build()
                .expect("built");
            let sealer = ViewBuilder::new(&bad_pub)
                .seal()
                .build()
                .expect("seal view builds for a malformed public key");
            assert!(
                sealer.seal(MSG, Codec::Chacha20Poly1305, AAD).is_err(),
                "seal accepted a public key of wrong length {len}"
            );
        }
    }
}

/// Sanity: well-formed keys still pass public-key derivation, signing and
/// open (KAT invariance companion for the X1 guards).
#[test]
fn x1_control_good_keys_still_work() {
    for (private, _public, _secret_len) in CURVES {
        let good = good_secret(private);
        let public = multi_key::ConvView::to_public_key(
            ViewBuilder::new(&good)
                .conv()
                .build()
                .expect("conv view")
                .as_ref(),
        )
        .expect("public key derivation on a good key");
        let sealer = ViewBuilder::new(&public).seal().build().expect("seal view");
        let (sealed, ephemeral) = sealer
            .seal(MSG, Codec::Chacha20Poly1305, AAD)
            .expect("seal on a good key");
        let ephemeral = ephemeral.expect("ECIES seal yields an ephemeral public key");
        let _sig: Multisig = ViewBuilder::new(&good)
            .sign()
            .build()
            .expect("sign view")
            .sign(MSG, false, None)
            .expect("signing on a good key");
        ViewBuilder::new(&good)
            .open()
            .build()
            .expect("open view")
            .open(&sealed, Some(&ephemeral), AAD)
            .expect("open on a good key");
    }
}
