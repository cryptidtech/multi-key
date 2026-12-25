// SPDX-License-Identifier: Apache-2.0
//! The binary serde pass of the multiformats wire form
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: a [`Multikey`] and a [`Nonce`] carry their multiformats outer
//! wire. The pins of the non-threshold keys stay byte for byte the pins of
//! the retired single wire form, because the multiformats outer wire of
//! every key that carries no payload attribute is unchanged. This target
//! needs the `serde` and `multiformats` features.

#[cfg(all(not(feature = "pqc"), feature = "curve25519"))]
use multi_base::Base;
#[cfg(all(
    not(feature = "pqc"),
    any(feature = "curve25519", all(feature = "threshold", feature = "p256"))
))]
use multi_codec::Codec;
#[cfg(all(not(feature = "pqc"), feature = "curve25519"))]
use multi_hash::EncodedMultihash;
#[cfg(all(not(feature = "pqc"), feature = "curve25519"))]
use multi_trait::EncodeInto;
use multi_trait::Null;
#[cfg(all(not(feature = "pqc"), feature = "curve25519"))]
use multi_util::CodecInfo;
use serde_test::{Configure, Token, assert_de_tokens, assert_de_tokens_error, assert_tokens};

#[cfg(all(not(feature = "pqc"), all(feature = "threshold", feature = "p256")))]
use multi_key::AttrId;
#[cfg(all(
    not(feature = "pqc"),
    any(feature = "curve25519", all(feature = "threshold", feature = "p256"))
))]
use multi_key::Builder;
#[cfg(all(not(feature = "pqc"), feature = "curve25519"))]
use multi_key::ViewBuilder;
use multi_key::{Multikey, nonce};
#[cfg(all(not(feature = "pqc"), all(feature = "threshold", feature = "p256")))]
use zeroize::Zeroizing;

#[cfg(all(feature = "curve25519", not(feature = "pqc")))]
#[cfg(feature = "curve25519")]
use std::collections::BTreeMap;

#[cfg(feature = "curve25519")]
#[cfg(not(feature = "pqc"))]
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct Wrapper {
    map: BTreeMap<EncodedMultihash, Multikey>,
}

/// the derive-driven pass of a binary and a readable format over a map
/// keyed by fingerprints
#[cfg(all(feature = "curve25519", not(feature = "pqc")))]
#[test]
fn test_serde_macros() {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let sk = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();
    let skh = {
        let fv = ViewBuilder::new(&sk).fingerprint().build().unwrap();
        EncodedMultihash::new(Base::Base58Btc, fv.fingerprint(Codec::Blake2S256).unwrap()).unwrap()
    };
    let pk = {
        let cv = ViewBuilder::new(&sk).conv().build().unwrap();
        cv.to_public_key().unwrap()
    };
    let pkh = {
        let fv = ViewBuilder::new(&sk).fingerprint().build().unwrap();
        EncodedMultihash::new(Base::Base58Btc, fv.fingerprint(Codec::Blake2S256).unwrap()).unwrap()
    };

    let mut w1 = Wrapper::default();
    w1.map.insert(skh, sk);
    w1.map.insert(pkh, pk);

    let b: Vec<u8> = {
        let mut buf = Vec::new();
        ciborium::into_writer(&w1, &mut buf).unwrap();
        buf
    };
    let w2: Wrapper = ciborium::from_reader(b.as_slice()).unwrap();
    assert_eq!(w1, w2);
    // the readable pass of the map carries a secret key, so every value
    // rides the explicit export helper (MK-13): a borrowed view struct of
    // the same shape keeps the JSON field of the wrapper
    #[derive(serde::Serialize)]
    struct WrapperExport<'a> {
        map: BTreeMap<&'a EncodedMultihash, multi_key::serde::ExportReadableSecret<'a>>,
    }
    let s = serde_json::to_string(&WrapperExport {
        map: w1
            .map
            .iter()
            .map(|(k, v)| (k, multi_key::serde::export_readable(v)))
            .collect(),
    })
    .unwrap();
    let w3: Wrapper = serde_json::from_str(&s).unwrap();
    assert_eq!(w1, w3);
}

/// the binary form of a non-threshold `Multikey` stays the multiformats
/// outer wire, byte for byte
#[cfg(all(feature = "curve25519", not(feature = "pqc")))]
#[test]
fn test_serde_compact() {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let sk = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    // try to get the associated public key
    let mk = {
        let conv = ViewBuilder::new(&sk).conv().build().unwrap();

        conv.to_public_key().unwrap()
    };

    //let v: Vec<u8> = mk.clone().into();
    //println!("public key: {}", hex::encode(&v));

    assert_tokens(
        &mk.compact(),
        &[Token::BorrowedBytes(&[
            0xba, 0x24, // Multikey sigil
            0xed, 0x01, // Ed25519 public key as varuint
            0x08, // comment length
            0x74, 0x65, 0x73, 0x74, 0x20, 0x6b, 0x65, 0x79, // comment
            0x01, // 1 attribute
            0x01, // key data attributes
            0x20, // 32 bytes in the public key
            // public key bytes
            0x13, 0xe1, 0xe6, 0xe8, 0xc3, 0x53, 0x67, 0x2b, 0x75, 0x9c, 0x93, 0xc3, 0x97, 0x95,
            0x69, 0x27, 0xe1, 0x50, 0x3c, 0x6e, 0xdd, 0x73, 0xf2, 0x40, 0xcc, 0xff, 0x2b, 0x7d,
            0xd0, 0x45, 0x58, 0xb6,
        ])],
    );
}

/// the compact form decodes from borrowed, transient, and owned bytes
#[test]
fn test_compact_decode_all_byte_forms() {
    const MK: &[u8] = &[0xba, 0x24, 0, 0, 0];
    const NONCE: &[u8] = &[0xbb, 0x24, 0];
    assert_eq!(Vec::<u8>::from(&Multikey::null()), MK);
    assert_eq!(Vec::<u8>::from(&nonce::Nonce::null()), NONCE);
    let mk = Multikey::null().compact();
    assert_de_tokens(&mk, &[Token::BorrowedBytes(MK)]);
    assert_de_tokens(&mk, &[Token::Bytes(MK)]);
    assert_de_tokens(&mk, &[Token::ByteBuf(MK)]);
    let n = nonce::Nonce::null().compact();
    assert_de_tokens(&n, &[Token::BorrowedBytes(NONCE)]);
    assert_de_tokens(&n, &[Token::Bytes(NONCE)]);
    assert_de_tokens(&n, &[Token::ByteBuf(NONCE)]);
}

/// malformed compact bytes surface the crate error message
#[test]
fn test_compact_decode_error() {
    let err = Multikey::try_from([0u8].as_slice())
        .unwrap_err()
        .to_string();
    assert_de_tokens_error::<serde_test::Compact<Multikey>>(&[Token::Bytes(&[0])], &err);
}

/// the binary form of a `Nonce` stays the multiformats outer wire, byte
/// for byte
#[test]
fn test_nonce_serde_compact() {
    let bytes =
        hex::decode("76895272c5ce5c0c72b5ec54944ead739482f87048dbbfc13b873008b31d5995").unwrap();
    let n = nonce::Builder::new_from_bytes(&bytes).try_build().unwrap();

    assert_tokens(
        &n.compact(),
        &[Token::BorrowedBytes(&[
            187, 36, 32, 118, 137, 82, 114, 197, 206, 92, 12, 114, 181, 236, 84, 148, 78, 173, 115,
            148, 130, 248, 112, 72, 219, 191, 193, 59, 135, 48, 8, 179, 29, 89, 149,
        ])],
    );
}

#[test]
fn test_null_multikey_serde_compact() {
    let mk = Multikey::null();
    assert_tokens(&mk.compact(), &[Token::BorrowedBytes(&[186, 36, 0, 0, 0])]);
}

#[test]
fn test_null_nonce_serde_compact() {
    let n = nonce::Nonce::null();
    assert_tokens(&n.compact(), &[Token::BorrowedBytes(&[187, 36, 0])]);
}

/// the key data of a key-split share carries the payload wrapper of the
/// multiformats form on the wire, and its body reads back
#[cfg(all(feature = "threshold", feature = "p256", not(feature = "pqc")))]
#[test]
fn test_key_split_share_payload_compact() {
    use multi_key::keysplit;

    let bytes =
        hex::decode("29a4592b7c28bfa6bd6a1d4ce1b2a4b0d1d1b8e9f0a1c2d3e4f5061728390ab1").unwrap();
    let sk = Builder::new(Codec::P256Priv)
        .with_comment("split key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    let shares = keysplit::split(&sk, 2, 3, rand::rng()).unwrap();
    let share = shares.first().unwrap();

    // the share is a `Codec::KeySplitShare` `Multikey`, and its key data
    // attribute reads back to the share payload body
    assert_eq!(share.codec(), Codec::KeySplitShare);
    let body = share.attributes.get(&AttrId::KeyData).unwrap().to_vec();

    let wire = Vec::<u8>::from(share);
    // the wrapped form on the wire: the sigil varuint of the share payload,
    // the size of the body, then the body
    let mut wrap = 0x00d0_4038_u64.encode_into();
    wrap.extend_from_slice(&body.len().encode_into());
    wrap.extend_from_slice(&body);
    assert!(
        wire.ends_with(&wrap),
        "the share key data carries the multiformats payload wrapper"
    );

    let decoded = Multikey::try_from(wire.as_slice()).unwrap();
    assert_eq!(
        decoded.attributes.get(&AttrId::KeyData),
        Some(&Zeroizing::new(body)),
        "the payload wrapper opens to its body"
    );

    // the wrapped bytes ride the binary serde form unchanged (the
    // byte tokens of serde_test borrow the bytes for `'static`, so the
    // generated wire leaks for the length of the test)
    let owned = share.clone();
    let wire: &'static [u8] = Box::leak(wire.into_boxed_slice());
    assert_de_tokens(&owned.compact(), &[Token::BorrowedBytes(wire)]);
}

/// the share dual attribute of a key-split share carries the payload wrapper
/// of the multiformats form on the wire, and its body reads back
#[cfg(all(feature = "threshold", feature = "p256", not(feature = "pqc")))]
#[test]
fn test_share_dual_attribute_compact() {
    use multi_key::keysplit::{self, DualPayload, set_share_dual, share_dual};
    use subtle::ConstantTimeEq;

    let bytes =
        hex::decode("29a4592b7c28bfa6bd6a1d4ce1b2a4b0d1d1b8e9f0a1c2d3e4f5061728390ab1").unwrap();
    let sk = Builder::new(Codec::P256Priv)
        .with_comment("split key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    let shares = keysplit::split(&sk, 2, 3, rand::rng()).unwrap();
    let mut share = shares.first().unwrap().clone();

    let dual = DualPayload {
        identifier: vec![0x01, 0x02],
        value: Zeroizing::new(vec![0x01, 0x03]),
        verifiers: Vec::new(),
    };
    set_share_dual(&mut share, &dual);
    let got = share_dual(&share).unwrap().unwrap();
    assert!(
        bool::from(got.ct_eq(&dual)),
        "the attribute reads back from the key"
    );

    // the attribute in memory is the plain body of the dual payload
    let body = share.attributes.get(&AttrId::ShareDual).unwrap().to_vec();
    assert_eq!(
        body,
        vec![0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0x00],
        "the attribute is the bare dual payload body"
    );

    let wire = Vec::<u8>::from(&share);
    // the wrapped form on the wire: the sigil varuint of the dual payload,
    // the size of the body, then the body
    let wrap = hex::decode("b780c1060702010202010300").unwrap();
    assert!(
        wire.windows(wrap.len()).any(|w| w == wrap.as_slice()),
        "the share dual attribute carries the multiformats payload wrapper"
    );

    let decoded = Multikey::try_from(wire.as_slice()).unwrap();
    assert_eq!(
        decoded.attributes.get(&AttrId::ShareDual),
        Some(&Zeroizing::new(body)),
        "the payload wrapper opens to its body"
    );

    // the wrapped bytes ride the binary serde form unchanged (the
    // byte tokens of serde_test borrow the bytes for `'static`, so the
    // generated wire leaks for the length of the test)
    let owned = share.clone();
    let wire: &'static [u8] = Box::leak(wire.into_boxed_slice());
    assert_de_tokens(&owned.compact(), &[Token::BorrowedBytes(wire)]);
}
