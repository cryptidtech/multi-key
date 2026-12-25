// SPDX-License-Identifier: Apache-2.0
//! The binary serde pass of the sealed VBARE wire form
//!
//! Binary formats carry the sealed messages of the schemas: a [`Multikey`]
//! and a [`Nonce`] carry their sealed message, a payload value carries the
//! sealed message of its own schema, and the key data of a key-split share
//! rides the sealed form inside the sealed outer message. The
//! human-readable struct form is the same in both wire forms. This target
//! needs the `serde` and `vbare` features.

use multi_codec::Codec;
use multi_trait::{EncodeInto, Null};
use postcard::{from_bytes, to_stdvec};
use serde_json::{from_str, to_string};
use serde_test::{Configure, Token, assert_de_tokens, assert_tokens};
use zeroize::Zeroizing;

use multi_key::{AttrId, Builder, Multikey, Nonce, ViewBuilder, nonce};
use multi_util::serde::vbare::VbareValue;

#[cfg(all(feature = "threshold", feature = "p256"))]
use multi_key::keysplit;

/// the binary form of a `Multikey` that carries no payload attribute is
/// its sealed message, byte for byte
#[test]
fn test_null_multikey_serde_sealed() {
    let mk = Multikey::null();
    assert_tokens(
        &mk.compact(),
        &[Token::BorrowedBytes(&[0x01, 0x00, 0, 0, 0])],
    );
}

/// the binary form of a non-threshold key is its sealed message, byte for
/// byte
#[cfg(feature = "curve25519")]
#[test]
fn test_ed25519_serde_sealed() {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let sk = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();
    let mk = {
        let conv = ViewBuilder::new(&sk).conv().build().unwrap();
        conv.to_public_key().unwrap()
    };

    assert_tokens(
        &mk.compact(),
        &[Token::BorrowedBytes(&[
            0x01, 0x00, // the schema version header
            0xed, 0x01, // the Ed25519 public key codec varuint
            0x08, // the comment length
            0x74, 0x65, 0x73, 0x74, 0x20, 0x6b, 0x65, 0x79, // "test key"
            0x01, // 1 attribute
            0x01, // the key data attribute code
            0x20, // 32 bytes in the value
            0x13, 0xe1, 0xe6, 0xe8, 0xc3, 0x53, 0x67, 0x2b, 0x75, 0x9c, 0x93, 0xc3, 0x97, 0x95,
            0x69, 0x27, 0xe1, 0x50, 0x3c, 0x6e, 0xdd, 0x73, 0xf2, 0x40, 0xcc, 0xff, 0x2b, 0x7d,
            0xd0, 0x45, 0x58, 0xb6,
        ])],
    );
}

/// the binary form of a `Nonce` is its sealed message, byte for byte
#[test]
fn test_nonce_serde_sealed() {
    let bytes =
        hex::decode("76895272c5ce5c0c72b5ec54944ead739482f87048dbbfc13b873008b31d5995").unwrap();
    let n = nonce::Builder::new_from_bytes(&bytes).try_build().unwrap();

    assert_tokens(
        &n.compact(),
        &[Token::BorrowedBytes(&[
            0x01, 0x00, // the schema version header
            0x20, // 32 bytes of content
            118, 137, 82, 114, 197, 206, 92, 12, 114, 181, 236, 84, 148, 78, 173, 115, 148, 130,
            248, 112, 72, 219, 191, 193, 59, 135, 48, 8, 179, 29, 89, 149,
        ])],
    );
}

/// the sealed outer body carries the key data of a key-split share in the
/// sealed payload form, and its body reads back
#[cfg(all(feature = "threshold", feature = "p256"))]
#[test]
fn test_sealed_body_wraps_share_payload() {
    let bytes =
        hex::decode("29a4592b7c28bfa6bd6a1d4ce1b2a4b0d1d1b8e9f0a1c2d3e4f5061728390ab1").unwrap();
    let sk = Builder::new(Codec::P256Priv)
        .with_comment("split key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();
    let share = keysplit::split(&sk, 2, 3, rand::rng()).unwrap();
    let share = share.first().unwrap();

    let body = share.attributes.get(&AttrId::KeyData).unwrap().to_vec();

    // the outer wire of this build wraps the share payload sealed: the
    // schema version header, then the body, inside the attribute value
    let sealed = share.seal().unwrap();
    assert_eq!(
        sealed[0..2],
        [0x01, 0x00],
        "the sealed message opens with the schema version"
    );
    let mut tail = u64::from(u8::from(AttrId::KeyData)).encode_into();
    tail.extend_from_slice(&(2 + body.len()).encode_into()); // the value varbytes length
    tail.extend_from_slice(&[0x01, 0x00]); // the sealed payload header
    tail.extend_from_slice(&body);
    assert!(
        sealed.ends_with(&tail),
        "the share key data carries the sealed payload wrapper"
    );

    // the attribute reads back as the BARE body
    let opened = <Multikey as VbareValue>::open(&sealed).unwrap();
    assert_eq!(
        opened.attributes.get(&AttrId::KeyData).map(|v| v.to_vec()),
        Some(body.clone()),
        "the sealed share payload decodes to its body"
    );
}

/// an opaque attribute stays plain in the sealed body
#[cfg(feature = "curve25519")]
#[test]
fn test_sealed_body_keeps_ciphertext_attr_plain() {
    let mut mk = Multikey::null();
    mk.attributes.insert(
        AttrId::EncryptedThresholdMeta,
        Zeroizing::new(vec![0xde, 0xad]),
    );

    let sealed = mk.seal().unwrap();
    assert_eq!(sealed[0..2], [0x01, 0x00]);
    let mut tail = u64::from(u8::from(AttrId::EncryptedThresholdMeta)).encode_into();
    tail.push(0x02); // the value length
    tail.extend_from_slice(&[0xde, 0xad]);
    assert!(
        sealed.ends_with(&tail),
        "the sealed message carries the ciphertext attribute as the plain bytes"
    );

    let opened = <Multikey as VbareValue>::open(&sealed).unwrap();
    assert_eq!(
        opened.attributes.get(&AttrId::EncryptedThresholdMeta),
        Some(&Zeroizing::new(vec![0xde, 0xad])),
        "the ciphertext attribute decodes to the plain bytes"
    );
}

/// the sealed form round-trips through CBOR
#[test]
fn test_multikey_cbor_round_trip() {
    let mk1 = Multikey::null();
    let mut vec = Vec::new();
    ciborium::into_writer(&mk1, &mut vec).unwrap();
    let mk2: Multikey = ciborium::from_reader(vec.as_slice()).unwrap();
    assert_eq!(mk1, mk2);
}

#[cfg(all(feature = "threshold", feature = "p256"))]
#[test]
fn test_share_cbor_round_trip() {
    let bytes =
        hex::decode("29a4592b7c28bfa6bd6a1d4ce1b2a4b0d1d1b8e9f0a1c2d3e4f5061728390ab1").unwrap();
    let sk = Builder::new(Codec::P256Priv)
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();
    let share1 = keysplit::split(&sk, 2, 3, rand::rng()).unwrap();
    let mk1 = share1.first().unwrap().clone();

    let mut vec = Vec::new();
    ciborium::into_writer(&mk1, &mut vec).unwrap();
    let mk2: Multikey = ciborium::from_reader(vec.as_slice()).unwrap();
    assert_eq!(mk1, mk2);
}

/// the sealed form round-trips through postcard
#[test]
fn test_multikey_serde_postcard() {
    let mk1 = Multikey::null();
    let v = to_stdvec(&mk1).unwrap();
    let mk2: Multikey = from_bytes(&v).unwrap();
    assert_eq!(mk1, mk2);

    let n1 = Nonce::null();
    let v = to_stdvec(&n1).unwrap();
    let n2: Nonce = from_bytes(&v).unwrap();
    assert_eq!(n1, n2);
}

/// the readable form is the same in the sealed form build
#[test]
fn test_multikey_serde_json() {
    let mk1 = Multikey::null();
    let s = to_string(&mk1).unwrap();
    let mk2: Multikey = from_str(&s).unwrap();
    assert_eq!(mk1, mk2);

    let n1 = Nonce::null();
    let s = to_string(&n1).unwrap();
    let n2: Nonce = from_str(&s).unwrap();
    assert_eq!(n1, n2);
}

/// the binary form decodes from borrowed, transient, and owned bytes
#[test]
fn test_sealed_decode_all_byte_forms() {
    const NIL: &[u8] = &[0x01, 0x00, 0, 0, 0];
    let mk = Multikey::null().compact();
    assert_de_tokens(&mk, &[Token::BorrowedBytes(NIL)]);
    assert_de_tokens(&mk, &[Token::Bytes(NIL)]);
    assert_de_tokens(&mk, &[Token::ByteBuf(NIL)]);
}
