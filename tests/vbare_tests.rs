// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE forms without serde
//!
//! [`VbareValue::seal`] and [`VbareValue::open`] give a [`Multikey`], a
//! [`Nonce`], and the payload values their sealed forms: the schema version
//! as a little-endian `u16`, then the BARE body of the schema of `v1.bare`.
//! The sealed framing rejects every truncated or unsupported message, and
//! the body rejects every value outside the domain ranges. This target
//! needs the `vbare` feature.

use multi_codec::Codec;
use multi_trait::{EncodeInto, Null};
use multi_util::serde::vbare::VbareValue;

use multi_key::{Multikey, Nonce};

/// the sealed framing is the schema version, then the BARE body
#[test]
fn test_seal_is_header_and_body() {
    use ::vbare::Bytes;
    use multi_key::serde::vbare::{MultikeyVersioned, NonceVersioned, Versioned, generated};

    let seal = Multikey::null().seal().unwrap();
    assert_eq!(
        seal[0..2],
        [0x01, 0x00],
        "the header carries the schema version as a little-endian u16"
    );
    // the null key body: the identity codec varint, the empty comment
    // varbytes, and the empty attribute map
    assert_eq!(
        hex::encode(&seal),
        "0100000000",
        "the sealed null key is the header, the codec, the comment, and the empty map"
    );
    let sealed_nonce = Nonce::null().seal().unwrap();
    assert_eq!(
        hex::encode(&sealed_nonce),
        "010000",
        "the sealed null nonce is the header and the empty content varbytes"
    );

    assert_eq!(
        MultikeyVersioned::decode(Bytes::copy_from_slice(&seal)).unwrap(),
        generated::multikey_v1::Multikey {
            codec: 0,
            comment: Bytes::new(),
            attributes: <std::collections::BTreeMap<u64, Bytes>>::new(),
        }
    );
    assert_eq!(
        NonceVersioned::decode(Bytes::copy_from_slice(&sealed_nonce)).unwrap(),
        generated::nonce_v1::Nonce {
            content: Bytes::new(),
        }
    );
}

/// sealed_len is the exact length of the sealed message, and the sealed
/// message of a value decodes to its BARE body
#[cfg(feature = "curve25519")]
#[test]
fn test_sealed_len_and_body() {
    use ::vbare::Bytes;
    use multi_key::serde::vbare::{MultikeyVersioned, Versioned, generated};

    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let mk = multi_key::Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    // the BARE body of the same value at the `v1.bare` schema: the codec,
    // the comment, and the key data attribute as the plain bytes
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert(
        u64::from(multi_key::AttrId::KeyData.code()),
        Bytes::copy_from_slice(&bytes),
    );
    let body = generated::multikey_v1::Multikey {
        codec: u64::from(Codec::Ed25519Priv),
        comment: Bytes::copy_from_slice(b"test key"),
        attributes,
    };

    assert_eq!(
        MultikeyVersioned::sealed_len(&body),
        mk.seal().unwrap().len(),
        "sealed_len is the exact length of the sealed message"
    );
    assert_eq!(
        MultikeyVersioned::decode(Bytes::copy_from_slice(&mk.seal().unwrap())).unwrap(),
        body,
        "the sealed message of the value decodes to its BARE body"
    );
    assert_eq!(
        hex::encode(mk.seal().unwrap()),
        concat!(
            "0100",
            "8026",             // the Ed25519Priv codec varint
            "08",               // the comment length
            "74657374206b6579", // "test key"
            "01",               // one attribute
            "01",               // the key data attribute code
            "20",               // 32 bytes in the value
            "7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2",
        ),
        "the sealed form is the header, the codec, the comment, and the key data"
    );
}

/// truncated and unknown-version messages reject
#[test]
fn test_open_rejections() {
    // a truncated header
    assert!(Nonce::open(&[0x01]).is_err(), "one header byte rejects");

    // a zero version and an unknown version
    assert_eq!(
        Nonce::null().seal().unwrap().as_slice(),
        &[0x01, 0x00, 0x00],
        "the sealed null nonce for the version tests"
    );
    assert!(
        Nonce::open(&[0x00, 0x00, 0x00]).is_err(),
        "version 0 rejects"
    );
    assert!(
        Nonce::open(&[0x02, 0x00, 0x00]).is_err(),
        "version 2 rejects"
    );

    // trailing bytes behind a body reject
    let mut trailing = Nonce::null().seal().unwrap();
    trailing.push(0x00);
    assert!(Nonce::open(&trailing).is_err(), "trailing bytes reject");

    // a shorter truncation of a body
    let mut truncated = Multikey::null().seal().unwrap();
    truncated.pop();
    assert!(Multikey::open(&truncated).is_err(), "a short body rejects");
}

/// a non-shortest or an above-64-bit varint of a body field rejects
#[test]
fn test_open_varint_rejections() {
    // a non-shortest varint of the codec field of the key body
    let err = Multikey::open(&[0x01, 0x00, 0x80, 0x00])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("minimally encoded"),
        "a non-shortest varint rejects: {err}"
    );

    // an above-64-bit varint of the same field: 12 continuation bytes and
    // 64 payload bits
    let mut over = vec![0x01, 0x00];
    over.extend_from_slice(&[0x80; 12]);
    over.push(0x01);
    let err = Multikey::open(&over).unwrap_err().to_string();
    assert!(
        err.contains("64 bits"),
        "an above-64-bit varint rejects: {err}"
    );
}

/// the body of the schema rejects values outside the domain ranges
#[cfg(feature = "threshold")]
#[test]
fn test_open_domain_rejections() {
    use multi_key::keysplit::SharePayload;

    // the share payload schema order: codec, threshold, limit, scheme, the
    // two varbytes, then the two optionals

    // a threshold value above the range of u16 rejects
    let body = {
        let mut body = vec![0x01, 0x00];
        body.push(0x00); // the Raw codec varint
        body.extend_from_slice(&(70_000u64).encode_into()); // the threshold
        body.push(0x03); // the limit
        body.push(0x00); // the Feldman scheme
        body.push(0x00); // the empty identifier
        body.push(0x00); // the empty value
        body.push(0x00); // no verifiers
        body.push(0x00); // no dual
        body
    };
    let err = SharePayload::open(&body).unwrap_err().to_string();
    assert!(
        err.contains("u16"),
        "a threshold above the range of u16 rejects through u16 in the message: {err}"
    );

    // a share payload threshold of zero rejects
    let body = {
        let mut body = vec![0x01, 0x00];
        body.push(0x00);
        body.push(0x00); // the zero threshold
        body.push(0x03);
        body.push(0x00);
        body.push(0x00);
        body.push(0x00);
        body.push(0x00);
        body.push(0x00);
        body
    };
    let err = SharePayload::open(&body).unwrap_err().to_string();
    assert!(
        err.contains("threshold is zero"),
        "a zero threshold rejects: {err}"
    );

    // a share scheme code the crate does not name rejects
    let body = {
        let mut body = vec![0x01, 0x00];
        body.push(0x00);
        body.push(0x02); // the threshold
        body.push(0x03); // the limit
        body.push(0x7f); // the unknown scheme code
        body.push(0x00);
        body.push(0x00);
        body.push(0x00);
        body.push(0x00);
        body
    };
    let err = SharePayload::open(&body).unwrap_err().to_string();
    assert!(
        err.contains("scheme"),
        "a scheme code the crate does not know rejects: {err}"
    );
}

/// an unknown attribute code of a key body rejects
#[test]
fn test_open_unknown_attr_rejection() {
    // the body: the identity codec varint, the empty comment, one attribute
    // whose code the crate does not name
    let body = {
        let mut body = vec![0x01, 0x00];
        body.push(0x00); // the identity codec varint
        body.push(0x00); // the empty comment
        body.push(0x01); // one attribute
        body.push(0x7f); // the unknown attribute code
        body.push(0x00); // the empty value
        body
    };
    let err = Multikey::open(&body).unwrap_err().to_string();
    assert!(
        err.contains("attribute"),
        "an unknown attribute code rejects: {err}"
    );
}

/// an opaque attribute stays plain in the sealed body, and the payload
/// wrapper of a registry attribute opens back to its body
#[cfg(feature = "curve25519")]
#[test]
fn test_attrs_in_seal() {
    use multi_key::AttrId;
    use zeroize::Zeroizing;

    let mut mk = Multikey::null();

    // a plain attribute: the encrypted threshold meta bytes stay opaque in
    // every form
    mk.attributes.insert(
        AttrId::EncryptedThresholdMeta,
        Zeroizing::new(vec![0xde, 0xad]),
    );
    let sealed = mk.seal().unwrap();
    let mut tail = u64::from(u8::from(AttrId::EncryptedThresholdMeta)).encode_into();
    tail.push(0x02); // the value length
    tail.extend_from_slice(&[0xde, 0xad]);
    assert!(
        sealed.ends_with(&tail),
        "the opaque attribute carries no wrapper in the sealed body"
    );
    let opened = Multikey::open(&sealed).unwrap();
    assert_eq!(
        opened.attributes.get(&AttrId::EncryptedThresholdMeta),
        Some(&Zeroizing::new(vec![0xde, 0xad])),
        "the opaque attribute reads back as the plain bytes"
    );

    #[cfg(feature = "threshold")]
    {
        // the empty marker registry as a payload attribute, hand-built
        // around the one-body byte the marker helper writes for no entries
        let body = vec![0x00u8];

        let mut registry_mk = Multikey::null();
        registry_mk
            .attributes
            .insert(AttrId::ThresholdParticipants, Zeroizing::new(body.clone()));
        let registry_sealed = registry_mk.seal().unwrap();

        // the sealed outer body carries the attribute in the sealed
        // wrapper: the attribute code, the value varbytes, and inside it
        // the schema version header, then the body
        let mut sealed_tail = u64::from(u8::from(AttrId::ThresholdParticipants)).encode_into();
        sealed_tail.push(0x03); // the value varbytes length
        sealed_tail.push(0x01); // the schema version header
        sealed_tail.push(0x00);
        sealed_tail.push(0x00); // the body
        assert!(
            registry_sealed.ends_with(&sealed_tail),
            "the registry attribute carries the sealed wrapper in the sealed outer form"
        );
        let opened = Multikey::open(&registry_sealed).unwrap();
        assert_eq!(
            opened.attributes.get(&AttrId::ThresholdParticipants),
            Some(&Zeroizing::new(body)),
            "the wrapper opens to the registry body"
        );
    }
}

/// the standalone sealed form of a threshold marker participant registry
#[cfg(feature = "threshold")]
#[test]
fn test_participants_seal_open() {
    use multi_key::serde::vbare::{open_participants, seal_participants};
    use multi_key::views::threshold_marker::ThresholdParticipant;

    let participant = ThresholdParticipant {
        vlad: vec![0x01, 0x02],
        public_share: vec![0x01, 0x03],
    };
    let mut registry: std::collections::BTreeMap<Vec<u8>, ThresholdParticipant> =
        std::collections::BTreeMap::new();
    registry.insert(vec![0xAA, 0x00], participant);

    let sealed = seal_participants(&registry);
    // the header, the list count, and one entry: the key varbytes, the
    // vlad varbytes, and the public share varbytes
    assert_eq!(
        hex::encode(&sealed),
        "01000102aa00020102020103",
        "the sealed registry is the header, the count, and the entry byte for byte"
    );

    let opened = open_participants(&sealed).unwrap();
    assert_eq!(opened, registry, "the sealed registry reads back");

    // the empty registry
    let empty: std::collections::BTreeMap<Vec<u8>, ThresholdParticipant> =
        std::collections::BTreeMap::new();
    let sealed_empty = seal_participants(&empty);
    assert_eq!(
        hex::encode(&sealed_empty),
        "010000",
        "the sealed empty registry is the header, the one count varuint, and no entry"
    );
    assert_eq!(open_participants(&sealed_empty).unwrap(), empty);

    // a duplicate share identifier rejects: two entries of the same key
    let entry = &sealed[3..];
    let mut dup = vec![0x01, 0x00, 0x02];
    dup.extend_from_slice(entry);
    dup.extend_from_slice(entry);
    assert!(
        open_participants(&dup).is_err(),
        "two entries of one share identifier reject"
    );
}

/// the standalone sealed form of one threshold marker participant value
#[cfg(feature = "threshold")]
#[test]
fn test_participant_seal_open() {
    use multi_key::views::threshold_marker::ThresholdParticipant;

    let participant = ThresholdParticipant {
        vlad: vec![0x01, 0x02],
        public_share: vec![0x01, 0x03],
    };
    let sealed = participant.seal().unwrap();
    assert_eq!(
        hex::encode(&sealed),
        "0100020102020103",
        "the sealed participant is the header, the vlad varbytes, and the public share varbytes"
    );
    assert_eq!(
        <ThresholdParticipant as VbareValue>::open(&sealed).unwrap(),
        participant,
        "the sealed participant reads back"
    );
}

/// the standalone sealed form of the share scheme tag
#[cfg(feature = "threshold")]
#[test]
fn test_scheme_seal_open() {
    use multi_key::keysplit::Scheme;

    let feldman = VbareValue::seal(&Scheme::Feldman).unwrap();
    assert_eq!(
        hex::encode(&feldman),
        "010000",
        "the sealed Feldman scheme is the header and the zero code varint"
    );
    assert_eq!(Scheme::open(&feldman).unwrap(), Scheme::Feldman);
    let gf256 = VbareValue::seal(&Scheme::Gf256).unwrap();
    assert_eq!(
        hex::encode(&gf256),
        "010001",
        "the sealed gf256 scheme is the header and the code varint 01"
    );
    assert_eq!(Scheme::open(&gf256).unwrap(), Scheme::Gf256);

    // a scheme code the crate does not name rejects
    let err = Scheme::open(&[0x01, 0x00, 0x7f]).unwrap_err().to_string();
    assert!(
        err.contains("scheme"),
        "a scheme code the crate does not know rejects: {err}"
    );
}

/// the standalone sealed form of the key-split share payload
#[cfg(feature = "threshold")]
#[test]
fn test_share_payload_seal_open() {
    use multi_key::keysplit::{Scheme, SharePayload};
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    let share = SharePayload {
        codec: u64::from(Codec::Ed25519Priv),
        threshold: 2,
        limit: 3,
        scheme: Scheme::Feldman,
        identifier: vec![0x01; 32],
        value: Zeroizing::new(vec![0x02; 32]),
        verifiers: Some(vec![vec![0x03; 33]]),
        dual: None,
    };

    let sealed = share.seal().unwrap();
    // the body: the codec varint, the threshold, the limit, the scheme,
    // the identifier varbytes, the value varbytes, then the verifier
    // optional: the presence byte, the count, and one varbytes
    let mut body = vec![0x01, 0x00]; // the header
    body.extend_from_slice(&u64::from(Codec::Ed25519Priv).encode_into());
    body.push(0x02); // the threshold
    body.push(0x03); // the limit
    body.push(0x00); // the Feldman scheme
    body.push(0x20); // the identifier length
    body.extend_from_slice(&[0x01u8; 32]);
    body.push(0x20); // the value length
    body.extend_from_slice(&[0x02u8; 32]);
    body.push(0x01); // the verifiers presence
    body.push(0x01); // the verifier count
    body.push(0x21); // the verifier length
    body.extend_from_slice(&[0x03u8; 33]);
    body.push(0x00); // the dual payload optional: absent
    assert_eq!(
        sealed, body,
        "the sealed share payload is the header and the body in the schema order"
    );
    assert_eq!(share.seal().unwrap(), sealed, "the seal is deterministic");
    let opened = SharePayload::open(&sealed).unwrap();
    assert!(
        bool::from(opened.ct_eq(&share)),
        "the sealed share reads back"
    );
    assert_eq!(
        *share.value,
        vec![0x02; 32],
        "value stays wiped after opening"
    );
}

/// the standalone sealed form of the gf256 dual payload
#[cfg(feature = "threshold")]
#[test]
fn test_dual_payload_seal_open() {
    use multi_key::keysplit::DualPayload;
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    let dual = DualPayload {
        identifier: vec![0x04; 32],
        value: Zeroizing::new(vec![0x05; 32]),
        verifiers: vec![vec![0x06; 33]],
    };
    let sealed = dual.seal().unwrap();
    // the body: the identifier varbytes, the value varbytes, the count, and
    // one verifier varbytes
    let mut body = vec![0x01, 0x00]; // the header
    body.push(0x20);
    body.extend_from_slice(&[0x04; 32]);
    body.push(0x20);
    body.extend_from_slice(&[0x05; 32]);
    body.push(0x01);
    body.push(0x21);
    body.extend_from_slice(&[0x06; 33]);
    assert_eq!(
        sealed, body,
        "the sealed dual payload is the header, the identifier varbytes, the value varbytes, the count, and the verifier varbytes"
    );

    let opened = DualPayload::open(&sealed).unwrap();
    assert!(
        bool::from(opened.ct_eq(&dual)),
        "the sealed dual reads back"
    );
}

/// the sealed framing of the standalone dual payload rejects the broken
/// messages
#[cfg(feature = "threshold")]
#[test]
fn test_dual_payload_open_rejections() {
    use multi_key::keysplit::DualPayload;

    // a truncated header, a version the framing does not support, and a
    // body with trailing bytes reject
    assert!(
        DualPayload::open(&[0x01]).is_err(),
        "a truncated header rejects"
    );
    assert!(
        DualPayload::open(&[0x00, 0x00]).is_err(),
        "version 0 rejects"
    );
    assert!(
        DualPayload::open(&[0x01, 0x00, 0xff]).is_err(),
        "a body with trailing bytes rejects"
    );
}

/// the sealed framing of the share map of the BLS threshold data schema
#[cfg(feature = "bls12-381")]
#[test]
fn test_threshold_data_seal_framing() {
    use ::vbare::Bytes;
    use multi_key::serde::vbare::{SCHEMA_VERSION, ThresholdDataVersioned, Versioned, generated};

    let entry = |high: u8, value: u8| generated::bls12_381_key_threshold_data_v1::ShareEntry {
        key: {
            let mut key = Vec::with_capacity(32);
            key.push(high);
            key.resize(32, 0);
            Bytes::copy_from_slice(&key)
        },
        value: Bytes::copy_from_slice(&[0x02, 0x03, 0x00, 0x04, value, value, value, value]),
    };
    let body = generated::bls12_381_key_threshold_data_v1::ThresholdData {
        shares: vec![entry(0x03, 0xa2), entry(0x01, 0xa0), entry(0x02, 0xa1)],
    };

    let sealed = ThresholdDataVersioned::seal_to_vec(&body, SCHEMA_VERSION).unwrap();
    assert_eq!(
        hex::encode(&sealed),
        "0100032003000000000000000000000000000000000000000000000000000000000000000802030004a2a2a2a22001000000000000000000000000000000000000000000000000000000000000000802030004a0a0a0a02002000000000000000000000000000000000000000000000000000000000000000802030004a1a1a1a1",
        "the sealed share map is the header, the count, and the key and value of every share"
    );
    let opened = ThresholdDataVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
    assert_eq!(opened, body, "the share map reads back");
}
