// SPDX-License-Identifier: Apache-2.0
//! The two wire forms in one build
//!
//! A build with the `multiformats` and the `vbare` features carries both
//! wire forms with no selected `serde` form. The outer wire of a
//! [`Multikey`] wraps every payload attribute in its multiformats form, the
//! sealed message wraps it in its sealed form, and the payload decoder of
//! the `Multikey` accepts the two wrapper forms in either outer form, so
//! the bytes of a value in one form read in a build with one form. This
//! target needs the `multiformats` and `vbare` features.

use multi_codec::Codec;
use multi_trait::{EncodeInto, Null};
use multi_util::serde::vbare::VbareValue;
use zeroize::Zeroizing;

use multi_key::{AttrId, Builder, Multikey, keysplit};

#[cfg(feature = "p256")]
fn split_key() -> Multikey {
    let bytes =
        hex::decode("29a4592b7c28bfa6bd6a1d4ce1b2a4b0d1d1b8e9f0a1c2d3e4f5061728390ab1").unwrap();
    let sk = Builder::new(Codec::P256Priv)
        .with_comment("split key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();
    let shares = keysplit::split(&sk, 2, 3, rand::rng()).unwrap();
    shares.first().unwrap().clone()
}

/// the two outer wire forms of a value decode to the same value
#[cfg(feature = "p256")]
#[test]
fn test_two_forms_decode_to_the_same_value() {
    let mk = split_key();

    let multiformats = Vec::<u8>::from(&mk);
    let sealed = mk.seal().unwrap();
    assert_ne!(
        multiformats, sealed,
        "the two outer wires of a payload key differ"
    );

    let from_multiformats = Multikey::try_from(multiformats.as_slice()).unwrap();
    let from_sealed = <Multikey as VbareValue>::open(&sealed).unwrap();
    assert_eq!(from_multiformats, from_sealed, "the forms decode equal");
    assert_eq!(from_multiformats, mk, "the forms decode to the value");
}

/// the payload attribute of a key rides the multiformats wrapper in the
/// outer wire and the sealed wrapper in the sealed message
#[cfg(feature = "p256")]
#[test]
fn test_wires_differ_and_payload_attrs_switch_form() {
    let mk = split_key();

    let body = mk.attributes.get(&AttrId::KeyData).unwrap().to_vec();

    // the multiformats form of the key data attribute: the sigil varuint,
    // the size of the body, then the body
    let mut multiformats = 0x00d0_4038_u64.encode_into();
    multiformats.extend_from_slice(&body.len().encode_into());
    multiformats.extend_from_slice(&body);

    // the sealed form of the same attribute: the schema version header,
    // then the body
    let mut sealed_body = vec![0x01, 0x00];
    sealed_body.extend_from_slice(&body);

    let multiformats_outer = Vec::<u8>::from(&mk);
    assert!(
        multiformats_outer.ends_with(&multiformats),
        "the outer wire carries the multiformats payload wrapper"
    );
    let sealed_outer = mk.seal().unwrap();
    assert!(
        sealed_outer.ends_with(&sealed_body),
        "the sealed message carries the sealed payload wrapper"
    );

    // both read back to the body
    let from_multiformats = Multikey::try_from(multiformats_outer.as_slice()).unwrap();
    let from_sealed = <Multikey as VbareValue>::open(&sealed_outer).unwrap();
    assert_eq!(
        from_multiformats.attributes.get(&AttrId::KeyData),
        Some(&Zeroizing::new(body)),
        "the multiformats wrapper opens to its body"
    );
    assert_eq!(
        from_sealed.attributes.get(&AttrId::KeyData),
        from_multiformats.attributes.get(&AttrId::KeyData),
        "the sealed wrapper opens to the same body"
    );
}

/// the payload decoder of the outer wire accepts the two wrapper forms of
/// a payload attribute in either outer form
#[test]
fn test_decode_accepts_both_payload_forms() {
    use multi_key::serde::vbare::open_participants;
    use multi_key::views::threshold_marker::ThresholdParticipant;

    // the marker registry of one participant, as the marker helper writes
    // the attribute body: the count, the key varbytes, the vlad varbytes,
    // and the public share varbytes
    let body = {
        let mut body = vec![0x01, 0x02, 0xAA, 0x00];
        body.extend_from_slice(&[0x02, 0x01, 0x02]);
        body.extend_from_slice(&[0x02, 0x01, 0x03]);
        body
    };

    // the multiformats payload wrapper
    let mut wrapped = 0x00d0_4035_u64.encode_into();
    wrapped.extend_from_slice(&body.len().encode_into());
    wrapped.extend_from_slice(&body);

    // the sealed payload wrapper
    let mut sealed_wrapper = vec![0x01, 0x00];
    sealed_wrapper.extend_from_slice(&body);

    // the outer wire carries one attribute value of each wrapper form:
    // hand-built from the empty-attribute wire of the null key, whose last
    // byte is the attribute count
    for wrapper in [wrapped, sealed_wrapper] {
        let mut outer = Vec::<u8>::from(&Multikey::null());
        let count = outer.pop().unwrap();
        assert_eq!(count, 0x00, "the null key declares no attributes");
        outer.push(0x01); // one attribute
        outer.extend_from_slice(&u64::from(u8::from(AttrId::ThresholdParticipants)).encode_into());
        outer.extend_from_slice(&wrapper.len().encode_into()); // the value varbytes
        outer.extend_from_slice(&wrapper);

        let opened = Multikey::try_from(outer.as_slice()).unwrap();
        assert_eq!(
            opened.attributes.get(&AttrId::ThresholdParticipants),
            Some(&Zeroizing::new(body.clone())),
            "the wrapper opens to the registry body in either outer form"
        );

        // the body, in the sealed framing of the registry, reads back as
        // the registry
        let mut sealed_body = vec![0x01, 0x00];
        sealed_body.extend_from_slice(&body);
        let opened_participants = open_participants(&sealed_body)
            .map_err(|e| e.to_string())
            .unwrap();
        let mut registry = std::collections::BTreeMap::new();
        registry.insert(
            vec![0xAA, 0x00],
            ThresholdParticipant {
                vlad: vec![0x01, 0x02],
                public_share: vec![0x01, 0x03],
            },
        );
        assert_eq!(opened_participants, registry);
    }
}

/// an opaque attribute stays plain in both outer forms
#[test]
fn test_ciphertext_attr_is_plain_in_both_forms() {
    let mut mk = Multikey::null();
    mk.attributes.insert(
        AttrId::EncryptedThresholdMeta,
        Zeroizing::new(vec![0xde, 0xad]),
    );

    let multiformats_outer = Vec::<u8>::from(&mk);
    let sealed_outer = mk.seal().unwrap();
    let mut tail = u64::from(u8::from(AttrId::EncryptedThresholdMeta)).encode_into();
    tail.push(0x02); // the value length
    tail.extend_from_slice(&[0xde, 0xad]);
    assert!(
        multiformats_outer.ends_with(&tail),
        "the multiformats wire carries the ciphertext attribute as the plain bytes"
    );
    assert!(
        sealed_outer.ends_with(&tail),
        "the sealed message carries the ciphertext attribute as the plain bytes"
    );

    let opened = Multikey::try_from(multiformats_outer.as_slice()).unwrap();
    assert_eq!(
        opened.attributes.get(&AttrId::EncryptedThresholdMeta),
        Some(&Zeroizing::new(vec![0xde, 0xad]))
    );
    let opened = <Multikey as VbareValue>::open(&sealed_outer).unwrap();
    assert_eq!(
        opened.attributes.get(&AttrId::EncryptedThresholdMeta),
        Some(&Zeroizing::new(vec![0xde, 0xad]))
    );
}

/// the bytes of a value in one form read in every build that has that
/// form: the sealed message of the value opens through the outer wire of
/// the build, and the multiformats wire of the value does not open as a
/// sealed message
#[test]
fn test_wires_open_in_either_direction() {
    // the sealed message opens through the sealed form only
    let nil = Multikey::null();
    let sealed = nil.seal().unwrap();
    assert_eq!(
        <Multikey as VbareValue>::open(&sealed).unwrap(),
        nil,
        "the sealed message reads through the sealed form"
    );
    assert!(
        Multikey::try_from(sealed.as_slice()).is_err(),
        "the sealed message does not read through the multiformats outer wire"
    );

    // the multiformats wire opens through the outer wire only: its first
    // bytes carry the outer sigil, not the schema version header
    let multiformats = Vec::<u8>::from(&nil);
    assert_eq!(
        Multikey::try_from(multiformats.as_slice()).unwrap(),
        nil,
        "the multiformats wire reads through the outer wire"
    );
    assert!(
        <Multikey as VbareValue>::open(&multiformats).is_err(),
        "the multiformats wire of a value does not open as a sealed message"
    );
}

/// the standalone multiformats and sealed forms of a share scheme carry the
/// same body, and the readers of both forms round trip and reject
#[cfg(feature = "threshold")]
#[test]
fn test_scheme_standards_both_forms() {
    use multi_key::keysplit::{Scheme, scheme_from_multiformats, scheme_multiformats};

    // the multiformats wrap: the keysplit_scheme sigil, the size of the
    // body, and the code of the scheme
    let feldman = scheme_multiformats(Scheme::Feldman);
    assert_eq!(
        hex::encode(&feldman),
        "b680c1060100",
        "the multiformats wrap is the keysplit_scheme sigil varuint b680c106, the body size, and the code varuint"
    );
    assert_eq!(
        scheme_from_multiformats(&feldman).unwrap(),
        Scheme::Feldman,
        "the multiformats wrap reads back"
    );

    let gf256 = scheme_multiformats(Scheme::Gf256);
    assert_eq!(
        hex::encode(&gf256),
        "b680c1060101",
        "the gf256 wrap is the sigil varuint, the body size, and the code varuint 01"
    );
    assert_eq!(scheme_from_multiformats(&gf256).unwrap(), Scheme::Gf256);

    // the sealed message of the same scheme carries the same body: the
    // schema version header, then the code varuint
    let sealed = <Scheme as VbareValue>::seal(&Scheme::Feldman).unwrap();
    assert_eq!(
        hex::encode(&sealed),
        "010000",
        "the sealed scheme is the header and the same code varuint"
    );
    // the readers of the multiformats form open the sealed message: the
    // wrapper is the only difference between the two forms
    assert_eq!(
        scheme_from_multiformats(&sealed).unwrap(),
        Scheme::Feldman,
        "the multiformats reader opens the sealed message"
    );
    assert_eq!(
        &feldman[5..],
        &sealed[2..],
        "the bodies of the two forms are identical"
    );

    // a wrap that carries another sigil rejects, and so does a body with
    // trailing bytes and a one-byte wrap
    let participant = hex::decode("b480c10606020102020103").unwrap();
    let wrong = scheme_from_multiformats(&participant).unwrap_err();
    assert!(
        wrong.to_string().contains("not the expected"),
        "another sigil rejects: {wrong}"
    );
    let mut trailing = feldman;
    trailing.push(0xff);
    assert!(
        scheme_from_multiformats(&trailing).is_err(),
        "trailing bytes reject"
    );
    assert!(
        scheme_from_multiformats(&[0x01]).is_err(),
        "a one-byte wrap rejects"
    );
}

/// the standalone multiformats and sealed forms of a participant record
/// carry the same body, and the readers of both forms round trip
#[cfg(feature = "threshold")]
#[test]
fn test_participant_standards_both_forms() {
    use multi_key::views::threshold_marker::{
        ThresholdParticipant, participant_from_multiformats, participant_multiformats,
    };

    let participant = ThresholdParticipant {
        vlad: vec![0x01, 0x02],
        public_share: vec![0x01, 0x03],
    };

    // the multiformats wrap: the threshold participant sigil, the size of
    // the body, and the vlad and public share varbytes
    let multiformats = participant_multiformats(&participant);
    assert_eq!(
        hex::encode(&multiformats),
        "b480c10606020102020103",
        "the multiformats wrap is the threshold participant sigil varuint b480c106, the body size, and the two varbytes"
    );
    assert_eq!(
        participant_from_multiformats(&multiformats).unwrap(),
        participant,
        "the multiformats wrap reads back"
    );

    // the sealed message of the same record carries the same body
    let sealed = <ThresholdParticipant as VbareValue>::seal(&participant).unwrap();
    assert_eq!(
        hex::encode(&sealed),
        "0100020102020103",
        "the sealed record is the header and the same body"
    );
    assert_eq!(
        participant_from_multiformats(&sealed).unwrap(),
        participant,
        "the multiformats reader opens the sealed message"
    );
    assert_eq!(
        &multiformats[5..],
        &sealed[2..],
        "the bodies of the two forms are identical"
    );

    // trailing bytes and a one-byte wrap reject
    let mut trailing = multiformats;
    trailing.push(0xff);
    assert!(
        participant_from_multiformats(&trailing).is_err(),
        "trailing bytes reject"
    );
    assert!(
        participant_from_multiformats(&[0x01]).is_err(),
        "a one-byte wrap rejects"
    );
}

/// the standalone multiformats and sealed forms of a dual payload carry the
/// same body, and the readers of both forms round trip and reject
#[cfg(feature = "threshold")]
#[test]
fn test_dual_payload_standards_both_forms() {
    use multi_key::keysplit::{
        DualPayload, dual_payload_from_multiformats, dual_payload_multiformats,
    };
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    let dual = DualPayload {
        identifier: vec![0x01, 0x02],
        value: Zeroizing::new(vec![0x01, 0x03]),
        verifiers: Vec::new(),
    };

    // the multiformats wrap: the keysplit_dual_payload sigil, the size of
    // the body, and the identifier, value, and verifier count
    let multiformats = dual_payload_multiformats(&dual);
    assert_eq!(
        hex::encode(&multiformats),
        "b780c1060702010202010300",
        "the multiformats wrap is the dual payload sigil varuint b780c106, the body size, and the body"
    );
    let wrap = dual_payload_from_multiformats(&multiformats).unwrap();
    assert!(
        bool::from(wrap.ct_eq(&dual)),
        "the multiformats wrap reads back"
    );

    // the sealed message of the same dual carries the same body
    let sealed = <DualPayload as VbareValue>::seal(&dual).unwrap();
    assert_eq!(
        hex::encode(&sealed),
        "010002010202010300",
        "the sealed dual is the header and the same body"
    );
    let opened2 = dual_payload_from_multiformats(&sealed).unwrap();
    assert!(
        bool::from(opened2.ct_eq(&dual)),
        "the multiformats reader opens the sealed message"
    );
    assert_eq!(
        &multiformats[5..],
        &sealed[2..],
        "the bodies of the two forms are identical"
    );

    // a wrap that carries another sigil rejects, and so do trailing bytes
    // and a one-byte wrap
    let scheme = hex::decode("b680c1060100").unwrap();
    let wrong = dual_payload_from_multiformats(&scheme).unwrap_err();
    assert!(
        wrong.to_string().contains("not the expected"),
        "another sigil rejects: {wrong}"
    );
    let mut trailing = multiformats;
    trailing.push(0xff);
    assert!(
        dual_payload_from_multiformats(&trailing).is_err(),
        "trailing bytes reject"
    );
    assert!(
        dual_payload_from_multiformats(&[0x01]).is_err(),
        "a one-byte wrap rejects"
    );
}

/// the `ShareDual` attribute of a seed share key carries the dual payload
/// form in both outer wire forms, and the attribute readers read it back
#[cfg(all(feature = "threshold", feature = "p256"))]
#[test]
fn test_share_dual_attribute_both_forms() {
    use multi_key::keysplit::{DualPayload, set_share_dual, share_dual};
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    let mut share = split_key();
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

    // the multiformats outer wire carries the multiformats payload form of
    // the attribute: the keysplit_dual_payload sigil, the size of the body,
    // and the body
    let multiformats = Vec::<u8>::from(&share);
    let wrap = hex::decode("b780c1060702010202010300").unwrap();
    assert!(
        multiformats
            .windows(wrap.len())
            .any(|w| w == wrap.as_slice()),
        "the ShareDual attribute carries the multiformats payload wrapper"
    );
    let decoded = Multikey::try_from(multiformats.as_slice()).unwrap();
    assert_eq!(
        decoded.attributes.get(&AttrId::ShareDual),
        Some(&Zeroizing::new(vec![
            0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0x00
        ])),
        "the multiformats wrapper opens to the body"
    );
    let got = share_dual(&decoded).unwrap().unwrap();
    assert!(
        bool::from(got.ct_eq(&dual)),
        "the decoded key reads back the dual payload"
    );

    // the sealed outer wire carries the sealed form of the attribute: the
    // schema version header, then the same body
    let sealed = share.seal().unwrap();
    let sealed_attr = hex::decode("010002010202010300").unwrap();
    assert!(
        sealed
            .windows(sealed_attr.len())
            .any(|w| w == sealed_attr.as_slice()),
        "the ShareDual attribute carries the sealed wrapper"
    );
    let reopened = <Multikey as VbareValue>::open(&sealed).unwrap();
    assert_eq!(
        reopened.attributes.get(&AttrId::ShareDual),
        decoded.attributes.get(&AttrId::ShareDual),
        "the sealed wrapper opens to the same body"
    );
}
