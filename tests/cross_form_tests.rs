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
    let sealed = mk.seal();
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
    let sealed_outer = mk.seal();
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
    let sealed_outer = mk.seal();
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
    let sealed = nil.seal();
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
