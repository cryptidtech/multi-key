// SPDX-License-Identifier: Apache-2.0
//! Postcard round-trip tests of the serde forms of an attribute id
//!
//! postcard is non-self-describing: it refuses `deserialize_any`, so a type
//! that round-trips through postcard has to deserialize the exact type its
//! serializer wrote. An attribute id serializes as the u8 code in the
//! binary forms and as the name string in the readable forms, so the
//! round-trips below cover the attribute id alone and the attribute map
//! entry shape of a key.

use multi_key::AttrId;

/// an attribute id round-trips through postcard
#[test]
fn test_attrid_postcard_round_trip() {
    let id = AttrId::KeyIsEncrypted;
    let bytes = postcard::to_allocvec(&id).unwrap();
    let back: AttrId = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(back.code(), id.code());
}

/// the attribute map entry shape of a key round-trips through postcard
#[test]
fn test_attribute_entry_postcard_round_trip() {
    let entry = (AttrId::KeyData, Vec::from([1u8, 2, 3]));
    let bytes = postcard::to_allocvec(&entry).unwrap();
    let back: (AttrId, Vec<u8>) = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(back.0.code(), AttrId::KeyData.code());
    assert_eq!(back.1, Vec::from([1u8, 2, 3]));
}
