#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_key::{MAX_ATTRIBUTES, MAX_DECODED_SIZE, Multikey};

// The strict slice rule of the multiformats wire form: `TryFrom<&[u8]>`
// accepts exactly one Multikey body — the sigil varint, the codec varint,
// the encoded-attribute count within the caps, and the byte-counted
// attribute pairs within the decoded-size cap — and nothing else; every
// other input is a structured `Error`, never a panic. An accepted
// Multikey re-encodes into wire bytes and re-decodes to the same
// Multikey, and its attribute map never exceeds the count and total size
// the decode caps enforce.
fuzz_target!(|data: &[u8]| {
    if let Ok(mk) = Multikey::try_from(data) {
        assert!(mk.attributes.len() <= MAX_ATTRIBUTES);
        assert!(
            mk.attributes.values().map(|v| v.len()).sum::<usize>()
                <= MAX_DECODED_SIZE
        );
        let wire: Vec<u8> = Vec::from(&mk);
        let again = Multikey::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again, mk);
    }
});
