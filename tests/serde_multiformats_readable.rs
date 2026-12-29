// SPDX-License-Identifier: Apache-2.0
//! The human-readable serde pass of the multiformats build
//!
//! Human-readable formats carry the name-readable struct of a [`Multikey`]
//! and of a [`Nonce`]: the codec and attribute names, and the attributes as
//! a list of the name and the encoded value pairs. The readable form is
//! independent of the one wire form the build enables, and the pins below
//! stay the pins of the retired single wire form. This target needs the
//! `serde` and `multiformats` features.

use multi_base::Base;
#[cfg(any(
    feature = "curve25519",
    all(feature = "bls12-381", feature = "bcrypt", not(feature = "pqc"))
))]
use multi_codec::Codec;
use multi_trait::Null;
#[cfg(all(not(feature = "pqc"), feature = "curve25519"))]
use multi_util::BaseEncoded;
use serde_test::{Configure, Token, assert_tokens};

#[cfg(any(
    feature = "curve25519",
    all(feature = "bls12-381", feature = "bcrypt", not(feature = "pqc"))
))]
use multi_key::Builder;
use multi_key::{EncodedMultikey, Multikey, nonce};
use zeroize::Zeroizing;

#[cfg(all(
    not(feature = "pqc"),
    any(feature = "curve25519", all(feature = "bls12-381", feature = "bcrypt"))
))]
use multi_key::{ViewBuilder, cipher, kdf};

#[cfg(all(
    feature = "bcrypt",
    feature = "curve25519",
    feature = "chacha20",
    not(feature = "pqc")
))]
fn encrypted_secret_key() -> Multikey {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let mk1 = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    {
        let salt = hex::decode("621f20cfda140bd8bf83a899167428462929a41e9b68a8467bfc2455e9f98406")
            .unwrap();
        let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
            .with_salt(&salt)
            .with_rounds(16)
            .try_build()
            .unwrap();

        let nonce = hex::decode("714e5abf0f7beae8aabbccdd").unwrap();
        let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
            .with_nonce(&nonce)
            .try_build()
            .unwrap();

        // get the kdf view
        let kdf = ViewBuilder::new(&ciphermk).kdf(&kdfmk).build().unwrap();
        // derive a key from the passphrase and add it to the cipher multikey
        let ciphermk = kdf
            .derive_key(b"for great justice, move every zig!")
            .unwrap();
        // get the cipher view
        let cipher = ViewBuilder::new(&mk1).cipher(&ciphermk).build().unwrap();
        // encrypt the multikey using the cipher
        cipher.encrypt().unwrap()
    }
}

/// an encrypted secret key carries the readable struct through serde
#[cfg(all(
    feature = "bcrypt",
    feature = "curve25519",
    feature = "chacha20",
    not(feature = "pqc")
))]
#[test]
fn test_serde_encrypted_secret_key_readable() {
    // the plain key carries the key data the data view reads
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let mk1 = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    let attr = ViewBuilder::new(&mk1).attr().build().unwrap();
    assert!(!attr.is_encrypted());
    assert!(!attr.is_public_key());
    assert!(attr.is_secret_key());
    let kd = ViewBuilder::new(&mk1).data().build().unwrap();
    assert!(kd.key_bytes().is_ok());
    assert!(kd.secret_bytes().is_ok());

    let mk2 = encrypted_secret_key();

    let attr = ViewBuilder::new(&mk2).attr().build().unwrap();
    assert!(attr.is_encrypted());
    assert!(!attr.is_public_key());
    assert!(attr.is_secret_key());

    // The encrypted key round-trips through JSON unchanged. The key is an
    // encrypted secret key, so the readable pass rides the explicit export
    // helper (MK-13). We no longer assert exact ciphertext bytes:
    // ChaCha20Poly1305 appends a 16-byte Poly1305 tag, so the encrypted form
    // differs from the legacy bare-stream output (see
    // test_chacha20_aead_roundtrip for the crypto itself).
    let json = serde_json::to_string(&multi_key::serde::export_readable(&mk2)).unwrap();
    let mk3: Multikey = serde_json::from_str(&json).unwrap();
    assert_eq!(mk2, mk3);
}

/// an encrypted secret key passes through a plain binary and a readable
/// format (the readable pass carries the struct, the binary pass the wire
/// of the build)
#[cfg(all(
    feature = "bcrypt",
    feature = "curve25519",
    feature = "chacha20",
    not(feature = "pqc")
))]
#[test]
fn test_serde_encrypted_secret_key_json() {
    let mk2 = encrypted_secret_key();

    let cbor: Vec<u8> = {
        let mut buf = Vec::new();
        ciborium::into_writer(&mk2, &mut buf).unwrap();
        buf
    };
    let mk3: Multikey = ciborium::from_reader(cbor.as_slice()).unwrap();
    assert_eq!(mk2, mk3);
    // the readable pass of an encrypted secret key rides the explicit
    // export helper (MK-13)
    let s = serde_json::to_string(&multi_key::serde::export_readable(&mk2)).unwrap();
    let mk4: Multikey = serde_json::from_str(&s).unwrap();
    assert_eq!(mk2, mk4);
}

/// an encrypted BLS secret key share carries a readable format through
/// serde
#[cfg(all(
    feature = "bcrypt",
    feature = "bls12-381",
    feature = "chacha20",
    not(feature = "pqc")
))]
#[test]
fn test_serde_encrypted_bls_secret_key_share_json() {
    /*
    let bytes = hex::decode("4b79b6a7da7cdc9fe17e368450f08ae5a5f42347f4863f2ee23404f99aa62147")
        .unwrap();
    let emk = Builder::new(Codec::Bls12381G1Priv)
        .with_comment("test key")
        .with_base_encoding(Base::Base58Btc)
        .with_key_bytes(&bytes)
        .try_build_encoded()
        .unwrap();
    println!("encoded bls private: {}", emk);
    */

    // build a secret key share multikey
    let emk = EncodedMultikey::try_from(
        "z7q2zUpseNi9mxc7jQjYD1aUdcdaAFPMenhrwDvLXotf6NJYJdNfz4zjSADxfEhSWjg",
    )
    .unwrap();
    let mk1 = emk.to_inner();

    let attr = ViewBuilder::new(&mk1).attr().build().unwrap();
    assert!(!attr.is_encrypted());
    assert!(!attr.is_public_key());
    assert!(attr.is_secret_key());
    let kd = ViewBuilder::new(&mk1).data().build().unwrap();
    assert!(kd.key_bytes().is_ok());
    assert!(kd.secret_bytes().is_ok());

    let mk2 = {
        let salt = hex::decode("621f20cfda140bd8bf83a899167428462929a41e9b68a8467bfc2455e9f98406")
            .unwrap();
        let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
            .with_salt(&salt)
            .with_rounds(16)
            .try_build()
            .unwrap();

        let nonce = hex::decode("714e5abf0f7beae8aabbccdd").unwrap();
        let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
            .with_nonce(&nonce)
            .try_build()
            .unwrap();

        // get the kdf view
        let kdf = ViewBuilder::new(&ciphermk).kdf(&kdfmk).build().unwrap();
        // derive a key from the passphrase and add it to the cipher multikey
        let ciphermk = kdf
            .derive_key(b"for great justice, move every zig!")
            .unwrap();
        // get the cipher view
        let cipher = ViewBuilder::new(&mk1).cipher(&ciphermk).build().unwrap();
        // encrypt the multikey using the cipher
        cipher.encrypt().unwrap()
    };

    // No exact-ciphertext assertion (ChaCha20Poly1305 tag); assert round-trip.
    // An encrypted secret key rides the explicit export helper for the
    // readable pass (MK-13)
    let s = serde_json::to_string(&multi_key::serde::export_readable(&mk2)).unwrap();
    let mk3: Multikey = serde_json::from_str(&s).unwrap();
    assert_eq!(mk2, mk3);
}

/// an encrypted secret key decrypts back to the exact plaintext, and the
/// ciphertext carries the 16-byte Poly1305 tag of the AEAD path
#[cfg(all(
    feature = "bcrypt",
    feature = "curve25519",
    feature = "chacha20",
    not(feature = "pqc")
))]
#[test]
fn test_chacha20_aead_roundtrip() {
    // A secret key encrypted with ChaCha20Poly1305 must decrypt back to the
    // exact plaintext, and the ciphertext must be 16 bytes longer than the
    // plaintext (the appended Poly1305 authentication tag) — proving the AEAD
    // path is active rather than the legacy bare ChaCha20 stream.
    let plain =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let mk1 = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&plain)
        .try_build()
        .unwrap();

    let salt =
        hex::decode("621f20cfda140bd8bf83a899167428462929a41e9b68a8467bfc2455e9f98406").unwrap();
    let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
        .with_salt(&salt)
        .with_rounds(16)
        .try_build()
        .unwrap();
    let nonce = hex::decode("714e5abf0f7beae8aabbccdd").unwrap();
    let ciphermk = cipher::Builder::new(Codec::Chacha20Poly1305)
        .with_nonce(&nonce)
        .try_build()
        .unwrap();
    let ciphermk = ViewBuilder::new(&ciphermk)
        .kdf(&kdfmk)
        .build()
        .unwrap()
        .derive_key(b"for great justice, move every zig!")
        .unwrap();

    // encrypt → must be longer by the 16-byte tag
    let enc = ViewBuilder::new(&mk1)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .encrypt()
        .unwrap();
    assert!(
        ViewBuilder::new(&enc)
            .attr()
            .build()
            .unwrap()
            .is_encrypted()
    );
    assert_eq!(
        ViewBuilder::new(&enc)
            .data()
            .build()
            .unwrap()
            .key_bytes()
            .unwrap()
            .len(),
        plain.len() + 16
    );

    // decrypt → recovers the original plaintext
    let dec = ViewBuilder::new(&enc)
        .cipher(&ciphermk)
        .build()
        .unwrap()
        .decrypt()
        .unwrap();
    assert_eq!(
        ViewBuilder::new(&dec)
            .data()
            .build()
            .unwrap()
            .secret_bytes()
            .unwrap()
            .as_slice(),
        plain.as_slice()
    );
}

/// an encoded `Multikey` string passes through serde and the parse
#[cfg(feature = "curve25519")]
#[test]
fn test_serde_encoded_string() {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let pk = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .with_base_encoding(Base::Base58Btc)
        .try_build_encoded()
        .unwrap();

    assert_tokens(
        &pk.readable(),
        &[Token::Str(
            "z7q2yVpRpajoAeCS88yKcpYdNB5dtDEDvKqPGXAyTEebE8qxx8Zgh8MwFcbbvbMTSjT",
        )],
    );
}

/// the human-readable form of a non-threshold key stays the name-readable
/// struct, byte for byte
#[cfg(all(feature = "curve25519", not(feature = "pqc")))]
#[test]
fn test_serde_readable() {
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
        &mk.readable(),
        &[
            Token::Struct {
                name: "multikey",
                len: 3,
            },
            Token::Str("codec"),
            Token::Str("ed25519-pub"),
            Token::Str("comment"),
            Token::Str("test key"),
            Token::Str("attributes"),
            Token::Seq { len: Some(1) },
            Token::Tuple { len: 2 },
            Token::Str("key-data"), // AttrId::KeyData
            Token::Str("f2013e1e6e8c353672b759c93c397956927e1503c6edd73f240ccff2b7dd04558b6"),
            Token::TupleEnd,
            Token::SeqEnd,
            Token::StructEnd,
        ],
    );
}

/// the encoded form parses exactly through its string
#[cfg(all(feature = "curve25519", not(feature = "pqc")))]
#[test]
fn test_encoded_public_key() {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let sk = Builder::new(Codec::Ed25519Priv)
        .with_comment("test key")
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    // try to get the associated public key
    let pk = {
        let conv = ViewBuilder::new(&sk).conv().build().unwrap();
        conv.to_public_key().unwrap()
    };

    // try to get the associated public key
    let mk1 = BaseEncoded::new(Base::Base58Btc, pk).unwrap();
    let mk2 = EncodedMultikey::try_from(mk1.to_string().as_str()).unwrap();

    assert_eq!(mk1, mk2);
}

/// the readable form of a `Nonce` stays the name-readable struct, byte for
/// byte
#[test]
fn test_nonce_serde_encoded_string() {
    let bytes =
        hex::decode("76895272c5ce5c0c72b5ec54944ead739482f87048dbbfc13b873008b31d5995").unwrap();
    let n = nonce::Builder::new_from_bytes(&bytes)
        .try_build_encoded()
        .unwrap();

    assert_tokens(
        &n.readable(),
        &[Token::Str(
            "fbb242076895272c5ce5c0c72b5ec54944ead739482f87048dbbfc13b873008b31d5995",
        )],
    );
}

/// the human-readable form of a `Nonce` stays the name-readable struct,
/// byte for byte
#[test]
fn test_nonce_serde_readable() {
    let bytes =
        hex::decode("76895272c5ce5c0c72b5ec54944ead739482f87048dbbfc13b873008b31d5995").unwrap();
    let n = nonce::Builder::new_from_bytes(&bytes).try_build().unwrap();

    assert_tokens(
        &n.readable(),
        &[
            Token::Struct {
                name: "nonce",
                len: 1,
            },
            Token::Str("nonce"),
            Token::Str("f2076895272c5ce5c0c72b5ec54944ead739482f87048dbbfc13b873008b31d5995"),
            Token::StructEnd,
        ],
    );
}

#[test]
fn test_null_multikey_serde_readable() {
    let mk = Multikey::null();
    assert_tokens(
        &mk.readable(),
        &[
            Token::Struct {
                name: "multikey",
                len: 3,
            },
            Token::Str("codec"),
            Token::Str("identity"),
            Token::Str("comment"),
            Token::Str(""),
            Token::Str("attributes"),
            Token::Seq { len: Some(0) },
            Token::SeqEnd,
            Token::StructEnd,
        ],
    );
}

#[test]
fn test_encoded_null_multikey_serde_readable() {
    let mk: EncodedMultikey = EncodedMultikey::new(Base::Base16Lower, Multikey::null()).unwrap();
    assert_tokens(&mk.readable(), &[Token::Str("fba24000000")]);
}

#[test]
fn test_null_nonce_serde_readable() {
    let n = nonce::Nonce::null();
    assert_tokens(
        &n.readable(),
        &[
            Token::Struct {
                name: "nonce",
                len: 1,
            },
            Token::Str("nonce"),
            Token::Str("f00"),
            Token::StructEnd,
        ],
    );
}

#[test]
fn test_encoded_null_nonce_serde_readable() {
    let n: nonce::EncodedNonce =
        nonce::EncodedNonce::new(Base::Base16Lower, nonce::Nonce::null()).unwrap();
    assert_tokens(&n.readable(), &[Token::Str("fbb2400")]);
}

/// `AttrId` deserializes from every string form (serde forwards borrowed
/// and owned strings to `visit_str`) and from its `u8` code
#[test]
fn test_attrid_deserialize_all_forms() {
    use multi_key::AttrId;
    use serde::{
        Deserialize,
        de::{
            IntoDeserializer,
            value::{BorrowedStrDeserializer, Error, StrDeserializer, StringDeserializer},
        },
    };
    let from_str = AttrId::deserialize(StrDeserializer::<Error>::new("key-data"));
    assert!(from_str.ok() == Some(AttrId::KeyData));
    let from_borrowed = AttrId::deserialize(BorrowedStrDeserializer::<Error>::new("key-data"));
    assert!(from_borrowed.ok() == Some(AttrId::KeyData));
    let from_string = AttrId::deserialize(StringDeserializer::<Error>::new("key-data".to_string()));
    assert!(from_string.ok() == Some(AttrId::KeyData));
    let code = u8::from(AttrId::KeyData);
    let from_u8 = AttrId::deserialize(IntoDeserializer::<Error>::into_deserializer(code));
    assert!(from_u8.ok() == Some(AttrId::KeyData));
    let bogus = AttrId::deserialize(StrDeserializer::<Error>::new("bogus"));
    assert!(bogus.is_err());
}

/// A one-`u8` deserializer for a non-self-describing binary format. Like
/// postcard, it refuses `deserialize_any` because the input carries no
/// type information.
struct NonSelfDescribing(u8);

impl<'de> serde::Deserializer<'de> for NonSelfDescribing {
    type Error = serde::de::value::Error;

    fn deserialize_any<V>(self, _visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        Err(serde::de::Error::custom("deserialize_any is not supported"))
    }

    fn deserialize_u8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_u8(self.0)
    }

    fn is_human_readable(&self) -> bool {
        false
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

/// `AttrId` deserializes from a format without `deserialize_any`, from a
/// format that widens the code to a `u64`, and round-trips through CBOR
/// and JSON; a widened code that does not fit in a `u8` is rejected
#[test]
fn test_attrid_serde_round_trip() {
    use multi_key::AttrId;
    use serde::{
        Deserialize,
        de::{IntoDeserializer, value::Error},
    };
    let ids: Vec<AttrId> = (0..=u8::MAX)
        .filter_map(|code| AttrId::try_from(code).ok())
        .collect();
    for id in ids {
        let strict = AttrId::deserialize(NonSelfDescribing(id.code()));
        assert!(strict.ok() == Some(id), "{id}");
        let widened = AttrId::deserialize(IntoDeserializer::<Error>::into_deserializer(u64::from(
            id.code(),
        )));
        assert!(widened.ok() == Some(id), "{id}");
        let mut cbor = Vec::new();
        ciborium::into_writer(&id, &mut cbor).unwrap();
        let back: AttrId = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert!(back == id, "{id}");
        let json = serde_json::to_string(&id).unwrap();
        assert!(serde_json::from_str::<AttrId>(&json).unwrap() == id, "{id}");
    }
    let too_big = AttrId::deserialize(IntoDeserializer::<Error>::into_deserializer(256u64));
    assert!(too_big.is_err());
}

/// the readable serializer refuses a secret key unless it rides the
/// explicit export helper: the readable forms print the struct of the
/// type, and the struct of a secret key carries its bytes
///
/// The classic scheme views the refusal dispatches through live only in
/// the non-pqc builds, so the test rides the same gate as the classic
/// keysplit tests.
#[cfg(all(feature = "curve25519", not(feature = "pqc")))]
#[test]
fn test_readable_refuses_a_secret_key() {
    let bytes =
        hex::decode("7e48467029ffb9f6282b56e9ce131cead6e4bd061a3500697c57ac7034cf86f2").unwrap();
    let sk = Builder::new(Codec::Ed25519Priv)
        .with_key_bytes(&bytes)
        .try_build()
        .unwrap();

    let refused = serde_json::to_string(&sk);
    assert!(
        refused.is_err(),
        "the readable form of a secret key serialized: {refused:?}"
    );
    let err = refused.unwrap_err().to_string();
    assert!(
        err.contains("export_readable"),
        "the readable refusal does not name the explicit export helper: {err}"
    );

    // the binary form carries the wire bytes as before: the refusal is the
    // readable branch only
    let mut buf = Vec::new();
    ciborium::into_writer(&sk, &mut buf).unwrap();
    let back: Multikey = ciborium::from_reader(buf.as_slice()).unwrap();
    assert_eq!(back, sk, "the binary form of the secret key round-trips");
}

/// An attribute over the 16 MiB varbytes cap rejects the readable
/// serialization with an error instead of a panic (the multi-sig 5.0.0
/// d43a204 pattern for the same defect class).
#[test]
fn test_readable_serialize_oversized_attribute_returns_an_error() {
    let mut mk = Multikey::null();
    mk.attributes.insert(
        multi_key::AttrId::CipherNonce,
        Zeroizing::new(vec![0x61u8; 16 * 1024 * 1024 + 1]),
    );
    let err = serde_json::to_string(&mk).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("16777217") && text.contains("16777216"),
        "the cap error names the claimed size and the maximum: {text}"
    );
}
