// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Error, Multikey, error::CipherError, mk::Attributes};
use multi_codec::Codec;
use rand_core::CryptoRng;
use std::fmt;
use zeroize::Zeroizing;

/// Builder for creating a Multikey intended for encryption/decryption of other
/// Multikeys
#[derive(Clone, Default)]
pub struct Builder {
    codec: Codec,
    key_length: Option<Zeroizing<Vec<u8>>>,
    nonce: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Builder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nonce = match &self.nonce {
            Some(v) => format!("[REDACTED {} bytes]", v.len()),
            None => String::from("None"),
        };
        f.debug_struct("Builder")
            .field("codec", &self.codec)
            .field("key_length", &self.key_length.as_ref().map(|v| v.len()))
            .field("nonce", &nonce)
            .finish()
    }
}

impl Builder {
    /// create a new builder with the codec
    pub fn new(codec: Codec) -> Self {
        Builder {
            codec,
            ..Default::default()
        }
    }

    /// initialize from a multikey with cipher attributes in it
    pub fn try_from_multikey(mut self, mk: &Multikey) -> Result<Self, Error> {
        // look up the cipher codec in the multikey attributes
        let v = mk
            .attributes
            .get(&AttrId::CipherCodec)
            .ok_or(CipherError::MissingCodec)?;
        self.codec = crate::payload::codec_from_body(v.as_slice())?;

        // try to look up the key_length in the multikey attributes
        if let Some(v) = mk.attributes.get(&AttrId::CipherKeyLen) {
            self.key_length = Some(v.clone());
        }
        // try to look up the nonce in the multikey attributes
        if let Some(v) = mk.attributes.get(&AttrId::CipherNonce) {
            self.nonce = Some(v.clone());
        }
        Ok(self)
    }

    /// add in the nonce for the cipher
    pub fn with_nonce(mut self, nonce: &impl AsRef<[u8]>) -> Self {
        let n: Vec<u8> = nonce.as_ref().into();
        self.nonce = Some(n.into());
        self
    }

    /// add a random nonce for cipher
    pub fn with_random_nonce(mut self, len: usize, rng: &mut impl CryptoRng) -> Self {
        // heap allocate a buffer to receive the random nonce
        let mut buf: Zeroizing<Vec<u8>> = vec![0; len].into();
        rng.fill_bytes(buf.as_mut_slice());
        self.nonce = Some(buf);
        self
    }

    /// build a key using key bytes
    pub fn try_build(self) -> Result<Multikey, Error> {
        let codec = self.codec;
        let comment = String::default();

        // add the cipher attributes
        let mut attributes = Attributes::new();
        if let Some(key_length) = self.key_length {
            attributes.insert(AttrId::CipherKeyLen, key_length);
        }
        if let Some(nonce) = self.nonce {
            attributes.insert(AttrId::CipherNonce, nonce);
        }
        Ok(Multikey {
            codec,
            comment,
            attributes,
        })
    }
}

#[cfg(all(
    test,
    feature = "bcrypt",
    feature = "chacha20",
    feature = "curve25519",
    not(feature = "pqc")
))]
mod tests {
    use super::*;
    use crate::{ViewBuilder, kdf, mk};

    #[test]
    fn test_chacha20() {
        let salt = hex::decode("8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682")
            .unwrap();
        // create a kdf multikey
        let kdfmk = kdf::Builder::new(Codec::BcryptPbkdf)
            .with_rounds(16)
            .with_salt(&salt)
            .try_build()
            .unwrap();

        // ChaCha needs 12 bytes of nonce iaw RFC8439
        let nonce = hex::decode("00b61a43d4d1e8d700b61a43").unwrap();
        // create a cipher multikey
        let ciphermk = Builder::new(Codec::Chacha20Poly1305)
            .with_nonce(&nonce)
            .try_build()
            .unwrap();

        // get the kdf view on the kdf multikey
        let kdf = ViewBuilder::new(&ciphermk).kdf(&kdfmk).build().unwrap();

        // derive a key for the cipher multikey to use
        let ciphermk = kdf
            .derive_key(b"for great justice, move every zig!")
            .unwrap();

        // generate a random secret key
        let mut rng = rand::rng();
        let mk = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .with_comment("test key")
            .try_build()
            .unwrap();

        // get the cipher view on the multikey
        let cipher = ViewBuilder::new(&mk).cipher(&ciphermk).build().unwrap();

        // encrypt the secret key
        let mk = cipher.encrypt().unwrap();

        // make sure all of the attributes are right
        let attr = ViewBuilder::new(&mk).attr().build().unwrap();
        assert!(attr.is_encrypted());
        assert!(!attr.is_public_key());
        assert!(attr.is_secret_key());
        let kd = ViewBuilder::new(&mk).data().build().unwrap();
        assert!(kd.key_bytes().is_ok());
        assert!(kd.secret_bytes().is_err());
        let cattr = ViewBuilder::new(&mk).cipher_attr().build().unwrap();
        assert_eq!(Codec::Chacha20Poly1305, cattr.cipher_codec().unwrap());
        assert!(cattr.nonce_bytes().is_ok());
        assert_eq!(32, cattr.key_length().unwrap());
        let kattr = ViewBuilder::new(&mk).kdf_attr().build().unwrap();
        assert_eq!(Codec::BcryptPbkdf, kattr.kdf_codec().unwrap());
    }

    // ── MK-16: the cipher builder never prints its key material ──────────

    /// the Debug of a cipher builder redacts the key length and the nonce
    /// buffers: they print their presence and length, never their bytes
    #[test]
    fn test_cipher_builder_debug_redacts_the_nonce() {
        let dbg = format!(
            "{:?}",
            Builder::new(Codec::Chacha20Poly1305).with_nonce(&[0x0au8; 12])
        );
        assert!(
            dbg.contains("[REDACTED"),
            "the cipher builder debug prints unredacted nonce bytes: {dbg}"
        );
        assert!(
            !dbg.contains("[10, 10"),
            "the cipher builder debug prints the nonce bytes: {dbg}"
        );
    }
}
