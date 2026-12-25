// SPDX-License-Identifier: Apache-2.0
use crate::{AttrId, Error, Multikey, error::KdfError, mk::Attributes};
use multi_codec::Codec;
use multi_util::Varuint;
use rand_core::CryptoRng;
use std::fmt;
use zeroize::Zeroizing;

/// KDF salt length in bytes, shared by the bcrypt view and the cipher views
/// that carry KDF attributes.
#[cfg(any(feature = "bcrypt", feature = "chacha20"))]
pub(crate) const SALT_LENGTH: usize = 32;

/// The BCrypt PBKDF rounds floor: a derive under this cost is cheap enough
/// to make an offline search of the passphrase viable, so the derive
/// refuses it (MK-06).
#[cfg(feature = "bcrypt")]
pub(crate) const KDF_ROUNDS_FLOOR: usize = 16;

/// Multikey builder constructs kdf multikeys.
#[derive(Clone, Default)]
pub struct Builder {
    codec: Codec,
    salt: Option<Zeroizing<Vec<u8>>>,
    rounds: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Builder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let salt = match &self.salt {
            Some(v) => format!("[REDACTED {} bytes]", v.len()),
            None => String::from("None"),
        };
        let rounds = match &self.rounds {
            Some(v) => format!("[REDACTED {} bytes]", v.len()),
            None => String::from("None"),
        };
        f.debug_struct("Builder")
            .field("codec", &self.codec)
            .field("salt", &salt)
            .field("rounds", &rounds)
            .finish()
    }
}

impl Builder {
    /// create a new multikey with the given codec
    pub fn new(codec: Codec) -> Self {
        Builder {
            codec,
            ..Default::default()
        }
    }

    /// initialize from a multikey with kdf attributes in it
    pub fn try_from_multikey(mut self, mk: &Multikey) -> Result<Self, Error> {
        // look up the kdf codec in the multikey attributes
        let v = mk
            .attributes
            .get(&AttrId::KdfCodec)
            .ok_or(KdfError::MissingCodec)?;
        self.codec = crate::payload::codec_from_body(v.as_slice())?;

        // try to look up the salt in the multikey attributes
        if let Some(v) = mk.attributes.get(&AttrId::KdfSalt) {
            self.salt = Some(v.clone());
        }
        // try to look up the rounds in the multikey attributes
        if let Some(v) = mk.attributes.get(&AttrId::KdfRounds) {
            self.rounds = Some(v.clone());
        }
        Ok(self)
    }

    /// add in the salt bytes for the kdf
    pub fn with_salt(mut self, salt: &impl AsRef<[u8]>) -> Self {
        let s: Vec<u8> = salt.as_ref().into();
        self.salt = Some(s.into());
        self
    }

    /// add a random salt for the kdf
    pub fn with_random_salt(mut self, len: usize, rng: &mut impl CryptoRng) -> Self {
        // heap allocate a buffer to receive the random salt
        let mut buf: Zeroizing<Vec<u8>> = vec![0; len].into();
        rng.fill_bytes(buf.as_mut_slice());
        self.salt = Some(buf);
        self
    }

    /// add in the rounds
    pub fn with_rounds(mut self, rounds: usize) -> Self {
        let r: Vec<u8> = Varuint(rounds).into();
        self.rounds = Some(r.into());
        self
    }

    /// build a key using key bytes
    pub fn try_build(self) -> Result<Multikey, Error> {
        let codec = self.codec;
        let comment = String::default();

        // add the kdf attributes
        let mut attributes = Attributes::new();
        if let Some(salt) = self.salt {
            attributes.insert(AttrId::KdfSalt, salt);
        }
        if let Some(rounds) = self.rounds {
            attributes.insert(AttrId::KdfRounds, rounds);
        }

        Ok(Multikey {
            codec,
            comment,
            attributes,
        })
    }
}

#[cfg(all(test, feature = "bcrypt", feature = "chacha20"))]
mod tests {
    use super::*;
    use crate::{ViewBuilder, cipher};

    #[test]
    fn test_bcrypt() {
        let salt = hex::decode("8bb78be51ac7cc98f44e38947ff8a128764ec039b89687a790dfa8444ba97682")
            .unwrap();
        let kdfmk = Builder::new(Codec::BcryptPbkdf)
            .with_rounds(16)
            .with_salt(&salt)
            .try_build()
            .unwrap();

        let nonce = hex::decode("714e5abf0f7beae8").unwrap();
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

        let kattr = ViewBuilder::new(&ciphermk).kdf_attr().build().unwrap();
        assert_eq!(Codec::BcryptPbkdf, kattr.kdf_codec().unwrap());
        assert_eq!(salt, kattr.salt_bytes().unwrap().to_vec());
        assert_eq!(16, kattr.rounds().unwrap());

        let kd = ViewBuilder::new(&ciphermk).data().build().unwrap();
        assert_eq!(
            vec![
                134, 126, 123, 12, 203, 181, 181, 77, 14, 73, 130, 139, 247, 79, 115, 89, 212, 34,
                92, 2, 109, 53, 131, 36, 194, 241, 240, 168, 117, 132, 92, 236
            ],
            kd.secret_bytes().unwrap().to_vec()
        );
    }

    // ── MK-16: the kdf builder never prints its salt ─────────────────────

    /// the Debug of a kdf builder redacts the salt and rounds buffers:
    /// they print their presence and length, never their bytes
    #[test]
    fn test_kdf_builder_debug_redacts_the_salt() {
        let builder = Builder::new(Codec::BcryptPbkdf)
            .with_salt(&[0x08u8; SALT_LENGTH])
            .with_rounds(16);
        let dbg = format!("{builder:?}");
        assert!(
            dbg.contains("[REDACTED"),
            "the kdf builder debug prints unredacted salt bytes: {dbg}"
        );
        assert!(
            !dbg.contains("[8, 8"),
            "the kdf builder debug prints the salt bytes: {dbg}"
        );
    }
}
