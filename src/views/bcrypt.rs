// SPDX-License-Identifier: Apache-2.0
use crate::views::dispatch::{dispatch_cipher_attr_view, dispatch_kdf_attr_view};
use crate::{AttrId, Error, KdfAttrView, KdfView, Multikey, error::KdfError};
use multi_codec::Codec;
use multi_util::Varuint;
use zeroize::Zeroizing;

use crate::kdf::{KDF_ROUNDS_FLOOR, SALT_LENGTH};

pub(crate) struct View<'a> {
    mk: &'a Multikey,
    kdf: Option<&'a Multikey>,
}

impl<'a> View<'a> {
    pub fn new(mk: &'a Multikey, kdf: &'a Multikey) -> Self {
        Self { mk, kdf: Some(kdf) }
    }
}

impl<'a> TryFrom<&'a Multikey> for View<'a> {
    type Error = Error;

    fn try_from(mk: &'a Multikey) -> Result<Self, Self::Error> {
        Ok(Self { mk, kdf: None })
    }
}

impl<'a> KdfView for View<'a> {
    /// this takes the kdf attributes and data from the passed-in Multikey and
    /// generates a new Multikey by copying the viewed Multikey (self) and
    /// storing the derived key and attributes in the new Multikey
    fn derive_key(&self, passphrase: &[u8]) -> Result<Multikey, Error> {
        let kdf = self.kdf.ok_or(KdfError::MissingCodec)?;

        // get the salt data and rounds attribute
        let (salt, rounds) = {
            let kattr = dispatch_kdf_attr_view(kdf)?;
            (kattr.salt_bytes()?, kattr.rounds()?)
        };

        // get the key length from the viewed Multikey
        let key_length = {
            let cattr = dispatch_cipher_attr_view(self.mk)?;

            cattr.key_length()?
        };

        // MK-06: the rounds attribute carries a floor. A derive under the
        // floor is a cost an offline search of the passphrase pays
        // trivially, so the derive refuses the attribute instead of
        // producing key material at that cost.
        if rounds < KDF_ROUNDS_FLOOR {
            return Err(KdfError::RoundsTooLow(rounds).into());
        }

        // heap allocate a buffer to receive the derived key
        let mut key: Zeroizing<Vec<u8>> = vec![0; key_length].into();

        // MK-06: the u32 bound, checked. The former truncate cast wrapped a
        // rounds attribute above the bound into 1 affordable round and
        // derived at that cost; the checked conversion refuses instead.
        let rounds32 = u32::try_from(rounds).map_err(|_| KdfError::RoundsTooLarge(rounds))?;

        // derive the key
        bcrypt_pbkdf::bcrypt_pbkdf(passphrase, &salt, rounds32, key.as_mut_slice())
            .map_err(KdfError::Bcrypt)?;

        // prepare the attributes
        let kdf_codec: Vec<u8> = crate::payload::codec_body(kdf.codec);
        let rounds: Vec<u8> = Varuint(rounds).into();

        // create a new Multikey from the viewed Multikey (self) and store the
        // kdf parameters along with the derived key
        let mut res = self.mk.clone();
        res.attributes.insert(AttrId::KeyData, key.clone());
        let _ = res.attributes.remove(&AttrId::KeyIsEncrypted);
        res.attributes.insert(AttrId::KdfCodec, kdf_codec.into());
        res.attributes.insert(AttrId::KdfSalt, salt);
        res.attributes.insert(AttrId::KdfRounds, rounds.into());
        Ok(res)
    }
}

impl<'a> KdfAttrView for View<'a> {
    fn kdf_codec(&self) -> Result<Codec, Error> {
        Ok(Codec::BcryptPbkdf)
    }

    fn salt_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        // try to look up the salt in the multikey attributes
        let salt = self
            .mk
            .attributes
            .get(&AttrId::KdfSalt)
            .ok_or(KdfError::MissingSalt)?;
        if salt.len() != SALT_LENGTH {
            Err(KdfError::InvalidSaltLen.into())
        } else {
            Ok(salt.clone())
        }
    }

    fn rounds(&self) -> Result<usize, Error> {
        // try to look up the rounds in the multikey attributes
        let rounds = self
            .mk
            .attributes
            .get(&AttrId::KdfRounds)
            .ok_or(KdfError::MissingRounds)?;
        Ok(Varuint::<usize>::try_from(rounds.as_slice())?.to_inner())
    }
}

#[cfg(all(test, feature = "chacha20"))]
mod tests {
    use super::*;
    use crate::ViewBuilder;

    /// a chacha20 cipher Multikey the derive drives: derive_key reads the
    /// key length from its attribute view
    fn cipher_mk() -> Multikey {
        crate::cipher::Builder::new(Codec::Chacha20Poly1305)
            .with_nonce(&[0x71u8, 0x4e, 0x5a, 0xbf, 0x0f, 0x7b, 0xea, 0xe8])
            .try_build()
            .unwrap()
    }

    /// a bcrypt kdf Multikey at the given rounds
    fn kdf_mk(rounds: usize) -> Multikey {
        crate::kdf::Builder::new(Codec::BcryptPbkdf)
            .with_random_salt(SALT_LENGTH, &mut rand::rng())
            .with_rounds(rounds)
            .try_build()
            .unwrap()
    }

    // ── MK-06: the KDF rounds carry a floor and fit the u32 bound ────────

    /// the derive of a rounds attribute below the BCrypt PBKDF floor
    /// rejects: a rounds value under the floor makes an offline search of
    /// the passphrase cheap enough to matter
    /// the derive of a rounds attribute below the BCrypt PBKDF floor
    /// rejects: a rounds value under the floor makes an offline search of
    /// the passphrase cheap enough to matter
    #[test]
    fn test_derive_rejects_rounds_below_the_floor() {
        let ciphermk = cipher_mk();
        let kdfmk = kdf_mk(10);
        let kdf = ViewBuilder::new(&ciphermk).kdf(&kdfmk).build().unwrap();
        let got = kdf.derive_key(b"for great justice, move every zig!");
        assert!(
            got.as_ref().is_err_and(|e| e.to_string() == "KDF rounds 10 are below the floor of 16"),
            "a 10-round bcrypt derive succeeds at the derive: {got:?}"
        );
    }

    /// the derive of a rounds attribute above the u32 bound rejects: the
    /// truncate cast wraps such a value into 1 round and derives at the
    /// cheapest possible cost instead of refusing (2^32 + 1 wraps to 1)
    #[test]
    fn test_derive_rejects_rounds_above_the_u32_bound() {
        let ciphermk = cipher_mk();
        let kdfmk = kdf_mk(4_294_967_297usize);
        let kdf = ViewBuilder::new(&ciphermk)
            .kdf(&kdfmk)
            .build()
            .unwrap();
        let got = kdf.derive_key(b"for great justice, move every zig!");
        assert!(
            got
                .as_ref()
                .is_err_and(|e| e.to_string() == "KDF rounds 4294967297 exceed the u32 bound"),
            "a rounds value above the u32 bound derives through its truncate cast: {got:?}"
        );
    }
}
