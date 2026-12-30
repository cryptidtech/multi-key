// SPDX-License-Identifier: Apache-2.0
//! X25519-Classic-McEliece-348864 hybrid KEM multikey view (X-Wing-like); combines
//! X25519 ECDH with Classic McEliece 348864, ChaCha20-Poly1305 AEAD, and a BLAKE3
//! combiner feeding HKDF-SHA512.
//!
//! Private key layout: `x25519_seed (32) || mceliece_seed (32)` = 64 bytes.
//! Public key layout (classical-first): `x25519_pub (32) || mceliece_public_key`.
//!
//! # Deprecation
//!
//! This view is deprecated: 2026 structural key-recovery attacks on binary
//! Goppa codes led Germany's BSI to advise against Classic McEliece in new
//! developments. See the crate-level Deprecations section for the papers and
//! the BSI note. Use the X25519-ML-KEM-768 or X25519-FrodoKEM-640 hybrid
//! instead. It compiles only with the `deprecated` feature.

use crate::views::classic_mceliece::{self, ALGORITHM};
use crate::views::dispatch::dispatch_data_view;
use crate::{
    AttrId, AttrView, Builder, ConvView, DataView, Error, FingerprintView, Multikey, OpenView,
    SealView,
    error::{AttributesError, ConversionsError, SealError},
    views::aead,
};
use multi_codec::Codec;
use multi_hash::{Multihash, mh};
use multi_trait::TryDecodeFrom;
use multi_util::{Varbytes, Varuint};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const X25519_SEED_LEN: usize = 32;
const MCELIECE_SEED_LEN: usize = 32;
const PRIV_SEED_LEN: usize = X25519_SEED_LEN + MCELIECE_SEED_LEN; // 64
const X25519_PUB_LEN: usize = 32;

/// Decoded sealed message: (ephemeral_x25519_pub, mceliece_ct, nonce, ciphertext+tag)
type SealedParts = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// The Classic McEliece 348864 encapsulation key length, `mt * k / 8` bytes.
const MCELIECE_PUB_LEN: usize = {
    let p = ALGORITHM.params();
    p.m * p.t * p.k / 8
};

/// Only ChaCha20-Poly1305 allowed (matches the other X-Wing-like hybrid KEMs).
fn is_aead_allowed(codec: Codec) -> bool {
    codec == Codec::Chacha20Poly1305
}

pub(crate) struct View<'a> {
    mk: &'a Multikey,
}

impl<'a> TryFrom<&'a Multikey> for View<'a> {
    type Error = Error;

    fn try_from(mk: &'a Multikey) -> Result<Self, Self::Error> {
        Ok(Self { mk })
    }
}

impl<'a> AttrView for View<'a> {
    fn is_encrypted(&self) -> bool {
        if let Some(v) = self.mk.attributes.get(&AttrId::KeyIsEncrypted)
            && let Ok((b, _)) = Varuint::<bool>::try_decode_from(v.as_slice())
        {
            return b.to_inner();
        }
        false
    }
    fn is_secret_key(&self) -> bool {
        self.mk.codec == Codec::X25519Mceliece348864Priv
    }
    fn is_public_key(&self) -> bool {
        self.mk.codec == Codec::X25519Mceliece348864Pub
    }
    fn is_secret_key_share(&self) -> bool {
        false
    }
}

impl<'a> DataView for View<'a> {
    fn key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = self
            .mk
            .attributes
            .get(&AttrId::KeyData)
            .ok_or(AttributesError::MissingKey)?;
        Ok(key.clone())
    }
    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !self.is_secret_key() {
            return Err(AttributesError::NotSecretKey(self.mk.codec).into());
        }
        if self.is_encrypted() {
            return Err(AttributesError::EncryptedKey.into());
        }
        self.key_bytes()
    }
}

impl<'a> ConvView for View<'a> {
    fn to_public_key(&self) -> Result<Multikey, Error> {
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.secret_bytes()?
        };

        if secret_bytes.len() != PRIV_SEED_LEN {
            return Err(
                ConversionsError::SecretKeyFailure("invalid hybrid seed length".into()).into(),
            );
        }

        // X25519 public key
        let x25519_seed: [u8; 32] = secret_bytes[..X25519_SEED_LEN]
            .try_into()
            .map_err(|_| ConversionsError::SecretKeyFailure("invalid x25519 seed".into()))?;
        let x25519_secret = StaticSecret::from(x25519_seed);
        let x25519_pub = PublicKey::from(&x25519_secret);

        // Classic McEliece public key from the (deterministic) seed
        let mceliece_seed: [u8; 32] = secret_bytes[X25519_SEED_LEN..PRIV_SEED_LEN]
            .try_into()
            .map_err(|_| ConversionsError::SecretKeyFailure("invalid mceliece seed".into()))?;
        let (ek, _dk) = classic_mceliece::keypair_from_seed(mceliece_seed)?;

        // Concatenate (classical-first): x25519_pub (32) || mceliece_pub
        let mut pub_bytes = Vec::with_capacity(X25519_PUB_LEN + ek.value().len());
        pub_bytes.extend_from_slice(x25519_pub.as_bytes());
        pub_bytes.extend_from_slice(ek.value());

        Builder::new(Codec::X25519Mceliece348864Pub)
            .with_comment(&self.mk.comment)
            .with_key_bytes(&pub_bytes)
            .try_build()
    }

    fn to_ssh_public_key(&self) -> Result<ssh_key::PublicKey, Error> {
        Err(ConversionsError::UnsupportedAlgorithm(
            "X25519-Classic-McEliece-348864 not supported in SSH key format".into(),
        )
        .into())
    }
    fn to_ssh_private_key(&self) -> Result<ssh_key::PrivateKey, Error> {
        Err(ConversionsError::UnsupportedAlgorithm(
            "X25519-Classic-McEliece-348864 not supported in SSH key format".into(),
        )
        .into())
    }
}

impl<'a> FingerprintView for View<'a> {
    fn fingerprint(&self, codec: Codec) -> Result<Multihash, Error> {
        let pub_bytes = if self.is_secret_key() {
            let pk = self.to_public_key()?;
            let dv = dispatch_data_view(&pk)?;
            dv.key_bytes()?
        } else {
            self.key_bytes()?
        };
        let mut b = mh::Builder::new(codec)?;
        b.update(pub_bytes.as_slice());
        b.output_len(32);
        Ok(b.try_build()?)
    }
}

/// Combine shared secrets via BLAKE3:
/// ss = BLAKE3(label || ss_mceliece || ss_x25519 || mceliece_ct || ephemeral_x25519_pub)
fn combine_shared_secrets(
    ss_mceliece: &[u8],
    ss_x25519: &[u8],
    mceliece_ct: &[u8],
    ephemeral_x25519_pub: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"x25519-mceliece348864-hpke");
    hasher.update(ss_mceliece);
    hasher.update(ss_x25519);
    hasher.update(mceliece_ct);
    hasher.update(ephemeral_x25519_pub);
    *hasher.finalize().as_bytes()
}

fn decode_sealed(data: &[u8]) -> Result<SealedParts, SealError> {
    let (ephemeral_pub, ptr) = Varbytes::try_decode_from(data)
        .map_err(|_| SealError::InvalidFormat("missing ephemeral public key".into()))?;
    let (mceliece_ct, ptr) = Varbytes::try_decode_from(ptr)
        .map_err(|_| SealError::InvalidFormat("missing mceliece ciphertext".into()))?;
    let (nonce, ptr) = Varbytes::try_decode_from(ptr)
        .map_err(|_| SealError::InvalidFormat("missing nonce".into()))?;
    let (ct_tag, _) = Varbytes::try_decode_from(ptr)
        .map_err(|_| SealError::InvalidFormat("missing ciphertext".into()))?;
    Ok((
        ephemeral_pub.to_inner(),
        mceliece_ct.to_inner(),
        nonce.to_inner(),
        ct_tag.to_inner(),
    ))
}

impl<'a> SealView for View<'a> {
    fn seal(
        &self,
        plaintext: &[u8],
        aead_codec: Codec,
        aad: &[u8],
    ) -> Result<(Vec<u8>, Option<Multikey>), Error> {
        if !self.is_public_key() {
            return Err(SealError::NotEncapsulationKey.into());
        }
        if !is_aead_allowed(aead_codec) {
            return Err(SealError::UnsupportedAeadCodec(aead_codec).into());
        }

        let pub_bytes = self.key_bytes()?;
        if pub_bytes.len() != X25519_PUB_LEN + MCELIECE_PUB_LEN {
            return Err(
                SealError::EncapsulationFailed("invalid hybrid public key length".into()).into(),
            );
        }

        let x25519_pub_arr: [u8; 32] = pub_bytes[..X25519_PUB_LEN]
            .try_into()
            .map_err(|_| SealError::EncapsulationFailed("invalid x25519 public key".into()))?;
        let recipient_x25519_pub = PublicKey::from(x25519_pub_arr);

        // Seed one generator from the fallible OS-entropy seam for both legs;
        // a failing seed source is an error.
        let mut rng = crate::rng::seed_os_csrng().map_err(SealError::RngFailure)?;
        let ephemeral_secret = StaticSecret::random_from_rng(&mut rng);
        let ephemeral_pub = PublicKey::from(&ephemeral_secret);
        let ss_x25519 = ephemeral_secret.diffie_hellman(&recipient_x25519_pub);

        // McEliece encapsulate
        let ek = ALGORITHM
            .encapsulation_key_from_bytes(&pub_bytes[X25519_PUB_LEN..])
            .map_err(|e| SealError::EncapsulationFailed(e.to_string()))?;
        let (ct, ss_mceliece) = ALGORITHM
            .encapsulate(&ek, &mut rng)
            .map_err(|e| SealError::EncapsulationFailed(e.to_string()))?;
        let mceliece_ct = ct.value();

        let combined_ss = combine_shared_secrets(
            ss_mceliece.as_ref(),
            ss_x25519.as_bytes(),
            mceliece_ct,
            ephemeral_pub.as_bytes(),
        );

        // Derive the AEAD key from the combined shared secret via HKDF-SHA512,
        // matching the construction used by the other hybrid KEMs.
        let key_len = aead::key_size(aead_codec)?;
        let aead_key = aead::derive_aead_key(&combined_ss, b"x25519-mceliece348864-seal", key_len)?;

        let (nonce, ct_tag) = aead::aead_seal(aead_codec, &aead_key, plaintext, aad)?;

        Ok((
            aead::encode_hybrid_sealed(ephemeral_pub.as_bytes(), mceliece_ct, &nonce, &ct_tag),
            None,
        ))
    }
}

impl<'a> OpenView for View<'a> {
    fn open(
        &self,
        sealed_msg: &[u8],
        _ephemeral: Option<&Multikey>,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !self.is_secret_key() {
            return Err(SealError::NotDecapsulationKey.into());
        }

        let (ephemeral_pub_bytes, mceliece_ct_bytes, nonce, ct_tag) = decode_sealed(sealed_msg)?;

        if ephemeral_pub_bytes.len() != X25519_PUB_LEN {
            return Err(
                SealError::InvalidFormat("invalid ephemeral public key length".into()).into(),
            );
        }

        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.secret_bytes()?
        };
        if secret_bytes.len() != PRIV_SEED_LEN {
            return Err(
                ConversionsError::SecretKeyFailure("invalid hybrid seed length".into()).into(),
            );
        }

        // X25519 ECDH
        let x25519_seed: [u8; 32] = secret_bytes[..X25519_SEED_LEN]
            .try_into()
            .map_err(|_| SealError::DecapsulationFailed("invalid x25519 seed".into()))?;
        let x25519_secret = StaticSecret::from(x25519_seed);
        let ephemeral_pub_arr: [u8; 32] = ephemeral_pub_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SealError::InvalidFormat("invalid ephemeral public key".into()))?;
        let ephemeral_pub = PublicKey::from(ephemeral_pub_arr);
        let ss_x25519 = x25519_secret.diffie_hellman(&ephemeral_pub);

        // McEliece decapsulate
        let mceliece_seed: [u8; 32] = secret_bytes[X25519_SEED_LEN..PRIV_SEED_LEN]
            .try_into()
            .map_err(|_| SealError::DecapsulationFailed("invalid mceliece seed".into()))?;
        let (_ek, dk) = classic_mceliece::keypair_from_seed(mceliece_seed)?;
        let ct = ALGORITHM
            .ciphertext_from_bytes(&mceliece_ct_bytes)
            .map_err(|e| SealError::DecapsulationFailed(e.to_string()))?;
        let ss_mceliece = ALGORITHM
            .decapsulate(&dk, &ct)
            .map_err(|e| SealError::DecapsulationFailed(e.to_string()))?;

        let combined_ss = combine_shared_secrets(
            ss_mceliece.as_ref(),
            ss_x25519.as_bytes(),
            mceliece_ct_bytes.as_slice(),
            ephemeral_pub_bytes.as_slice(),
        );

        // Derive the AEAD key from the combined shared secret via HKDF-SHA512,
        // matching the construction used by the other hybrid KEMs.
        let key_len = aead::key_size(Codec::Chacha20Poly1305)?;
        let aead_key = aead::derive_aead_key(&combined_ss, b"x25519-mceliece348864-seal", key_len)?;

        Ok(aead::aead_open(
            Codec::Chacha20Poly1305,
            &aead_key,
            &nonce,
            &ct_tag,
            aad,
        )?)
    }
}

#[cfg(all(test, feature = "slow-tests"))]
mod tests {
    use super::*;
    use crate::ViewBuilder;

    #[test]
    fn test_seal_open_roundtrip() {
        let mut rng = rand::rng();
        let sk = Builder::new_from_random_bytes(Codec::X25519Mceliece348864Priv, &mut rng)
            .unwrap()
            .with_comment("x25519-mceliece hybrid test")
            .try_build()
            .unwrap();
        let pk = ViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();

        let plaintext = b"hello X25519-Classic-McEliece-348864 hybrid KEM!";
        let (sealed, _) = ViewBuilder::new(&pk)
            .seal()
            .build()
            .unwrap()
            .seal(plaintext, Codec::Chacha20Poly1305, b"")
            .unwrap();
        let opened = ViewBuilder::new(&sk)
            .open()
            .build()
            .unwrap()
            .open(&sealed, None, b"")
            .unwrap();
        assert_eq!(plaintext.as_slice(), opened.as_slice());
    }

    #[test]
    fn test_wrong_key_fails() {
        let mut rng = rand::rng();
        let sk1 = Builder::new_from_random_bytes(Codec::X25519Mceliece348864Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk1 = ViewBuilder::new(&sk1)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let sk2 = Builder::new_from_random_bytes(Codec::X25519Mceliece348864Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

        let (sealed, _) = ViewBuilder::new(&pk1)
            .seal()
            .build()
            .unwrap()
            .seal(b"secret", Codec::Chacha20Poly1305, b"")
            .unwrap();
        assert!(
            ViewBuilder::new(&sk2)
                .open()
                .build()
                .unwrap()
                .open(&sealed, None, b"")
                .is_err()
        );
    }
}
