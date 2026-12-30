// SPDX-License-Identifier: Apache-2.0
//! MAYO-1/2/3/5 multikey view; post-quantum multivariate signature.

use crate::views::dispatch::{
    dispatch_attr_view, dispatch_conv_view, dispatch_data_view, public_form,
};
use crate::{
    AttrId, AttrView, Builder, ConvView, DataView, Error, FingerprintView, Multikey, SignView,
    VerifyView,
    error::{AttributesError, ConversionsError, SignError, VerifyError},
};
use multi_codec::Codec;
use multi_hash::{Multihash, mh};
use multi_sig::{ViewBuilder, ms};
use multi_trait::TryDecodeFrom;
use multi_util::Varuint;
use pq_mayo::{KeyPair, Mayo1, Mayo2, Mayo3, Mayo5, Signature, VerifyingKey};
use ssh_encoding::{Decode, Decoder, Encode};
use zeroize::Zeroizing;

/// SSH algorithm name for MAYO-1
pub const ALGORITHM_NAME_1: &str = "mayo-1@multikey";
/// SSH algorithm name for MAYO-2
pub const ALGORITHM_NAME_2: &str = "mayo-2@multikey";
/// SSH algorithm name for MAYO-3
pub const ALGORITHM_NAME_3: &str = "mayo-3@multikey";
/// SSH algorithm name for MAYO-5
pub const ALGORITHM_NAME_5: &str = "mayo-5@multikey";

fn is_mayo_priv(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::Mayo1Priv | Codec::Mayo2Priv | Codec::Mayo3Priv | Codec::Mayo5Priv
    )
}

fn is_mayo_pub(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::Mayo1Pub | Codec::Mayo2Pub | Codec::Mayo3Pub | Codec::Mayo5Pub
    )
}

/// Compact-secret-key (seed) lengths per MAYO parameter set.
const MAYO_SEED_LENGTH: usize = 24; // MAYO-1 and MAYO-2
const MAYO_3_SEED_LENGTH: usize = 32;
const MAYO_5_SEED_LENGTH: usize = 40;

const MAYO_1_PUBLIC_KEY_LENGTH: usize = 1420;
const MAYO_2_PUBLIC_KEY_LENGTH: usize = 4368;
const MAYO_3_PUBLIC_KEY_LENGTH: usize = 2986;
const MAYO_5_PUBLIC_KEY_LENGTH: usize = 5554;

const MAYO_1_SIGNATURE_LENGTH: usize = 454;
const MAYO_2_SIGNATURE_LENGTH: usize = 216;
const MAYO_3_SIGNATURE_LENGTH: usize = 681;
const MAYO_5_SIGNATURE_LENGTH: usize = 964;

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
        is_mayo_priv(self.mk.codec)
    }
    fn is_public_key(&self) -> bool {
        is_mayo_pub(self.mk.codec)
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

        let (public_key, codec) = match (self.mk.codec, secret_bytes.len()) {
            (Codec::Mayo1Priv, MAYO_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo1>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-1 seed error: {}", e))
                })?;
                (kp.verifying_key().as_ref().to_vec(), Codec::Mayo1Pub)
            }
            (Codec::Mayo2Priv, MAYO_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo2>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-2 seed error: {}", e))
                })?;
                (kp.verifying_key().as_ref().to_vec(), Codec::Mayo2Pub)
            }
            (Codec::Mayo3Priv, MAYO_3_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo3>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-3 seed error: {}", e))
                })?;
                (kp.verifying_key().as_ref().to_vec(), Codec::Mayo3Pub)
            }
            (Codec::Mayo5Priv, MAYO_5_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo5>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-5 seed error: {}", e))
                })?;
                (kp.verifying_key().as_ref().to_vec(), Codec::Mayo5Pub)
            }
            _ => {
                return Err(ConversionsError::SecretKeyFailure(
                    "invalid secret key or seed length".into(),
                )
                .into());
            }
        };

        Builder::new(codec)
            .with_comment(&self.mk.comment)
            .with_key_bytes(&public_key)
            .try_build()
    }

    fn to_ssh_public_key(&self) -> Result<ssh_key::PublicKey, Error> {
        let pk = public_form(self.mk)?;

        let key_bytes = {
            let kd = dispatch_data_view(&pk)?;
            kd.key_bytes()?
        };

        let algorithm_name = match pk.codec {
            Codec::Mayo1Pub => ALGORITHM_NAME_1,
            Codec::Mayo2Pub => ALGORITHM_NAME_2,
            Codec::Mayo3Pub => ALGORITHM_NAME_3,
            Codec::Mayo5Pub => ALGORITHM_NAME_5,
            _ => return Err(ConversionsError::UnsupportedCodec(pk.codec).into()),
        };

        let mut buff: Vec<u8> = Vec::new();
        key_bytes
            .encode(&mut buff)
            .map_err(|e| ConversionsError::Ssh(e.into()))?;
        let opaque_key_bytes = {
            let mut dec =
                Decoder::new(buff.as_slice()).map_err(|e| ConversionsError::Ssh(e.into()))?;
            ssh_key::public::OpaquePublicKeyBytes::decode(&mut dec)
                .map_err(|e| ConversionsError::Ssh(e.into()))?
        };

        Ok(ssh_key::PublicKey::new(
            ssh_key::public::KeyData::Other(ssh_key::public::OpaquePublicKey {
                algorithm: ssh_key::Algorithm::Other(
                    ssh_key::AlgorithmName::new(algorithm_name)
                        .map_err(|e| ConversionsError::Ssh(e.into()))?,
                ),
                key: opaque_key_bytes,
            }),
            pk.comment.clone(),
        ))
    }

    fn to_ssh_private_key(&self) -> Result<ssh_key::PrivateKey, Error> {
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.secret_bytes()?
        };

        let algorithm_name = match self.mk.codec {
            Codec::Mayo1Priv => ALGORITHM_NAME_1,
            Codec::Mayo2Priv => ALGORITHM_NAME_2,
            Codec::Mayo3Priv => ALGORITHM_NAME_3,
            Codec::Mayo5Priv => ALGORITHM_NAME_5,
            _ => return Err(ConversionsError::UnsupportedCodec(self.mk.codec).into()),
        };

        let mut buf: Vec<u8> = Vec::new();
        secret_bytes
            .encode(&mut buf)
            .map_err(|e| ConversionsError::Ssh(e.into()))?;
        let opaque_private_key_bytes = {
            let mut dec =
                Decoder::new(buf.as_slice()).map_err(|e| ConversionsError::Ssh(e.into()))?;
            ssh_key::private::OpaquePrivateKeyBytes::decode(&mut dec)
                .map_err(|e| ConversionsError::Ssh(e.into()))?
        };

        let pk = self.to_public_key()?;
        let key_bytes = {
            let kd = dispatch_data_view(&pk)?;
            kd.key_bytes()?
        };

        buf.clear();
        key_bytes
            .encode(&mut buf)
            .map_err(|e| ConversionsError::Ssh(e.into()))?;
        let opaque_public_key_bytes = {
            let mut dec =
                Decoder::new(buf.as_slice()).map_err(|e| ConversionsError::Ssh(e.into()))?;
            ssh_key::public::OpaquePublicKeyBytes::decode(&mut dec)
                .map_err(|e| ConversionsError::Ssh(e.into()))?
        };

        Ok(ssh_key::PrivateKey::new(
            ssh_key::private::KeypairData::Other(ssh_key::private::OpaqueKeypair {
                public: ssh_key::public::OpaquePublicKey {
                    algorithm: ssh_key::Algorithm::Other(
                        ssh_key::AlgorithmName::new(algorithm_name)
                            .map_err(|e| ConversionsError::Ssh(e.into()))?,
                    ),
                    key: opaque_public_key_bytes,
                },
                private: opaque_private_key_bytes,
            }),
            self.mk.comment.clone(),
        )
        .map_err(|e| ConversionsError::Ssh(e.into()))?)
    }
}

impl<'a> FingerprintView for View<'a> {
    fn fingerprint(&self, codec: Codec) -> Result<Multihash, Error> {
        let pub_bytes = if self.is_secret_key() {
            // Derive the public key and fingerprint that, mirroring the
            // Ed25519 / BLS / SLH-DSA views. Earlier revisions returned an
            // "not yet implemented" error here even though `to_public_key()`
            // was implemented, which broke fingerprinting of secret keys.
            let pk = dispatch_conv_view(self.mk)?.to_public_key()?;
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

/// Seed the MAYO salt generator from the caller-injectable fallible entropic
/// source: a failing seed source is `Err`, never a hidden thread-local draw.
fn signing_rng(src: &mut impl rand::TryCryptoRng) -> Result<rand::rngs::StdRng, String> {
    crate::rng::seed_csrng(src)
}

impl<'a> SignView for View<'a> {
    fn sign(
        &self,
        msg: &[u8],
        combined: bool,
        _scheme: Option<u8>,
    ) -> Result<multi_sig::Multisig, Error> {
        let attr = dispatch_attr_view(self.mk)?;
        if !attr.is_secret_key() {
            return Err(SignError::NotSigningKey.into());
        }

        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;
            kd.secret_bytes()?
        };
        // Seed the MAYO salt generator from the fallible OS-entropy seam; a
        // failing seed source is a sign error, never a hidden thread-local draw.
        let mut rng = signing_rng(&mut rand::rngs::SysRng).map_err(SignError::RngFailure)?;

        let (signature, codec) = match (self.mk.codec, secret_bytes.len()) {
            (Codec::Mayo1Priv, MAYO_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo1>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-1 seed error: {}", e))
                })?;
                let sig = kp
                    .signing_key()
                    .sign_with_rng(&mut rng, msg)
                    .map_err(|e| SignError::SigningFailed(e.to_string()))?;
                (sig.as_ref().to_vec(), Codec::Mayo1Msig)
            }
            (Codec::Mayo2Priv, MAYO_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo2>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-2 seed error: {}", e))
                })?;
                let sig = kp
                    .signing_key()
                    .sign_with_rng(&mut rng, msg)
                    .map_err(|e| SignError::SigningFailed(e.to_string()))?;
                (sig.as_ref().to_vec(), Codec::Mayo2Msig)
            }
            (Codec::Mayo3Priv, MAYO_3_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo3>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-3 seed error: {}", e))
                })?;
                let sig = kp
                    .signing_key()
                    .sign_with_rng(&mut rng, msg)
                    .map_err(|e| SignError::SigningFailed(e.to_string()))?;
                (sig.as_ref().to_vec(), Codec::Mayo3Msig)
            }
            (Codec::Mayo5Priv, MAYO_5_SEED_LENGTH) => {
                let kp = KeyPair::<Mayo5>::from_seed(secret_bytes.as_slice()).map_err(|e| {
                    ConversionsError::SecretKeyFailure(format!("MAYO-5 seed error: {}", e))
                })?;
                let sig = kp
                    .signing_key()
                    .sign_with_rng(&mut rng, msg)
                    .map_err(|e| SignError::SigningFailed(e.to_string()))?;
                (sig.as_ref().to_vec(), Codec::Mayo5Msig)
            }
            _ => {
                return Err(ConversionsError::SecretKeyFailure(
                    "invalid secret key or seed length".into(),
                )
                .into());
            }
        };

        let mut ms = ms::Builder::new(codec).with_signature_bytes(&signature);
        if combined {
            ms = ms.with_message_bytes(&msg);
        }
        Ok(ms.try_build()?)
    }
}

impl<'a> VerifyView for View<'a> {
    fn verify(&self, sig: &multi_sig::Multisig, msg: Option<&[u8]>) -> Result<(), Error> {
        use signature::Verifier;

        let msg_bytes = if let Some(m) = msg {
            m
        } else if !sig.message.is_empty() {
            sig.message.as_slice()
        } else {
            return Err(VerifyError::MissingMessage.into());
        };

        let pubmk = public_form(self.mk)?;

        let key_bytes = {
            let kd = dispatch_data_view(&pubmk)?;
            kd.key_bytes()?
        };

        let sv = ViewBuilder::new(sig).data().build()?;
        let sig_bytes = sv.sig_bytes()?;

        match (key_bytes.len(), sig_bytes.len()) {
            (MAYO_1_PUBLIC_KEY_LENGTH, MAYO_1_SIGNATURE_LENGTH) => {
                let vk = VerifyingKey::<Mayo1>::try_from(key_bytes.as_slice()).map_err(|_| {
                    ConversionsError::PublicKeyFailure("invalid public key length".into())
                })?;
                let signature = Signature::<Mayo1>::try_from(sig_bytes.as_slice())
                    .map_err(|_| VerifyError::BadSignature("invalid signature length".into()))?;
                vk.verify(msg_bytes, &signature)
                    .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
                Ok(())
            }
            (MAYO_2_PUBLIC_KEY_LENGTH, MAYO_2_SIGNATURE_LENGTH) => {
                let vk = VerifyingKey::<Mayo2>::try_from(key_bytes.as_slice()).map_err(|_| {
                    ConversionsError::PublicKeyFailure("invalid public key length".into())
                })?;
                let signature = Signature::<Mayo2>::try_from(sig_bytes.as_slice())
                    .map_err(|_| VerifyError::BadSignature("invalid signature length".into()))?;
                vk.verify(msg_bytes, &signature)
                    .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
                Ok(())
            }
            (MAYO_3_PUBLIC_KEY_LENGTH, MAYO_3_SIGNATURE_LENGTH) => {
                let vk = VerifyingKey::<Mayo3>::try_from(key_bytes.as_slice()).map_err(|_| {
                    ConversionsError::PublicKeyFailure("invalid public key length".into())
                })?;
                let signature = Signature::<Mayo3>::try_from(sig_bytes.as_slice())
                    .map_err(|_| VerifyError::BadSignature("invalid signature length".into()))?;
                vk.verify(msg_bytes, &signature)
                    .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
                Ok(())
            }
            (MAYO_5_PUBLIC_KEY_LENGTH, MAYO_5_SIGNATURE_LENGTH) => {
                let vk = VerifyingKey::<Mayo5>::try_from(key_bytes.as_slice()).map_err(|_| {
                    ConversionsError::PublicKeyFailure("invalid public key length".into())
                })?;
                let signature = Signature::<Mayo5>::try_from(sig_bytes.as_slice())
                    .map_err(|_| VerifyError::BadSignature("invalid signature length".into()))?;
                vk.verify(msg_bytes, &signature)
                    .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
                Ok(())
            }
            _ => Err(
                VerifyError::BadSignature("invalid public key or signature length".into()).into(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ViewBuilder;

    fn sign_verify_roundtrip(priv_codec: Codec) {
        let mut rng = rand::rng();
        let sk = Builder::new_from_random_bytes(priv_codec, &mut rng)
            .unwrap()
            .with_comment("mayo test")
            .try_build()
            .unwrap();
        let pk = ViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();

        let msg = b"hello MAYO multivariate signature";
        let sig = ViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(msg, false, None)
            .unwrap();
        ViewBuilder::new(&pk)
            .verify()
            .build()
            .unwrap()
            .verify(&sig, Some(msg))
            .unwrap();

        // wrong message must fail
        assert!(
            ViewBuilder::new(&pk)
                .verify()
                .build()
                .unwrap()
                .verify(&sig, Some(b"tampered"))
                .is_err()
        );
    }

    #[test]
    fn test_mayo3_sign_verify_roundtrip() {
        sign_verify_roundtrip(Codec::Mayo3Priv);
    }

    #[test]
    fn test_mayo5_sign_verify_roundtrip() {
        sign_verify_roundtrip(Codec::Mayo5Priv);
    }
}

#[cfg(test)]
mod x2_seam {
    use super::*;

    struct FailingSource;
    #[derive(Debug)]
    struct FailingSourceError;

    impl core::fmt::Display for FailingSourceError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("failing test entropy source")
        }
    }
    impl core::error::Error for FailingSourceError {}
    impl rand::TryRng for FailingSource {
        type Error = FailingSourceError;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(FailingSourceError)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(FailingSourceError)
        }
        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(FailingSourceError)
        }
    }
    impl rand::TryCryptoRng for FailingSource {}

    /// Seeding the MAYO signing generator from a failing source must be an
    /// error, never a panic.
    #[test]
    fn signing_rng_reports_a_failing_generator() {
        let err = signing_rng(&mut FailingSource)
            .expect_err("a failing entropy source must surface as an error");
        assert!(err.contains("failing test entropy source"));
    }

    /// Signing must run on the seeded (injectable) generator: sign a message,
    /// then verify it against the derived verifying key.
    #[test]
    fn sign_verify_round_trip_with_seeded_rng() {
        use rand::Rng;
        use signature::Verifier;

        let mut rng = crate::rng::seed_os_csrng().expect("os entropy failure");
        let mut seed = [0u8; MAYO_SEED_LENGTH];
        rng.fill_bytes(&mut seed);
        let kp = KeyPair::<Mayo1>::from_seed(&seed).expect("mayo-1 keypair");
        let msg = b"x2 seeded-rng sign round trip";
        let sig = kp
            .signing_key()
            .sign_with_rng(&mut rng, msg)
            .expect("mayo-1 sign");
        kp.verifying_key().verify(msg, &sig).expect("mayo-1 verify");
    }
}
