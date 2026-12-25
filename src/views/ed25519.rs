// SPDX-License-Identifier: Apache-2.0
use crate::views::dispatch::{
    dispatch_attr_view, dispatch_data_view, dispatch_fingerprint_view, public_form,
};
use crate::{
    AttrId, AttrView, Builder, CipherAttrView, ConvView, DataView, Error, FingerprintView,
    KdfAttrView, Multikey, SignView, VerifyView,
    error::{AttributesError, CipherError, ConversionsError, KdfError, SignError, VerifyError},
};
use ed25519_dalek::{
    PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, Signature, Signer, SigningKey, VerifyingKey,
};
use multi_codec::Codec;
use multi_hash::{Multihash, mh};
use multi_sig::{Multisig, ViewBuilder, ms};
use multi_trait::TryDecodeFrom;
use multi_util::CodecInfo;
use multi_util::Varuint;
use zeroize::Zeroizing;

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
        self.mk.codec == Codec::Ed25519Priv
    }

    fn is_public_key(&self) -> bool {
        self.mk.codec == Codec::Ed25519Pub
    }

    fn is_secret_key_share(&self) -> bool {
        false
    }
}

impl<'a> DataView for View<'a> {
    /// For Ed25519Pub and Ed25519Priv Multikey values, the key data is stored
    /// using the AttrId::Data attribute id.
    fn key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = self
            .mk
            .attributes
            .get(&AttrId::KeyData)
            .ok_or(AttributesError::MissingKey)?;
        Ok(key.clone())
    }

    /// Check to see if this is a secret key before returning the key bytes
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

impl<'a> CipherAttrView for View<'a> {
    fn cipher_codec(&self) -> Result<Codec, Error> {
        // try to look up the cipher codec in the multikey attributes
        let codec = self
            .mk
            .attributes
            .get(&AttrId::CipherCodec)
            .ok_or(CipherError::MissingCodec)?;
        crate::payload::codec_from_body(codec.as_slice())
    }

    fn nonce_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        // try to look up the salt in the multikey attributes
        self.mk
            .attributes
            .get(&AttrId::CipherNonce)
            .ok_or(CipherError::MissingNonce.into())
            .cloned()
    }

    fn key_length(&self) -> Result<usize, Error> {
        // try to look up the cipher key length in the multikey attributes
        let key_length = self
            .mk
            .attributes
            .get(&AttrId::CipherKeyLen)
            .ok_or(CipherError::MissingKeyLen)?;
        Ok(Varuint::<usize>::try_from(key_length.as_slice())?.to_inner())
    }
}

impl<'a> KdfAttrView for View<'a> {
    fn kdf_codec(&self) -> Result<Codec, Error> {
        // try to look up the kdf codec in the multikey attributes
        let codec = self
            .mk
            .attributes
            .get(&AttrId::KdfCodec)
            .ok_or(KdfError::MissingCodec)?;
        crate::payload::codec_from_body(codec.as_slice())
    }

    fn salt_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        // try to look up the salt in the multikey attributes
        self.mk
            .attributes
            .get(&AttrId::KdfSalt)
            .ok_or(KdfError::MissingSalt.into())
            .cloned()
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

impl<'a> FingerprintView for View<'a> {
    fn fingerprint(&self, codec: Codec) -> Result<Multihash, Error> {
        let attr = dispatch_attr_view(self.mk)?;
        if attr.is_secret_key() {
            // convert to a public key Multikey
            let pk = self.to_public_key()?;
            // get a conversions view on the public key
            let fp = dispatch_fingerprint_view(&pk)?;
            // get the fingerprint
            let f = fp.fingerprint(codec)?;
            Ok(f)
        } else {
            // get the key bytes
            let bytes = {
                let kd = dispatch_data_view(self.mk)?;

                kd.key_bytes()?
            };
            // hash the key bytes using the given codec
            let mut b = mh::Builder::new(codec)?;
            b.update(bytes);
            b.output_len(32);
            Ok(b.try_build()?)
        }
    }
}

impl<'a> ConvView for View<'a> {
    /// try to convert a secret key to a public key
    fn to_public_key(&self) -> Result<Multikey, Error> {
        // get the secret key bytes
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;

            kd.secret_bytes()?
        };

        // build an Ed25519 signing key so that we can derive the verifying key
        let bytes: [u8; SECRET_KEY_LENGTH] = secret_bytes.as_slice().try_into().map_err(|_| {
            ConversionsError::SecretKeyFailure(format!(
                "short or overlong Ed25519 secret key: expected {SECRET_KEY_LENGTH} bytes, got {}",
                secret_bytes.len()
            ))
        })?;
        let secret_key = SigningKey::from_bytes(&bytes);
        // get the public key and build a Multikey out of it
        let public_key = secret_key.verifying_key();
        Builder::new(Codec::Ed25519Pub)
            .with_comment(&self.mk.comment)
            .with_key_bytes(public_key.as_bytes())
            .try_build()
    }

    /// try to convert a Multikey to an ssh_key::PublicKey
    fn to_ssh_public_key(&self) -> Result<ssh_key::PublicKey, Error> {
        let pk = public_form(self.mk)?;

        let key_bytes = {
            let kd = dispatch_data_view(&pk)?;

            kd.key_bytes()?
        };

        // get the key bytes in a fix length slice
        let bytes: [u8; PUBLIC_KEY_LENGTH] = key_bytes.as_slice().try_into().map_err(|_| {
            ConversionsError::PublicKeyFailure(format!(
                "short or overlong Ed25519 public key: expected {PUBLIC_KEY_LENGTH} bytes, got {}",
                key_bytes.len()
            ))
        })?;

        Ok(ssh_key::PublicKey::new(
            ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(bytes)),
            pk.comment.clone(),
        ))
    }

    /// try to convert a Multikey to an ssh_key::PrivateKey
    fn to_ssh_private_key(&self) -> Result<ssh_key::PrivateKey, Error> {
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;

            kd.secret_bytes()?
        };

        // build an Ed25519 signing key so that we can derive the verifying key
        let bytes: [u8; SECRET_KEY_LENGTH] = secret_bytes.as_slice().try_into().map_err(|_| {
            ConversionsError::SecretKeyFailure(format!(
                "short or overlong Ed25519 secret key: expected {SECRET_KEY_LENGTH} bytes, got {}",
                secret_bytes.len()
            ))
        })?;

        let pk = self.to_public_key()?;
        let data = dispatch_data_view(&pk)?;
        let public_raw = data.key_bytes()?;
        let public_bytes: [u8; PUBLIC_KEY_LENGTH] =
            public_raw.as_slice().try_into().map_err(|_| {
                ConversionsError::PublicKeyFailure(format!(
                    "short or overlong Ed25519 public key: expected {PUBLIC_KEY_LENGTH} bytes, got {}",
                    public_raw.len()
                ))
            })?;

        Ok(ssh_key::PrivateKey::new(
            ssh_key::private::KeypairData::Ed25519(ssh_key::private::Ed25519Keypair {
                public: ssh_key::public::Ed25519PublicKey(public_bytes),
                private: ssh_key::private::Ed25519PrivateKey::from_bytes(&bytes),
            }),
            self.mk.comment.clone(),
        )
        .map_err(|e| ConversionsError::Ssh(e.into()))?)
    }
}

impl<'a> SignView for View<'a> {
    /// try to create a Multisig by siging the passed-in data with the Multikey
    fn sign(&self, msg: &[u8], combined: bool, _scheme: Option<u8>) -> Result<Multisig, Error> {
        let attr = dispatch_attr_view(self.mk)?;
        if !attr.is_secret_key() {
            return Err(SignError::NotSigningKey.into());
        }

        // get the secret key bytes
        let secret_bytes = {
            let kd = dispatch_data_view(self.mk)?;

            kd.secret_bytes()?
        };

        let secret_key = {
            // build an Ed25519 signing key so that we can derive the verifying key
            let bytes: [u8; SECRET_KEY_LENGTH] =
                secret_bytes.as_slice().try_into().map_err(|_| {
                    ConversionsError::SecretKeyFailure(format!(
                        "short or overlong Ed25519 secret key: expected {SECRET_KEY_LENGTH} bytes, got {}",
                        secret_bytes.len()
                    ))
                })?;

            SigningKey::from_bytes(&bytes)
        };

        // sign the data
        let signature = secret_key
            .try_sign(msg)
            .map_err(|e| SignError::SigningFailed(e.to_string()))?;

        let mut ms = ms::Builder::new(Codec::EddsaMsig).with_signature_bytes(&signature.to_bytes());
        if combined {
            ms = ms.with_message_bytes(&msg);
        }
        Ok(ms.try_build()?)
    }
}

impl<'a> VerifyView for View<'a> {
    /// try to verify a Multisig using the Multikey
    fn verify(&self, multisig: &Multisig, msg: Option<&[u8]>) -> Result<(), Error> {
        // MK-09: bind the codec pair. A signature under another scheme's
        // codec rejects even when the byte shapes agree.
        if multisig.codec() != Codec::EddsaMsig {
            return Err(VerifyError::MismatchedSignatureCodec {
                signature: multisig.codec(),
                key: self.mk.codec,
            }
            .into());
        }

        let pubmk = public_form(self.mk)?;

        // get the secret key bytes
        let key_bytes = {
            let kd = dispatch_data_view(&pubmk)?;

            kd.key_bytes()?
        };

        // build an Ed25519 verifying key so that we can derive the verifying key
        let bytes: [u8; PUBLIC_KEY_LENGTH] = key_bytes.as_slice().try_into().map_err(|_| {
            ConversionsError::PublicKeyFailure(format!(
                "short or overlong Ed25519 public key: expected {PUBLIC_KEY_LENGTH} bytes, got {}",
                key_bytes.len()
            ))
        })?;

        // create the verifying key
        let verifying_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| ConversionsError::PublicKeyFailure(e.to_string()))?;

        // get the signature data
        let sv = ViewBuilder::new(multisig).data().build()?;
        let sig = sv.sig_bytes().map_err(|_| VerifyError::MissingSignature)?;

        // create the signature
        let sig = Signature::from_slice(sig.as_slice())
            .map_err(|e| VerifyError::BadSignature(e.to_string()))?;

        // get the message
        let msg = if let Some(msg) = msg {
            msg
        } else if !multisig.message.is_empty() {
            multisig.message.as_slice()
        } else {
            return Err(VerifyError::MissingMessage.into());
        };

        verifying_key
            .verify_strict(msg, &sig)
            .map_err(|e| VerifyError::BadSignature(e.to_string()))?;

        Ok(())
    }
}

// every test here drives view dispatch on classical-codec keys, which the
// pqc profile refuses, so the whole module is the not-pqc test surface
#[cfg(all(test, not(feature = "pqc")))]
mod tests {
    use super::*;
    use crate::ViewBuilder as MkViewBuilder;
    use multi_sig::views::bls12381::SchemeTypeId;
    use multi_util::CodecInfo;

    /// MK-02: a Multikey whose KeyData attribute carries fewer bytes than
    /// its codec defines must surface a structured conversion error at
    /// every fixed-width attribute read — never a slice panic (DoS) and
    /// never a silent truncation.
    // the short-key subjects are classical-codec keys, so the pqc profile
    // refuses their view dispatch before any conversion can run
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_short_key_data_is_a_structured_error() {
        // Ed25519Priv with a 16-byte KeyData: the conversion and sign
        // paths refuse instead of panicking on the 32-byte slice.
        let short_priv = Builder::new(Codec::Ed25519Priv)
            .with_key_bytes(&[7u8; 16])
            .try_build()
            .unwrap();
        assert!(
            matches!(
                MkViewBuilder::new(&short_priv)
                    .conv()
                    .build()
                    .unwrap()
                    .to_public_key(),
                Err(Error::Conversions(ConversionsError::SecretKeyFailure(_)))
            ),
            "short Ed25519 secret key must be a structured error"
        );
        assert!(
            matches!(
                MkViewBuilder::new(&short_priv)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(b"m", false, None),
                Err(Error::Conversions(ConversionsError::SecretKeyFailure(_)))
            ),
            "short Ed25519 secret key must refuse to sign"
        );

        // Ed25519Pub with a 16-byte KeyData: the verify path refuses.
        let short_pub = Builder::new(Codec::Ed25519Pub)
            .with_key_bytes(&[7u8; 16])
            .try_build()
            .unwrap();
        let ms = ms::Builder::new(Codec::EddsaMsig)
            .with_signature_bytes(&[7u8; 64])
            .try_build()
            .unwrap();
        assert!(
            matches!(
                MkViewBuilder::new(&short_pub)
                    .verify()
                    .build()
                    .unwrap()
                    .verify(&ms, Some(b"m")),
                Err(Error::Conversions(ConversionsError::PublicKeyFailure(_)))
            ),
            "short Ed25519 public key must be a structured error"
        );

        // secp256k1 with a 20-byte KeyData: the conversion path refuses.
        let short_priv = Builder::new(Codec::Secp256K1Priv)
            .with_key_bytes(&[7u8; 20])
            .try_build()
            .unwrap();
        assert!(
            matches!(
                MkViewBuilder::new(&short_priv)
                    .conv()
                    .build()
                    .unwrap()
                    .to_public_key(),
                Err(Error::Conversions(ConversionsError::SecretKeyFailure(_)))
            ),
            "short secp256k1 secret key must be a structured error"
        );

        // BLS12-381 G1 with a 24-byte KeyData: the conversion path refuses.
        let short_priv = Builder::new(Codec::Bls12381G1Priv)
            .with_key_bytes(&[7u8; 24])
            .try_build()
            .unwrap();
        assert!(
            matches!(
                MkViewBuilder::new(&short_priv)
                    .conv()
                    .build()
                    .unwrap()
                    .to_public_key(),
                Err(Error::Conversions(ConversionsError::SecretKeyFailure(_)))
            ),
            "short BLS12-381 secret key must be a structured error"
        );

        // A BLS12-381 G1 signature payload shorter than the 48-byte group
        // encoding rejects as a bad signature instead of slicing.
        let mut rng = rand::rng();
        let sk = Builder::new_from_random_bytes(Codec::Bls12381G1Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = MkViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let real = MkViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(b"m", false, Some(SchemeTypeId::ProofOfPossession.code()))
            .unwrap();
        let scheme = ViewBuilder::new(&real)
            .attr()
            .build()
            .unwrap()
            .scheme()
            .unwrap();
        let short_sig = ms::Builder::new(real.codec())
            .with_scheme(scheme)
            .with_signature_bytes(&[7u8; 10])
            .try_build()
            .unwrap();
        assert!(
            matches!(
                MkViewBuilder::new(&pk)
                    .verify()
                    .build()
                    .unwrap()
                    .verify(&short_sig, Some(b"m")),
                Err(Error::Verify(VerifyError::BadSignature(_)))
            ),
            "a short BLS12-381 signature payload must reject as bad signature"
        );
    }

    /// MK-09: verify binds the declared signature codec to the verified
    /// key's scheme. A valid signature relabeled with another scheme's
    /// multisig codec rejects instead of accepting on byte shape alone;
    /// the canonically coded signature still verifies.
    // the Ed25519 and secp256k1 legs drive view dispatch on classical-codec
    // keys, so the pqc profile refuses them before the codec pair binds
    #[cfg(all(
        not(feature = "pqc"),
        feature = "secp256k1",
        feature = "xmss",
        feature = "ml-dsa"
    ))]
    #[test]
    fn test_verify_rejects_a_relabeled_signature() {
        let mut rng = rand::rng();

        // relabel a Multisig's codec, keeping its signature bytes
        let relabel = |ms: &Multisig, codec: Codec| -> Multisig {
            let bytes = ViewBuilder::new(ms)
                .data()
                .build()
                .unwrap()
                .sig_bytes()
                .unwrap();
            ms::Builder::new(codec)
                .with_signature_bytes(&bytes)
                .try_build()
                .unwrap()
        };

        // Ed25519: a valid 64-byte signature relabeled Es256KMsig
        let sk = Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = MkViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let vc = MkViewBuilder::new(&pk).verify().build().unwrap();
        let ms = MkViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(b"m", false, None)
            .unwrap();
        vc.verify(&ms, Some(b"m")).unwrap();
        let res = vc.verify(&relabel(&ms, Codec::Es256KMsig), Some(b"m"));
        assert!(
            res.is_err(),
            "an Es256KMsig-labeled signature must not verify under Ed25519, got {res:?}"
        );

        // secp256k1: a valid 64-byte signature relabeled EddsaMsig
        let sk = Builder::new_from_random_bytes(Codec::Secp256K1Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = MkViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let vc = MkViewBuilder::new(&pk).verify().build().unwrap();
        let ms = MkViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(b"m", false, None)
            .unwrap();
        vc.verify(&ms, Some(b"m")).unwrap();
        let res = vc.verify(&relabel(&ms, Codec::EddsaMsig), Some(b"m"));
        assert!(
            res.is_err(),
            "an EddsaMsig-labeled signature must not verify under secp256k1, got {res:?}"
        );

        // XMSS: the same chain signature relabeled with the taller tree's
        // codec must refuse; the canonical codec still verifies. XMSS is
        // stateful, so the signature must come off the sign_advance path.
        let sk = Builder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = MkViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let vc = MkViewBuilder::new(&pk).verify().build().unwrap();
        let (ms, _advanced) = MkViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign_advance(b"m", false, None)
            .unwrap();
        vc.verify(&ms, Some(b"m")).unwrap();
        let res = vc.verify(&relabel(&ms, Codec::XmssSha216256Msig), Some(b"m"));
        assert!(
            res.is_err(),
            "a XmssSha216256Msig-labeled signature must not verify under XmssSha210256, got {res:?}"
        );

        // ML-DSA: a valid 65-family signature relabeled EddsaMsig
        let sk = Builder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let pk = MkViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let vc = MkViewBuilder::new(&pk).verify().build().unwrap();
        let ms = MkViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(b"m", false, None)
            .unwrap();
        vc.verify(&ms, Some(b"m")).unwrap();
        let res = vc.verify(&relabel(&ms, Codec::EddsaMsig), Some(b"m"));
        assert!(
            res.is_err(),
            "an EddsaMsig-labeled signature must not verify under ML-DSA-65, got {res:?}"
        );
    }
}
