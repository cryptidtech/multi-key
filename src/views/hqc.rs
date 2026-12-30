// SPDX-License-Identifier: Apache-2.0
//! HQC-128/192/256 multikey view; FIPS 207 (draft) key encapsulation.
//!
//! The private key is the full HQC decapsulation key, which embeds the
//! encapsulation key, so the public key is recovered without a separate seed.
//! The bytes are the reference HQC secret-key encoding of the FIPS 207
//! initial public draft (`hqc-kem` is pinned to 0.1.0-rc.3 for that reason);
//! keys may need migration if the final standard changes the encoding.
//! Key sizes in bytes:
//!
//! | Parameter set | Public key | Private key | Ciphertext |
//! |---------------|-----------:|------------:|-----------:|
//! | HQC-128       |       2241 |        2321 |       4433 |
//! | HQC-192       |       4514 |        4602 |       8978 |
//! | HQC-256       |       7237 |        7333 |      14421 |

use crate::views::dispatch::dispatch_data_view;
use crate::{
    AttrId, AttrView, Builder, ConvView, DataView, Error, FingerprintView, Multikey, OpenView,
    SealView,
    error::{AttributesError, ConversionsError, SealError},
    views::aead,
};
use hqc_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, Hqc128Params, Hqc192Params, Hqc256Params,
    HqcKem, HqcParams,
};
use multi_codec::Codec;
use multi_hash::{Multihash, mh};
use multi_trait::TryDecodeFrom;
use multi_util::{Varbytes, Varuint};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// The HKDF info label binding the AEAD key to the HQC seal.
const HQC_SEAL_INFO: &[u8] = b"hqc-seal";

/// Decoded sealed message: (kem_ct, aead_codec, nonce, ciphertext+tag)
type SealedParts = (Vec<u8>, Codec, Vec<u8>, Vec<u8>);

/// A KEM ciphertext and the shared secret it encapsulates.
type Encapsulated = (Vec<u8>, Zeroizing<Vec<u8>>);

/// The HQC parameter set a codec names.
#[derive(Clone, Copy)]
enum Level {
    Hqc128,
    Hqc192,
    Hqc256,
}

impl Level {
    /// The parameter set of an HQC private-key codec.
    fn of_private(codec: Codec) -> Option<Self> {
        match codec {
            Codec::Hqc128Priv => Some(Self::Hqc128),
            Codec::Hqc192Priv => Some(Self::Hqc192),
            Codec::Hqc256Priv => Some(Self::Hqc256),
            _ => None,
        }
    }

    /// The parameter set of an HQC public-key codec.
    fn of_public(codec: Codec) -> Option<Self> {
        match codec {
            Codec::Hqc128Pub => Some(Self::Hqc128),
            Codec::Hqc192Pub => Some(Self::Hqc192),
            Codec::Hqc256Pub => Some(Self::Hqc256),
            _ => None,
        }
    }

    /// The public-key codec of the parameter set.
    fn public_codec(self) -> Codec {
        match self {
            Self::Hqc128 => Codec::Hqc128Pub,
            Self::Hqc192 => Codec::Hqc192Pub,
            Self::Hqc256 => Codec::Hqc256Pub,
        }
    }

    fn generate(self, rng: &mut impl CryptoRng) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Hqc128 => generate::<Hqc128Params>(rng),
            Self::Hqc192 => generate::<Hqc192Params>(rng),
            Self::Hqc256 => generate::<Hqc256Params>(rng),
        }
    }

    fn public_from_private(self, secret: &[u8]) -> Result<Vec<u8>, ConversionsError> {
        match self {
            Self::Hqc128 => public_from_private::<Hqc128Params>(secret),
            Self::Hqc192 => public_from_private::<Hqc192Params>(secret),
            Self::Hqc256 => public_from_private::<Hqc256Params>(secret),
        }
    }

    fn encapsulate(
        self,
        public: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Encapsulated, SealError> {
        match self {
            Self::Hqc128 => encapsulate::<Hqc128Params>(public, rng),
            Self::Hqc192 => encapsulate::<Hqc192Params>(public, rng),
            Self::Hqc256 => encapsulate::<Hqc256Params>(public, rng),
        }
    }

    fn decapsulate(self, secret: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        match self {
            Self::Hqc128 => decapsulate::<Hqc128Params>(secret, ct),
            Self::Hqc192 => decapsulate::<Hqc192Params>(secret, ct),
            Self::Hqc256 => decapsulate::<Hqc256Params>(secret, ct),
        }
    }
}

/// Compile-time check that `T` implements `Zeroize`, so the [`Zeroizing`]
/// borrow below wipes the foreign decapsulation key when it drops.
const fn assert_zeroize<T: zeroize::Zeroize>() {}
const _: fn() = assert_zeroize::<DecapsulationKey<Hqc128Params>>;
const _: fn() = assert_zeroize::<DecapsulationKey<Hqc192Params>>;
const _: fn() = assert_zeroize::<DecapsulationKey<Hqc256Params>>;

fn generate<P: HqcParams>(rng: &mut impl CryptoRng) -> Zeroizing<Vec<u8>> {
    let (_ek, dk) = HqcKem::<P>::generate_key(rng);
    // Borrow the foreign decapsulation key through a zeroizing wrapper so
    // the key material is wiped when the wrapper drops, not just the copy.
    let dk = Zeroizing::new(dk);
    Zeroizing::new(dk.as_ref().to_vec())
}

fn decapsulation_key<P: HqcParams>(secret: &[u8]) -> Result<DecapsulationKey<P>, String> {
    DecapsulationKey::<P>::try_from(secret).map_err(|e| e.to_string())
}

fn public_from_private<P: HqcParams>(secret: &[u8]) -> Result<Vec<u8>, ConversionsError> {
    let dk =
        Zeroizing::new(decapsulation_key::<P>(secret).map_err(ConversionsError::SecretKeyFailure)?);
    Ok(dk.encapsulation_key().as_ref().to_vec())
}

fn encapsulate<P: HqcParams>(
    public: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Encapsulated, SealError> {
    let ek = EncapsulationKey::<P>::try_from(public)
        .map_err(|e| SealError::EncapsulationFailed(e.to_string()))?;
    let (ct, ss) = ek.encapsulate(rng);
    Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
}

/// Encapsulate with a public key from the caller-injectable fallible entropic
/// source: a failing seed source is a seal error, never a hidden thread-local
/// draw.
fn encapsulate_with(
    level: Level,
    public: &[u8],
    src: &mut impl rand::TryCryptoRng,
) -> Result<Encapsulated, SealError> {
    let mut rng = crate::rng::seed_csrng(src).map_err(SealError::RngFailure)?;
    level.encapsulate(public, &mut rng)
}

fn decapsulate<P: HqcParams>(secret: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let dk =
        Zeroizing::new(decapsulation_key::<P>(secret).map_err(SealError::DecapsulationFailed)?);
    let ct =
        Ciphertext::<P>::try_from(ct).map_err(|e| SealError::DecapsulationFailed(e.to_string()))?;
    Ok(Zeroizing::new(dk.decapsulate(&ct).as_ref().to_vec()))
}

/// Generates the private key bytes (the full decapsulation key) of an HQC
/// private-key codec from `rng`.
pub(crate) fn generate_private_key(
    codec: Codec,
    rng: &mut impl CryptoRng,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let level = Level::of_private(codec)
        .ok_or_else(|| ConversionsError::SecretKeyFailure("not an HQC private key".into()))?;
    Ok(level.generate(rng))
}

/// HQC AEAD codecs allowed (256-bit symmetric for PQ safety)
fn is_hqc_aead_allowed(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::Xchacha20Poly1305 | Codec::Chacha20Poly1305 | Codec::AesGcm256
    )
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
        Level::of_private(self.mk.codec).is_some()
    }
    fn is_public_key(&self) -> bool {
        Level::of_public(self.mk.codec).is_some()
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
        let level = Level::of_private(self.mk.codec)
            .ok_or_else(|| ConversionsError::SecretKeyFailure("not an HQC private key".into()))?;
        let secret_bytes = dispatch_data_view(self.mk)?.secret_bytes()?;
        let public_key = level.public_from_private(&secret_bytes)?;

        Builder::new(level.public_codec())
            .with_comment(&self.mk.comment)
            .with_key_bytes(&public_key)
            .try_build()
    }

    fn to_ssh_public_key(&self) -> Result<ssh_key::PublicKey, Error> {
        Err(
            ConversionsError::UnsupportedAlgorithm("HQC not supported in SSH key format".into())
                .into(),
        )
    }
    fn to_ssh_private_key(&self) -> Result<ssh_key::PrivateKey, Error> {
        Err(
            ConversionsError::UnsupportedAlgorithm("HQC not supported in SSH key format".into())
                .into(),
        )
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

/// Decode a sealed message: [kem_ct Varbytes][aead_codec Codec][nonce Varbytes][ct+tag Varbytes]
fn decode_sealed(data: &[u8]) -> Result<SealedParts, SealError> {
    let (kem_ct, ptr) = Varbytes::try_decode_from(data)
        .map_err(|_| SealError::InvalidFormat("missing kem ciphertext".into()))?;
    let (aead_codec, ptr) = crate::payload::codec_split_body(ptr)
        .map_err(|_| SealError::InvalidFormat("missing aead codec".into()))?;
    let (nonce, ptr) = Varbytes::try_decode_from(ptr)
        .map_err(|_| SealError::InvalidFormat("missing nonce".into()))?;
    let (ct_tag, _) = Varbytes::try_decode_from(ptr)
        .map_err(|_| SealError::InvalidFormat("missing ciphertext".into()))?;
    Ok((
        kem_ct.to_inner(),
        aead_codec,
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
        let level = Level::of_public(self.mk.codec).ok_or(SealError::NotEncapsulationKey)?;
        if !is_hqc_aead_allowed(aead_codec) {
            return Err(SealError::UnsupportedAeadCodec(aead_codec).into());
        }

        let pub_bytes = self.key_bytes()?;
        let (kem_ct, shared_secret) = encapsulate_with(level, &pub_bytes, &mut rand::rngs::SysRng)?;

        // Derive AEAD key from shared secret via HKDF. HQC-KEM is an
        // FO-transform KEM whose shared secret already binds the ciphertext
        // and the public key, so the HKDF needs no extra context.
        let key_len = aead::key_size(aead_codec)?;
        let aead_key = aead::derive_aead_key(&shared_secret, HQC_SEAL_INFO, key_len)?;

        // Encrypt plaintext
        let (nonce, ct_tag) = aead::aead_seal(aead_codec, &aead_key, plaintext, aad)?;

        Ok((
            aead::encode_kem_sealed(&kem_ct, aead_codec, &nonce, &ct_tag),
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
        let level = Level::of_private(self.mk.codec).ok_or(SealError::NotDecapsulationKey)?;

        let (kem_ct, aead_codec, nonce, ct_tag) = decode_sealed(sealed_msg)?;

        if !is_hqc_aead_allowed(aead_codec) {
            return Err(SealError::UnsupportedAeadCodec(aead_codec).into());
        }

        let secret_bytes = dispatch_data_view(self.mk)?.secret_bytes()?;
        let shared_secret = level.decapsulate(&secret_bytes, &kem_ct)?;

        // Derive AEAD key from shared secret via HKDF. HQC-KEM is an
        // FO-transform KEM whose shared secret already binds the ciphertext
        // and the public key, so the HKDF needs no extra context.
        let key_len = aead::key_size(aead_codec)?;
        let aead_key = aead::derive_aead_key(&shared_secret, HQC_SEAL_INFO, key_len)?;

        // Decrypt ciphertext
        Ok(aead::aead_open(
            aead_codec, &aead_key, &nonce, &ct_tag, aad,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ViewBuilder;
    use crate::mk::HQC_KEY_CODECS;

    /// The first known-answer vector (count = 0) of each HQC KAT file
    /// shipped with `hqc-kem` 0.1.0-rc.3 (`hqc-1.rsp`, `hqc-3.rsp`,
    /// `hqc-5.rsp`), which matches the reference implementation.
    /// Lines: sk, pk, ct, ss.
    const KAT0: [(Codec, &str); 3] = [
        (
            Codec::Hqc128Priv,
            include_str!("../../tests/data/hqc128_kat0.txt"),
        ),
        (
            Codec::Hqc192Priv,
            include_str!("../../tests/data/hqc192_kat0.txt"),
        ),
        (
            Codec::Hqc256Priv,
            include_str!("../../tests/data/hqc256_kat0.txt"),
        ),
    ];

    /// One known-answer vector.
    struct Kat {
        sk: Vec<u8>,
        pk: Vec<u8>,
        ct: Vec<u8>,
        ss: Vec<u8>,
    }

    fn parse_kat(text: &str) -> Kat {
        let mut lines = text.lines().map(|l| hex::decode(l.trim()).unwrap());
        let mut next = || lines.next().unwrap();
        Kat {
            sk: next(),
            pk: next(),
            ct: next(),
            ss: next(),
        }
    }

    fn gen_pair(codec: Codec) -> (Multikey, Multikey) {
        let sk = Builder::new_from_random_bytes(codec, &mut rand::rng())
            .unwrap()
            .try_build()
            .unwrap();
        let pk = ViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (sk, pk)
    }

    #[test]
    fn test_hqc_kat0_public_key_and_decapsulation() {
        for (codec, text) in KAT0 {
            let Kat {
                sk,
                pk: pk_kat,
                ct,
                ss,
            } = parse_kat(text);
            let level = Level::of_private(codec).unwrap();

            let mk = Builder::new(codec).with_key_bytes(&sk).try_build().unwrap();
            let pk = ViewBuilder::new(&mk)
                .conv()
                .build()
                .unwrap()
                .to_public_key()
                .unwrap();
            assert_eq!(pk.codec, level.public_codec(), "{codec}");
            let pk_bytes = ViewBuilder::new(&pk)
                .data()
                .build()
                .unwrap()
                .key_bytes()
                .unwrap();
            assert_eq!(pk_bytes.as_slice(), pk_kat.as_slice(), "{codec}");

            let decapsulated = level.decapsulate(&sk, &ct).unwrap();
            assert_eq!(decapsulated.as_slice(), ss.as_slice(), "{codec}");
        }
    }

    #[test]
    fn test_hqc_key_sizes() {
        for (codec, pk_len, sk_len) in [
            (Codec::Hqc128Priv, 2241, 2321),
            (Codec::Hqc192Priv, 4514, 4602),
            (Codec::Hqc256Priv, 7237, 7333),
        ] {
            let (sk, pk) = gen_pair(codec);
            let len = |mk: &Multikey| {
                ViewBuilder::new(mk)
                    .data()
                    .build()
                    .unwrap()
                    .key_bytes()
                    .unwrap()
                    .len()
            };
            assert_eq!(len(&sk), sk_len, "{codec}");
            assert_eq!(len(&pk), pk_len, "{codec}");
        }
    }

    #[test]
    fn test_hqc_key_gen_roundtrip() {
        for codec in HQC_KEY_CODECS {
            let mk = Builder::new_from_random_bytes(codec, &mut rand::rng())
                .unwrap()
                .with_comment("test kem key")
                .try_build()
                .unwrap();

            let attr = ViewBuilder::new(&mk).attr().build().unwrap();
            assert!(attr.is_secret_key());
            assert!(!attr.is_public_key());
            assert!(!attr.is_encrypted());

            let kd = ViewBuilder::new(&mk).data().build().unwrap();
            assert!(kd.secret_bytes().is_ok());

            // serialize/deserialize roundtrip
            let bytes: Vec<u8> = mk.clone().into();
            let mk2 = Multikey::try_from(bytes.as_slice()).unwrap();
            assert_eq!(mk, mk2);
        }
    }

    #[test]
    fn test_hqc_public_key_derivation() {
        for codec in HQC_KEY_CODECS {
            let (sk, pk) = gen_pair(codec);

            let attr = ViewBuilder::new(&pk).attr().build().unwrap();
            assert!(attr.is_public_key());
            assert!(!attr.is_secret_key());
            assert!(
                ViewBuilder::new(&pk)
                    .data()
                    .build()
                    .unwrap()
                    .secret_bytes()
                    .is_err()
            );

            // derive again and check same result
            let pk2 = ViewBuilder::new(&sk)
                .conv()
                .build()
                .unwrap()
                .to_public_key()
                .unwrap();
            assert_eq!(pk, pk2);

            // a public key has no public key to derive
            assert!(
                ViewBuilder::new(&pk)
                    .conv()
                    .build()
                    .unwrap()
                    .to_public_key()
                    .is_err()
            );
        }
    }

    #[test]
    fn test_hqc_seeded_keygen_is_deterministic() {
        use rand::SeedableRng;
        for codec in HQC_KEY_CODECS {
            let mut a = rand::rngs::StdRng::seed_from_u64(7);
            let mut b = rand::rngs::StdRng::seed_from_u64(7);
            let ka = Builder::new_from_random_bytes(codec, &mut a)
                .unwrap()
                .try_build()
                .unwrap();
            let kb = Builder::new_from_random_bytes(codec, &mut b)
                .unwrap()
                .try_build()
                .unwrap();
            assert_eq!(ka, kb, "{codec}");
        }
    }

    #[test]
    fn test_hqc_fingerprint_matches_public_key() {
        for codec in HQC_KEY_CODECS {
            let (sk, pk) = gen_pair(codec);
            let fp = |mk: &Multikey| {
                ViewBuilder::new(mk)
                    .fingerprint()
                    .build()
                    .unwrap()
                    .fingerprint(Codec::Sha3512)
                    .unwrap()
            };
            assert_eq!(fp(&sk), fp(&pk), "{codec}");
        }
    }

    #[test]
    fn test_hqc_seal_open_roundtrip() {
        let aead_codecs = [
            Codec::Xchacha20Poly1305,
            Codec::Chacha20Poly1305,
            Codec::AesGcm256,
        ];

        for key_codec in HQC_KEY_CODECS {
            let (sk, pk) = gen_pair(key_codec);
            for aead_codec in aead_codecs {
                let plaintext = b"hello HQC world!";
                let (sealed, ephemeral) = ViewBuilder::new(&pk)
                    .seal()
                    .build()
                    .unwrap()
                    .seal(plaintext, aead_codec, b"aad")
                    .unwrap();
                assert!(ephemeral.is_none());

                let opener = ViewBuilder::new(&sk).open().build().unwrap();
                let opened = opener.open(&sealed, None, b"aad").unwrap();
                assert_eq!(plaintext.as_slice(), opened.as_slice());

                // the aad binds the seal
                assert!(opener.open(&sealed, None, b"other").is_err());
            }
        }
    }

    #[test]
    fn test_hqc_wrong_key_fails() {
        let (_sk1, pk1) = gen_pair(Codec::Hqc128Priv);
        let (sk2, _pk2) = gen_pair(Codec::Hqc128Priv);

        let (sealed, _) = ViewBuilder::new(&pk1)
            .seal()
            .build()
            .unwrap()
            .seal(b"secret data", Codec::Xchacha20Poly1305, b"")
            .unwrap();

        // HQC decapsulation is implicit-rejection: the wrong key yields a
        // different shared secret and the AEAD open fails
        assert!(
            ViewBuilder::new(&sk2)
                .open()
                .build()
                .unwrap()
                .open(&sealed, None, b"")
                .is_err()
        );
    }

    #[test]
    fn test_hqc_seal_and_open_require_the_right_half() {
        let (sk, pk) = gen_pair(Codec::Hqc128Priv);
        assert!(
            ViewBuilder::new(&sk)
                .seal()
                .build()
                .unwrap()
                .seal(b"data", Codec::Xchacha20Poly1305, b"")
                .is_err()
        );
        let (sealed, _) = ViewBuilder::new(&pk)
            .seal()
            .build()
            .unwrap()
            .seal(b"data", Codec::Xchacha20Poly1305, b"")
            .unwrap();
        assert!(
            ViewBuilder::new(&pk)
                .open()
                .build()
                .unwrap()
                .open(&sealed, None, b"")
                .is_err()
        );
    }

    #[test]
    fn test_hqc_rejects_bad_inputs() {
        let (sk, pk) = gen_pair(Codec::Hqc192Priv);

        // AES-128-GCM is not allowed (not PQ-safe)
        assert!(
            ViewBuilder::new(&pk)
                .seal()
                .build()
                .unwrap()
                .seal(b"data", Codec::AesGcm128, b"")
                .is_err()
        );

        // a truncated public key fails encapsulation
        let short_pk = Builder::new(Codec::Hqc192Pub)
            .with_key_bytes(&[1u8; 16])
            .try_build()
            .unwrap();
        assert!(
            ViewBuilder::new(&short_pk)
                .seal()
                .build()
                .unwrap()
                .seal(b"data", Codec::Xchacha20Poly1305, b"")
                .is_err()
        );

        // a truncated private key fails public-key recovery
        let short_sk = Builder::new(Codec::Hqc192Priv)
            .with_key_bytes(&[1u8; 16])
            .try_build()
            .unwrap();
        assert!(
            ViewBuilder::new(&short_sk)
                .conv()
                .build()
                .unwrap()
                .to_public_key()
                .is_err()
        );

        // a ciphertext of the wrong level fails decapsulation
        let secret = ViewBuilder::new(&sk)
            .data()
            .build()
            .unwrap()
            .secret_bytes()
            .unwrap();
        assert!(Level::Hqc192.decapsulate(&secret, &[0u8; 4433]).is_err());

        // a malformed sealed message fails to open
        assert!(
            ViewBuilder::new(&sk)
                .open()
                .build()
                .unwrap()
                .open(&[0xff], None, b"")
                .is_err()
        );

        // SSH conversion is unsupported
        let conv = ViewBuilder::new(&sk).conv().build().unwrap();
        assert!(conv.to_ssh_public_key().is_err());
        assert!(conv.to_ssh_private_key().is_err());

        // a non-HQC codec is not an HQC private key
        assert!(generate_private_key(Codec::Mlkem768Priv, &mut rand::rng()).is_err());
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

    /// A failing generator must surface as a seal error, never a panic and
    /// never a hidden thread-local draw.
    #[test]
    fn encapsulate_with_reports_a_failing_generator() {
        let level = Level::of_public(Codec::Hqc128Pub).expect("hqc-128 codec maps to a level");
        let Err(err) = encapsulate_with(level, &[], &mut FailingSource) else {
            panic!("a failing generator must surface as an error")
        };
        assert!(matches!(err, SealError::RngFailure(_)));
    }

    /// The shared fallible CSPRNG seam must accept the failing source.
    #[test]
    fn rng_seam_accepts_a_failing_source() {
        assert!(crate::rng::seed_csrng(&mut FailingSource).is_err());
    }
}
