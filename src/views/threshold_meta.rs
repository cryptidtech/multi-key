// SPDX-License-Identifier: Apache-2.0
//! Threshold disclosure modes and encrypted metadata helpers.
//!
//! This module re-exports the pure crypto types and functions that now live in
//! `multi-sig` (so that `multi-sig` no longer depends on `multi-key`, breaking
//! the former circular dependency), and provides `Multikey`-specific wrappers
//! that extract the raw 32-byte symmetric key from a `Multikey` before
//! delegating to the `multi_sig` implementations.
//!
//! Three disclosure modes are supported:
//!
//! - **[`ThresholdDisclosure::Full`]** — t and n are plaintext attributes (default).
//! - **[`ThresholdDisclosure::Partial`]** — n is plaintext, t is encrypted.
//! - **[`ThresholdDisclosure::FullConfidential`]** — both t and n are encrypted.

// Re-export the pure crypto types/functions owned by `multi_sig` so that the
// historical `multi_key::ThresholdDisclosure` / `multi_key::encrypt_threshold_meta`
// public API keeps working for downstream callers.
use multi_codec::Codec;
pub use multi_sig::{
    ThresholdDisclosure, ThresholdMetaCipher, ThresholdMetadata, threshold_meta_aad,
};
#[cfg(feature = "chacha20")]
pub use multi_sig::{decrypt_threshold_meta, encrypt_threshold_meta, generate_meta_key};

use crate::{
    AttrId, Error, Multikey,
    error::{AttributesError, ThresholdError},
    mk::Attributes,
};
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::Varuint;
use zeroize::Zeroizing;

/// Read the raw 32-byte symmetric key from a `Multikey` that wraps a symmetric
/// cipher key (e.g. a ChaCha20-Poly1305 key Multikey). This bridges the
/// `Multikey` at-rest encryption infrastructure to the threshold metadata
/// encryption helpers in `multi_sig`.
#[cfg(feature = "chacha20")]
fn extract_meta_key(meta_key: &Multikey) -> Result<Zeroizing<Vec<u8>>, Error> {
    let dv = crate::views::dispatch::dispatch_data_view(meta_key)?;
    let key = dv.key_bytes()?;
    if key.len() != 32 {
        return Err(Error::Threshold(ThresholdError::MetaEncryption(format!(
            "meta key must be 32 bytes, got {}",
            key.len()
        ))));
    }
    Ok(key)
}

/// Without `chacha20` the encrypted disclosure modes are unavailable, so every
/// path that needs the meta key fails here, before any attribute is written;
/// the confidential threshold is never written in plaintext.
#[cfg(not(feature = "chacha20"))]
fn extract_meta_key(_meta_key: &Multikey) -> Result<Zeroizing<Vec<u8>>, Error> {
    Err(meta_encryption_unavailable())
}

#[cfg(not(feature = "chacha20"))]
fn encrypt_threshold_meta(
    _meta: &ThresholdMetadata,
    _key: &[u8],
    _aad: &[u8],
) -> Result<(Vec<u8>, ThresholdMetaCipher), Error> {
    Err(meta_encryption_unavailable())
}

#[cfg(not(feature = "chacha20"))]
fn decrypt_threshold_meta(
    _encrypted: &[u8],
    _cipher_info: &ThresholdMetaCipher,
    _key: &[u8],
    _aad: &[u8],
) -> Result<ThresholdMetadata, Error> {
    Err(meta_encryption_unavailable())
}

#[cfg(not(feature = "chacha20"))]
fn meta_encryption_unavailable() -> Error {
    Error::Threshold(ThresholdError::MetaEncryption(
        "encrypted threshold metadata needs the chacha20 feature".to_string(),
    ))
}

/// Read the disclosure mode from a Multikey. Returns [`ThresholdDisclosure::Full`]
/// if no `ThresholdDisclosure` attribute is present (backward compatible).
pub fn disclosure_mode(mk: &Multikey) -> Result<ThresholdDisclosure, Error> {
    match mk.attributes.get(&AttrId::ThresholdDisclosure) {
        Some(v) => {
            let (mode, _) = ThresholdDisclosure::try_decode_from(v.as_slice())?;
            Ok(mode)
        }
        None => Ok(ThresholdDisclosure::Full),
    }
}

/// Read t and n from a Multikey, decrypting if necessary.
///
/// In Full mode, reads plaintext `Threshold`/`Limit` attributes.
/// In Partial mode, reads `Limit` from plaintext and decrypts `Threshold`.
/// In FullConfidential mode, decrypts both from `EncryptedThresholdMeta`.
///
/// `meta_key` is required for Partial/FullConfidential modes.
pub fn read_threshold_params(
    mk: &Multikey,
    meta_key: Option<&Multikey>,
) -> Result<(usize, usize), Error> {
    let mode = disclosure_mode(mk)?;
    match mode {
        ThresholdDisclosure::Full => {
            let t = mk
                .attributes
                .get(&AttrId::Threshold)
                .ok_or(AttributesError::MissingThreshold)?;
            let n = mk
                .attributes
                .get(&AttrId::Limit)
                .ok_or(AttributesError::MissingLimit)?;
            let t = Varuint::<usize>::try_from(t.as_slice())?.to_inner();
            let n = Varuint::<usize>::try_from(n.as_slice())?.to_inner();
            Ok((t, n))
        }
        ThresholdDisclosure::Partial => {
            let n = mk
                .attributes
                .get(&AttrId::Limit)
                .ok_or(AttributesError::MissingLimit)?;
            let n = Varuint::<usize>::try_from(n.as_slice())?.to_inner();

            let encrypted = mk.attributes.get(&AttrId::EncryptedThresholdMeta).ok_or(
                ThresholdError::MetaEncryption("missing EncryptedThresholdMeta".to_string()),
            )?;
            let cipher_info_bytes = mk.attributes.get(&AttrId::ThresholdMetaCipher).ok_or(
                ThresholdError::MetaEncryption("missing ThresholdMetaCipher".to_string()),
            )?;
            let cipher_info = ThresholdMetaCipher::decode_body(cipher_info_bytes)?;

            let meta_key = meta_key.ok_or(ThresholdError::MissingMetaKey)?;
            let key = extract_meta_key(meta_key)?;

            let aad = threshold_meta_aad(cipher_info.codec()?, None, mode, Some(n));
            let meta = decrypt_threshold_meta(encrypted, &cipher_info, &key, &aad)?;
            let t = meta.threshold.ok_or(ThresholdError::MetaEncryption(
                "threshold not in encrypted metadata".to_string(),
            ))? as usize;
            Ok((t, n))
        }
        ThresholdDisclosure::FullConfidential => {
            let encrypted = mk.attributes.get(&AttrId::EncryptedThresholdMeta).ok_or(
                ThresholdError::MetaEncryption("missing EncryptedThresholdMeta".to_string()),
            )?;
            let cipher_info_bytes = mk.attributes.get(&AttrId::ThresholdMetaCipher).ok_or(
                ThresholdError::MetaEncryption("missing ThresholdMetaCipher".to_string()),
            )?;
            let cipher_info = ThresholdMetaCipher::decode_body(cipher_info_bytes)?;

            let meta_key = meta_key.ok_or(ThresholdError::MissingMetaKey)?;
            let key = extract_meta_key(meta_key)?;

            let aad = threshold_meta_aad(cipher_info.codec()?, None, mode, None);
            let meta = decrypt_threshold_meta(encrypted, &cipher_info, &key, &aad)?;
            let t = meta.threshold.ok_or(ThresholdError::MetaEncryption(
                "threshold not in encrypted metadata".to_string(),
            ))? as usize;
            let n = meta.limit.ok_or(ThresholdError::MetaEncryption(
                "limit not in encrypted metadata".to_string(),
            ))? as usize;
            Ok((t, n))
        }
        _ => Err(Error::Threshold(ThresholdError::MetaEncryption(format!(
            "unsupported disclosure mode: {mode}"
        )))),
    }
}

/// Stamp disclosure attributes onto a Multikey's attribute map.
///
/// This is the single place where the attribute-stamping logic lives, shared
/// between `Builder::with_disclosure()` and `to_disclosure()`.
///
/// # Errors
///
/// Returns every rejection of the stamp: a threshold or limit above
/// `multi_sig::MAX_THRESHOLD_PARTICIPANTS` in any mode, a missing meta key
/// for an encrypted mode, an unavailable meta encryption without the
/// `chacha20` feature, and an AEAD seal failure. A failed call leaves
/// `attributes` unchanged.
pub fn stamp_disclosure_attrs(
    attributes: &mut Attributes,
    mode: ThresholdDisclosure,
    threshold: usize,
    limit: usize,
    meta_key: Option<&Multikey>,
) -> Result<(), Error> {
    // MK-26: the encrypted metadata carries the threshold and the limit in
    // u16 octets, so a value above the participant cap rejects instead of
    // truncating — a truncated claim would read back as another threshold.
    // The cap applies in every mode.
    if threshold > multi_sig::MAX_THRESHOLD_PARTICIPANTS {
        return Err(multi_sig::Error::TooManyParticipants(
            threshold,
            multi_sig::MAX_THRESHOLD_PARTICIPANTS,
        )
        .into());
    }
    if limit > multi_sig::MAX_THRESHOLD_PARTICIPANTS {
        return Err(multi_sig::Error::TooManyParticipants(
            limit,
            multi_sig::MAX_THRESHOLD_PARTICIPANTS,
        )
        .into());
    }

    // MK-26: every check and the encryption complete before the first
    // mutation of the attribute map, so a failed call leaves it as it was.
    match mode {
        ThresholdDisclosure::Full => {
            let t_bytes: Vec<u8> = Varuint(threshold).into();
            let n_bytes: Vec<u8> = Varuint(limit).into();
            attributes.remove(&AttrId::Threshold);
            attributes.remove(&AttrId::Limit);
            attributes.remove(&AttrId::EncryptedThresholdMeta);
            attributes.remove(&AttrId::ThresholdMetaCipher);
            attributes.remove(&AttrId::ThresholdDisclosure);
            attributes.insert(AttrId::Threshold, t_bytes.into());
            attributes.insert(AttrId::Limit, n_bytes.into());
            attributes.insert(
                AttrId::ThresholdDisclosure,
                Zeroizing::new(mode.encode_into()),
            );
        }
        ThresholdDisclosure::Partial => {
            let meta_key = meta_key.ok_or(ThresholdError::MissingMetaKey)?;
            let key = extract_meta_key(meta_key)?;

            // plaintext limit
            let n_bytes: Vec<u8> = Varuint(limit).into();

            // encrypted threshold only
            let meta =
                ThresholdMetadata::threshold_only(u16::try_from(threshold).map_err(|_| {
                    multi_sig::Error::TooManyParticipants(threshold, u16::MAX as usize)
                })?);
            let aad = threshold_meta_aad(Codec::Chacha20Poly1305, None, mode, Some(limit));
            let (ciphertext, cipher_info) = encrypt_threshold_meta(&meta, &key, &aad)?;

            attributes.remove(&AttrId::Threshold);
            attributes.remove(&AttrId::Limit);
            attributes.remove(&AttrId::EncryptedThresholdMeta);
            attributes.remove(&AttrId::ThresholdMetaCipher);
            attributes.remove(&AttrId::ThresholdDisclosure);
            attributes.insert(AttrId::Limit, n_bytes.into());
            attributes.insert(AttrId::EncryptedThresholdMeta, ciphertext.into());
            attributes.insert(
                AttrId::ThresholdMetaCipher,
                cipher_info.encode_body().into(),
            );
            attributes.insert(
                AttrId::ThresholdDisclosure,
                Zeroizing::new(mode.encode_into()),
            );
        }
        ThresholdDisclosure::FullConfidential => {
            let meta_key = meta_key.ok_or(ThresholdError::MissingMetaKey)?;
            let key = extract_meta_key(meta_key)?;

            // encrypted both t and n
            let meta = ThresholdMetadata::new(
                u16::try_from(threshold).map_err(|_| {
                    multi_sig::Error::TooManyParticipants(threshold, u16::MAX as usize)
                })?,
                u16::try_from(limit)
                    .map_err(|_| multi_sig::Error::TooManyParticipants(limit, u16::MAX as usize))?,
            );
            let aad = threshold_meta_aad(Codec::Chacha20Poly1305, None, mode, None);
            let (ciphertext, cipher_info) = encrypt_threshold_meta(&meta, &key, &aad)?;

            attributes.remove(&AttrId::Threshold);
            attributes.remove(&AttrId::Limit);
            attributes.remove(&AttrId::EncryptedThresholdMeta);
            attributes.remove(&AttrId::ThresholdMetaCipher);
            attributes.remove(&AttrId::ThresholdDisclosure);
            attributes.insert(AttrId::EncryptedThresholdMeta, ciphertext.into());
            attributes.insert(
                AttrId::ThresholdMetaCipher,
                cipher_info.encode_body().into(),
            );
            attributes.insert(
                AttrId::ThresholdDisclosure,
                Zeroizing::new(mode.encode_into()),
            );
        }
        _ => {
            return Err(Error::Threshold(ThresholdError::MetaEncryption(format!(
                "unsupported disclosure mode: {mode}"
            ))));
        }
    }
    Ok(())
}

/// The `ThresholdDisclosureView` trait for mode conversion and reading.
pub trait ThresholdDisclosureView {
    /// Get the current disclosure mode. Returns Full if no mode attribute is present.
    fn disclosure_mode(&self) -> Result<ThresholdDisclosure, Error>;

    /// Read t and n, decrypting if necessary. Requires `meta_key` for encrypted modes.
    fn read_threshold_params(&self, meta_key: Option<&Multikey>) -> Result<(usize, usize), Error>;

    /// Convert to a target disclosure mode.
    fn to_disclosure(
        &self,
        target: ThresholdDisclosure,
        meta_key: Option<&Multikey>,
        current_meta_key: Option<&Multikey>,
    ) -> Result<Multikey, Error>;
}

/// Concrete view implementation for any Multikey.
pub struct DisclosureView<'a> {
    mk: &'a Multikey,
}

impl<'a> DisclosureView<'a> {
    /// Create a disclosure view over a Multikey.
    pub fn new(mk: &'a Multikey) -> Self {
        Self { mk }
    }
}

impl<'a> TryFrom<&'a Multikey> for DisclosureView<'a> {
    type Error = Error;

    fn try_from(mk: &'a Multikey) -> Result<Self, Self::Error> {
        Ok(Self { mk })
    }
}

impl<'a> ThresholdDisclosureView for DisclosureView<'a> {
    fn disclosure_mode(&self) -> Result<ThresholdDisclosure, Error> {
        disclosure_mode(self.mk)
    }

    fn read_threshold_params(&self, meta_key: Option<&Multikey>) -> Result<(usize, usize), Error> {
        read_threshold_params(self.mk, meta_key)
    }

    fn to_disclosure(
        &self,
        target: ThresholdDisclosure,
        meta_key: Option<&Multikey>,
        current_meta_key: Option<&Multikey>,
    ) -> Result<Multikey, Error> {
        // read current t/n (decrypting if needed)
        let (t, n) = read_threshold_params(self.mk, current_meta_key)?;

        // clone and stamp new attrs
        let mut new_mk = self.mk.clone();
        stamp_disclosure_attrs(&mut new_mk.attributes, target, t, n, meta_key)?;
        Ok(new_mk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(feature = "bls12-381", not(feature = "chacha20")))]
    use crate::Builder;
    #[cfg(feature = "bls12-381")]
    use crate::ViewBuilder;
    #[cfg(any(feature = "bls12-381", not(feature = "chacha20")))]
    use multi_codec::Codec;

    #[cfg(all(feature = "bls12-381", feature = "chacha20"))]
    fn make_meta_key() -> Multikey {
        let key = generate_meta_key().expect("RNG failure");
        Builder::new(Codec::Chacha20Poly1305)
            .with_key_bytes(&key.as_slice())
            .try_build()
            .unwrap()
    }

    #[cfg(feature = "bls12-381")]
    fn make_share(t: usize, n: usize) -> Multikey {
        Builder::new(Codec::Bls12381G1PrivShare)
            .with_threshold(t)
            .with_limit(n)
            .with_key_bytes(&vec![0u8; 32])
            .try_build()
            .unwrap()
    }

    #[test]
    fn test_disclosure_default() {
        assert_eq!(ThresholdDisclosure::default(), ThresholdDisclosure::Full);
    }

    #[test]
    fn test_disclosure_from_u8() {
        assert_eq!(
            ThresholdDisclosure::try_from(0u8).unwrap(),
            ThresholdDisclosure::Full
        );
        assert_eq!(
            ThresholdDisclosure::try_from(1u8).unwrap(),
            ThresholdDisclosure::Partial
        );
        assert_eq!(
            ThresholdDisclosure::try_from(2u8).unwrap(),
            ThresholdDisclosure::FullConfidential
        );
        assert!(ThresholdDisclosure::try_from(3u8).is_err());
    }

    #[test]
    fn test_disclosure_encode_decode_roundtrip() {
        for mode in [
            ThresholdDisclosure::Full,
            ThresholdDisclosure::Partial,
            ThresholdDisclosure::FullConfidential,
        ] {
            let encoded = mode.encode_into();
            let (decoded, rest) = ThresholdDisclosure::try_decode_from(&encoded).unwrap();
            assert_eq!(mode, decoded);
            assert_eq!(rest.len(), 0);
        }
    }

    #[test]
    fn test_metadata_body_roundtrip() {
        let meta = ThresholdMetadata::new(3, 5);
        let bytes = meta.encode_body();
        let decoded = ThresholdMetadata::decode_body(&bytes).unwrap();
        assert_eq!(meta, decoded);
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = generate_meta_key().expect("RNG failure");
        let meta = ThresholdMetadata::new(3, 5);
        let aad: &[u8] = &[];
        let (ct, info) = encrypt_threshold_meta(&meta, &key, aad).unwrap();
        let decrypted = decrypt_threshold_meta(&ct, &info, &key, aad).unwrap();
        assert_eq!(meta, decrypted);
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn test_encrypt_decrypt_wrong_key() {
        let key1 = generate_meta_key().expect("RNG failure");
        let key2 = generate_meta_key().expect("RNG failure");
        let meta = ThresholdMetadata::new(3, 5);
        let aad: &[u8] = &[];
        let (ct, info) = encrypt_threshold_meta(&meta, &key1, aad).unwrap();
        assert!(decrypt_threshold_meta(&ct, &info, &key2, aad).is_err());
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn test_encrypt_decrypt_tampered() {
        let key = generate_meta_key().expect("RNG failure");
        let meta = ThresholdMetadata::new(3, 5);
        let aad: &[u8] = &[];
        let (mut ct, info) = encrypt_threshold_meta(&meta, &key, aad).unwrap();
        ct[0] ^= 0xFF;
        assert!(decrypt_threshold_meta(&ct, &info, &key, aad).is_err());
    }

    #[cfg(feature = "bls12-381")]
    #[test]
    fn test_read_full_mode() {
        let share = make_share(3, 5);
        let (t, n) = read_threshold_params(&share, None).unwrap();
        assert_eq!(t, 3);
        assert_eq!(n, 5);
    }

    #[cfg(all(feature = "bls12-381", feature = "chacha20"))]
    #[test]
    fn test_convert_full_to_partial_and_back() {
        let share = make_share(3, 5);
        let meta_key = make_meta_key();

        // convert to Partial
        let partial = ViewBuilder::new(&share)
            .disclosure()
            .build()
            .unwrap()
            .to_disclosure(ThresholdDisclosure::Partial, Some(&meta_key), None)
            .unwrap();
        assert_eq!(
            ViewBuilder::new(&partial)
                .disclosure()
                .build()
                .unwrap()
                .disclosure_mode()
                .unwrap(),
            ThresholdDisclosure::Partial
        );

        // read t/n from partial
        let (t, n) = read_threshold_params(&partial, Some(&meta_key)).unwrap();
        assert_eq!(t, 3);
        assert_eq!(n, 5);

        // convert back to Full
        let full = ViewBuilder::new(&partial)
            .disclosure()
            .build()
            .unwrap()
            .to_disclosure(ThresholdDisclosure::Full, None, Some(&meta_key))
            .unwrap();
        assert_eq!(
            ViewBuilder::new(&full)
                .disclosure()
                .build()
                .unwrap()
                .disclosure_mode()
                .unwrap(),
            ThresholdDisclosure::Full
        );
        let (t, n) = read_threshold_params(&full, None).unwrap();
        assert_eq!(t, 3);
        assert_eq!(n, 5);
    }

    #[cfg(all(feature = "bls12-381", feature = "chacha20"))]
    #[test]
    fn test_convert_full_to_full_confidential_and_back() {
        let share = make_share(3, 5);
        let meta_key = make_meta_key();

        // convert to FullConfidential
        let encrypted = ViewBuilder::new(&share)
            .disclosure()
            .build()
            .unwrap()
            .to_disclosure(ThresholdDisclosure::FullConfidential, Some(&meta_key), None)
            .unwrap();
        assert_eq!(
            ViewBuilder::new(&encrypted)
                .disclosure()
                .build()
                .unwrap()
                .disclosure_mode()
                .unwrap(),
            ThresholdDisclosure::FullConfidential
        );

        // read t/n
        let (t, n) = read_threshold_params(&encrypted, Some(&meta_key)).unwrap();
        assert_eq!(t, 3);
        assert_eq!(n, 5);

        // convert back to Full
        let full = ViewBuilder::new(&encrypted)
            .disclosure()
            .build()
            .unwrap()
            .to_disclosure(ThresholdDisclosure::Full, None, Some(&meta_key))
            .unwrap();
        let (t, n) = read_threshold_params(&full, None).unwrap();
        assert_eq!(t, 3);
        assert_eq!(n, 5);
    }

    #[cfg(all(feature = "bls12-381", feature = "chacha20"))]
    #[test]
    fn test_read_encrypted_without_meta_key() {
        let share = make_share(3, 5);
        let meta_key = make_meta_key();
        let encrypted = ViewBuilder::new(&share)
            .disclosure()
            .build()
            .unwrap()
            .to_disclosure(ThresholdDisclosure::FullConfidential, Some(&meta_key), None)
            .unwrap();
        assert!(read_threshold_params(&encrypted, None).is_err());
    }

    #[cfg(feature = "bls12-381")]
    #[test]
    fn test_convert_to_partial_without_meta_key() {
        let share = make_share(3, 5);
        let result = ViewBuilder::new(&share)
            .disclosure()
            .build()
            .unwrap()
            .to_disclosure(ThresholdDisclosure::Partial, None, None);
        assert!(result.is_err());
    }

    /// without `chacha20` the encrypted modes fail and leave the threshold
    /// out of the attributes rather than writing it in plaintext
    #[cfg(not(feature = "chacha20"))]
    #[test]
    fn test_encrypted_disclosure_needs_chacha20() {
        let meta_mk = Builder::new(Codec::Chacha20Poly1305)
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();
        fn unavailable<T>(r: &Result<T, Error>) -> bool {
            matches!(r, Err(Error::Threshold(ThresholdError::MetaEncryption(_))))
        }
        for mode in [
            ThresholdDisclosure::Partial,
            ThresholdDisclosure::FullConfidential,
        ] {
            let mut attrs = Attributes::new();
            let stamped = stamp_disclosure_attrs(&mut attrs, mode, 2, 3, Some(&meta_mk));
            assert!(unavailable(&stamped));
            assert!(!attrs.contains_key(&AttrId::Threshold));
            assert!(!attrs.contains_key(&AttrId::EncryptedThresholdMeta));
        }
        // reading an encrypted share fails the same way
        let mut attrs = Attributes::new();
        attrs.insert(
            AttrId::ThresholdDisclosure,
            Zeroizing::new(ThresholdDisclosure::Partial.encode_into()),
        );
        attrs.insert(AttrId::Limit, Zeroizing::new(Varuint(3usize).into()));
        attrs.insert(AttrId::EncryptedThresholdMeta, Zeroizing::new(vec![0u8; 8]));
        attrs.insert(
            AttrId::ThresholdMetaCipher,
            ThresholdMetaCipher::new(Codec::Chacha20Poly1305, vec![0u8; 12])
                .encode_body()
                .into(),
        );
        let mut share = meta_mk.clone();
        share.attributes = attrs;
        assert!(unavailable(&read_threshold_params(&share, Some(&meta_mk))));
        // a fully confidential share refuses too
        share.attributes.remove(&AttrId::Limit);
        share.attributes.insert(
            AttrId::ThresholdDisclosure,
            Zeroizing::new(ThresholdDisclosure::FullConfidential.encode_into()),
        );
        assert!(unavailable(&read_threshold_params(&share, Some(&meta_mk))));
    }

    /// without `chacha20` the plaintext disclosure mode keeps working
    #[cfg(not(feature = "chacha20"))]
    #[test]
    fn test_full_disclosure_without_chacha20() {
        let mut share = Builder::new(Codec::Chacha20Poly1305)
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();
        stamp_disclosure_attrs(&mut share.attributes, ThresholdDisclosure::Full, 2, 3, None)
            .unwrap();
        assert_eq!(read_threshold_params(&share, None).unwrap(), (2, 3));
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn test_generate_meta_key_is_32_bytes() {
        let key = generate_meta_key().expect("RNG failure");
        assert_eq!(key.len(), 32);
    }

    // ── MK-26 ───────────────────────────────────────────────────────────────

    #[cfg(feature = "chacha20")]
    fn mk26_meta_key() -> Multikey {
        // the module-level `Builder` import is cfg'd on bls12-381 or a build
        // without chacha20; import it here for the shapes that gate this
        // helper on chacha20 alone
        use crate::Builder;

        let key = generate_meta_key().expect("RNG failure");
        Builder::new(Codec::Chacha20Poly1305)
            .with_key_bytes(&key.as_slice())
            .try_build()
            .unwrap()
    }

    /// the participant cap rejects a threshold or limit above it in every
    /// disclosure mode, mapping to the multi-sig `TooManyParticipants` error
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_stamp_rejects_over_cap_values() {
        let meta = mk26_meta_key();
        for (mode, meta_key) in [
            (ThresholdDisclosure::Full, None),
            (ThresholdDisclosure::Partial, Some(&meta)),
            (ThresholdDisclosure::FullConfidential, Some(&meta)),
        ] {
            for (threshold, limit) in [(65539usize, 5usize), (3usize, 65537usize)] {
                let mut attrs = Attributes::new();
                let result = stamp_disclosure_attrs(&mut attrs, mode, threshold, limit, meta_key);
                assert!(
                    matches!(
                        result,
                        Err(Error::Multisig(multi_sig::Error::TooManyParticipants(
                            _,
                            1024
                        )))
                    ),
                    "the cap must reject {mode:?} ({threshold}, {limit}), got {result:?}"
                );
                assert!(
                    attrs.is_empty(),
                    "a failed stamp must leave the map unchanged"
                );
            }
        }
    }

    /// the metadata encoding rejects the exact over-cap boundary the probes
    /// rode, and the exact cap of 1024 accepts in both forms
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_stamp_accepts_exact_cap() {
        use crate::Builder;

        let mut share = Builder::new(Codec::Chacha20Poly1305)
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();
        stamp_disclosure_attrs(
            &mut share.attributes,
            ThresholdDisclosure::Full,
            1024,
            1024,
            None,
        )
        .expect("the exact cap is not over it");
        assert_eq!(read_threshold_params(&share, None).unwrap(), (1024, 1024));

        let meta = mk26_meta_key();
        let mut share = Builder::new(Codec::Chacha20Poly1305)
            .with_key_bytes(&[7u8; 32])
            .try_build()
            .unwrap();
        stamp_disclosure_attrs(
            &mut share.attributes,
            ThresholdDisclosure::FullConfidential,
            1024,
            1024,
            Some(&meta),
        )
        .expect("the exact cap is not over it");
        assert_eq!(
            read_threshold_params(&share, Some(&meta)).unwrap(),
            (1024, 1024)
        );
    }

    /// an encrypted mode without a meta key returns `MissingMetaKey`
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_stamp_rejects_missing_meta_key() {
        for mode in [
            ThresholdDisclosure::Partial,
            ThresholdDisclosure::FullConfidential,
        ] {
            let mut attrs = Attributes::new();
            let result = stamp_disclosure_attrs(&mut attrs, mode, 3, 5, None);
            assert!(
                matches!(
                    result,
                    Err(Error::Threshold(ThresholdError::MissingMetaKey))
                ),
                "an encrypted mode without a meta key must refuse: {result:?}"
            );
            assert!(
                attrs.is_empty(),
                "a failed stamp must leave the map unchanged"
            );
        }
    }

    /// a failed stamp call leaves the caller's attribute map unchanged: every
    /// check and the encryption complete before the first mutation
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_failed_stamp_leaves_map_unchanged() {
        let mut attrs = Attributes::new();
        attrs.insert(AttrId::Threshold, Zeroizing::new(Varuint(9usize).into()));
        attrs.insert(AttrId::Limit, Zeroizing::new(Varuint(7usize).into()));
        attrs.insert(AttrId::KeyData, Zeroizing::new(vec![1u8, 2, 3]));
        attrs.insert(
            AttrId::ThresholdDisclosure,
            Zeroizing::new(ThresholdDisclosure::Full.encode_into()),
        );
        let snapshot = attrs.clone();

        // an in-range Partial call without a meta key fails on the meta key
        let failed = stamp_disclosure_attrs(&mut attrs, ThresholdDisclosure::Partial, 3, 5, None);
        assert!(failed.is_err(), "the call must fail: {failed:?}");
        assert!(
            attrs == snapshot,
            "a failed stamp must leave the map unchanged (len {} vs {})",
            attrs.len(),
            snapshot.len()
        );

        // an over-cap Full call fails on the cap
        let failed = stamp_disclosure_attrs(&mut attrs, ThresholdDisclosure::Full, 65539, 5, None);
        assert!(failed.is_err(), "the call must fail: {failed:?}");
        assert!(
            attrs == snapshot,
            "a failed stamp must leave the map unchanged (len {} vs {})",
            attrs.len(),
            snapshot.len()
        );

        // the still-valid call then stamps as usual
        stamp_disclosure_attrs(&mut attrs, ThresholdDisclosure::Full, 3, 5, None)
            .expect("the stamp succeeds");
        assert_eq!(
            attrs.len(),
            snapshot.len(),
            "one attribute set replaces the old"
        );
    }
}
