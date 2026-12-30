// SPDX-License-Identifier: Apache-2.0
//! Shared AEAD helper functions for the KEM and ECDH seal/open operations.

use crate::{error::SealError, mk::encode_varbytes_into};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use multi_codec::Codec;
use multi_trait::EncodeIntoBuffer;
use zeroize::Zeroizing;

/// Derive an AEAD key from a shared secret using HKDF-SHA512.
#[cfg(any(
    feature = "curve25519",
    feature = "deprecated",
    feature = "frodokem",
    feature = "hqc",
    feature = "ml-kem",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1",
    feature = "sntrup"
))]
pub(crate) fn derive_aead_key(
    shared_secret: &[u8],
    info: &[u8],
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(None, shared_secret);
    let mut okm = Zeroizing::new(vec![0u8; key_len]);
    hk.expand(info, &mut okm)
        .map_err(|e| SealError::KeyDerivationFailed(e.to_string()))?;
    Ok(okm)
}

/// Return the symmetric key size in bytes for the given AEAD codec.
pub(crate) fn key_size(codec: Codec) -> Result<usize, SealError> {
    match codec {
        Codec::Chacha20Poly1305 => Ok(32),
        Codec::Xchacha20Poly1305 => Ok(32),
        Codec::AesGcm256 => Ok(32),
        Codec::AesGcm128 => Ok(16),
        _ => Err(SealError::UnsupportedAeadCodec(codec)),
    }
}

/// Return the nonce size in bytes for the given AEAD codec.
pub(crate) fn nonce_size(codec: Codec) -> Result<usize, SealError> {
    match codec {
        Codec::Chacha20Poly1305 => Ok(12),
        Codec::Xchacha20Poly1305 => Ok(24),
        Codec::AesGcm256 => Ok(12),
        Codec::AesGcm128 => Ok(12),
        _ => Err(SealError::UnsupportedAeadCodec(codec)),
    }
}

/// Encrypt plaintext with the given AEAD codec and key.
/// Returns `(nonce, ciphertext_with_tag)`.
#[allow(deprecated)]
pub(crate) fn aead_seal(
    codec: Codec,
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), SealError> {
    let ns = nonce_size(codec)?;
    let mut nonce_bytes = vec![0u8; ns];
    crate::rng::os_fill(&mut nonce_bytes).map_err(SealError::RngFailure)?;

    let ct = match codec {
        Codec::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?;
            cipher
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?
        }
        Codec::Xchacha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?;
            cipher
                .encrypt(
                    chacha20poly1305::XNonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?
        }
        Codec::AesGcm256 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?;
            cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?
        }
        Codec::AesGcm128 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?;
            cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| SealError::AeadSealFailed(e.to_string()))?
        }
        _ => return Err(SealError::UnsupportedAeadCodec(codec)),
    };

    Ok((nonce_bytes, ct))
}

/// Decrypt ciphertext with the given AEAD codec, key, and nonce.
///
/// The sealed-header nonce is attacker-controlled wire data: the AEAD crates'
/// `Nonce::from_slice` panics on any unexpected length (MK-19), so the open
/// compares the nonce length against the codec's expected size first and
/// refuses a difference as an error. Every seal/open path of the crate funnels
/// through this function, so no caller needs its own guard.
#[allow(deprecated)]
pub(crate) fn aead_open(
    codec: Codec,
    key: &[u8],
    nonce: &[u8],
    ct_tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let ns = nonce_size(codec)?;
    if nonce.len() != ns {
        return Err(SealError::InvalidFormat(format!(
            "AEAD nonce length {}, expected {}",
            nonce.len(),
            ns
        )));
    }
    let pt = match codec {
        Codec::Chacha20Poly1305 => {
            let cipher =
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| SealError::AeadOpenFailed)?;
            cipher
                .decrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload { msg: ct_tag, aad },
                )
                .map_err(|_| SealError::AeadOpenFailed)?
        }
        Codec::Xchacha20Poly1305 => {
            let cipher =
                XChaCha20Poly1305::new_from_slice(key).map_err(|_| SealError::AeadOpenFailed)?;
            cipher
                .decrypt(
                    chacha20poly1305::XNonce::from_slice(nonce),
                    Payload { msg: ct_tag, aad },
                )
                .map_err(|_| SealError::AeadOpenFailed)?
        }
        Codec::AesGcm256 => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| SealError::AeadOpenFailed)?;
            cipher
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    Payload { msg: ct_tag, aad },
                )
                .map_err(|_| SealError::AeadOpenFailed)?
        }
        Codec::AesGcm128 => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| SealError::AeadOpenFailed)?;
            cipher
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    Payload { msg: ct_tag, aad },
                )
                .map_err(|_| SealError::AeadOpenFailed)?
        }
        _ => return Err(SealError::UnsupportedAeadCodec(codec)),
    };

    Ok(Zeroizing::new(pt))
}

/// Encode the AEAD part of a sealed message:
/// `[aead_codec Codec][nonce Varbytes][ct+tag Varbytes]`. ECDH views carry the
/// ephemeral public key outside this blob.
#[cfg(any(
    feature = "curve25519",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1"
))]
pub(crate) fn encode_sealed(aead_codec: Codec, nonce: &[u8], ct_tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_sealed_into(&mut out, aead_codec, nonce, ct_tag);
    out
}

/// Encode a KEM-sealed message:
/// `[kem_ct Varbytes][aead_codec Codec][nonce Varbytes][ct+tag Varbytes]`.
#[cfg(any(
    feature = "deprecated",
    feature = "frodokem",
    feature = "hqc",
    feature = "ml-kem",
    feature = "rsa",
    feature = "sntrup"
))]
pub(crate) fn encode_kem_sealed(
    kem_ct: &[u8],
    aead_codec: Codec,
    nonce: &[u8],
    ct_tag: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varbytes_into(&mut out, kem_ct);
    encode_sealed_into(&mut out, aead_codec, nonce, ct_tag);
    out
}

/// Encode a hybrid X25519 + KEM sealed message:
/// `[ephemeral_x25519_pub Varbytes][kem_ct Varbytes][nonce Varbytes][ct+tag Varbytes]`.
/// The AEAD codec is fixed by the hybrid codec, so it is not encoded.
#[cfg(all(
    feature = "curve25519",
    any(
        feature = "deprecated",
        feature = "frodokem",
        feature = "ml-kem",
        feature = "sntrup"
    )
))]
pub(crate) fn encode_hybrid_sealed(
    ephemeral_pub: &[u8],
    kem_ct: &[u8],
    nonce: &[u8],
    ct_tag: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    for field in [ephemeral_pub, kem_ct, nonce, ct_tag] {
        encode_varbytes_into(&mut out, field);
    }
    out
}

fn encode_sealed_into(out: &mut Vec<u8>, aead_codec: Codec, nonce: &[u8], ct_tag: &[u8]) {
    u64::from(aead_codec).encode_into_buffer(out);
    encode_varbytes_into(out, nonce);
    encode_varbytes_into(out, ct_tag);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aead_roundtrip_chacha20() {
        let key = [0x42u8; 32];
        let plaintext = b"hello world";
        let (nonce, ct) = aead_seal(Codec::Chacha20Poly1305, &key, plaintext, b"").unwrap();
        let pt = aead_open(Codec::Chacha20Poly1305, &key, &nonce, &ct, b"").unwrap();
        assert_eq!(plaintext.as_slice(), pt.as_slice());
    }

    #[test]
    fn test_aead_roundtrip_xchacha20() {
        let key = [0x42u8; 32];
        let plaintext = b"hello world";
        let (nonce, ct) = aead_seal(Codec::Xchacha20Poly1305, &key, plaintext, b"").unwrap();
        let pt = aead_open(Codec::Xchacha20Poly1305, &key, &nonce, &ct, b"").unwrap();
        assert_eq!(plaintext.as_slice(), pt.as_slice());
    }

    #[test]
    fn test_aead_roundtrip_aes256() {
        let key = [0x42u8; 32];
        let plaintext = b"hello world";
        let (nonce, ct) = aead_seal(Codec::AesGcm256, &key, plaintext, b"").unwrap();
        let pt = aead_open(Codec::AesGcm256, &key, &nonce, &ct, b"").unwrap();
        assert_eq!(plaintext.as_slice(), pt.as_slice());
    }

    #[test]
    fn test_aead_roundtrip_aes128() {
        let key = [0x42u8; 16];
        let plaintext = b"hello world";
        let (nonce, ct) = aead_seal(Codec::AesGcm128, &key, plaintext, b"").unwrap();
        let pt = aead_open(Codec::AesGcm128, &key, &nonce, &ct, b"").unwrap();
        assert_eq!(plaintext.as_slice(), pt.as_slice());
    }

    #[test]
    fn test_aead_tampered_ciphertext_fails() {
        let key = [0x42u8; 32];
        let plaintext = b"hello world";
        let (nonce, mut ct) = aead_seal(Codec::Chacha20Poly1305, &key, plaintext, b"").unwrap();
        ct[0] ^= 0xff; // tamper
        assert!(aead_open(Codec::Chacha20Poly1305, &key, &nonce, &ct, b"").is_err());
    }

    #[cfg(any(
        feature = "curve25519",
        feature = "deprecated",
        feature = "frodokem",
        feature = "hqc",
        feature = "ml-kem",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "secp256k1",
        feature = "sntrup"
    ))]
    #[test]
    fn test_hkdf_derive() {
        let secret = [0xabu8; 32];
        let key = derive_aead_key(&secret, b"test", 32).unwrap();
        assert_eq!(key.len(), 32);
        // derive again with same inputs => same output
        let key2 = derive_aead_key(&secret, b"test", 32).unwrap();
        assert_eq!(key.as_slice(), key2.as_slice());
    }

    /// the sealed-message encoders produce the documented wire layout
    #[cfg(all(
        feature = "curve25519",
        any(
            feature = "deprecated",
            feature = "frodokem",
            feature = "ml-kem",
            feature = "sntrup"
        )
    ))]
    #[test]
    fn test_sealed_wire_layout() {
        let mut tail: Vec<u8> = crate::payload::codec_body(Codec::Chacha20Poly1305);
        tail.extend_from_slice(&[1, 4, 2, 5, 6]);
        assert_eq!(encode_sealed(Codec::Chacha20Poly1305, &[4], &[5, 6]), tail);
        let mut kem = vec![2, 8, 9];
        kem.extend_from_slice(&tail);
        assert_eq!(
            encode_kem_sealed(&[8, 9], Codec::Chacha20Poly1305, &[4], &[5, 6]),
            kem
        );
        assert_eq!(
            encode_hybrid_sealed(&[1], &[2, 3], &[4], &[5, 6]),
            vec![1, 1, 2, 2, 3, 1, 4, 2, 5, 6]
        );
    }

    // ── MK-19 ───────────────────────────────────────────────────────────────

    /// Open with the nonce rewritten to `len` bytes and expect `InvalidFormat`.
    ///
    /// The sealed-header nonce is attacker-controlled wire data; the AEAD
    /// crates' `Nonce::from_slice` panics on any unexpected length, so the
    /// open path must refuse a wrong length as an error before it reaches the
    /// cipher (MK-19).
    fn open_bad_nonce(codec: Codec, key: &[u8], nonce: &[u8], ct: &[u8], len: usize) {
        let mut bad = nonce.to_vec();
        bad.resize(len, 0);
        let result = aead_open(codec, key, &bad, ct, b"mk19-aad");
        assert!(
            matches!(result, Err(SealError::InvalidFormat(_))),
            "nonce length {len} for {codec:?} must refuse with InvalidFormat, got {result:?}"
        );
    }

    /// A nonce of length 0, n-1, and n+1 is rejected for ChaCha20Poly1305.
    #[test]
    fn test_nonce_length_rejected_chacha20poly1305() {
        let key = [0x42u8; 32];
        let (nonce, ct) = aead_seal(Codec::Chacha20Poly1305, &key, b"payload", b"aad").unwrap();
        for len in [0, 11, 13] {
            open_bad_nonce(Codec::Chacha20Poly1305, &key, &nonce, &ct, len);
        }
    }

    /// A nonce of length 0, n-1, and n+1 is rejected for XChaCha20Poly1305.
    #[test]
    fn test_nonce_length_rejected_xchacha20poly1305() {
        let key = [0x42u8; 32];
        let (nonce, ct) = aead_seal(Codec::Xchacha20Poly1305, &key, b"payload", b"aad").unwrap();
        for len in [0, 23, 25] {
            open_bad_nonce(Codec::Xchacha20Poly1305, &key, &nonce, &ct, len);
        }
    }

    /// A nonce of length 0, n-1, and n+1 is rejected for Aes256Gcm.
    #[test]
    fn test_nonce_length_rejected_aesgcm256() {
        let key = [0x42u8; 32];
        let (nonce, ct) = aead_seal(Codec::AesGcm256, &key, b"payload", b"aad").unwrap();
        for len in [0, 11, 13] {
            open_bad_nonce(Codec::AesGcm256, &key, &nonce, &ct, len);
        }
    }

    /// A nonce of length 0, n-1, and n+1 is rejected for Aes128Gcm.
    #[test]
    fn test_nonce_length_rejected_aesgcm128() {
        let key = [0x42u8; 16];
        let (nonce, ct) = aead_seal(Codec::AesGcm128, &key, b"payload", b"aad").unwrap();
        for len in [0, 11, 13] {
            open_bad_nonce(Codec::AesGcm128, &key, &nonce, &ct, len);
        }
    }

    /// The control case: every codec still opens a correctly-sized sealed
    /// nonce, so the rejections above stay length-specific.
    #[test]
    fn test_nonce_length_control_accepts_exact() {
        for codec in [
            Codec::Chacha20Poly1305,
            Codec::Xchacha20Poly1305,
            Codec::AesGcm256,
            Codec::AesGcm128,
        ] {
            let key = vec![0x42u8; key_size(codec).unwrap()];
            let (nonce, ct) = aead_seal(codec, &key, b"control", b"aad").unwrap();
            assert_eq!(nonce.len(), nonce_size(codec).unwrap());
            let pt = aead_open(codec, &key, &nonce, &ct, b"aad").unwrap();
            assert_eq!(pt.as_slice(), b"control");
        }
    }
}
