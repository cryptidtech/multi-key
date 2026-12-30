// SPDX-License-Identifier: Apache-2.0
//! FrodoKEM AES/SHAKE helper — inlined from the former bs-frodokem wrapper.
//!
//! Keys and ciphertexts are passed as raw byte slices; shared secrets are
//! returned as `Vec<u8>` wrapped in [`zeroize::Zeroizing`].
use frodo_kem_rs::Algorithm;
use zeroize::Zeroizing;

/// Compile-time check that the foreign decryption key implements `Zeroize`
/// and `ZeroizeOnDrop`, so the zeroizing borrow below wipes the key material
/// and the type's drop behavior is pinned at build time.
const fn assert_zeroize_on_drop<T: zeroize::Zeroize + zeroize::ZeroizeOnDrop>() {}
const _: fn() = assert_zeroize_on_drop::<frodo_kem_rs::DecryptionKey>;

/// Keypair generation from the caller-injectable fallible entropic source: a
/// failing seed source is `Err`, never the unwrap panic of the former
/// `UnwrapErr(SysRng)` generator. The borrowed decryption key is zeroized
/// before its bytes are copied.
fn keypair_with(
    alg: Algorithm,
    src: &mut impl rand::TryCryptoRng,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let mut rng = crate::rng::seed_csrng(src)?;
    let (ek, dk) = alg.generate_keypair(&mut rng);
    let dk = Zeroizing::new(dk);
    Ok((ek.as_ref().to_vec(), Zeroizing::new(dk.as_ref().to_vec())))
}

/// Encapsulation from the caller-injectable fallible entropic source; a
/// failing seed source is `Err`, never a hidden draw.
fn encap_with(
    alg: Algorithm,
    pub_key_bytes: &[u8],
    src: &mut impl rand::TryCryptoRng,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let mut rng = crate::rng::seed_csrng(src)?;
    let ek = alg
        .encryption_key_from_bytes(pub_key_bytes)
        .map_err(|e| e.to_string())?;
    let (ct, ss) = alg
        .encapsulate_with_rng(&ek, &mut rng)
        .map_err(|e| e.to_string())?;
    Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
}

fn keypair(alg: Algorithm) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair_with(alg, &mut rand::rngs::SysRng)
}

fn encap(alg: Algorithm, pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap_with(alg, pub_key_bytes, &mut rand::rngs::SysRng)
}

fn decap(
    alg: Algorithm,
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let dk = Zeroizing::new(
        alg.decryption_key_from_bytes(secret_key_bytes)
            .map_err(|e| e.to_string())?,
    );
    let ct = alg
        .ciphertext_from_bytes(ciphertext_bytes)
        .map_err(|e| e.to_string())?;
    let (ss, _msg) = alg.decapsulate(&dk, &ct).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(ss.as_ref().to_vec()))
}

pub fn public_from_private(alg: Algorithm, secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let dk = Zeroizing::new(
        alg.decryption_key_from_bytes(secret_key_bytes)
            .map_err(|e| e.to_string())?,
    );
    Ok(alg
        .encryption_key_from_decryption_key(&dk)
        .map_err(|e| e.to_string())?
        .as_ref()
        .to_vec())
}

// ── FrodoKEM-640-AES ────────────────────────────────────────────────────────

pub fn keypair_640aes() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair(Algorithm::FrodoKem640Aes)
}

pub fn encap_640aes(pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap(Algorithm::FrodoKem640Aes, pub_key_bytes)
}

pub fn decap_640aes(
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    decap(
        Algorithm::FrodoKem640Aes,
        secret_key_bytes,
        ciphertext_bytes,
    )
}

pub fn public_from_private_640aes(secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    public_from_private(Algorithm::FrodoKem640Aes, secret_key_bytes)
}

// ── FrodoKEM-976-AES ────────────────────────────────────────────────────────

pub fn keypair_976aes() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair(Algorithm::FrodoKem976Aes)
}

pub fn encap_976aes(pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap(Algorithm::FrodoKem976Aes, pub_key_bytes)
}

pub fn decap_976aes(
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    decap(
        Algorithm::FrodoKem976Aes,
        secret_key_bytes,
        ciphertext_bytes,
    )
}

pub fn public_from_private_976aes(secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    public_from_private(Algorithm::FrodoKem976Aes, secret_key_bytes)
}

// ── FrodoKEM-1344-AES ───────────────────────────────────────────────────────

pub fn keypair_1344aes() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair(Algorithm::FrodoKem1344Aes)
}

pub fn encap_1344aes(pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap(Algorithm::FrodoKem1344Aes, pub_key_bytes)
}

pub fn decap_1344aes(
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    decap(
        Algorithm::FrodoKem1344Aes,
        secret_key_bytes,
        ciphertext_bytes,
    )
}

pub fn public_from_private_1344aes(secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    public_from_private(Algorithm::FrodoKem1344Aes, secret_key_bytes)
}

// ── FrodoKEM-640-SHAKE ──────────────────────────────────────────────────────

pub fn keypair_640shake() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair(Algorithm::FrodoKem640Shake)
}

pub fn encap_640shake(pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap(Algorithm::FrodoKem640Shake, pub_key_bytes)
}

pub fn decap_640shake(
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    decap(
        Algorithm::FrodoKem640Shake,
        secret_key_bytes,
        ciphertext_bytes,
    )
}

pub fn public_from_private_640shake(secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    public_from_private(Algorithm::FrodoKem640Shake, secret_key_bytes)
}

// ── FrodoKEM-976-SHAKE ──────────────────────────────────────────────────────

pub fn keypair_976shake() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair(Algorithm::FrodoKem976Shake)
}

pub fn encap_976shake(pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap(Algorithm::FrodoKem976Shake, pub_key_bytes)
}

pub fn decap_976shake(
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    decap(
        Algorithm::FrodoKem976Shake,
        secret_key_bytes,
        ciphertext_bytes,
    )
}

pub fn public_from_private_976shake(secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    public_from_private(Algorithm::FrodoKem976Shake, secret_key_bytes)
}

// ── FrodoKEM-1344-SHAKE ─────────────────────────────────────────────────────

pub fn keypair_1344shake() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    keypair(Algorithm::FrodoKem1344Shake)
}

pub fn encap_1344shake(pub_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    encap(Algorithm::FrodoKem1344Shake, pub_key_bytes)
}

pub fn decap_1344shake(
    secret_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    decap(
        Algorithm::FrodoKem1344Shake,
        secret_key_bytes,
        ciphertext_bytes,
    )
}

pub fn public_from_private_1344shake(secret_key_bytes: &[u8]) -> Result<Vec<u8>, String> {
    public_from_private(Algorithm::FrodoKem1344Shake, secret_key_bytes)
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

    /// FrodoKEM key generation from a failing seed source must be an error.
    #[test]
    fn keypair_with_reports_a_failing_generator() {
        let err = keypair_with(Algorithm::FrodoKem640Aes, &mut FailingSource)
            .expect_err("a failing entropy source must surface as an error");
        assert!(err.contains("failing test entropy source"));
    }

    /// FrodoKEM encapsulation from a failing seed source must be an error.
    #[test]
    fn encap_with_reports_a_failing_generator() {
        let err = encap_with(Algorithm::FrodoKem640Aes, &[0u8; 16], &mut FailingSource)
            .expect_err("a failing entropy source must surface as an error");
        assert!(err.contains("failing test entropy source"));
    }
}
