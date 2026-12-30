// SPDX-License-Identifier: Apache-2.0
//! Fallible OS-RNG plumbing shared by key generation, sealing, signing and
//! threshold helpers (MK-24 and X2).
//!
//! Before this module existed, production sites either called the
//! thread-local generator `rand::rng()` directly, or — for the SLH-DSA and
//! FrodoKEM helpers — hard-unwrapped the OS entropy source with
//! `rand_core::UnwrapErr(getrandom::SysRng)`, a panic path whenever the OS
//! entropy source fails. This module collapses both patterns onto one
//! fallible seam:
//!
//! - [`seed_os_csrng`] and [`seed_csrng`] build a [`rand::rngs::StdRng`]
//!   from a `rand::TryCryptoRng` source. Production passes the OS entropy
//!   source `rand::rngs::SysRng`; tests pass an injectable failing source.
//!   A source failure surfaces as `Err`, never as a panic.
//! - [`os_fill`] fills short buffers (AEAD nonces, BLS time-lock
//!   identifiers) from a freshly seeded CSPRNG over the same channel.
//! - The `fn-dsa` key generator and signing implementation take a
//!   `rand_core 0.6` `RngCore`; [`fn_dsa_csrng`] adapts the library's
//!   `rand 0.10` generators to those traits, so no view constructs
//!   `rand_core_06::OsRng` itself.
//!
//! Views seed with [`seed_os_csrng`] and map any failure onto their context
//! error: `SealError::RngFailure`, `SignError::RngFailure`,
//! `ConversionsError::SecretKeyFailure`, or the caller's own error type.

use rand::SeedableRng;
use rand::rngs::StdRng;

/// Seed a CSPRNG from the OS entropy source, fallibly.
///
/// The returned `StdRng` is infallible after construction, so every
/// downstream foreign-CSPRNG call keeps its interface while the *seed*
/// boundary reports entropy failure as `Err`.
#[inline]
pub(crate) fn seed_os_csrng() -> Result<StdRng, String> {
    seed_csrng(&mut rand::rngs::SysRng)
}

/// Seed a CSPRNG from a caller- (or test-) provided fallible crypto source.
///
/// This is the injectable seam: the failing-generator tests substitute a
/// source whose every draw fails and expect the mapped error.
#[inline]
pub(crate) fn seed_csrng<R>(src: &mut R) -> Result<StdRng, String>
where
    R: rand::TryCryptoRng + ?Sized,
{
    StdRng::try_from_rng(src).map_err(|e| e.to_string())
}

/// Fill `dst` from a freshly seeded OS-driven CSPRNG (nonces, identifiers).
///
/// Fails when the OS entropy source cannot seed the generator.
#[inline]
pub(crate) fn os_fill(dst: &mut [u8]) -> Result<(), String> {
    use rand::RngExt;
    let mut csrng = seed_os_csrng()?;
    csrng.fill(dst);
    Ok(())
}

// ── fn-dsa: `rand 0.10` → `rand_core 0.6` RNG bridge ────────────────────────

/// Adapter from a `rand 0.10` generator to the `rand_core 0.6` `RngCore`
/// and `CryptoRng` traits required by the `fn-dsa` key generator and
/// signing implementation.
///
/// The adapter borrows the seeded (or caller-provided) generator, so every
/// draw the `fn-dsa` code makes comes from the same source the other
/// generator consumers see, preserving deterministic-seeding contracts.
#[cfg(feature = "fn-dsa")]
pub(crate) struct FnDsaCsrng<'a, R: rand::Rng + ?Sized> {
    src: &'a mut R,
}

/// Wrap a `rand 0.10` generator for the `fn-dsa` trait surface.
#[cfg(feature = "fn-dsa")]
#[inline]
pub(crate) fn fn_dsa_csrng<R: rand::Rng + ?Sized>(src: &mut R) -> FnDsaCsrng<'_, R> {
    FnDsaCsrng { src }
}

#[cfg(feature = "fn-dsa")]
impl<R: rand::Rng + ?Sized> rand_core_06::RngCore for FnDsaCsrng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.src.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.src.next_u64()
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.src.fill_bytes(dst);
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.src.fill_bytes(dst);
        Ok(())
    }
}

#[cfg(feature = "fn-dsa")]
impl<R: rand::Rng + ?Sized> rand_core_06::CryptoRng for FnDsaCsrng<'_, R> {}

// ── tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt;
    use rand::Rng;

    /// A crypto-rng-typed generator whose every draw fails (X2/MK-24).
    #[derive(Debug)]
    struct FailingSource;

    /// The error `FailingSource` reports.
    #[derive(Debug)]
    struct FailingSourceError;

    impl fmt::Display for FailingSourceError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

    /// X2: seeding from a failing generator is an `Err` carrying the
    /// source's message, not an unwrap.
    #[test]
    fn failing_generator_seeding_is_an_error() {
        let error = seed_csrng(&mut FailingSource).expect_err("the failing source must fail");
        assert!(
            error.contains("failing test entropy source"),
            "error text must carry the source message: {error}"
        );
    }

    /// X2: the OS seam produces a working generator on this machine and
    /// `os_fill` fills from it.
    #[test]
    fn os_csrng_seeds_and_fills() {
        let mut csrng = seed_os_csrng().expect("OS entropy is available in tests");
        let mut buffer = [0u8; 16];
        os_fill(&mut buffer).expect("OS fill succeeds");
        let _ = rand::TryRng::try_next_u32(&mut csrng).expect("infallible after seeding");
        let _ = rand::TryRng::try_next_u64(&mut csrng).expect("infallible after seeding");
    }

    /// X2: the fn-dsa bridge delegates draws to the seeded generator
    /// (determinism contract of the key-generation arms).
    #[cfg(feature = "fn-dsa")]
    #[test]
    fn fn_dsa_bridge_delegates_draws() {
        let mut direct = StdRng::from_seed([42u8; 32]);
        let mut bridged_src = StdRng::from_seed([42u8; 32]);
        let mut bridged = fn_dsa_csrng(&mut bridged_src);
        assert_eq!(
            rand_core_06::RngCore::next_u32(&mut bridged),
            direct.next_u32(),
            "next_u32 must delegate to the source"
        );
        assert_eq!(
            rand_core_06::RngCore::next_u64(&mut bridged),
            direct.next_u64(),
            "next_u64 must delegate to the source"
        );
        let mut bridged_fill = [0u8; 8];
        rand_core_06::RngCore::fill_bytes(&mut bridged, &mut bridged_fill);
        let mut direct_fill = [0u8; 8];
        direct.fill_bytes(&mut direct_fill);
        assert_eq!(bridged_fill, direct_fill, "fill_bytes must delegate");
    }
}
