// SPDX-License-Identifier: Apache-2.0
//! Binding a Multisig's codec to the verifying key.
use crate::{Error, error::VerifyError};
use multi_codec::Codec;
use multi_sig::Multisig;
use multi_util::CodecInfo;

/// Rejects `multisig` unless its codec is `expected`, the codec the view's
/// sign path produces for the verifying key.
///
/// Verification otherwise depends only on the key and the signature bytes, so
/// a valid signature whose codec was rewritten to another structurally
/// compatible codec would still verify.
pub(crate) fn check_signature_codec(multisig: &Multisig, expected: Codec) -> Result<(), Error> {
    let found = multisig.codec();
    if found == expected {
        Ok(())
    } else {
        Err(VerifyError::UnexpectedSignatureCodec(found).into())
    }
}

/// Helpers for the per-view wrong-codec tests. Compiled when some view's
/// wrong-codec test is: the XMSS one sits behind `slow-tests`.
#[cfg(all(
    test,
    any(
        feature = "bls12-381",
        feature = "curve25519",
        feature = "fn-dsa",
        feature = "lamport",
        feature = "mayo",
        feature = "ml-dsa",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "rsa",
        feature = "secp256k1",
        feature = "slh-dsa",
        feature = "slow-tests"
    )
))]
pub(crate) mod test_util {
    use super::*;
    use crate::{Builder, Multikey, ViewBuilder};
    use multi_trait::TryDecodeFrom;

    /// the message every wrong-codec test signs; 32 bytes because XEdDSA
    /// signs only 32-byte challenges
    pub(crate) const MSG: &[u8] = &[0x5a; 32];

    /// `sig` re-encoded with its codec replaced by `codec`; every other field
    /// is kept byte for byte
    fn with_codec(sig: &Multisig, codec: Codec) -> Multisig {
        let bytes = Vec::<u8>::from(sig);
        let (sigil, rest) = Codec::try_decode_from(&bytes).unwrap();
        let (_, rest) = Codec::try_decode_from(rest).unwrap();
        let mut forged = Vec::<u8>::from(sigil);
        forged.extend(Vec::<u8>::from(codec));
        forged.extend_from_slice(rest);
        Multisig::try_from(forged.as_slice()).unwrap()
    }

    /// `sig` verifies under `pk`; the same signature with its codec rewritten
    /// to `wrong` fails with [`VerifyError::UnexpectedSignatureCodec`]
    pub(crate) fn assert_rejects_forged_codec(pk: &Multikey, sig: &Multisig, wrong: Codec) {
        let verifier = ViewBuilder::new(pk).verify().build().unwrap();
        verifier.verify(sig, Some(MSG)).unwrap();
        let forged = with_codec(sig, wrong);
        let result = verifier.verify(&forged, Some(MSG));
        assert!(
            matches!(
                result,
                Err(Error::Verify(VerifyError::UnexpectedSignatureCodec(found))) if found == wrong
            ),
            "{} accepted {wrong}: {result:?}",
            pk.codec
        );
    }

    /// sign with a fresh `priv_codec` key, then check that the signature with
    /// its codec rewritten to `wrong` is rejected
    pub(crate) fn assert_rejects_signature_codec(
        priv_codec: Codec,
        scheme: Option<u8>,
        wrong: Codec,
    ) {
        let sk = Builder::new_from_random_bytes(priv_codec, &mut rand::rng())
            .unwrap()
            .try_build()
            .unwrap();
        let pk = ViewBuilder::new(&sk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let sig = ViewBuilder::new(&sk)
            .sign()
            .build()
            .unwrap()
            .sign(MSG, false, scheme)
            .unwrap();
        assert_rejects_forged_codec(&pk, &sig, wrong);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// only the expected codec passes, and the error carries the codec found
    #[test]
    fn test_check_signature_codec() {
        let sig = multi_sig::ms::Builder::new(Codec::EddsaMsig)
            .with_signature_bytes(&[0u8; 64])
            .try_build()
            .unwrap();
        assert!(check_signature_codec(&sig, Codec::EddsaMsig).is_ok());
        assert!(matches!(
            check_signature_codec(&sig, Codec::XeddsaMsig),
            Err(Error::Verify(VerifyError::UnexpectedSignatureCodec(
                Codec::EddsaMsig
            )))
        ));
    }
}
