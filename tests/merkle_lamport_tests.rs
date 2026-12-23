// SPDX-License-Identifier: Apache-2.0
//! End-to-end merkle-tree Lamport flow: keygen, `sign_advance`, verify,
//! threshold split, share-sign, multi-sig accumulate, combine, verify.

#![cfg(feature = "lamport")]
use multi_codec::Codec;
use multi_key::Builder;
#[cfg(not(feature = "pqc"))]
use multi_key::{Multikey, ViewBuilder};
#[cfg(not(feature = "pqc"))]
use multi_sig::{Multisig, ViewBuilder as SigViewBuilder};

#[cfg(not(feature = "pqc"))]
#[test]
fn test_merkle_sign_advance_and_verify() {
    let mut rng = rand::rng();
    let sk =
        Builder::new_from_random_bytes_with_depth(Codec::LamportMerkleSha2256Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
    let pk = ViewBuilder::new(&sk)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();

    let sv = ViewBuilder::new(&sk).merkle_state().build().unwrap();
    assert_eq!(sv.depth().unwrap(), 1);
    assert_eq!(sv.capacity().unwrap(), 2);
    assert_eq!(sv.remaining_signatures().unwrap(), 2);

    let msg = b"integration merkle message";
    let (ms, advanced) = ViewBuilder::new(&sk)
        .sign()
        .build()
        .unwrap()
        .sign_advance(msg, true, None)
        .unwrap();

    // depth attribute travels on the signature
    assert_eq!(ms.depth(), Some(1));

    ViewBuilder::new(&pk)
        .verify()
        .build()
        .unwrap()
        .verify(&ms, Some(msg))
        .unwrap();

    // advanced key must be persisted and reflect the consumed leaf
    let av = ViewBuilder::new(&advanced).merkle_state().build().unwrap();
    assert_eq!(av.next_index().unwrap(), 1);
    assert_eq!(av.remaining_signatures().unwrap(), 1);

    // roundtrip the advanced key through wire encoding
    let bytes: Vec<u8> = advanced.clone().into();
    let restored = Multikey::try_from(bytes.as_slice()).unwrap();
    assert_eq!(restored, advanced);
    let rv = ViewBuilder::new(&restored).merkle_state().build().unwrap();
    assert_eq!(rv.next_index().unwrap(), 1);
}

#[cfg(not(feature = "pqc"))]
#[test]
fn test_merkle_threshold_split_sign_combine_verify() {
    let mut rng = rand::rng();
    let sk =
        Builder::new_from_random_bytes_with_depth(Codec::LamportMerkleSha3256Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
    let pk = ViewBuilder::new(&sk)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();

    // split 2-of-3
    let shares = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split(2, 3)
        .unwrap();
    assert_eq!(shares.len(), 3);

    let msg = b"threshold integration message";

    // two participants sign (detached) to signature shares
    let sig_shares: Vec<Multisig> = shares
        .iter()
        .take(2)
        .map(|share| {
            let (ms, _adv) = ViewBuilder::new(share)
                .sign()
                .build()
                .unwrap()
                .sign_advance(msg, false, None)
                .unwrap();
            ms
        })
        .collect();

    // accumulate and combine on the multisig
    let mut acc = multi_sig::Builder::new(Codec::LamportMerkleSha3256Sig)
        .with_message_bytes(&msg)
        .try_build()
        .unwrap();
    for share in &sig_shares {
        let next = SigViewBuilder::new(&acc)
            .threshold()
            .build()
            .unwrap()
            .add_share(share)
            .unwrap();
        acc = next;
    }
    assert_eq!(acc.depth(), Some(1));

    let combined = SigViewBuilder::new(&acc)
        .threshold()
        .build()
        .unwrap()
        .combine()
        .unwrap();
    assert_eq!(combined.depth(), Some(1));

    // verify under the tree-root public key
    ViewBuilder::new(&pk)
        .verify()
        .build()
        .unwrap()
        .verify(&combined, Some(msg))
        .unwrap();
}

#[test]
fn test_merkle_builder_depth_validation() {
    let mut rng = rand::rng();
    for bad in [0u8, 4, 255] {
        assert!(
            Builder::new_from_random_bytes_with_depth(
                Codec::LamportMerkleSha2256Priv,
                bad,
                &mut rng
            )
            .is_err(),
            "depth {bad} must be rejected"
        );
    }
}
