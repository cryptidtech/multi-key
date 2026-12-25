// SPDX-License-Identifier: Apache-2.0
//! The caller entropy of the recovery split and the seeded builder mint:
//! identically-seeded generators make `split_with_rng` and
//! `Builder::new_from_random_bytes_with_depth` reproducible, and a seeded
//! recombination still verifies.
#![cfg(feature = "lamport")]

use multi_codec::Codec;
use multi_key::{Builder, Multikey, ThresholdView, ViewBuilder};
use multi_sig::ViewBuilder as SigViewBuilder;
use rand::SeedableRng;
use rand::rngs::StdRng;

/// The encoded share material of a split, as each share's wire bytes.
fn encoded(shares: &[Multikey]) -> Vec<Vec<u8>> {
    shares.iter().map(Vec::from).collect()
}

/// Two splits of one plain Lamport key with two identically-seeded
/// generators produce identical share material.
#[test]
fn test_seeded_split_same_seed_same_shares_lamport() {
    let sk = Builder::new_from_random_bytes(Codec::LamportSha3512Priv, &mut rand::rng())
        .unwrap()
        .try_build()
        .unwrap();
    let shares_a = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(42))
        .unwrap();
    let shares_b = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(42))
        .unwrap();
    assert_eq!(shares_a.len(), 3);
    assert_eq!(encoded(&shares_a), encoded(&shares_b));
}

/// Two splits of one merkle-Lamport key with two identically-seeded
/// generators produce identical share material.
#[test]
fn test_seeded_split_same_seed_same_shares_merkle_lamport() {
    let sk = Builder::new_from_random_bytes_with_depth(
        Codec::LamportMerkleSha3512Priv,
        1,
        &mut rand::rng(),
    )
    .unwrap()
    .try_build()
    .unwrap();
    let shares_a = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(42))
        .unwrap();
    let shares_b = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(42))
        .unwrap();
    assert_eq!(shares_a.len(), 3);
    assert_eq!(encoded(&shares_a), encoded(&shares_b));
}

/// A split made with a seeded generator recombines into a signature the
/// original plain Lamport public key verifies.
#[test]
fn test_seeded_split_recombines_to_valid_signature_lamport() {
    let sk = Builder::new_from_random_bytes(Codec::LamportSha3512Priv, &mut rand::rng())
        .unwrap()
        .try_build()
        .unwrap();
    let pk = ViewBuilder::new(&sk)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();
    let shares = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(42))
        .unwrap();

    let msg = b"seeded recovery split";
    let sig_shares: Vec<multi_sig::Multisig> = shares
        .iter()
        .take(2)
        .map(|share| {
            ViewBuilder::new(share)
                .sign()
                .build()
                .unwrap()
                .sign_advance(msg, false, None)
                .unwrap()
                .0
        })
        .collect();

    let mut acc = multi_sig::Builder::new(Codec::LamportSha3512Sig)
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
    let combined = SigViewBuilder::new(&acc)
        .threshold()
        .build()
        .unwrap()
        .combine()
        .unwrap();
    ViewBuilder::new(&pk)
        .verify()
        .build()
        .unwrap()
        .verify(&combined, Some(msg))
        .unwrap();
}

/// A split made with a seeded generator recombines into a signature the
/// original merkle-Lamport public key verifies.
#[test]
fn test_seeded_split_recombines_to_valid_signature_merkle_lamport() {
    let sk = Builder::new_from_random_bytes_with_depth(
        Codec::LamportMerkleSha3512Priv,
        1,
        &mut rand::rng(),
    )
    .unwrap()
    .try_build()
    .unwrap();
    let pk = ViewBuilder::new(&sk)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();
    let shares = ViewBuilder::new(&sk)
        .threshold()
        .build()
        .unwrap()
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(42))
        .unwrap();

    let msg = b"seeded recovery split";
    let sig_shares: Vec<multi_sig::Multisig> = shares
        .iter()
        .take(2)
        .map(|share| {
            let (ms, _advanced) = ViewBuilder::new(share)
                .sign()
                .build()
                .unwrap()
                .sign_advance(msg, false, None)
                .unwrap();
            ms
        })
        .collect();

    let mut acc = multi_sig::Builder::new(Codec::LamportMerkleSha3512Sig)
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
    let combined = SigViewBuilder::new(&acc)
        .threshold()
        .build()
        .unwrap()
        .combine()
        .unwrap();
    ViewBuilder::new(&pk)
        .verify()
        .build()
        .unwrap()
        .verify(&combined, Some(msg))
        .unwrap();
}

/// Two merkle-tree builder mints with identically-seeded generators produce
/// identical key encodes, and a different seed changes the key.
#[test]
fn test_seeded_builder_mint_is_deterministic() {
    let codec = Codec::LamportMerkleBlake3512Priv;
    let first = Builder::new_from_random_bytes_with_depth(codec, 1, &mut StdRng::seed_from_u64(7))
        .unwrap()
        .try_build()
        .unwrap();
    let second = Builder::new_from_random_bytes_with_depth(codec, 1, &mut StdRng::seed_from_u64(7))
        .unwrap()
        .try_build()
        .unwrap();
    assert_eq!(Vec::from(&first), Vec::from(&second));

    let third = Builder::new_from_random_bytes_with_depth(codec, 1, &mut StdRng::seed_from_u64(8))
        .unwrap()
        .try_build()
        .unwrap();
    assert_ne!(Vec::from(&third), Vec::from(&first));
}

/// The new trait method stays callable through a boxed view: the trait is
/// object-safe, and the override answers through the vtable.
#[test]
fn test_threshold_view_object_safe_split_with_rng() {
    let sk = Builder::new_from_random_bytes_with_depth(
        Codec::LamportMerkleSha3512Priv,
        1,
        &mut rand::rng(),
    )
    .unwrap()
    .try_build()
    .unwrap();
    let view: Box<dyn ThresholdView> = ViewBuilder::new(&sk).threshold().build().unwrap();

    let shares = view
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(11))
        .unwrap();
    assert_eq!(shares.len(), 3);

    // the caller's generator drives the mint, so the same seed through the
    // same boxed view reports the same shares
    let again = view
        .split_with_rng(2, 3, &mut StdRng::seed_from_u64(11))
        .unwrap();
    assert_eq!(encoded(&shares), encoded(&again));
}
