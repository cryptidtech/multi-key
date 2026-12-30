[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)][CRYPTID]
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)][PROVENANCE]
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)][MULTIFORMATS]
![](https://github.com/cryptidtech/multi-key/actions/workflows/rust.yml/badge.svg)

# Multi-Key

A Rust implementation of the [multiformats][MULTIFORMATS] [multikey specification][MULTIKEY] and [nonce specification][NONCE]. The published crate is **`multi-key`**. Depend on it as `multi-key = "7.0"` in `Cargo.toml`. Import it as `multi_key` in Rust, for example `use multi_key::Builder;`.

## Current Status

This implementation of the multikey specification supports an extensive set of public key and secret key cryptography keys. These span classical, post-quantum, and hybrid schemes:

- **Classical signing** — Ed25519, secp256k1, NIST P-256/P-384/P-521, RSA-2048/3072/4096,
  and BLS12-381 G1/G2.
- **Post-quantum signing** — FN-DSA, ML-DSA, MAYO, and SLH-DSA (all parameter sets).
- **Key encapsulation / key agreement** — X25519, ML-KEM, sntrup, Classic McEliece
  (deprecated; behind the `deprecated` feature), FrodoKEM, HQC, and the BLS12-381
  TimeCrypt pairing-based KEM.
- **Hybrid signing** — combinations of Ed25519 or BLS12-381 G1 with a PQ signing scheme.
- **Hybrid KEMs** — combinations of X25519 with a PQ KEM.
- **Secret-key / symmetric** — ChaCha20-Poly1305 keys.

See the [Supported Key Formats](#supported-key-formats) section below for the exhaustive list of codecs.

Each algorithm and curve sits behind its own [Cargo feature](#cargo-features), all on by default except the deprecated Classic McEliece (`deprecated`). With `default-features = false` the crate pulls in no algorithm crate and provides only the `Multikey` type, its attributes, the view traits, and `ViewBuilder`.

This implementation supports encrypting and decrypting keys at rest with ChaCha20-Poly1305 AEAD. The keys are derived via the bcrypt PBKDF from a preimage. A legacy bare-ChaCha20 fallback is honored on decrypt so older keystores continue to work. Re-encrypting upgrades them to the authenticated AEAD format.

KEM-based message encryption uses `SealView` and `OpenView` with a choice of four AEAD codecs (ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-128, AES-GCM-256). HKDF-SHA512 derives the AEAD key from the KEM shared secret.

For threshold cryptography, this implementation supports three mechanisms:

1. **BLS12-381 Shamir splitting** of G1/G2 keys, including threshold signing and verifying.
2. **Distributed Key Generation (DKG)** threshold shares for Ed25519, P-256, P-384, secp256k1, BLS12-381, and Ed448, with an authenticated threshold marker bundle (TSIG-1).
3. A generic **`keysplit`** module that provides verifiable Feldman VSS for ECC keys, gf256 byte-sharing for RSA and all PQ and hybrid keys, and a dual mode (gf256 + Feldman) for Ed25519 and X25519.

This crate also supports converting to and from SSH format keys with the [`ssh-key`][SSHKEY] crate. This gives full OpenSSH compatibility for reading OpenSSH serialized keys and converting them to Multi-Key format. This includes non-standard SSH key protocols such as secp256k1 and BLS12-381 G1/G2 keys. These use the [RFC 4251][RFC4251] standard for "additional algorithms" names with the `@multikey` domain suffix. See the [SSH Key Conversions](#ssh-key-conversions) section for the full table.

For the technical details of the design of the multikey or nonce format, refer to the specifications linked above.

## Introduction

This is a Rust implementation of a multicodec format for cryptographic keys. The design of the format is intentionally abstract. It supports any kind of cryptographic key in any state (for example, encrypted or unencrypted). The format is a container of key material with abstract, algorithm-specific views and a generic, self-describing data storage format.

Every piece of data in the serialized Multi-Key object either has a known fixed size or a self-describing variable size. Software that processes these objects does not need to support all encryption algorithms to calculate the size of the serialized object and skip over it.

## Supported Key Formats

The tables below enumerate every key codec supported by this crate. Each algorithm has
`Pub` (public key) and `Priv` (private key) variants unless otherwise noted. The codec
identifiers come from the [multicodec][MULTICODEC] registry and are surfaced as
`multi_codec::Codec` variants.

### Classical Signing

| Algorithm | Codecs | Notes |
|---|---|---|
| Ed25519 | `Ed25519Pub` / `Ed25519Priv` | Ed25519 signatures |
| secp256k1 | `Secp256K1Pub` / `Secp256K1Priv` | ECDSA over secp256k1 |
| NIST P-256 | `P256Pub` / `P256Priv` | ECDSA + ECDH |
| NIST P-384 | `P384Pub` / `P384Priv` | ECDSA + ECDH |
| NIST P-521 | `P521Pub` / `P521Priv` | ECDSA + ECDH |
| RSA-2048 | `Rsa2048Pub` / `Rsa2048Priv` | RSA-SHA256 signatures |
| RSA-3072 | `Rsa3072Pub` / `Rsa3072Priv` | RSA-SHA256 signatures |
| RSA-4096 | `Rsa4096Pub` / `Rsa4096Priv` | RSA-SHA256 signatures |
| BLS12-381 G1 | `Bls12381G1Pub` / `Bls12381G1Priv` | BLS signatures on G1; also a TimeCrypt KEM |
| BLS12-381 G2 | `Bls12381G2Pub` / `Bls12381G2Priv` | BLS signatures on G2; also a TimeCrypt KEM |

### Post-Quantum Signing

| Algorithm | Codecs | Parameter sets |
|---|---|---|
| FN-DSA | `FnDsa512Pub`/`Priv`, `FnDsa1024Pub`/`Priv` | 512, 1024 |
| ML-DSA | `Mldsa65Pub`/`Priv`, `Mldsa87Pub`/`Priv` | 65, 87 |
| MAYO | `Mayo1Pub`/`Priv`, `Mayo2Pub`/`Priv`, `Mayo3Pub`/`Priv`, `Mayo5Pub`/`Priv` | 1, 2, 3, 5 |
| SLH-DSA | `SlhdsaSha2128FPub`/`Priv`, `SlhdsaSha2128SPub`/`Priv`, `SlhdsaSha2192FPub`/`Priv`, `SlhdsaSha2192SPub`/`Priv`, `SlhdsaSha2256FPub`/`Priv`, `SlhdsaSha2256SPub`/`Priv`, `SlhdsaShake128FPub`/`Priv`, `SlhdsaShake128SPub`/`Priv`, `SlhdsaShake192FPub`/`Priv`, `SlhdsaShake192SPub`/`Priv`, `SlhdsaShake256FPub`/`Priv`, `SlhdsaShake256SPub`/`Priv` | 12 sets: SHA-2/SHAKE × 128/192/256 × F/S |

### Deprecated Algorithms

Classic McEliece (the `Mceliece348864Pub`/`Priv` codecs) and the X25519-McEliece-348864 hybrid are **deprecated**. Do not use them in new designs; use ML-KEM (`ml-kem`), FrodoKEM (`frodokem`), or the X25519-ML-KEM-768 and X25519-FrodoKEM-640 hybrids instead.

**Why.** Classic McEliece rests on the assumption that, given only the public key (a random basis of a secret binary Goppa code), no one can correct errors efficiently. Until recently the best key-recovery attack was brute force with support splitting, at over 2^3000 even for the smallest parameter set. During 2026 a series of structural attacks changed that:

- Hemmert and Wiemers of Germany's Federal Office for Information Security (BSI) gave a higher-order-vanishing distinguisher for Goppa codes (CRYPTO 2026), and Hemmert turned it into a key-recovery attack ([ePrint 2026/1339](https://eprint.iacr.org/2026/1339)).
- Ghoshal, Ishai, Jain, and Sun gave a distinguisher with claimed quasi-polynomial complexity, estimated at 2^120 to 2^124 operations for the parameter sets BSI recommends, and a heuristic key recovery at 2^140 to 2^148 ([ePrint 2026/1630](https://eprint.iacr.org/2026/1630)).
- Weis claims an improved key recovery at 2^99 to 2^102 operations for those sets ([ePrint 2026/1984](https://eprint.iacr.org/2026/1984)).
- Saarinen recovered the keys of previously unsolved TII McEliece challenges, including TII-252 and TII-254 ([ePrint 2026/1778](https://eprint.iacr.org/2026/1778), [ePrint 2026/1986](https://eprint.iacr.org/2026/1986); recovered keys in [tii-solved](https://github.com/mjosaarinen/tii-solved)).

On 29 September 2026 BSI advised that Classic McEliece should no longer be used in new developments or when planning new cryptographic applications, and pointed to FrodoKEM, ML-KEM, and (once standardized) HQC instead ([BSI note](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf)). BSI also notes that most of these results are preprints still under review, that none yet gives a practical attack on the parameter sets it recommends, and that a hybrid with a classical scheme still keeps at least the classical scheme's security. It expects to revise its guidance in early 2027. The 348864 set this crate implements is the smallest Classic McEliece parameter set.

The McEliece views compile only with the `deprecated` cargo feature and are excluded from the default build. Stored McEliece multikeys still decode in default builds, but `Builder::new_from_random_bytes` fails for McEliece codecs with `UnsupportedCodec`.

### KEMs / Key Agreement

| Algorithm | Codecs | Notes |
|---|---|---|
| X25519 | `X25519Pub` / `X25519Priv` | ECDH; returns ephemeral public key from `seal` |
| ML-KEM | `Mlkem768Pub`/`Priv`, `Mlkem1024Pub`/`Priv` | 768, 1024 |
| sntrup | `Sntrup761Pub`/`Priv`, `Sntrup857Pub`/`Priv`, `Sntrup953Pub`/`Priv`, `Sntrup1013Pub`/`Priv`, `Sntrup1277Pub`/`Priv` | 761, 857, 953, 1013, 1277 |
| Deprecated Classic McEliece | `Mceliece348864Pub` / `Mceliece348864Priv` | 348864; behind the `deprecated` feature |
| FrodoKEM | `FrodoKem640AesPub`/`Priv`, `FrodoKem976AesPub`/`Priv`, `FrodoKem1344AesPub`/`Priv`, `FrodoKem640ShakePub`/`Priv`, `FrodoKem976ShakePub`/`Priv`, `FrodoKem1344ShakePub`/`Priv` | 640/976/1344 × AES/SHAKE |
| HQC | `Hqc128Pub`/`Priv`, `Hqc192Pub`/`Priv`, `Hqc256Pub`/`Priv` | 128, 192, 256; FIPS 207 (draft) via `hqc-kem` pinned to `=0.1.0-rc.3`; the private key is the full decapsulation key in the reference FIPS 207 initial-public-draft encoding, which may need migration at the final standard |
| BLS12-381 TimeCrypt | (uses the G1/G2 codecs above) | Pairing-based KEM built into the BLS views |

### Hybrid Signing (Classical + Post-Quantum)

| Hybrid | Codecs | Components |
|---|---|---|
| Ed25519-MAYO2 | `Ed25519Mayo2Pub` / `Ed25519Mayo2Priv` | Ed25519 + MAYO-2 |
| Ed25519-ML-DSA-65 | `Ed25519Mldsa65Pub` / `Ed25519Mldsa65Priv` | Ed25519 + ML-DSA-65 |
| Ed25519-FN-DSA-512 | `Ed25519Fndsa512Pub` / `Ed25519Fndsa512Priv` | Ed25519 + FN-DSA-512 |
| BLS12-381-G1-ML-DSA-65 | `Bls12381G1Mldsa65Pub` / `Bls12381G1Mldsa65Priv` | BLS G1 + ML-DSA-65 |
| BLS12-381-G1-FN-DSA-512 | `Bls12381G1Fndsa512Pub` / `Bls12381G1Fndsa512Priv` | BLS G1 + FN-DSA-512 |
| BLS12-381-G1-MAYO-1 | `Bls12381G1Mayo1Pub` / `Bls12381G1Mayo1Priv` | BLS G1 + MAYO-1 |
| BLS12-381-G1-MAYO-2 | `Bls12381G1Mayo2Pub` / `Bls12381G1Mayo2Priv` | BLS G1 + MAYO-2 |

### Hybrid KEMs (Classical + Post-Quantum)

| Hybrid | Codecs | Components |
|---|---|---|
| X25519-sntrup761 | `X25519Sntrup761Pub` / `X25519Sntrup761Priv` | X25519 + sntrup761 |
| X25519-ML-KEM-768 | `X25519Mlkem768Pub` / `X25519Mlkem768Priv` | X25519 + ML-KEM-768 |
| X25519-FrodoKEM-640 | `X25519Frodokem640AesPub`/`Priv`, `X25519Frodokem640ShakePub`/`Priv` | X25519 + FrodoKEM-640 (AES/SHAKE) |
| Deprecated X25519-McEliece-348864 | `X25519Mceliece348864Pub` / `X25519Mceliece348864Priv` | X25519 + Classic McEliece 348864; behind the `deprecated` feature |

### Threshold Key Shares

| Mechanism | Codecs | Notes |
|---|---|---|
| BLS12-381 Shamir shares | `Bls12381G1PubShare`/`PrivShare`, `Bls12381G2PubShare`/`PrivShare` | Split/combine via `ThresholdView`; threshold sign/verify |
| DKG threshold shares | `Ed25519ThreshPubShare`/`PrivShare`, `P256ThreshPubShare`/`PrivShare`, `P384ThreshPubShare`/`PrivShare`, `Secp256K1ThreshPubShare`/`PrivShare`, `Bls12381ThreshPubShare`/`PrivShare`, `Ed448ThreshPubShare`/`PrivShare` | DKG metadata via `ThresholdKeyView`; authenticated marker (TSIG-1) |
| Generic `keysplit` shares | `KeySplitShare` | Feldman VSS (ECC), gf256 byte-sharing (RSA + PQ + hybrids), dual mode (Ed25519/X25519) |

### Symmetric

| Algorithm | Codec | Notes |
|---|---|---|
| ChaCha20-Poly1305 | `Chacha20Poly1305` | Used both for at-rest Multi-Key encryption and as a symmetric key codec |

## Views on the Multi-Key Data

To provide an abstract interface to cryptographic keys for all algorithms, this crate gives "views" on the Multi-Key data. These are read-only abstract interfaces to the Multi-Key attributes with implementations for different supporting algorithms.

The set of views provides generic access to the general attributes (`multi_key::AttrView`) of the Multi-Key, the key data (`multi_key::DataView`), and views on the KDF attributes (`multi_key::KdfAttrView`) and cipher attributes (`multi_key::CipherAttrView`) for encrypted Multi-Keys. For algorithms that support threshold operations, there is a threshold attributes view (`multi_key::ThresholdAttrView`) and a higher-level DKG metadata view (`multi_key::ThresholdKeyView`).

For operations you can do with a Multi-Key, there is:

- a cipher view (`multi_key::CipherView`) for encrypting and decrypting a Multi-Key at rest,
- a conversion view (`multi_key::ConvView`) for converting the Multi-Key to other formats (for example, to and from SSH key format, and secret keys to public keys),
- a fingerprint view (`multi_key::FingerprintView`) for getting a key fingerprint with a given hashing codec,
- a KDF view (`multi_key::KdfView`) for generating cipher keys for use by a cipher view to encrypt or decrypt the Multi-Key,
- a seal view (`multi_key::SealView`) and open view (`multi_key::OpenView`) for KEM-based message encryption and decryption,
- a threshold view (`multi_key::ThresholdView`) for key splitting and combining keys,
- a sign view (`multi_key::SignView`) and verify view (`multi_key::VerifyView`) for creating and verifying [`Multisig`][MULTISIG] digital signatures.

Two additional modules provide threshold functionality outside the view traits:

- `multi_key::keysplit` — generic verifiable threshold key splitting (Feldman VSS, gf256, dual) exposed as free `split`, `combine`, and `verify_share` functions.
- `multi_key::threshold_marker` — DKG marker stamping and reading and TSIG-1 marker authentication, including the `MarkerView` trait and `threshold_kind` and `threshold_params` helpers.

Operations that seem to mutate the Multi-Key (for example, encrypt, decrypt, convert) in fact do a copy-on-write (CoW) operation. They return a new Multi-Key with the mutation applied.

### Creating Views

Views are created through the builder-pattern `multi_key::ViewBuilder`
(re-exported at the crate root and in the prelude). Select a view kind
fluently, then build:

```rust
use multi_key::{Builder, ViewBuilder};
use multi_codec::Codec;

let mut rng = rand::rng();
let mk = Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
    .unwrap()
    .try_build()
    .unwrap();

// sign a message and verify it
let signer = ViewBuilder::new(&mk).sign().build().unwrap();
let sig = signer.sign(b"message", false, None).unwrap();
let verifier = ViewBuilder::new(&mk).verify().build().unwrap();
verifier.verify(&sig, Some(b"message")).unwrap();
```

The 15 kinds that need no second key all follow this shape: `attr`,
`cipher_attr`, `data`, `kdf_attr`, `threshold_attr`, `threshold_key`,
`conv`, `fingerprint`, `sign`, `verify`, `seal`, `open`, `threshold`,
`disclosure`, and `merkle_state`. The `cipher` and `kdf` kinds attach the
second key their dispatch reads. A view borrows its Multikey, so keep the
Multikey alive while the view is in use:

```rust
// encrypt/decrypt the Multi-Key at rest
let encrypter = ViewBuilder::new(&mk).cipher(&cipher_key).build()?;
let encrypted = encrypter.encrypt()?;

// derive a cipher key from a passphrase
let kdf = ViewBuilder::new(&mk).kdf(&kdf_key).build()?;
let derived = kdf.derive_key(b"passphrase")?;
```

### Custom Protocol Keys

A custom protocol key (sigil-0) carries the `Codec::Identity` codec with the `AlgorithmName` attribute (code 27, the protocol name) and the `KeyType` attribute (code 28, one raw byte) from [provenance-specifications][PROVENANCE]. The `KeyType` byte convention is absent or 0 for public keys and 1 for secret keys. Custom keys have no built-in views, so `ViewBuilder` dispatches them to caller-supplied local-codec factories registered with `with_local_codec`. Different custom protocols share the `Codec::Identity` codec, so a factory identifies the key's protocol through the `AlgorithmName` attribute (not through the codec):

```rust
use multi_key::{AttrId, Builder, Error, SignView, ViewBuilder};
use multi_codec::Codec;
use multi_sig::Multisig;

let mk = Builder::new(Codec::Identity)
    .with_key_bytes(b"my-custom-key-material".as_slice())
    .with_algorithm_name("my-protocol")
    .with_key_type(1) // 1 = secret key
    .try_build()
    .unwrap();

struct MyProtocolSign {
    algorithm: String,
}

impl SignView for MyProtocolSign {
    fn sign(&self, _: &[u8], _: bool, _: Option<u8>) -> Result<Multisig, Error> {
        Err(Error::UnsupportedAlgorithm(format!("{} sign", self.algorithm)))
    }
}

// the factory builds a MyProtocolSign for the key it is handed. a real
// factory for several protocols sharing Identity reads the AlgorithmName
// attribute from the passed-in key and branches on it, serving only its
// own protocol.
let signer = ViewBuilder::new(&mk)
    .sign()
    .with_local_codec(Codec::Identity, |key| {
        let name = key
            .attributes
            .get(&AttrId::AlgorithmName)
            .ok_or_else(|| Error::UnsupportedAlgorithm("AlgorithmName missing".into()))?;
        Ok(Box::new(MyProtocolSign {
            algorithm: String::from_utf8_lossy(name).into_owned(),
        }))
    })
    .build()
    .unwrap();
```

Built-in views always win: a factory registered for a standard codec whose built-in view exists is never consulted. A repeat `with_local_codec` call for the same kind and codec replaces the earlier factory. Factory errors propagate unchanged. The `disclosure` kind is codec-independent (its view applies to every key), so a factory registered for that kind is never consulted.

## SSH Key Conversions

This crate converts to and from the SSH key format with the [`ssh-key`][SSHKEY] crate. Standard SSH algorithms are handled natively. Non-standard algorithms use the [RFC 4251][RFC4251] "additional algorithms" mechanism with an `ssh_key::Algorithm::Other` opaque key and an algorithm name ending in the literal `@multikey` suffix. This is a wire-format identifier, distinct from the crate name.

### Native SSH algorithms (no `@multikey` suffix)

| Algorithm | SSH algorithm name |
|---|---|
| Ed25519 | `ssh-ed25519` |
| ECDSA P-256 | `ecdsa-sha2-nistp256` |
| ECDSA P-384 | `ecdsa-sha2-nistp384` |
| ECDSA P-521 | `ecdsa-sha2-nistp521` |

### Custom `@multikey` algorithms (opaque SSH keys)

| Algorithm | SSH algorithm name |
|---|---|
| secp256k1 | `secp256k1@multikey` |
| BLS12-381 G1 | `bls12_381-g1@multikey` |
| BLS12-381 G1 share | `bls12_381-g1-share@multikey` |
| BLS12-381 G2 | `bls12_381-g2@multikey` |
| BLS12-381 G2 share | `bls12_381-g2-share@multikey` |
| RSA-2048/3072/4096 | `rsa-sha256@multikey` |
| ML-DSA-65 | `ml-dsa-65@multikey` |
| ML-DSA-87 | `ml-dsa-87@multikey` |
| FN-DSA-512 | `fn-dsa-512@multikey` |
| FN-DSA-1024 | `fn-dsa-1024@multikey` |
| MAYO-1 | `mayo-1@multikey` |
| MAYO-2 | `mayo-2@multikey` |
| MAYO-3 | `mayo-3@multikey` |
| MAYO-5 | `mayo-5@multikey` |
| SLH-DSA SHA-2 128f | `slh-dsa-sha2-128f@multikey` |
| SLH-DSA SHA-2 128s | `slh-dsa-sha2-128s@multikey` |
| SLH-DSA SHA-2 192f | `slh-dsa-sha2-192f@multikey` |
| SLH-DSA SHA-2 192s | `slh-dsa-sha2-192s@multikey` |
| SLH-DSA SHA-2 256f | `slh-dsa-sha2-256f@multikey` |
| SLH-DSA SHA-2 256s | `slh-dsa-sha2-256s@multikey` |
| SLH-DSA SHAKE 128f | `slh-dsa-shake-128f@multikey` |
| SLH-DSA SHAKE 128s | `slh-dsa-shake-128s@multikey` |
| SLH-DSA SHAKE 192f | `slh-dsa-shake-192f@multikey` |
| SLH-DSA SHAKE 192s | `slh-dsa-shake-192s@multikey` |
| SLH-DSA SHAKE 256f | `slh-dsa-shake-256f@multikey` |
| SLH-DSA SHAKE 256s | `slh-dsa-shake-256s@multikey` |

The import direction (`Builder::new_from_ssh_public_key` and `Builder::new_from_ssh_private_key`) supports all of the algorithms above.

### Key types that do not support SSH conversion

All KEM-only and hybrid key types explicitly reject SSH conversion and return `UnsupportedAlgorithm`. These include X25519, ML-KEM, all sntrup sizes, Classic McEliece (deprecated), all FrodoKEM variants, all HQC levels, the BLS12-381 TimeCrypt KEM, and all hybrid signing and hybrid KEM schemes.

## Threshold Operations

### BLS12-381 Shamir Splitting

`ThresholdView::split(threshold, limit)` splits a `Bls12381G1Priv` or `Bls12381G2Priv` into `Bls12381G1PrivShare` or `Bls12381G2PrivShare` shares with `blsful`'s `SecretKey::split`. Shares are recombined with `combine`. Threshold signing and verifying is supported on the share codecs. Requires `2 <= threshold <= limit <= 255`.

### DKG Threshold Shares

The DKG share codecs (`Ed25519Thresh*`, `P256Thresh*`, `P384Thresh*`, `Secp256K1Thresh*`, `Bls12381Thresh*`, `Ed448Thresh*`) carry DKG metadata attributes (`DkgThreshold`, `DkgLimit`, `DkgIdentifier`, `DkgGroupPublicKey`, `DkgOwnerId`). The `ThresholdKeyView` trait exposes `group_pubkey()`, `is_threshold_key()`, `participant_count()`, `threshold()`, and `owner_vlad()`. The `threshold_marker` module stamps and authenticates a marker bundle (TSIG-1) with a controller signing key via `sign_marker` and `verify_marker`.

### Generic `keysplit` Module

`multi_key::keysplit` provides scheme-aware verifiable threshold splitting for any key type as free functions (`split`, `combine`, `verify_share`) that produce `KeySplitShare` Multi-Keys:

- **Feldman VSS** — secp256k1, P-256/P-384/P-521, BLS12-381 G1/G2 (verifiable, with
  commitments).
- **gf256 byte-sharing** — RSA and all PQ families (ML-DSA, ML-KEM, SLH-DSA, FN-DSA, MAYO,
  sntrup, FrodoKEM, HQC, Classic McEliece (deprecated)) and all hybrids.
- **Dual mode** — Ed25519 and X25519: a gf256 share of the 32-byte seed (exact restore)
  plus a Feldman scalar share (threshold-signing-ready).

## Threshold Confidentiality

By default, threshold `t` and share count `n` are stored as **plaintext** attributes on every key share. Any observer of a share learns the threshold parameters. This crate supports three configurable disclosure modes that control the confidentiality of `t` and `n`. These apply to BLS12-381 Shamir shares and the generic `keysplit` module.

### Disclosure Modes

| Mode | `t` (threshold) | `n` (limit) | Who sees `t` | Who sees `n` |
|---|---|---|---|---|
| `Full` (default, 0) | plaintext attribute | plaintext attribute | everyone | everyone |
| `Partial` (1) | encrypted (AEAD) | plaintext attribute | key-holder only | everyone (auditable) |
| `FullConfidential` (2) | encrypted (AEAD) | encrypted (AEAD) | key-holder only | key-holder only |

The encrypted values are sealed with **ChaCha20-Poly1305 AEAD**. They are stored as a CBOR-encoded `ThresholdMetadata` blob in `AttrId::EncryptedThresholdMeta`. The cipher parameters (codec and nonce) are recorded in `AttrId::ThresholdMetaCipher` so the blob is self-describing for decryption. A separate **meta key** (a 32-byte symmetric `Multikey` with `Codec::Chacha20Poly1305`) is required to encrypt and decrypt the metadata.

### When to Use Each Mode

- **`Full`** — Use when `t` and `n` are not sensitive. This is the default. It is backward-compatible with all existing shares. It is appropriate for open governance systems where the threshold structure is public knowledge.

- **`Partial`** — Use when the total number of participants `n` should be auditable (for example, for governance transparency) but the threshold `t` should be hidden from share holders and observers. Hiding `t` means an adversary who compromises some shares does not know how many more they need to reconstruct the key. The `meta_key` is required to read `t`. The value `n` is freely readable.

- **`FullConfidential`** — Use when both `t` and `n` must be kept secret. An observer who sees a share cannot determine the group size or how many shares are needed. This is the strongest confidentiality mode. The `meta_key` is required to read both `t` and `n`.

### Trade-offs

| Consideration | Full | Partial | FullConfidential |
|---|---|---|---|
| Backward compatible | yes | yes (attribute defaults to Full if absent) | yes |
| Observer learns `t` | yes | no | no |
| Observer learns `n` | yes | yes | no |
| Requires `meta_key` | no | for reading `t` | for reading `t` and `n` |
| Auditable `n` | yes | yes | no |
| Risk if `meta_key` lost | n/a | `t` irrecoverable | `t` and `n` irrecoverable |
| Performance overhead | none | negligible (AEAD on ~10 bytes) | negligible |

**Key management risk.** Losing the `meta_key` makes `t` (Partial) or both `t` and `n` (FullConfidential) irrecoverable. This prevents key combination. The `meta_key` should be stored or backed up with the existing at-rest encryption mechanisms. You can always convert back to `Full` mode (with the `meta_key`) before you lose it.

**DKG note.** DKG threshold values (`t` and `n`) are inherently known to all participants because they are agreed during the DKG ceremony. The confidentiality modes do not apply to DKG shares. A `to_disclosure()` call on a DKG share returns an error. Future work could add "hidden threshold DKG" where participants do not know `t`. That requires protocol-level changes (FROST-style), not just encoding changes.

### Creating Shares with a Disclosure Mode

There are three ways to produce shares in a given disclosure mode:

**1. Direct creation via `split_with_disclosure()`:**

```rust
use multi_key::{Builder, ViewBuilder, ThresholdDisclosure};

let meta_key = multi_key::generate_meta_key().expect("RNG failure");
let meta_mk = Builder::new(Codec::Chacha20Poly1305)
    .with_key_bytes(&meta_key.as_slice())
    .try_build()?;

// BLS Shamir split with FullConfidential disclosure
let shares = ViewBuilder::new(&mk).threshold().build()?
    .split_with_disclosure(3, 5,
        ThresholdDisclosure::FullConfidential, Some(&meta_mk))?;
```

**2. Builder construction:**

```rust
let share = Builder::new(Codec::Bls12381G2PrivShare)
    .with_disclosure(ThresholdDisclosure::Partial, Some(&meta_mk), 3, 5)?
    .with_identifier(&identifier)
    .with_key_bytes(&key_bytes)
    .try_build()?;
```

**3. Convert an existing share:**

```rust
let encrypted = ViewBuilder::new(&share).disclosure().build()?
    .to_disclosure(ThresholdDisclosure::FullConfidential, Some(&meta_mk), None)?;
```

### Reading Threshold Parameters from Encrypted Shares

Use `read_threshold_params()` with the `meta_key` to decrypt `t` and `n`:

```rust
let (t, n) = ViewBuilder::new(&encrypted).disclosure().build()?
    .read_threshold_params(Some(&meta_mk))?;
```

### Combining Encrypted Shares

```rust
let combined = ViewBuilder::new(&mk).threshold().build()?
    .combine_with_meta(Some(&meta_mk))?;
```

The generic `keysplit` module carries no disclosure-mode variants: `split_with_disclosure()` and `combine_with_meta()` are `ThresholdView` methods, and the module's free functions record no `t`/`n` attributes on the shares:

```rust
use multi_key::keysplit;

let shares = keysplit::split(&mk, 3, 5, rand::rng())?;
let combined = keysplit::combine(&shares)?;
```

### Converting Between Modes

The `to_disclosure()` method converts between any pair of modes. It reads the current `t` and `n` (decrypting if needed with `current_meta_key`), then re-stamps the attributes in the target mode (encrypting if needed with `meta_key`):

```rust
// Full → Partial
let partial = ViewBuilder::new(&full).disclosure().build()?
    .to_disclosure(ThresholdDisclosure::Partial, Some(&meta_mk), None)?;

// Partial → FullConfidential
let confidential = ViewBuilder::new(&partial).disclosure().build()?
    .to_disclosure(ThresholdDisclosure::FullConfidential, Some(&meta_mk), Some(&meta_mk))?;

// FullConfidential → Full
let full_again = ViewBuilder::new(&confidential).disclosure().build()?
    .to_disclosure(ThresholdDisclosure::Full, None, Some(&meta_mk))?;
```

## Encryption

### At-Rest Multi-Key Encryption

Multi-Keys can be encrypted at rest with **ChaCha20-Poly1305** AEAD (`CipherView`). The cipher key is derived from a preimage via the **bcrypt PBKDF** (`KdfView`, 32-byte salt, configurable rounds). A legacy bare-ChaCha20 fallback is honored on decrypt so keystores encrypted before AEAD was added continue to work. Re-encrypting upgrades them to the authenticated format.

### KEM Seal / Open

KEM-based message encryption uses `SealView` and `OpenView`. The KEM shared secret is expanded into an AEAD key via **HKDF-SHA512**. Then one of four AEAD codecs may be used:

| AEAD codec | Key size | Nonce size |
|---|---|---|
| `Chacha20Poly1305` | 32 bytes | 12 bytes |
| `Xchacha20Poly1305` | 32 bytes | 24 bytes |
| `AesGcm128` | 16 bytes | 12 bytes |
| `AesGcm256` | 32 bytes | 12 bytes |

Individual KEM views may restrict the allowed AEAD codec. For example, X25519-ML-KEM-768 only permits `Chacha20Poly1305` per its specification.

## Serde Serialization

The `serde` feature needs exactly one wire form: a build carries the `multiformats` form, the `vbare` form, or neither. `serde` with both or neither of the two form features fails to compile.

To use serde over the sealed VBARE form, turn off the defaults of multi-key and of the family crates — multi-codec, multi-util, multi-hash, multi-sig, and multi-base — in every dependency, because a family crate that carries its defaults reunifies the `multiformats` form and the `serde` build fails to compile. Then carry the `vbare` form with the key features you use:

```toml
[dependencies]
multi-key = { version = "7.0", default-features = false, features = ["std", "serde", "vbare", "curve25519"] }
```

The default build rides `multiformats`, and the default serde writes the multiformats wire.

The two wire forms of every value:

| Value | Human-readable (JSON, etc.) | Compact with `multiformats` (default) | Compact with `vbare` |
|---|---|---|---|
| `Multikey` | struct `{ "codec": name, "comment": string, "attributes": [(name, base value), ...] }` | multiformats wire: the sigil varuint, the codec varint, the comment varbytes, the attribute count, and per attribute the code varint and the value varbytes; a payload attribute carries the payload wrapper (sigil, body size, body) around its body | sealed message: the two-byte schema-version header, then the BARE body (codec varuint, comment varbytes, the attribute map); a payload attribute carries the sealed wrapper (header, body) around its body |
| `Nonce` | struct `{ "nonce": base value }` | multiformats wire: the sigil varuint, the content varbytes | sealed message: the header, then the content varbytes |
| payload values (`Scheme`, `SharePayload`, `DualPayload`, and the marker registry) | base-encoded body string | the multiformats payload form (sigil, body size, body); inside an attribute, the wrapper rides the value varbytes | the sealed message (header, body); inside an attribute, the wrapper rides the value varbytes |

The struct form is the same in both wire-form builds. The payload decoders read either wrapper form inside an attribute of either outer form.

```rust
# use multi_trait::Null;
# use multi_util::serde::vbare::VbareValue;
// the sealed form, with the vbare feature
let sealed = mk.seal();
let mk = Multikey::open(&sealed)?;

// the multiformats form, the default wire
let bytes = Vec::<u8>::from(&mk);
let mk = Multikey::try_from(bytes.as_slice())?;
```

`EncodedMultikey` serializes as a single base-encoded string in readable form and as raw bytes in compact form. `AttrId` round-trips as either a name string or a `u8`. `KeyShare`, `ThresholdData`, and `ThresholdParticipant` run through the same two passes.

## Cargo Features

Each algorithm and curve is its own feature, so you compile in only the key types you use. With `default-features = false` the crate provides only the `Multikey` data type, its attributes, the view traits, and the `ViewBuilder`; supply your own view implementations with `ViewBuilder::with_local_codec`. A hybrid key type compiles when every feature it combines is enabled. For example, Ed25519-ML-DSA-65 needs both `curve25519` and `ml-dsa`, and X25519-ML-KEM-768 needs both `curve25519` and `ml-kem`.

| Feature | Default | Description |
|---|---|---|
| `aead` | yes | Shared AEAD layer (AES-GCM, ChaCha20-Poly1305, HKDF) for sealing key types; enabled by the features that need it |
| `bcrypt` | yes | bcrypt-pbkdf key derivation |
| `bls12-381` | yes | BLS12-381 G1/G2 keys and threshold shares |
| `chacha20` | yes | ChaCha20-Poly1305 symmetric cipher keys, and the encrypted threshold disclosure modes (`encrypt_threshold_meta`, `decrypt_threshold_meta`, `generate_meta_key`) |
| `curve25519` | yes | Ed25519, X25519, and XEdDSA (`curve25519-dalek`, `ed25519-dalek`, `x25519-dalek`) |
| `deprecated` | no | Classic McEliece (see Deprecations) |
| `fn-dsa` | yes | FN-DSA (Falcon) |
| `frodokem` | yes | FrodoKEM |
| `hqc` | yes | HQC (FIPS 207 draft) |
| `lamport` | yes | Lamport and merkle-tree Lamport one-time signatures |
| `legacy_chacha20_fallback` | no | Bare-ChaCha20 fallback for keys encrypted before AEAD was added |
| `mayo` | yes | MAYO |
| `ml-dsa` | yes | ML-DSA (FIPS 204) |
| `ml-kem` | yes | ML-KEM (FIPS 203) |
| `multiformats` | yes | The multiformats wire form of `Multikey`, `Nonce`, and the payload values, and the `serde` pass over it |
| `p256` | yes | NIST P-256 |
| `p384` | yes | NIST P-384 |
| `p521` | yes | NIST P-521 |
| `pqc` | no | The post-quantum-first profile: rejects the classical schemes, the classical+PQ hybrids, the 256-bit Lamport rows, and XMSS on key generation and view dispatch; the post-quantum schemes and the 384/512-bit hash-based keys stay |
| `rsa` | yes | RSA |
| `secp256k1` | yes | secp256k1 |
| `serde` | yes | Serde serialization for `Multikey`, `Nonce`, and the payload values; it needs exactly one of `multiformats` and `vbare` |
| `slh-dsa` | yes | SLH-DSA (FIPS 205) |
| `slow-tests` | no | Runs the tests the native test run holds out to stay on budget (SLH-DSA, Classic McEliece, XMSS). Enable to run the full suite |
| `sntrup` | yes | Streamlined NTRU Prime |
| `threshold` | yes | Key splitting (`keysplit`) and the threshold marker attributes (`elliptic-curve`, `vsss-rs`) |
| `vbare` | no | The sealed VBARE wire form: `seal` and `open` on `Multikey`, `Nonce`, and the payload values, and the `serde` pass over it |
| `wasm` | no | WebAssembly randomness via `getrandom/wasm_js`; on `wasm32` targets `blsful` always uses its `rust` backend |
| `xmss` | yes | XMSS |

## Upgrading from 2.x

3.0 replaces the always-on crypto dependencies with one feature per algorithm or curve. The default build has every feature except `deprecated`, `legacy_chacha20_fallback`, and `wasm`, so `multi-key = "3"` has the same key types as 2.x.

- If you used `default-features = false` only to drop serde, add back the algorithms you use, e.g. `features = ["curve25519", "ml-dsa"]`, plus `threshold`, `lamport`, or `xmss` if you used those. A hybrid needs every feature it combines.
- Creating, converting, or viewing a key whose feature is off returns an `UnsupportedCodec` error (`UnsupportedAlgorithm` for SSH conversion, `SealError::NotEncryptionKey` for the seal and open views).
- `KdfError::Bcrypt` exists only with `bcrypt`, and `ThresholdError::Bls` only with `bls12-381`. Both enums are `#[non_exhaustive]`, so wildcard matches still compile.
- Key splitting (`keysplit`) and the threshold marker need the `threshold` feature.
- The `Partial` and `FullConfidential` disclosure modes and `encrypt_threshold_meta`, `decrypt_threshold_meta`, and `generate_meta_key` need the `chacha20` feature.
- `ThresholdDisclosure::FullConfidentialial` is now `FullConfidential` (multi-sig 2.0). The wire value is unchanged.
- Encode by reference with `Vec::<u8>::from(&mk)` to avoid cloning the key, including its secret bytes. The owned `From<Multikey>` still works.
- `FingerprintView` hashes through multi-hash 5, which compiles in only the hash families you enable. Add the families you fingerprint with to your own `multi-hash` dependency, e.g. `multi-hash = { version = "5.0", features = ["sha3"] }`; a disabled family returns `UnsupportedHash`.
- `AttrId` parses from its name with `FromStr`, e.g. `"key-data".parse::<AttrId>()`.
- The deprecated `Views` trait is gone. Replace `mk.sign_view()` with `ViewBuilder::new(&mk).sign().build()`, and likewise for the other view kinds; `cipher` and `kdf` take the second key, e.g. `.cipher(&key)`.

See [CHANGELOG.md](CHANGELOG.md) for the full list.

## Security

- Private keys are wrapped in `Zeroizing` buffers and automatically zeroized on drop.
- `Debug` output for private key material is redacted.
- The `ViewBuilder` is `Send` + `Sync` (with and without registered factories). The view trait objects it returns carry no `Send`/`Sync` supertrait, so they do not carry that bound at the type level.
- Mutation operations use copy-on-write semantics. They return a new `Multi-Key` rather than mutating in place.

## Links

- [Cryptid Technologies][CRYPTID]
- [Provenance Specifications][PROVENANCE]
- [Multiformats][MULTIFORMATS]
- [Multikey Specification][MULTIKEY]
- [Nonce Specification][NONCE]
- [Multisig][MULTISIG]
- [`ssh-key` crate][SSHKEY]
- [RFC 4251][RFC4251]

[CRYPTID]: https://cryptid.tech
[PROVENANCE]: https://github.com/cryptidtech/provenance-specifications/
[MULTIFORMATS]: https://github.com/multiformats/multiformats
[MULTIKEY]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multikey.md
[NONCE]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/nonce.md
[MULTICODEC]: https://github.com/multiformats/multicodec
[SSHKEY]: https://crates.io/crates/ssh-key
[RFC4251]: https://www.rfc-editor.org/rfc/rfc4251.html#page-11
[MULTISIG]: https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multisig.md