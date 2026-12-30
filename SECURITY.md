# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 7.0.x   | :white_check_mark: |
| < 7.0   | :x: |

## Reporting a Vulnerability

Report any vulnerabilities by emailing dwg@linuxprogrammer.org or redmike7@gmail.com. Do not file public issues in this repo.

## std-only Status

This crate is std-only. It depends on `std::collections::BTreeMap`, `std::fmt`, and `unsigned-varint` with the `std` feature. The crypto dependency stack (RSA, SSH, BLS, hybrid KEMs, post-quantum signature schemes) all require std. A full `no_std` conversion is infeasible given the crypto dependency stack. This decision is final for the foreseeable future.

## Stable Dependencies

The `slh-dsa` and `ssh-key` moved to their stable releases in 6.0.0: `slh-dsa = "0.2.0"` (SLH-DSA post-quantum signatures) and `ssh-key = "0.7.1"` (SSH key and signature encoding), with zero source changes — the RC revisions the crate consumed (`0.2.0-rc.5`, `0.7.0-rc.11`) were API-identical to the stable releases. The `blsful` and `vsss-rs` dependencies are on stable releases (`4.0.0`, `6.0.1`).

Both upstreams are followed for stable-point releases; a bump is a routine maintenance change absorbed by the committed lock file. Coordinate with `multi-sig` (which consumes the same `ssh-key` line) and `provenance-log` when upgrading either crate.

## RSA Implementation: `sad-rsa` (Marvin Attack Mitigation)

This crate uses [`sad-rsa`](https://crates.io/crates/sad-rsa) (`0.10`) instead of the upstream `rsa` crate. This mitigates RUSTSEC-2023-0071 (Marvin Attack: potential key recovery through timing side channels).

Two tracked caveats of the RSA support:

- RustSec does not track `sad-rsa` for RUSTSEC-2023-0071. The advisory body names the `rsa` crate, and the registry has no mapping from the hardened fork, so `cargo audit` cannot report the mitigation's presence. The fork is reviewed on each upstream `rsa` advisory that applies to the code it shares.
- The `pqc` profile excludes RSA. The profile compiles only the post-quantum and 384-bit-or-stronger classical schemes on key generation and view dispatch, so a `pqc`-gated deployment carries no RSA keygen, signing, or encryption path at all.

`sad-rsa` is a hardened fork of `rsa`. It implements implicit rejection for PKCS#1 v1.5 decryption. This makes valid and invalid ciphertexts indistinguishable to attackers. The API is fully compatible with `rsa`.

This crate uses RSA for:
- RSA key generation (`RsaPrivateKey::new` for 2048/3072/4096-bit keys)
- PKCS#1 encoding (`pkcs1::EncodeRsaPrivateKey`)
- RSA-PSS signing and verification (`pss::SigningKey`, `pss::VerifyingKey`)
- RSA-OAEP encryption and decryption for hybrid key encapsulation

RSA key material is wrapped in `Zeroizing<Vec<u8>>` and zeroized on drop.

## Comment Field Zeroization (R6)

The `Multikey` comment field is stored as a plain `String`. It is not zeroized on drop. This is a deliberate design decision:

- Rationale. The comment is non-sensitive metadata, for example a key label or human-readable description. Wrapping it in `Zeroizing<String>` would require deref-coercion shims across approximately 120 call sites that read the comment. This adds complexity and friction for no security benefit when the comment does not contain sensitive material.
- Key material is zeroized. The actual key material in `attributes` is wrapped in `Zeroizing<Vec<u8>>` and is zeroized on drop.
- Caller responsibility. If a caller places sensitive material in the comment field, they must zeroize that material themselves before it leaves scope. The crate does not assume the comment is sensitive.

## Hybrid KEM Combiner Hash (M3)

The AEAD-key KDF is unified across all four hybrid KEMs. It uses HKDF-SHA512 via the shared `aead::derive_aead_key` helper. The secret-combiner hash is not unified. `x25519_mlkem768` uses SHA-512. The other three hybrid KEMs (`x25519_sntrup761`, `x25519_frodokem640`, `x25519_mceliece348864`) use BLAKE3. Both constructions are cryptographically sound. The split is accepted. The combiner hash feeds into HKDF-SHA512, which accepts arbitrary input length. Note that `x25519_mceliece348864` is deprecated (behind the `deprecated` feature) because key-recovery attacks now solve the TII McEliece challenges; see https://github.com/mjosaarinen/tii-solved. The combiner note above is historical context for code still compiled with that feature.

## Decoded-Size Caps

The decoder enforces these caps on untrusted wire data to mitigate CWE-400 (Uncontrolled Resource Consumption):

- `MAX_ATTRIBUTES = 256` — maximum number of attributes per `Multikey`.
- `MAX_DECODED_SIZE = 16 MiB` — maximum total decoded bytes per `Multikey`. Tracked across the attribute decode loop.
- Per-attribute `Varbytes` payloads are individually capped by `multi_util` (16 MiB).

Exceeding any cap returns a clean `Err` (`Error::TooManyAttributes` or `Error::InputTooLarge`). The decoder never panics on oversized input.

## Encrypted-Key AAD Format (6.0.0)

A key encrypted through the `chacha20` view is ChaCha20Poly1305 ciphertext with a fresh 12-byte nonce drawn from `getrandom` for every `encrypt` call, written into the encrypted key output; a stored nonce is never reused. The AEAD binds the ciphertext to its container through this additional authenticated data (the `chacha20_aad` builder):

- the wire codec as an unsigned varint,
- the cipher codec as a length-prefixed byte string, the key length, and the nonce,
- the KDF codec, salt, and rounds as length-prefixed byte strings and a varint.

Decrypt reconstructs the same AAD from the decoded attributes, so a re-rolled, truncated, or relocated ciphertext fails authentication, and every ciphertext produced before 6.0.0 — which carried no bound attributes — fails authentication. There is no compatibility path: enabling the `legacy_chacha20_fallback` feature does not restore one (it is an inert alias of `chacha20`).

## Memory Safety

- Unsafe code is denied and, on the default build, forbidden. The manifest sets `unsafe_code = "deny"` in the `[lints.rust]` table of `Cargo.toml`, and without the `vbare` feature the crate root additionally uses `#![forbid(unsafe_code)]`. The one deviation is the `generated` VBARE schema module under `serde::vbare`, which carries a scoped allow list (missing docs, unsafe code, the clippy lints): the build script writes it with no item documents, the generated code trips parts of clippy, and the `Wire` impls of the `vbare` runtime reach unsafe code behind it. The `vbare` build keeps the manifest `deny` and the allowance scoped to that module; hand-written modules carry no allowance.
- Key material zeroization. Private key bytes are wrapped in `Zeroizing<Vec<u8>>` and zeroized on drop.
- Constant-time comparison. `impl ConstantTimeEq for Multikey` compares the canonical wire encoding in constant time, and `PartialEq` compares through the same `ct_eq` path; use `mk.ct_eq(&other)` in timing-sensitive contexts.

## CI Trust Model

The CI runs on self-hosted runners. Those runners execute code from
branches of this same repository, so a pushed branch builds on them
with repository-scoped permissions. The `if:` guards exclude forked
pull requests: a fork pull request never runs on the self-hosted pool.
The maintainers accept the remaining same-repository trust risk
(this records the accepted risk of audit finding XC-11).