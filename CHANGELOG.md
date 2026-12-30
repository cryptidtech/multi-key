# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [7.0.0] - 2026-12-30

This is a breaking release. multi-key 7.0.0 consumes multi-sig 6.0.0, and
it is not compatible with multi-vlad 0.12.0: update multi-key, multi-sig,
multi-vlad, and provenance-log together.

### Security

- MS-12 (breaking): the crate ports to multi-sig 6.0.0. The `multi-sig`
  requirement moves to `"6.0"` with its locks refreshed, and the
  re-exported `generate_meta_key` returns
  `Result<Zeroizing<Vec<u8>>, multi_sig::Error>` like multi-sig 6.0.0, so
  callers handle the meta-key fill failure instead of assuming success.
- MK-26 (breaking): `Builder::with_disclosure` returns
  `Result<Self, Error>` instead of `Self`, mirroring the multi-sig
  builder shape. A disclosure stamp rejects a threshold or a limit above
  `multi_sig::MAX_THRESHOLD_PARTICIPANTS` in every mode with
  `multi_sig::Error::TooManyParticipants`, the threshold and limit values
  pass through `u16::try_from` instead of truncating casts, and every
  check plus the meta-key encryption runs before the first change to the
  attribute map: a refused call leaves the map exactly as it was. Tests
  pin the caps at the exact limit 1024, the out-of-range values 65537
  and 65539, and the unchanged-map invariant.
- MK-21 (breaking): `Multikey` no longer derives `PartialEq` and drops
  `Eq`. Equality is implemented over the existing constant-time `ct_eq`,
  so `==` answers without short-circuiting on the first differing byte,
  and tests pin that `==` and `ct_eq` agree on equal keys and on keys
  that differ in codec, comment, or one attribute.
- MK-19: `aead_open` compares the nonce length with `nonce_size(codec)?`
  before the AEAD call and answers `SealError::InvalidFormat` naming
  expected and received lengths. All 13 open paths ride the one
  function, so every AEAD codec rejects a nonce of length 0, n-1, and
  n+1 instead of panicking or mis-slicing; the sealed format does not
  change.
- MK-18: FN-DSA keys honor the `KeyIsEncrypted` attribute the way the
  Ed25519 view does: `sign`, `to_public_key`, and `to_ssh_private_key`
  refuse an encrypted FN-DSA key with `AttributesError::EncryptedKey`,
  `decrypt` reads the stamped key, and `encrypt` refuses a second
  encryption. A malformed stamp reads as not encrypted, as before. The
  6.1.0 release note lists FN-DSA among the views that already decoded
  the stamp; it did not, and this bullet corrects that statement. An
  FN-DSA key that an old version encrypted one time becomes readable
  through `decrypt` again; a key that was encrypted two times stays
  unreadable.
- MK-24: key generation and sealing take their entropy from a
  caller-injectable fallible source. The frodokem adapter seeds a
  deterministic `StdRng` from that source and feeds the upstream
  `generate_keypair` on its infallible path, so a failing source
  surfaces as an error instead of an unwrap panic, and the seam
  documents the boundary. Failing-generator tests prove the seams:
  `hqc` `encapsulate_with`, Frodo `keypair_with`/`encap_with`, SLH-DSA
  `gen_slh_dsa_key_with`, and the MAYO `signing_rng`.
- MK-20: the HQC decapsulation key and the FrodoKEM decryption key ride
  `Zeroizing` at the view boundaries, backed by compile-time
  `Zeroize`/`ZeroizeOnDrop` proofs for the wrapped parameter sets;
  `x25519_frodokem640::generate_private_key` returns `Zeroizing` bytes
  and wipes its seed; the plain `to_vec` copies of the composite key
  state in `mk.rs` are gone.
- MK-23: `Nonce` documents its contract: it holds public data only, and
  its `Debug` impl prints it.
- X1: the NIST P views and the secp256k1 open path check the secret-key
  length before any slice and reject a key that is too short or too long
  with an error naming expected and received lengths. The NIST P views
  used to truncate a too-long key; that truncation is gone, which is a
  behavior change. 36 boundary cases and 2 reference controls cover
  empty, one-byte, and
  one-byte-over keys for each curve and each of the sign, public key,
  open, and ECDH entry points.
- X2: every production source of randomness is fallible. Key generation
  takes the caller's generator for the schemes that support one; the
  remaining draws (sealing, signing, the share and time-lock paths, and
  the OS-entropy key-generation paths) come from OS entropy through the
  private `rng` module or direct `getrandom::fill`, and every path maps
  a failing source onto the existing error variants
  (`ConversionsError::SecretKeyFailure` for key generation and the share
  mint, `SealError::RngFailure`, `SignError::RngFailure`) instead of
  unwrapping. The dependency call
  sites move onto their explicit forms (`split_with_rng`,
  `encrypt_time_lock_with_rng`, `sign_with_rng`), fn-dsa signs through a
  private rand_core 0.6 adapter over the same generator, tests and doc
  examples keep `rand::rng()`, and the RSA adapter and the direct
  `getrandom::fill` draws in the chacha20 and xeddsa paths keep their
  own fallible entropy handling.
- X4: the CI toolchains are pinned explicitly. The MSRV job states
  `toolchain: 1.99.1`, runs `cargo +1.99.1 check`, and prints
  `rustc +1.99.1 --version`; the fuzz job states `toolchain: nightly`.
- XC-16: the audit workflow adds the license gate, running `cargo deny
  check advisories bans licenses sources`; the `[licenses]` block allows
  the family set plus the `BSD-2-Clause` and `Unlicense` carriers of
  this dependency tree.
- XC-15: unsafe code stays denied by the manifest lints, and the default
  build (without the `vbare` feature) forbids it at the crate root; the
  `vbare` build keeps its scoped generated-code allowance.
- XC-17: the postcard dev-dependency sets `default-features = false`,
  which drops heapless 0.7.17 and the unmaintained atomic-polyfill and
  their dependency chain from the lock.
- XC-13: the supported-version table in SECURITY.md names the 7.0.x
  line.
- XC-11: SECURITY.md documents the CI trust model: the self-hosted
  runners execute code from branches of this repository, forked pull
  requests do not run, and the maintainers accept this risk.

### Documentation

- The README threshold example handles the `generate_meta_key` result,
  and the keysplit section names the real free functions `split` and
  `combine` with truthful signatures where it previously named functions
  that do not exist, and states that the module records no threshold or
  limit attributes.
- The README share-construction example handles the `with_disclosure`
  result, and the dependency snippets name multi-key 7.0.

## [6.1.0] - 2026-12-28

### Added

- HQC-128, HQC-192, and HQC-256 (FIPS 207 draft) sealing keys behind the new default `hqc` feature, backed by `hqc-kem`, pinned exactly to `=0.1.0-rc.3`. The codecs are the existing multi-codec rows `hqc128-pub` 0x124a, `hqc192-pub` 0x124b, `hqc256-pub` 0x124c, `hqc128-priv` 0x1357, `hqc192-priv` 0x1358, and `hqc256-priv` 0x1359. `Builder::new_from_random_bytes` generates the key from the caller's `rng`; the private key data is the full decapsulation key (2321, 4602, or 7333 bytes), which embeds the public key, so `to_public_key` recovers it without a separate seed. The private key bytes are the reference HQC secret-key encoding of the FIPS 207 initial public draft, which is why `hqc-kem` is pinned exactly: a later release could change the layout, and stored HQC private keys may need migration once FIPS 207 is final. The view API matches ML-KEM and FrodoKEM: `seal` encapsulates to a public key and AEAD-seals the plaintext with XChaCha20-Poly1305, ChaCha20-Poly1305, or AES-256-GCM under an HKDF key with the info label `hqc-seal`, and `open` decapsulates with the private key. HQC keys are post-quantum, so the `pqc` profile keeps them. SSH conversion returns `UnsupportedAlgorithm`.
- `HQC_KEY_CODECS`, the HQC private-key codecs supported for key generation, re-exported at the crate root next to `ML_KEM_KEY_CODECS`.

### Changed

- `frodo-kem-rs` 0.9 to 0.11. The 0.11 API reports the public-key derivation
  from a decryption key as a `Result` where the 0.9 API carried the key
  straight through, and the FrodoKEM views map the new failure into the
  crate's `Error`. The view API and the key formats do not change.
- The CI installs its GitHub actions by commit SHA instead of tag:
  `actions/checkout` (7.0.1) and `dtolnay/rust-toolchain` (the toolchain
  commit that installs Rust 1.99.1) are pinned in every workflow job.

### Fixed

- An `AttrId` deserializes by the format of the deserializer instead of
  always calling `deserialize_any`. The non-self-describing binary formats
  such as postcard refuse `deserialize_any` (`WontImplement`), so an
  `AttrId` failed to round-trip through postcard at all. The impl now asks
  a human-readable deserializer for a `str` and a binary one for the `u8`
  code, and the visitor accepts the code widened to `u64` (checked into a
  `u8` with `u8::try_from`), which serde's value deserializers hand back.
  An `AttrId` and the `(AttrId, Vec<u8>)` attribute entry shape round-trip
  through postcard again.
- A key stamped `KeyIsEncrypted` refuses its secret-serving paths. The
  `AttrView::is_encrypted` of the 24 secret-capable views that still
  hardcoded `false` — the BLS12-381 and Ed25519 signature hybrids (FN-DSA,
  Mayo, ML-DSA), the X25519 KEM-composite hybrids (FrodoKEM, Classic
  McEliece, ML-KEM, SNTRUP), the KEM views (ML-KEM, FrodoKEM, HQC, SNTRUP,
  Classic McEliece), the hash-based and post-quantum signatures (Lamport,
  merkle-Lamport, ML-DSA, SLH-DSA, XMSS, Mayo), and the classic signature
  views (X25519, XEdDSA) — decodes the attribute (a `Varuint` bool) instead
  of reporting `false`, and the `DataView::secret_bytes` of every secret
  view returns `AttributesError::EncryptedKey` before it hands out key
  bytes. Every key extraction rides `secret_bytes`, so `to_public_key`, the
  Lamport and merkle-Lamport `sign_advance`s, the merkle `depth` read, the
  share and merkle state reads, and the hybrid `open`s refuse an encrypted
  key too. The views that already decoded the stamp (ChaCha20, Ed25519,
  RSA, secp256k1, BLS12-381, FN-DSA, and the NIST-P curves) keep their
  behavior.

### Tests

- `views::hqc` pins the first known-answer vector of the reference implementation at every level (`tests/data/hqc{128,192,256}_kat0.txt`, count 0 of `hqc-1.rsp`, `hqc-3.rsp`, and `hqc-5.rsp`): the public key recovered from the KAT private key and the shared secret decapsulated from the KAT ciphertext match the vector. Round-trip tests cover key generation, key sizes, seeded determinism, public-key derivation, fingerprints, seal/open with every allowed AEAD, AAD binding, wrong-key and wrong-half rejection, and malformed inputs at every level; `keysplit` round trips every HQC level.
- `attrid_postcard_tests` pins the postcard round trip of an `AttrId` and of the `(AttrId, Vec<u8>)` attribute entry shape.
- `serde_multiformats_readable` pins the `AttrId` round trip through a strict one-`u8` deserializer that refuses `deserialize_any` (the postcard shape), through a `u64`-widened code, through CBOR, and through JSON, for every valid code, and the rejection of a code that does not fit in a `u8`.
- `encrypted_key_tests` pins the `KeyIsEncrypted` refusal for one codec per family: ML-DSA, ML-KEM, Lamport, XMSS, FrodoKEM, and the X25519–FrodoKEM hybrid, plus the Lamport and merkle-Lamport `sign_advance`s and the merkle `depth` read. The attribute view reports the stamp, the secret bytes and `to_public_key` refuse with `AttributesError::EncryptedKey`, and the plaintext key next to it keeps its secret bytes.

## [6.0.1] - 2026-12-27

### Fixed

- The crate compiles without its `chacha20` feature again (for example
  `default-features = false` with `std` and `multiformats`). The threshold
  disclosure view called `threshold_meta_aad`, which was re-exported only
  under `chacha20`, and passed the multi-sig 5.0 AAD argument to the
  no-`chacha20` stand-ins of `encrypt_threshold_meta` and
  `decrypt_threshold_meta`, which still took the old argument lists.
  `threshold_meta_aad` (unconditional in `multi-sig`) is now re-exported in
  every build, and the stand-ins take the AAD argument. The security
  semantics do not change: without `chacha20` the `Partial` and
  `FullConfidential` disclosure modes refuse on stamp and on read with
  `ThresholdError::MetaEncryption` before any attribute is written, so the
  threshold is never stored in plaintext and the AAD binding is never
  dropped. The `Full` mode keeps working.
- `payload::codec_body` compiles only in the builds that call it (`bcrypt`,
  `chacha20`, or tests), so the no-`chacha20` build passes clippy
  `-D warnings`.

### Tests

- The no-`chacha20` refusal test also covers reading a `FullConfidential`
  share, and a new test pins the `Full` mode stamp and read round trip
  without `chacha20`.

## [6.0.0] - 2026-12-25

### Security

The release consumes the family releases — multi-base 2.0, multi-codec 5.0,
multi-hash 6.0, multi-sig 5.0, multi-trait 2.0, and multi-util 4.0 — and
narrows the accepted decode, build, combine, encrypt, and serialize surfaces
as the security audit findings require. The crate releases as 6.0.0 with
breaking changes the bullets below mark: the sealed serde buffers, the
readable serialization of secret keys, the key-encryption contract, the
`combine` contract, the KDF rounds floor, and the constant-time comparisons
of the payload types. The lock file stays in the repository.

- MK-01: plain Lamport `sign` refuses with `Error::UnsupportedAlgorithm`,
  like the XMSS view already does: one plain signature consumes a one-time
  hash-tree leaf without returning the advanced secret key the next
  signature builds on. `sign_advance` — which returns the signature
  together with the advanced key to persist — is the only signing path the
  crate accepts for Lamport keys. A spent key rejects the next
  `sign_advance` with `SignError::SpentSigningKey`.
- MK-02: the key-length checks replace the slice-prefix reads. Every
  `key_bytes[..N]` read became `<[u8; N]>::try_from` on the exact slice,
  and the views validate the key length of each codec on build and on
  decode, so a short or overlong key attribute rejects through the
  structured `ConversionsError::SecretKeyFailure` /
  `PublicKeyFailure` errors with the codec and the lengths in the
  message, instead of decrypting or verifying over truncated material.
- MK-03: `keysplit::combine` enforces one contract: the share count is at
  least `t`, every share carries an equal `(t, n, codec, verifiers)` tuple,
  the share identifiers are unique, and the gf256 seed arm is bound to the
  Feldman dual (the previously-unexposed no-verifier arm stays unexposed).
  The share decode rejects a payload whose threshold exceeds its total.
- MK-04 and MK-10 (breaking): key encryption draws a fresh nonce for every
  `encrypt` call from `getrandom` and writes it into the encrypted key
  output; a key attribute whose nonce is missing or malformed rejects with
  `CipherError::RngFailure`-class errors instead of reusing a stored
  nonce. The ChaCha20Poly1305 additional authenticated data (the new
  `chacha20_aad`) binds the ciphertext to its container: the wire codec,
  the cipher codec and key length, the nonce, and the KDF codec, salt, and
  rounds, mirroring the multi-sig 5.0.0 threshold-metadata stamp. Legacy
  ciphertexts without the bound attributes fail authentication. There is
  no compatibility path and no fallback.
- MK-05: decryption validates its nonce at the shared `nonce_bytes` choke
  the cipher view and the encrypted-key path both route through, so a
  stored nonce of the wrong length rejects on every leg.
- MK-06 (breaking): the KDF rounds carry a floor of 16.
  `KdfError::RoundsTooLow` rejects a below-floor builder before the
  derivation, and the rounds count converts through
  `u32::try_from` with `KdfError::RoundsTooLarge` instead of a truncating
  cast.
- MK-07 and MK-16 (breaking): the sealed serde buffers are
  `Zeroizing<Vec<u8>>`. The `VbareValue::seal` implementations, the
  `to_wire` and `to_wire_nonce` helpers, and the three new public seal
  helpers re-exported from `multi_key::serde` return the wiping buffer
  while keeping the fallible `Result` contract. `SharePayload` and
  `DualPayload` (which carries the secret Feldman scalar), the cipher and
  KDF builders, and the generated secret structs render a redacting
  `Debug` that prints lengths, never bytes.
- MK-07 (breaking): `SharePayload` and `DualPayload` drop their derived
  `PartialEq` and compare in constant time through their canonical bodies
  (`SharePayload::ct_eq`, `DualPayload::ct_eq`); the derived equality
  short-circuits on the first differing byte of secret material.
- MK-08: the whole-value decode consumes the whole slice: `TryFrom<&[u8]>`
  and the multiformats decode reject trailing bytes with
  `Error::TrailingBytes` instead of discarding them.
- MK-09: signature verification requires the signature codec of the
  signature to equal the expected signature codec of the key being
  verified, rejecting a structurally-valid foreign-scheme signature with
  `VerifyError::MismatchedSignatureCodec { signature, key }`.
- MK-11: the caller-entropy threading covers the stateful keygen paths:
  the Lamport, Lamport-Merkle, and XMSS keygens draw every random choice
  from the caller's generator, so identically-seeded generators produce
  identical key material.
- MK-12: the bare-ChaCha20 fallback and its `eprintln!` are deleted. The
  `legacy_chacha20_fallback` feature is an inert alias of `chacha20` so
  shared CI commands keep working; AEAD authentication failure is always
  an error, and unauthenticated ciphertext is never returned as if it
  were valid. `Cargo.toml` documents the alias.
- MK-13 (breaking): the human-readable serializers refuse a secret key:
  serializing a key whose codec or attributes carry secret material
  through the readable forms rejects with a structured error naming the
  refusal. The explicit opt-in is `export_readable` (the
  `ExportReadableSecret` view re-exported from `multi_key::serde`); the
  binary forms and every non-secret key keep their shapes.
- MK-14: the docs state the stateful-key contract: a Lamport,
  Lamport-Merkle, or XMSS secret must not be cloned before
  `sign_advance` — the clone is an independent key whose leaf state
  forks, and reusing an already-consumed leaf across the fork is the
  exact reuse the spent-state refusal exists to prevent. The contract
  sits on the `SharePayload` docs and cites the audited code ranges.
- MK-15: the Merkle share `sign_advance` keeps every attribute of the
  input share except the advanced state it rewrites, so a persisted
  advanced share retains its identity, threshold, and verifier material.
- MK-17: the diagnostic `println!` of the secp256k1 view is deleted; the
  keygen failure returns the error, and the `--nocapture` battery check
  confirms no key material or diagnostic reaches stdout.
- The readable serializer maps attribute and nonce encodings over the
  16 MiB varbytes cap to a serialize error (the same defect class the
  multi-sig 5.0.0 release fixed in its serializer); an oversized
  attribute rejects with the claimed size and the maximum in the error
  instead of panicking the readable pass.

### Changed

- XC-08: the `slh-dsa` and `ssh-key` dependencies moved from the RC line
  (`0.2.0-rc.5`, `0.7.0-rc.11`) to the stable line (`0.2.0`, `0.7.1`)
  with zero source changes: the RC versions the crate consumed were
  API-identical to the stable releases. SECURITY.md records the stable
  move and the RSA notes: RustSec does not track `sad-rsa` for
  RUSTSEC-2023-0071, and the `pqc` profile excludes the classical RSA,
  Ed25519, secp256k1, and BLS schemes.
- The `[lints.rust]` table carries `unsafe_code = "deny"` (the scoped
  allow of the generated-code module stays in force); SECURITY.md
  already stated the compile-time enforcement, and now it is true.
- The lock rides `sad-rsa` to `0.10.7` through the stable `ssh-key`.

## [5.1.0] - 2026-12-23

### Added

- `ThresholdView::split_with_rng`: the recovery split with caller entropy. The method carries the `threshold`/`limit` parameters of `split` plus `rng: &mut dyn CryptoRng` as the trailing parameter and reports the same errors. The Lamport and merkle-Lamport views override the default to draw every random choice of the share mint from `rng`, so two splits of one key with identically-seeded generators produce identical share material; every other view keeps the `split` behavior through the default body.

### Fixed

- `Builder::new_from_random_bytes_with_depth` honors its `rng` parameter: the tree mint draws its entropy from the generator the caller passes instead of ignoring it, so two calls with identically-seeded generators produce the same key. The signature does not change.

### Tests

- The six payload sigils of the `0xd04034`–`0xd04039` block are pinned: one equality test per constant against the `code()` of its multi-codec table row (`threshold-participant`, `threshold-participants`, `keysplit-scheme`, `keysplit-dual-payload`, `keysplit-share-payload`, and `bls12_381-key-threshold-data`), each under the same `cfg` gate as its constant.

## [5.0.0] - 2026-12-22

### Security

- XMSS keys refuse to sign through the plain `sign` view with `Error::UnsupportedAlgorithm`: a plain signature consumes a one-time hash-tree leaf without returning the advanced secret key the next signature builds on, so a consecutive plain call would reuse a consumed leaf. `sign_advance` — which returns the signature together with the advanced key to persist — is the only signing path the crate accepts for XMSS keys.

### Fixed

- A key-split share of a merkle-Lamport key keeps its leaf state across signatures: `sign_advance` of the `sign` view returns the signature together with the advanced share, whose wire format carries the next leaf index, so a holder that persists the returned share signs leaf 0, then leaf 1. A fully consumed share — with no unused leaf keys left — is accepted by `new_from_*` for round tripping and fails the next `sign_advance` with the new `SignError::SpentSigningKey` instead of operating on a stale state.

### Added

- BLAKE3-512 Lamport and merkle-Lamport rows: the key, share, and signature codecs `lamport-blake3-512-pub` `0x1a1f`, `-priv` `0x1a2f`, `-priv-share` `0x1a3f`, `-sig` `0x1a4f`, `-sig-share` `0x1a5f`, and `lamport-merkle-blake3-512-pub` `0x1a6f`, `-priv` `0x1a7f`, `-priv-share` `0x1a8f`, `-sig` `0x1a9f`, `-sig-share` `0x1aaf`. The rows ride every key-generation, sign, verify, conversion, and threshold path the other digest rows ride.
- The `pqc` post-quantum build profile, mirroring the `multi-sig` `pqc` gate. With the feature, key generation is rejected for every excluded codec and every view dispatch builds only through the `pqc_gate`. The profile excludes the classical schemes (Ed25519, X25519, secp256k1, BLS12-381 with its key shares, the NIST prime curves, and RSA), every classical+PQ hybrid, the 256-bit Lamport and merkle-Lamport rows (SHA-3-256, SHA2-256, BLAKE2s-256, BLAKE3-256, SHAKE128), and every XMSS row. Excluded codecs answer with `AttributesError::UnsupportedCodec`. The post-quantum schemes and the 384/512-bit hash-based Lamport and merkle-Lamport rows stay in the profile. The feature forwards to the `pqc` features of `multi-hash` and `multi-sig`.
- `signature_codec(&Multikey) -> Result<Codec, Error>`, exported from the crate root: it maps a signing key to the signature codec the crate's sign views produce for it, from the per-view codec helpers (XMSS MSIG, the Lamport and merkle-Lamport signature and share-signature codecs, the NIST curve MSIG codecs) and the direct arms (Ed25519 → `eddsa-msig`, X25519 → `xeddsa-msig`, secp256k1 → `es256k-msig`, the BLS12-381 codecs, RSA → `rs256-msig`, the FN-DSA, ML-DSA, MAYO, and SLH-DSA schemes, and the seven signing hybrids). A key that cannot sign, such as a KEM key, answers with `SignError::NotSigningKey`.

### Removed

- The `slow-tests-riscv` and `slow-tests-aarch64` emulated-budget test features and `docs/ci-test-budget.md`: the eleven held-out tests — the FrodoKEM, RSA, and bcrypt key encryption round trips and the Lamport-Merkle, MAYO5, sntrup Prime, and X25519-FrodoKEM640 round trips — run in the plain native test run like every other test.

### Dependencies

- Raised `multi-codec` from 4.1 to 4.2, `multi-hash` from 5.0 to 5.1, and `multi-sig` from 4.0 to 4.1.

### CI

- The workflow runs the MSRV check, formatting, clippy `-D warnings`, the builds, and the tests under the new `PQC` feature set (`pqc` on top of the default feature list) through the new `pqc` job, and the audit job waits for it.

## [4.0.1] - 2026-12-21

### Changed

- The three reserved payload sigils of the `0xd04034`–`0xd04039` block now carry their multiformats form: the threshold participant record `0xd04034` wraps through the new `participant_multiformats` and `participant_from_multiformats`, the share scheme `0xd04036` wraps through `scheme_multiformats` and `scheme_from_multiformats`, and the key-split dual payload `0xd04037` wraps through `dual_payload_multiformats` and `dual_payload_from_multiformats`. Each body is the BARE body the sealed message carries, the standalone readers of each form open the other form's bytes, and the hex pins of both forms live in `tests/vbare_tests.rs` and `tests/cross_form_tests.rs`.
- The dual payload rides a `Multikey` attribute: the `ShareDual` attribute of a `Codec::KeySplitShare` key carries the payload attribute framing in both wire forms, set and read through the new `set_share_dual` and `share_dual` of `keysplit`.
- The standalone multiformats wraps are absent in a build with `vbare` and without `multiformats`, where the sealed form is the one wire form.
- The README records the family-crate defaults rule for the sealed VBARE serde build (`multi-codec`, `multi-util`, `multi-hash`, `multi-sig`, and `multi-base` ride the `multiformats` form by default, so a family crate with its defaults reunifies the form and breaks the one-wire-form build), fixes the install snippet to `multi-key = "4.0"`, and corrects the stale multi-hash version reference.

## [4.0.0] - 2026-12-21

### Added

- The sealed VBARE wire form behind the off-by-default `vbare` feature. `Multikey`, `Nonce`, and the threshold payload values seal and open through `multi_util::serde::vbare::VbareValue`: `mk.seal()` writes the two-byte schema-version header `01 00` and then the BARE body, and `Multikey::open(&sealed)` reads it back. `Nonce` follows the same shape. The schemas of `schemas/vbare/` compile into the crate through the new `build.rs` with `vbare-compiler`.
- The threshold payload types behind `threshold`: the scheme (`Scheme`), the key-split share (`SharePayload`), the participant registry (`ThresholdParticipant` and its registry), and the dual payload (`DualPayload`). Each rides the outer wire as a payload value with its sigil from the `0xd04034`–`0xd04039` block: the participant registry, the key-split share, and the threshold data payloads are live, the rest are reserved and documented in `src/payload.rs`.
- The `multiformats` feature (on by default) names the varint wire form explicitly, so a build selects its wire form feature by feature.
- The `cross_form_tests` integration target behind `required-features = ["multiformats", "vbare"]`, plus the four per-form targets `serde_multiformats_binary`, `serde_multiformats_readable`, `serde_vbare`, and `vbare_tests`.

### Changed

- The `serde` feature takes exactly one wire form: a build carries `multiformats`, carries `vbare`, or carries neither, and a build that turns on `serde` with both or neither fails to compile, through the family guard of multi-codec 4.1. `--all-features` is no longer a valid build.
- The multiformats wire bytes of every non-threshold `Multikey` and `Nonce` are unchanged from 3.2.0. The portable byte vectors of the non-threshold serde passes carry over byte for byte: the compact pin `ba 24 ed 01 08 …` of the Ed25519 public key, the readable pin, the encoded-string pins, and the null-key pin `ba 24 00 00 00` and null-nonce pin `bb 24 00`.
- The threshold and key-split byte vectors regenerate to the payload-body shape. The attribute value of a payload no longer rides a `serde_cbor_2` envelope: it is the plain BARE body of the payload value, wrapped in the payload form (the sigil varuint, the body-size varuint, the body) in the multiformats outer wire and in the sealed form (the `01 00` header, the body) in the sealed outer wire, and a payload decoder accepts either wrapper form inside either outer wire. The regenerated pins are the wrapped-share pins of `tests/serde_multiformats_binary.rs` (`test_key_split_share_payload_compact`), the sealed pins of `tests/serde_vbare.rs` (`test_sealed_body_wraps_share_payload`, `test_sealed_decode_all_byte_forms`), the sealed wire pins of `tests/vbare_tests.rs` (`test_seal_is_header_and_body`, `test_open_rejections`, `test_open_varint_rejections`, `test_open_domain_rejections`, `test_attrs_in_seal`, `test_participants_seal_open`, `test_participant_seal_open`, `test_scheme_seal_open`, `test_share_payload_seal_open`, `test_dual_payload_seal_open`, `test_threshold_data_seal_framing`), and the cross-form pins of `tests/cross_form_tests.rs`.
- The human-readable serde form keeps the attribute list of `(name, value)` pairs of 3.2.0; the payload attribute values in it are the base-encoded payload bodies of the new shape.
- Secret attribute bytes stay `Zeroizing` in both wire forms: a sealed key carries the same ciphertext bytes through the sealed wrapper, and no payload path unwraps them.

### Removed

- `serde_cbor_2`: the crate no longer carries a CBOR dependency for the threshold payloads or for any serde pass.

### Dependencies

- Raised `multi-codec` from 2 to 4.1, `multi-hash` from 4 to 5, `multi-sig` from 3 to 4, `multi-util` from 2 to 3, and `multi-base` from 1.0 to 1.1, each with `default-features = false`, the family features forwarded per feature, and `std` forwarding to the family `std` features.
- Added `vbare` 0.2 and `vbare-compiler` 0.2, both optional and both behind the `vbare` feature.
- Added the `postcard` dev-dependency for the compact serde round trip over the sealed form.
- Raised `ssh-encoding` from 0.3 to 0.4 (now a direct dependency) and resolved `ssh-key` to 0.7.1, which unifies the whole `ssh-encoding` tree on 0.4.

### CI

- The workflow runs `cargo check`, clippy `-D warnings`, the builds, and the tests over the three valid feature sets (`MULTIFORMATS`, `VBARE`, `BOTH_FORMS`) instead of `--all-features`, which no longer compiles.

## [3.2.0] - 2026-11-26

### Added

- The `slow-tests-aarch64` and `slow-tests-riscv` features. Each one holds out the tests that push the matching emulated test run past its budget. `slow-tests-aarch64` currently holds out no test. `slow-tests-riscv` holds out 11 tests: the FrodoKEM, RSA, and bcrypt key encryption round trips and the Lamport-Merkle, MAYO5, sntrup Prime, and X25519-FrodoKEM640 round trips.

### Changed

- The CI test jobs run `cargo test` with `--features deprecated,legacy_chacha20_fallback,wasm` on top of the default features. The old feature list derivation kept the per-arch gates enabled in every job. The MSRV check, clippy, and the build steps keep `--all-features`, so the gated code stays compile-checked.
- `slow-tests` now holds out only the tests the native test run needs off the run (SLH-DSA, Classic McEliece, XMSS). The emulated-budget tests moved to `slow-tests-riscv`.

### Dependencies

- Raised `sad-rsa` from 0.2.3 to 0.10.4, the rc.5-compatible release the dependency pin waited for. `sad-rsa` re-exports the `pkcs1` traits the RSA views use, so the exact `pkcs1 = "=0.8.0-rc.4"` pin is removed and the `rsa` feature no longer turns on `dep:pkcs1`. `pkcs1` stays a transitive dependency resolved through `sad-rsa`.

### Security

- The `sad-rsa` 0.10.4 raise fixes RUSTSEC-2026-0583, a panic on crafted RSA private keys.

### CI

- Split the `build` job into `build_linux` (x86_64-unknown-linux-gnu) and `build_macos` (aarch64-apple-darwin and x86_64-apple-darwin), both with `fail-fast: false`. The 3.1.0 macOS job only ran a release build with all features. Both jobs now run the format check, clippy `-D warnings` with all features, a build with all features, and `cargo test`.
- Added the `workflow_dispatch` trigger to the workflow.
- Pinned the `msrv` job toolchain from 1.99.0 to 1.99.1. The crate `rust-version` stays 1.99, so the MSRV itself is unchanged.
- The `audit` job now waits for `build_linux` and `build_macos`.
- Removed the `coverage` job and the Codecov upload.
- Added Dependabot configuration (`.github/dependabot.yml`). Cargo scans run weekly on Monday mornings, track direct and indirect dependencies, group the patch and minor bumps, and open one labeled pull request per bump.

### Documentation

- Added `docs/ci-test-budget.md`. It records the native, aarch64, and riscv64gc test budgets, the slow tests behind each hold-out gate with their measured times, and the rule for putting a future slow test back behind its target gate.
- The README feature table gained the `slow-tests-aarch64` and `slow-tests-riscv` rows, and the default-build feature list names both gates.

## [3.1.0] - 2026-11-06

### Added

- One feature per algorithm or curve: `bcrypt`, `bls12-381`, `chacha20`, `curve25519` (Ed25519, X25519, and XEdDSA), `fn-dsa`, `frodokem`, `lamport`, `mayo`, `ml-dsa`, `ml-kem`, `p256`, `p384`, `p521`, `rsa`, `secp256k1`, `slh-dsa`, `sntrup`, and `xmss`. Each one pulls in only the crates its key types use. All of them are in the default feature set, so a default build has the same key types as 2.x.
- The `threshold` feature (default). It gates the `keysplit` module and the threshold marker attributes and their re-exports, and pulls in `elliptic-curve`, `serde` (derives only), `serde_cbor_2`, and `vsss-rs`.
- The `aead` feature, a dependency bundle (AES-GCM, ChaCha20-Poly1305, HKDF) that the sealing and ECDH features turn on themselves. Enabling it alone adds no key types.
- Hybrid key types have no feature of their own. A hybrid compiles when every feature it combines is on, e.g. Ed25519-ML-DSA-65 needs `curve25519` and `ml-dsa`.
- With `default-features = false` the crate depends on no algorithm crate. It provides the `Multikey` type, its attributes, the view traits, and `ViewBuilder`, so callers can supply their own implementations through `ViewBuilder::with_local_codec`.
- `impl From<&Multikey> for Vec<u8>` and `impl From<&Nonce> for Vec<u8>` encode without cloning. The owned `From` impls delegate to them, and binary serde serialization uses them instead of cloning the value.
- `FromStr` for `AttrId`. The existing `TryFrom<&str>` impl now delegates to it, so `"key-data".parse::<AttrId>()` works and the old calls are unchanged. This clears the `clippy::try_from_instead_of_from_str` error that failed `cargo clippy -- -D warnings`.

### Changed

- **Breaking:** a build with `default-features = false` loses every built-in key view, key generation, key splitting, and SSH conversion. In 2.x that setting only dropped `serde`, `lamport`, and `xmss`. Add the algorithm features you use.
- **Breaking:** creating, converting, or viewing a key whose algorithm feature is off returns an `UnsupportedCodec` error. SSH conversion returns `UnsupportedAlgorithm`, and the seal and open views return `SealError::NotEncryptionKey`.
- **Breaking:** `KdfError::Bcrypt` exists only with `bcrypt`, and `ThresholdError::Bls` only with `bls12-381`. Both enums are `#[non_exhaustive]`, so wildcard matches are unaffected.
- **Breaking:** `encrypt_threshold_meta`, `decrypt_threshold_meta`, and `generate_meta_key` are re-exported only with `chacha20`. Without it, `stamp_disclosure_attrs` and `read_threshold_params` return `ThresholdError::MetaEncryption` for the `Partial` and `FullConfidential` modes, and the confidential threshold is never written in plaintext.
- The Classic McEliece deprecation notes (README, crate docs, the McEliece views, `MCELIECE_KEY_CODECS`) now give the reason: the 2026 structural key-recovery attacks on binary Goppa codes (Hemmert–Wiemers and Hemmert at BSI, Ghoshal–Ishai–Jain–Sun, Weis, Saarinen) and BSI's 29 September 2026 advice against Classic McEliece in new developments.
- `legacy_chacha20_fallback` now turns on `chacha20`.
- `wasm` now turns on `getrandom/wasm_js` and the optional `getrandom_02` dependency itself.
- The MAYO views import `signature` directly instead of through the `ml_dsa` re-export, so `mayo` builds without `ml-dsa`.
- The crate-private `SALT_LENGTH` moved from the bcrypt view into `kdf`, so `chacha20` builds without `bcrypt`.
- The benchmark declares `required-features = ["curve25519"]`.
- Threshold marker and key-split CBOR encoding moved from `ciborium` to `serde_cbor_2`.
- The XMSS views use `pq-xmss` instead of `xmss`.
- Removed redundant copies on the encode and decode paths. Attribute bytes are written straight into the output instead of being cloned into a `Varbytes` first (about 40 view encoders and `Multikey` itself). Decoded attributes are moved instead of cloned. The `Builder` setters no longer copy each attribute twice, and `ct_eq` no longer deep-clones both keys. In paired benchmarks against 2.3.0 on an idle machine, `multikey_to_bytes` (which then cloned the key before encoding) is about 60% faster and decoding about 5% faster; key generation is unchanged. The benchmark now encodes by reference.
- The `Multikey`, `Nonce`, and sealed-message encoders write each varint (sigil, codec, lengths, attribute IDs) straight into the output buffer instead of allocating a `Vec` per field, so an encode makes one allocation. Paired runs on an idle machine: `multikey_to_bytes` 46–47 ns → 21 ns; decoding unchanged.
- The public-key paths (`verify` in 20 views and `to_ssh_public_key` in 9) no longer clone the secret key; they share one `public_form` helper that borrows a public key and derives one from a secret key. Only the comment string is copied.
- `ct_eq` and binary serde serialization of `Multikey` zeroize the encoded bytes they build, and `From<ThresholdData>` moves the BLS shares instead of cloning each one.
- `Builder::with_key_bytes` no longer leaves an unzeroized copy of the secret key bytes behind, and decoding moves attribute buffers into `Zeroizing` instead of copying them.
- Binary serde deserialization of `Multikey` and `Nonce` decodes straight from the input bytes instead of copying them into an intermediate buffer, and zeroizes an owned input buffer after decoding. Human-readable deserialization moves attribute bytes into `Zeroizing` instead of cloning them, so secret attributes no longer leave an unzeroized copy behind.
- Re-enabled `clippy::redundant_clone`, and fixed the pre-existing needless-borrow and `map_or` clippy errors.
- Moved the crate-level lint settings from `lib.rs` into the `[lints]` table in `Cargo.toml`, so they now apply to tests and benches as well as the library. Fixed the one trivial cast in `tests/security_tests.rs` that this exposed.
- Fixed a redundant intra-doc link and two broken private-item links, so `cargo doc` builds with `RUSTDOCFLAGS="-D warnings"` with and without `--document-private-items`.

### Removed

- **Breaking:** the `Views` trait and `impl Views for Multikey`, deprecated since 2.1.0. Use `ViewBuilder` instead: `mk.sign_view()` becomes `ViewBuilder::new(&mk).sign().build()`, `mk.cipher_view(&key)` becomes `ViewBuilder::new(&mk).cipher(&key).build()`, and likewise for the other view kinds.

### Dependencies

- `aes-gcm`, `bcrypt-pbkdf`, `blake3`, `blsful`, `chacha20`, `chacha20poly1305`, `curve25519-dalek`, `ed25519-dalek`, `elliptic-curve`, `fn-dsa`, `frodo-kem-rs`, `getrandom`, `hkdf`, `k256`, `ml-dsa`, `ml-kem`, `p256`, `p384`, `p521`, `pkcs1`, `poly1305`, `pq-mayo`, `rand_core` 0.6, `sad-rsa`, `sec1`, `sha2`, `signature`, `slh-dsa`, `sntrup`, `typenum`, `vsss-rs`, and `x25519-dalek` are now optional.
- `ssh-key` is a required dependency with only `alloc`. Each algorithm feature turns on the `ssh-key` feature it needs; `p256`, `p384`, and `p521` also turn on `ssh-key/rand_core`, which `EcdsaKeypair::random` needs and which multi-sig 1.x had been enabling indirectly.
- Requirement `multi-hash` is now version 4 with `default-features = false`. multi-key never hashes with a fixed codec (fingerprints use the caller's codec), so it enables no hash family; enable the `multi-hash` features for the codecs you fingerprint with. `serde` turns on `multi-hash/serde`.
- Requirement `multi-sig` is now version 3 with `default-features = false`. The `bls12-381`, `chacha20`, `lamport`, `serde`, and `xmss` features turn on the matching multi-sig features, so multi-sig no longer pulls in BLS, AEAD, or Lamport crates that the enabled multi-key features do not need.
- Replaced `ciborium` with `serde_cbor_2` and `xmss` with `pq-xmss`.
- Replaced `mceliece348864` with `pq-mceliece` (348864 parameter set only) for the deprecated Classic McEliece views. Keys still derive from the stored 32-byte seed the same way, so existing McEliece keys and ciphertexts stay compatible in both directions. The `deprecated` feature no longer pulls in `rand_chacha` or `rand_core` 0.6.
- Added `serde_cbor_2` as a dev-dependency.
- Raised the `multi-hash` dev-dependency from 3.0 to 4 to match the main requirement. The two versions in one build failed test compilation with duplicate-crate errors (E0464).
- `zeroize` now enables its `derive` feature. 2.x used `#[derive(Zeroize, ZeroizeOnDrop)]` but only compiled because another dependency turned that feature on.

### Security

- Raised `blsful` from 4.1.0 to 4.2.0. The `blsful` 4.2.0 release drops its transitive `crypto-bigint` 0.5.5 dependency, which RUSTSEC-2026-0387 reports against.

### CI

- Added a `build` job on the self-hosted Linux x64 runner pool. It runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo build --release --all-features`, and `cargo test`.
- Added a `build_macos` matrix job on the self-hosted macOS runner pool. It covers `aarch64-apple-darwin` and `x86_64-apple-darwin` with a release build with all features.
- Added a `coverage` job on the self-hosted Linux runner pool. It runs `cargo-llvm-cov --all-features --workspace` and uploads the lcov report to Codecov.
- Moved the `msrv` and `audit` jobs from `ubuntu-latest` to the self-hosted Linux runner pool. `cargo-audit` and `cargo-llvm-cov` install only when the binary is absent.
- Trimmed the `msrv` job to `cargo check --all-features`. The separate default-features (McEliece-excluded) check step was removed.

### Notes

- The published 3.0.0 (2026-10-29) kept the 2.x feature set. This release publishes the per-algorithm feature restructure, which 3.0.0 predates: the restructure was drafted for 3.0.0, but 3.0.0 went to crates.io before it merged, so it ships here.

## [3.0.0] - 2026-10-29

### Changed

- Version bumped from 2.3.0 to 3.0.0.
- **Breaking:** the `ThresholdDisclosure::FullConfidentialial` variant is now `ThresholdDisclosure::FullConfidential`, following the multi-sig rename; this crate re-exports the `ThresholdDisclosure` enum from `multi-sig`. The encoded value (2) is unchanged, so existing share metadata decodes as before. `Display` now prints `full-confidential`.

### Dependencies

- Raised the multi-* requirement majors: `multi-codec` 1.6 → 2, `multi-hash` 2.0 → 4, `multi-sig` 1.6 → 3, and `multi-util` 1.2 → 2. The majors were drop-in for this crate; the only source change outside `Cargo.toml` was the `ThresholdDisclosure` rename in `src/views/threshold_meta.rs` with its docs and tests.

### Notes

- The published 3.0.0 keeps the 2.x feature set: `default = ["serde", "lamport", "xmss"]`, `deprecated`, `legacy_chacha20_fallback`, `slow-tests`, and `wasm`. The per-algorithm feature restructure ships in 3.1.0.

## [2.3.0] - 2026-10-09

### Fixed

- Switched the XEdDSA `VerifyView` from plain Ed25519 verification to `verify_strict`. The view documentation states strict verification, but the code called plain `verify`. `verify_strict` also rejects a small-order `R` and a small-order verifying key on top of the canonicality checks, so the `xeddsa-msig` verifier no longer accepts malleable or weak-key signature forms. Verification of signatures produced by the `SignView` is unchanged. Added reject tests for non-canonical `R`, non-canonical `S`, and small-order keys.

## [2.2.0] - 2026-10-08

### Changed

- Migrated the `FingerprintView` implementation bodies (30 key views) and the custom-codec test builder from the removed `Builder::new_from_bytes` API to the streaming shape `Builder::new(codec)?` + `update(bytes)` + `output_len(32)` + `try_build()`. The value 32 preserves the 32-byte fingerprints multi-hash 1.x produced. Requirement `multi-hash` raised 1.1 → 2.0. The crate requires multi-hash 2.0.0, which declares `rust-version = "1.99"`. No public API changes.
- Raised `rust-version` from 1.96 to 1.99 and applied clippy 0.1.99 fixes.

## [2.1.1] - 2026-10-07

### Changed

- Migrated internal `Multisig` view construction from `multi_sig::Views` to `multi_sig::ViewBuilder`. Requirement `multi-sig` raised 1.4 → 1.5. No public API changes.

## [2.1.0] - 2026-10-07

### Added

- `ViewBuilder` (`views::builder`): builder-pattern view creation with a fluent kind selector and a `.build()` terminal, re-exported at the crate root and in the prelude. Standard codecs dispatch to the built-in views. Custom protocol keys (codec `Codec::Identity` with `AlgorithmName`/`KeyType` attributes) dispatch to caller-supplied local-codec factories on fallthrough, per cryptidtech/multi-key#6.
- `Builder::with_algorithm_name(name)` and `Builder::with_key_type(key_type)` stamp the `AlgorithmName` (27) and `KeyType` (28) attributes for custom keys, following the byte conventions from cryptidtech/provenance-specifications#4.

### Changed

- The `cipher_view`, `kdf_view`, `cipher_attr_view`, and `kdf_attr_view` fallthrough errors now report the codec that actually lacks support (the second key's codec or the attribute-derived codec) instead of the multikey's own codec. Error variants are unchanged.
- Added an exact `pkcs1 = "=0.8.0-rc.4"` dependency pin. `sad-rsa 0.2.3` does not compile against `pkcs1 0.8.0-rc.5` (published 2026-10-05), so a fresh dependency resolve fails. The pin forces rc.4 until sad-rsa ships a compatible release.

### Deprecated

- The `Views` extension trait and `impl Views for Multikey`. Source-compatible in this release. Use `ViewBuilder` instead. Both will be removed in the next major release. Note: `multi_sig::Views` is a different, unrelated trait.

## [2.0.0] - 2026-09-14

### Added

- XEdDSA view for X25519 keys (`views::xeddsa`): an Ed25519-form signature over a 32-byte message that verifies against the Edwards form of the X25519 public key. Signatures carry the `XeddsaMsig` codec. Includes strict verification, small-order key rejection, and known-answer tests.
- `deprecated` cargo feature (default off). Restores the Classic McEliece support described under Deprecated below.

### Changed

- BREAKING. Classic McEliece (`Mceliece348864Pub`/`Priv`) and the X25519-McEliece-348864 hybrid moved behind the `deprecated` cargo feature. Default builds contain no McEliece code and no `mceliece348864` dependency. Default builds still decode stored McEliece multikeys, but `Builder::new_from_random_bytes` fails for McEliece codecs with `UnsupportedCodec`, and the McEliece views reject them.
- `multi-codec` dependency raised from `1.3` to `1.5` (adds the McEliece codec deprecation attributes).

### Deprecated

- The Classic McEliece key views, the `X25519-McEliece-348864` hybrid view, and the `MCELIECE_KEY_CODECS` constant. Key-recovery attacks now solve the TII McEliece challenges; see [tii-solved](https://github.com/mjosaarinen/tii-solved) for the recovered keys. Enable the `deprecated` feature to keep using them.

## [1.2.2] - 2026-09-01

### Fixed

- Merkle-tree Lamport keys generated with `Builder::new_from_random_bytes` now stamp the mandatory `depth` attribute (value 1). Previously such keys were generated with a depth-1 tree but carried no `depth` attribute, so every merkle operation on them (`to_public_key`, `sign_advance`, `merkle_state_view`) failed with `AttributesError::MissingThreshold`. Use `new_from_random_bytes_with_depth` for depths 2 or 3.

## [1.2.1] - 2026-09-02

### Changed

- Removed the local `[patch.crates-io]` path overrides for `multi-codec` and `multi-sig` ("until published (remove at release)"): the published `multi-codec` 1.3.0 and `multi-sig` 1.3 replace the local copies, so the crate builds from the registry again. The `multi-sig` dependency requirement moves from `1.2` to `1.3`; `multi-codec` stays at `1.3`.

## [1.2.0] - 2026-09-01

### Added

- Merkle-tree Lamport multikey view (`views::lamport_merkle`, behind the default `lamport` feature) wrapping the `lamport_signature_plus` 0.5.0 `Mt*` API. Supports 11 digest variants (SHA3-512/384/256, SHA2-512/384/256, BLAKE2b-512, BLAKE2s-256, BLAKE3-256, SHAKE-128/256) with 55 new codecs (`LamportMerkle*Pub/Priv/PrivShare`, codes `0x1a64`-`0x1a8e`).
- Depth attribute (`AttrId::Depth`, code 29) stamped on every merkle artifact and strictly cross-checked against the depth byte embedded in the `Mt*` wire data; mismatches return `AttributesError::DepthMismatch`.
- `MerkleStateView` trait and `Views::merkle_state_view()`: `depth`, `capacity`, `next_index`, and `remaining_signatures` introspection parsed from the tree state.
- `Builder::new_from_random_bytes_with_depth(codec, depth, rng)` (depth 1..=3 validated and stamped) and `Builder::with_depth(depth)`.
- `LAMPORT_MERKLE_KEY_CODECS` and `LAMPORT_MERKLE_KEY_SHARE_CODECS` codec lists; the 11 `LamportMerkle*PrivShare` codecs added to `KEY_SHARE_CODECS`.
- Threshold support mirroring the one-time Lamport view: `split(t, n)` produces `LamportMerkle*PrivShare` multikeys (GF(256) shares of the whole tree state); share signing produces `LamportMerkle*SigShare` multisigs; accumulation/combination happens in multi-sig. Keys are never reconstructed.
- `sign_advance` method on the `SignView` trait. Stateful signature schemes (XMSS, merkle-tree Lamport) override it to return the `Multisig` AND the advanced `Multikey` (codec, comment, and attributes preserved; only `KeyData` replaced). The caller must persist the advanced key so the consumed one-time slot is never reused. The default implementation returns `UnsupportedAlgorithm`, so stateless schemes and existing external trait impls stay source-compatible.
- `AttrId::Depth` attribute (code 29, name `depth`, one raw byte) for merkle-tree signature schemes.
- `AttributesError::DepthMismatch { expected, found }` error variant.

### Changed

- **Breaking:** removed the free function `multi_key::views::xmss::sign_advance`. Use the `SignView::sign_advance` trait method instead. The trait method returns the advanced key as a full `Multikey` rather than raw secret-key bytes.
- Bumped `lamport_signature_plus` from `0.5.0-rc2` to `0.5.0` (adds the merkle-tree API used by the next release).
- Raised `rust-version` from `1.95` to `1.96` (required by `lamport_signature_plus` 0.5.0).
- `Builder::with_key_bytes` now accepts unsized byte slices (`&(impl AsRef<[u8]> + ?Sized)`).
- `multi-sig` dependency raised to `1.3` (adds `AttrId::Depth`, `Builder::with_depth`, and `Multisig::depth()`).

## [1.1.1] - 2026-08-18

### Fixed

- Completed the Lamport and XMSS codec dispatch arms in `sign_view`, `verify_view`, `conv_view`, `data_view`, `attr_view`, and `fingerprint_view` in `src/mk.rs`. The `1.1.0` commit added these arms only to a subset of the view dispatch tables; the remaining match blocks returned `UnsupportedCodec` for Lamport/XMSS codecs. All six view functions now route Lamport and XMSS codecs to their views.

### Changed

- Switched the `multi-*` dependencies from the `bs-*` workspace path deps back to the published crates.io versions: `multi-base` 1.0, `multi-codec` 1.2, `multi-hash` 1.1, `multi-sig` 1.2, `multi-trait` 1.0, `multi-util` 1.1. The `multi-codec 1.2` release publishes the expanded codec table (Lamport and XMSS variants) and the `SlhDsa`/`MlDsa` casing that `1.1.0` consumed via the `bs-multicodec` path dep.
- Bumped `pq-mayo` from `0.5.0` to `0.6.0`.
- Bumped `sntrup` from `0.3.0` to `0.4.0`.
- Version bumped from `1.1.0` to `1.1.1` (patch: feature completion and dependency finalization, no breaking change).

### CI

- Restructured the `rust.yml` workflow. Removed the cross-platform build matrix (i686, macOS, Windows) and the `wasm_builds` and `test` matrix jobs. The `build` job now runs on `ubuntu-latest` with fmt check, clippy `-D warnings`, build, and test. Added a `coverage` job using `cargo-llvm-cov` with Codecov upload. Switched push and pull-request branch targets from `main` to `master`.

## [1.1.0] - 2026-08-13

### Added

- `lamport` cargo feature (default-enabled). Adds Lamport one-time hash-based key support for all 11 digest variants (SHA3-256/384/512, SHA2-256/384/512, BLAKE2b-512, BLAKE2s-256, BLAKE3-256, SHAKE-128/256). Each variant has `Priv`, `Pub`, and `PrivShare` codec entries. The view implements `AttrView`, `DataView`, `ConvView`, `FingerprintView`, `SignView`, `VerifyView`, and `ThresholdView` (with `split_with_disclosure`, `add_share_with_meta`, `combine_with_meta` delegating to base methods). `new_from_random_bytes` now supports all Lamport private key codecs.
- `xmss` cargo feature (default-enabled). Adds XMSS-SHA2_10/16/20_256 (RFC 8391) stateful hash-based key support. The view implements `AttrView`, `DataView`, `ConvView`, `FingerprintView`, `SignView`, and `VerifyView`. `new_from_random_bytes` now supports all XMSS private key codecs. The `sign_advance` function returns both the signature and the advanced secret key (with incremented leaf index).
- `lamport_signature_plus = "0.5.0-rc2"`, `sha3 = "0.12"`, `blake2 = "0.11.0-rc.6"`, `shake = "0.1"` as optional dependencies gated by the `lamport` feature.
- `xmss = "0.1.0-pre.0"` as an optional dependency gated by the `xmss` feature.
- `blake3` upgraded from `1.5.1` to `1.8`.
- Lamport and XMSS codec dispatch arms added to `sign_view`, `verify_view`, `conv_view`, `data_view`, `attr_view`, `fingerprint_view`, and `new_from_random_bytes` in `mk.rs`.
- `lamport` and `xmss` modules added to `views.rs`.
- `SigIndex` attribute ID added to `multi-sig` (for XMSS leaf index tracking).
- `with_sig_index()` builder method and `sig_index()` accessor added to `multi-sig` `Multisig`/`Builder`.

### Changed

- Version bumped from `1.0.9` to `1.1.0` (minor: new feature, no breaking change).
- The `default` feature now includes `lamport` and `xmss` in addition to `serde`.
- `multi-sig` repointed to the local `multi-sig` path dep (Phase 8) instead of crates.io `1.1.0`.
- `multi-codec`, `multi-hash`, `multi-trait`, `multi-util`, `multi-base` repointed to `bs-*` workspace path deps via `package` rename (to match the `bs-multicodec` codec variant names and the `bs-multisig` API).
- `Codec` variant names updated to match `bs-multicodec` generated names: `SlhdsaSha*` → `SlhDsaSha*`, `Mldsa*` → `MlDsa*` (the standalone `multi-codec` and `bs-multicodec` use different casing in the generated enum).

### Notes

- The `bs-lamport` wrapper logic is inlined into `src/views/lamport.rs` as a private `lamport_wrapper` module. The `bs-xmss` wrapper logic is inlined into `src/views/xmss.rs` as a private `xmss_wrapper` module.
- The `multi-codec`, `multi-hash`, `multi-trait`, `multi-util`, and `multi-base` dependencies currently point at the `bs-*` workspace path deps in `bettersign/crates/` via `package` rename. When the standalone crates publish the expanded codec table and Lamport/XMSS support to crates.io, the path deps will switch to the crates.io versions.
- The `--no-default-features` build fails because `threshold_meta` always uses `serde` (the `serde` feature controls only the optional `serde` dep, but `threshold_meta` imports it unconditionally). This is a pre-existing issue from `multi-key 1.0.9`. The `default` feature includes `serde`, so the default build works.

## [1.0.9] - 2026-08-04

### Changed

- Bumped the `multi-codec` pin from `1.0` to `1.1`, the `multi-util` pin from `1.0` to `1.1`, the `multi-hash` pin from `1.0` to `1.0.7`, and the `multi-sig` pin from `1.0` to `1.1.0` for traceability. The `multi-codec 1.1.0` release rejects trailing bytes in `TryFrom<&[u8]>`. All 15 `Codec::try_from(...as_slice())` call sites in this crate read discrete single-codec attribute `Vec<u8>` values. The two sites flagged in the prior plan (`src/mk.rs:480,630`) are attribute reads, not stream decodes. The stream decoder at `src/mk.rs:254-264` uses `Codec::try_decode_from`. No source change was required for M6.
- Bumped `blsful` from `4.0.0-rc4` to `4.0.0` (stable) on both native and wasm targets. The `blsful 4.0.0` release changed `From<&TimeCryptCiphertext>` to `TryFrom<&TimeCryptCiphertext>` (it now returns `BlsResult`). Fixed `src/views/bls12381.rs:1469,1480` to use `Vec::try_from(&ct).map_err(...)?` instead of `Vec::from(&ct)`.
- Bumped `vsss-rs` from `6.0.0-rc9` to `6.0` (stable, resolved to `6.0.1`).
- Bumped `frodo-kem-rs` from `0.7` to `0.9`.
- Bumped `fn-dsa` from `0.3` to `0.4`.
- Bumped the MSRV from `1.85` to `1.87` to support `blsful 4.0.0` and `blstrs_plus 0.9.0`.
- Added a `getrandom_02` wasm-specific dependency with the `js` feature. The `getrandom 0.2` crate is pulled transitively by `rand_core 0.6` (used by `bls12_381_plus` and the PQC crates). On `wasm32` it needs the `js` feature to compile.
- Rewrote `README.md`, `SECURITY.md`, and `CHANGELOG.md` in ASD-STE100 strict mode. Removed marketing language, passive voice, and long sentences.

### Security

- Rewrote `SECURITY.md` with an updated RC-dependency rationale. The `blsful` dependency is now on a stable release (`4.0.0`). The `vsss-rs` dependency is now on a stable release (`6.0.1`). The `ssh-key` and `slh-dsa` dependencies remain on RC versions.

### Notes

- M6 (`multi-codec 1.1.0` `TrailingData` rejection). All 15 `Codec::try_from(...as_slice())` call sites read discrete single-codec attribute `Vec<u8>` values (`AttrId::CipherCodec`, `AttrId::KdfCodec`, `AttrId::PayloadEncoding`). The two sites flagged in the prior plan (`src/mk.rs:480,630`) are attribute reads, not stream decodes. The stream decoder at `src/mk.rs:254-264` uses `Codec::try_decode_from`. No source change was required.
- M3 (hybrid KEM combiner hash split). The AEAD-key KDF is unified via HKDF-SHA512. The secret-combiner hash stays split. `x25519_mlkem768` uses SHA-512. The other three hybrid KEMs use BLAKE3. Accepted as cryptographically sound. `SECURITY.md` documents this decision.
- R6 (comment field zeroization). The `comment: String` field is not zeroized on drop. Key material in `attributes` is `Zeroizing<Vec<u8>>` and is zeroized. `SECURITY.md` documents the rationale and caller responsibility.

## [1.0.8] - 2026-07-17

### Security

- Replaced the vulnerable `rsa = "0.10.0-rc.18"` crate (RUSTSEC-2023-0071, Marvin Attack) with `sad-rsa = "0.2.3"`. This is a hardened fork that implements implicit rejection to mitigate the Marvin Attack. `sad-rsa` is API-compatible with `rsa`. All `::rsa::` references were updated to `::sad_rsa::` in `src/views/rsa.rs` and `src/mk.rs`.
- Removed the unmaintained `serde_cbor` dependency (RUSTSEC-2021-0127). Replaced it with `ciborium` in both production code (`src/keysplit.rs`, `src/views/threshold_marker.rs`) and test code (`src/serde/mod.rs`).
- Dropped the `ssh-key` `crypto` feature on native target. The old config was `["alloc", "crypto", "ed25519"]`. The new config is `["alloc", "ecdsa", "ed25519", "p256", "p384", "p521"]`. This matches the wasm target. This removed the transitive `rsa` dependency via `ssh-key`. `rsa` and `sad-rsa` are now only direct dependencies.
- Added `ByteBufVisitor` to `src/serde/de.rs`. `Nonce` and `Multikey` non-human-readable `Deserialize` paths now use `deserialize_byte_buf` with a visitor that accepts borrowed and owned bytes. It is compatible with `serde_test`, `serde_cbor`, and `ciborium`.
- Updated `src/views/bls12381.rs` to use `new_from_bls_signature_with_codec` and `new_from_bls_signature_share_with_codec`. This fixes deprecation warnings from `multi-sig` deprecated constructors.

### Changed

- `src/keysplit.rs`. Added `cbor_to_vec` and `cbor_from_slice` helpers. Replaced `serde_cbor::` calls with `ciborium` equivalents.
- `src/views/threshold_marker.rs`. Replaced `serde_cbor::` calls with `ciborium::from_reader` and `ciborium::into_writer`.

### Dependencies

- `rsa = "0.10.0-rc.18"` changed to `sad-rsa = "0.2.3"` (both with `features = ["sha2"]`).
- Removed `serde_cbor = "0.11"` from `[dependencies]` and `[dev-dependencies]`.
- Added `ciborium = "0.2"` to `[dependencies]`.
- `ssh-key` (native target). Dropped the `crypto` feature. Added `p256`, `p384`, and `p521`.

### Documentation

- Updated `SECURITY.md`. Removed the "Known Vulnerability: `rsa`" section. Added an "RSA Implementation: `sad-rsa`" section that documents the Marvin Attack mitigation. Removed `rsa` from the RC dependencies list.

## [1.0.7] - 2026-07-16

### Security

- Added `MAX_DECODED_SIZE = 16 MiB` total decoded-size cap to `Multikey::try_decode_from`. It tracks consumed bytes across the attribute decode loop and returns `Error::InputTooLarge`. Per-attribute payloads are also individually capped by `Varbytes` in `multi_util`. This mitigates CWE-400.
- Added `impl ConstantTimeEq for Multikey`. It compares the canonical wire encoding in constant time. Use `mk.ct_eq(&other)` in timing-sensitive contexts instead of `PartialEq`.
- Documented the comment field zeroization decision (R6). The `comment` field is a plain `String` (not zeroized). Key material in `attributes` is wrapped in `Zeroizing<Vec<u8>>`.

### Changed

- Upgraded to Edition 2024. Set `edition = "2024"` and `rust-version = "1.85"`.
- Renamed the test helper `gen` to `gen_key` in `src/keysplit.rs` (12 call sites). This avoids the `gen` reserved keyword in Edition 2024.
- Added `[lints.clippy]` with `pedantic`, `nursery`, and `cargo` at `warn`. Added `[lints.rust] unsafe_code = "deny"` with targeted `#![allow(...)]` for stylistic lints.
- Added `Error::InputTooLarge { claimed, max }` error variant.
- Exported `MAX_DECODED_SIZE` from the crate root.
- Major dependency upgrades. `aes-gcm` 0.10 to 0.11. `bcrypt-pbkdf` 0.10 to 0.11. `chacha20` 0.9 to 0.10. `chacha20poly1305` 0.10 to 0.11. `hkdf` 0.12 to 0.13. `ml-kem` 0.2 to 0.3. `poly1305` 0.8 to 0.9. `sha2` 0.10 to 0.11.
- Fixed the AEAD fallback for legacy ChaCha20-encrypted keys.
- Added `AlgorithmName` and `KeyType` attributes. Fixed the builder `try_from_multikey`.

### CI

- Expanded CI from build and test to include fmt check, clippy `-D warnings`, MSRV (1.85) check, and a cargo audit job. Updated the MSRV from 1.73.0 to 1.85.0.

### Documentation

- Added `SECURITY.md`. It documents std-only status, RC dependencies, comment zeroization, decoded-size caps, and constant-time comparison.

### Tests

- Added `test_too_many_attributes_rejected` and `test_valid_roundtrip_with_caps`.

## [1.0.6] - 2026-07-14

### Fixed

- Fixed the AEAD fallback for legacy ChaCha20-encrypted keys. Added the `legacy_chacha20_fallback` feature, disabled by default. AEAD failure is a hard error. Unauthenticated ciphertext is never returned as valid.
- Added security tests for the AEAD fallback behavior.

## [1.0.5] - 2026-07-14

### Added

- Added `AlgorithmName` and `KeyType` attributes to `AttrId`.
- Fixed the builder `try_from_multikey` and added algorithm name and key type attribute support.

### Fixed

- Fixed the builder `try_from_multikey` conversion.

## [1.0.4] - 2026-07-14

### Fixed

- Fixed codec values in signature views.

## [1.0.3] - 2026-07-14

### Added

- Added threshold hardening. The `ThresholdKeyView` trait, DKG metadata support, the threshold marker module (`threshold_meta.rs`), and encrypted threshold parameters with ChaCha20-Poly1305 AEAD.
- Added `AttrId` variants for threshold disclosure and metadata.
- Updated `README.md` with comprehensive documentation.

### Changed

- Bumped the version for the threshold hardening release.

## [1.0.2] - 2026-07-13

### Changed

- Updated dependencies to published crates.io versions.

## [1.0.1] - 2026-07-13

### Fixed

- Fixed codec name references after the multicodec table sync.
- Bumped the `p521` dependency.

## [1.0.0] - 2026-07-13

### Changed

- Synced from the bettersign workspace (`bs-multikey` 0.7.0).
- Renamed the crate from `bs-multikey` to `multi-key`.
- Added PQC key views: ML-DSA, ML-KEM, SLH-DSA, FN-DSA, MAYO, SNTRUP, FrodoKEM, Classic McEliece.
- Added NIST curve views: P-256, P-384, P-521.
- Added RSA views: RSA-2048, RSA-3072, RSA-4096.
- Added X25519 views and hybrid KEMs: X25519+SNTRUP761, X25519+ML-KEM-768, X25519+FrodoKEM-640, X25519+McEliece.
- Added hybrid signature views: Ed25519+MAYO2, Ed25519+ML-DSA-65, Ed25519+FN-DSA-512, BLS12-381-G1+ML-DSA-65, +FN-DSA-512, +MAYO1, +MAYO2.
- Added `SealView` and `OpenView` traits for KEM-based encryption.
- Added the `ThresholdKeyView` trait for DKG metadata.
- Added the `keysplit.rs` module for verifiable threshold key splitting (Feldman VSS, gf256, dual).
- Added the `types.rs` module with type-safe wrappers (`PublicKeyBytes`, `PrivateKeyBytes`, `KeyScheme`).
- Added the `frodokem_helper.rs` module (inlined from the former `bs-frodokem` wrapper).
- Added a comprehensive test suite for edge cases, proptests, and security.
- Major dependency updates: ed25519-dalek 3, blsful 4, elliptic-curve 0.14, vsss-rs 6, ssh-key 0.7.
- Initial published release on crates.io as `multi-key`.

[3.2.0]: https://github.com/cryptidtech/multi-key/compare/v3.1.0...v3.2.0
[4.0.1]: https://github.com/cryptidtech/multi-key/compare/v4.0.0...v4.0.1
[4.0.0]: https://github.com/cryptidtech/multi-key/compare/v3.2.0...v4.0.0
[3.1.0]: https://github.com/cryptidtech/multi-key/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/cryptidtech/multi-key/compare/v2.3.0...v3.0.0
[2.3.0]: https://github.com/cryptidtech/multi-key/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/cryptidtech/multi-key/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/cryptidtech/multi-key/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/cryptidtech/multi-key/compare/v2.0.0...v2.1.0
[1.1.1]: https://github.com/cryptidtech/multi-key/compare/v1.1.0...v1.1.1
[1.2.2]: https://github.com/cryptidtech/multi-key/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/cryptidtech/multi-key/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/cryptidtech/multi-key/compare/v1.1.1...v1.2.0
[1.1.0]: https://github.com/cryptidtech/multi-key/compare/v1.0.9...v1.1.0
[1.0.9]: https://github.com/cryptidtech/multi-key/compare/v1.0.8...v1.0.9
[1.0.8]: https://github.com/cryptidtech/multi-key/compare/v1.0.7...v1.0.8
[1.0.7]: https://github.com/cryptidtech/multi-key/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.6
[1.0.5]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.5
[1.0.4]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.4
[1.0.3]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.3
[1.0.2]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.2
[1.0.1]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.1
[1.0.0]: https://github.com/cryptidtech/multi-key/releases/tag/v1.0.0
