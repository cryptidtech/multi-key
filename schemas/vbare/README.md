# VBARE schemas

One folder holds one top-level schema type, and one `v<v>.bare` file holds
one version of that schema. The build script (the `vbare` feature) compiles
every schema in this directory tree into the `generated` module of
`src/serde/vbare/mod.rs`; `vbare_gen` turns each folder and version into one
Rust module named `<folder>_v<version>`.

The sealed VBARE wire form of a value is the schema version as a
little-endian `u16` of two bytes, then the BARE body that the schema writes
for the value. The payload folder names match the payload sigils that
multi-codec publishes in its multicodec table:

| Folder                            | Sigil      | Value                                  |
|-----------------------------------|-----------|-----------------------------------------|
| `multikey`                        | —         | the `Multikey` value itself             |
| `nonce`                           | —         | the `Nonce` value itself                |
| `threshold_participant`           | `0xd04034` | `ThresholdParticipant`                 |
| `threshold_participants`          | `0xd04035` | the participant registry of the marker |
| `keysplit_scheme`                 | `0xd04036` | the share scheme tag                   |
| `keysplit_dual_payload`           | `0xd04037` | the Feldman dual of a seed share       |
| `keysplit_share_payload`          | `0xd04038` | the share payload of a split share     |
| `bls12_381_key_threshold_data`    | `0xd04039` | the BLS share collection               |

The folder names are the Rust modules the codegen writes: the folder name
turns into `<folder>_v<version>`, so a folder name stays a valid Rust
module name and carries the underscore where a dashed name, as the payload
names spell in the multicodec table, cannot.

## The participant registry of `threshold_participants`

The domain value carries the marker's participant registry as a map keyed
by the share-identifier bytes of every participant.
`vbare-gen` 0.2.0 rejects `data` map keys (`map key must be a primitive
type other than f32, f64, data or void`, in `vbare-gen/src/validate.rs`),
and it rejects a folder name with a dash, because the folder name turns
into the module name of the codegen (`invalid module name
threshold-participants_v1 ... unexpected token`), so the schema writes the
map as a list of pair structs whose value names the participant schema type
instead:

```bare
type ParticipantEntry struct {
    key: data
    value: ThresholdParticipant
}

type ThresholdParticipants struct {
    entries: list<ParticipantEntry>
}
```

The list of pair structs is byte for byte the map of the same entries in
the same order, because a BARE map is a count followed by key and value
bytes, and a BARE list is a count followed by element bytes: the key `data`
carries its length prefix, and the value struct writes its `data` fields
under their own length prefixes, exactly as the map value type would.

The pair struct carries, per entry, the share identifier bytes of the
participant as its key, and the participant body (the length-prefixed VLAD
bytes and BLS public key share bytes) as its value. The entry order is the
key order of the domain `BTreeMap`. A BARE map with the same entries in the
same order writes the same body.

## The share map of `bls12_381_key_threshold_data`

The domain value carries the BLS share collection as a map keyed by the
share identifier. The same `vbare-gen` 0.2.0 restrictions apply, so the
schema writes the map as a list of pair structs instead:

```bare
type ShareEntry struct {
    key: data
    value: data
}

type ThresholdData struct {
    shares: list<ShareEntry>
}
```

The key of one entry is the share identifier as the share entry of the
attribute body writes it: the varint prefix of the identifier, exactly the
bytes that begin one share entry of the attribute body. The value of one
entry is the rest of the share entry: the threshold and limit varints and
the length-prefixed share bytes. The byte-for-byte reconciliation
mirrors the threshold map of multi-sig: the key and value of one entry,
concatenated, are the share entry of the attribute body, and the list
framing adds the two length prefixes of the `data` fields around them.
The entry order is the key order of the domain `BTreeMap`.

The `ThresholdData` attribute of a `Multikey` carries the unpacked share
entries of the multiformats body inside both outer wire forms; the list of
the pairs is the standalone sealed form of the value, behind `seal` and
`open`.
