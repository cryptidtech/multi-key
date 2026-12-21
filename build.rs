// SPDX-License-Identifier: Apache-2.0
//! Build script for multi-key
//!
//! With the `vbare` feature it compiles the BARE schemas of `schemas/vbare`
//! into Rust modules in `OUT_DIR`.

fn main() {
    // `vbare_compiler::process_schemas` prints its own
    // `cargo:rerun-if-changed` line for the schema directory, so this adds
    // none.
    #[cfg(feature = "vbare")]
    {
        let schemas = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("schemas")
            .join("vbare");
        if let Err(e) = vbare_compiler::process_schemas(&schemas) {
            panic!("failed to compile the BARE schemas of schemas/vbare: {e}");
        }
    }
}
