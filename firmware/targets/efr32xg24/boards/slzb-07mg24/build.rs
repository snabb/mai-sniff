//! Provides `memory.x` and compiles the SDK platform code for this board's
//! part and crystal.

use std::env;

fn main() {
    println!(
        "cargo:rustc-link-search={}",
        env::var("CARGO_MANIFEST_DIR").unwrap()
    );
    println!("cargo:rerun-if-changed=memory.x");

    silabs_build::compile(&silabs_build::EFR32MG24A020F1024IM48, "../../config", 140);
}
