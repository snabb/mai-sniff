//! Provides `memory.x` and compiles the SysConfig output in `generated/` and
//! the board's C.

use std::env;

fn main() {
    println!(
        "cargo:rustc-link-search={}",
        env::var("CARGO_MANIFEST_DIR").unwrap()
    );
    println!("cargo:rerun-if-changed=memory.x");

    let includes = env::var("DEP_SIMPLELINK_INCLUDE").expect("simplelink-sys include paths");
    let define = env::var("DEP_SIMPLELINK_DEFINE").expect("simplelink-sys device define");
    let cflags = env::var("DEP_SIMPLELINK_CFLAGS").expect("simplelink-sys cflags");

    let mut build = cc::Build::new();
    build
        .includes(env::split_paths(&includes))
        .include("generated")
        // mai_sniff_overrides.h, named in the .syscfg.
        .include("c")
        .define(&define, None)
        .flag("-std=gnu11")
        .flag("-ffunction-sections")
        .flag("-fdata-sections")
        .warnings(false)
        .opt_level_str("s");
    for flag in cflags.split_whitespace() {
        build.flag(flag);
    }
    let sources = [
        "generated/ti_devices_config.c",
        "generated/ti_drivers_config.c",
        "generated/ti_radio_config.c",
        "c/rf_switch.c",
    ];
    build.files(sources);
    // Linked as objects, not an archive: nothing references `__ccfg`, and
    // `rf_switch.c` must override a weak symbol, so archive member
    // extraction would drop both.
    for object in build.compile_intermediates() {
        println!("cargo:rustc-link-arg-bins={}", object.display());
    }
    for path in sources.iter().chain(&[
        "generated/ti_drivers_config.h",
        "generated/ti_radio_config.h",
        "c/mai_sniff_overrides.h",
    ]) {
        println!("cargo:rerun-if-changed={path}");
    }
}
