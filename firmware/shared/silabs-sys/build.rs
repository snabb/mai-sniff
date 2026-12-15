//! Links the prebuilt RAIL library and generates the RAIL bindings and the
//! vector table. All three are per family; the SDK sources that depend on
//! the part and the board's configuration are compiled by each board's build
//! script through silabs-build.

use std::env;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn main() {
    let sdk = silabs_build::sdk();
    // em_device.h wants a part. RAIL's API is the family's, and the
    // bindings come out the same for every xG24 part.
    let part = &silabs_build::EFR32MG24A020F1024IM48;
    let family = part.family;

    let rail = sdk.join("rail_library/autogen/librail_release");
    println!("cargo:rustc-link-search=native={}", rail.display());
    println!(
        "cargo:rustc-link-lib=static=rail_{}_gcc_release",
        family.rail_chip
    );

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    write_vectors(
        &silabs_build::device_dir(&sdk, family)
            .join("Source")
            .join(family.startup),
        &out,
    );

    let mut bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .use_core()
        .ctypes_prefix("core::ffi")
        .clang_arg("--target=thumbv8m.main-none-eabihf")
        // clang's own stdint.h etc. suffice; without this it include_nexts the
        // host's glibc headers.
        .clang_arg("-ffreestanding")
        // arm-none-eabi-gcc defaults to short enums; struct layouts must
        // match the C objects and librail.
        .clang_arg("-fshort-enums")
        .allowlist_file(r".*/sl_rail[a-z0-9_]*\.h")
        .allowlist_function("sl_rail_util_[a-z0-9_]+")
        .allowlist_function("sl_sleeptimer_get_(tick_count64|timer_frequency)")
        .layout_tests(false)
        .generate_comments(false)
        .prepend_enum_name(false)
        .derive_default(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));
    for (name, value) in silabs_build::defines(part) {
        bindings = bindings.clang_arg(format!("-D{name}={value}"));
    }
    for include in silabs_build::includes(&sdk, family) {
        bindings = bindings.clang_arg(format!("-I{}", include.display()));
    }
    for include in libc_includes() {
        bindings = bindings.clang_arg(format!("-isystem{}", include.display()));
    }
    bindings
        .generate()
        .expect("generating bindings")
        .write_to_file(out.join("bindings.rs"))
        .expect("writing bindings");
}

/// cortex-m-rt's `__INTERRUPTS` and `device.x`, from the handler names in the
/// SDK's startup file, so the SDK's and RAIL's `*_IRQHandler`s land in the
/// table and the rest default to cortex-m-rt's `DefaultHandler`.
fn write_vectors(startup: &Path, out: &Path) {
    println!("cargo:rerun-if-changed={}", startup.display());
    let text = std::fs::read_to_string(startup)
        .unwrap_or_else(|e| panic!("reading {}: {e}", startup.display()));
    // Table lines look like `  { &EMU_IRQHandler },  /* 03 = EMU */`.
    let mut handlers: Vec<(usize, String)> = text
        .lines()
        .filter_map(|line| {
            let name = line.trim().strip_prefix("{ &")?.split_once(" }")?.0;
            let number = line.split_once("/*")?.1.trim().split_once(" = ")?.0;
            Some((number.parse().ok()?, name.to_owned()))
        })
        .collect();
    handlers.sort();
    assert!(
        !handlers.is_empty() && handlers.iter().enumerate().all(|(i, (n, _))| i == *n),
        "unexpected vector table layout in {}",
        startup.display()
    );

    let mut rust = String::from("unsafe extern \"C\" {\n");
    let mut device_x = String::new();
    for (_, name) in &handlers {
        writeln!(rust, "    fn {name}();").unwrap();
        writeln!(device_x, "PROVIDE({name} = DefaultHandler);").unwrap();
    }
    writeln!(
        rust,
        "}}\n\n#[unsafe(link_section = \".vector_table.interrupts\")]\n\
         #[unsafe(no_mangle)]\n\
         static __INTERRUPTS: [unsafe extern \"C\" fn(); {}] = [",
        handlers.len()
    )
    .unwrap();
    for (_, name) in &handlers {
        writeln!(rust, "    {name},").unwrap();
    }
    rust.push_str("];\n");
    std::fs::write(out.join("vectors.rs"), rust).unwrap();
    std::fs::write(out.join("device.x"), device_x).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
}

/// newlib's include directories, as the C compiler searches them. GCC's own
/// directories are left out: clang brings its builtin headers, and two sets
/// of those break `stdint.h` (see the `include_next` guard in clang's copy).
fn libc_includes() -> Vec<PathBuf> {
    let compiler = cc::Build::new().get_compiler();
    let output = std::process::Command::new(compiler.path())
        .args(["-xc", "-E", "-v", "-"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("running {}: {e}", compiler.path().display()));
    let stderr = String::from_utf8_lossy(&output.stderr);
    stderr
        .lines()
        .skip_while(|l| !l.starts_with("#include <...>"))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .filter_map(|l| PathBuf::from(l.trim()).canonicalize().ok())
        .filter(|p| !p.components().any(|c| c.as_os_str() == "gcc"))
        .collect()
}
