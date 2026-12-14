//! Compiles the TI SDK sources the firmware needs and generates bindings.
//!
//! The SDK is not vendored: `SIMPLELINK_SDK_DIR` must point at a checkout of
//! simplelink-lowpower-f2-sdk at the version below.

use std::env;
use std::path::{Path, PathBuf};

const SDK_VERSION: &str = "8.33.00.16";

struct Family {
    /// `ti/devices/<dir>`.
    dir: &'static str,
    define: &'static str,
    /// Rust target, for bindgen.
    target: &'static str,
    cflags: &'static [&'static str],
    /// The RF core patches the family's SysConfig radio config references,
    /// under `ti/devices/<dir>/rf_patches`.
    rf_patches: &'static [&'static str],
}

const CC13X2_CC26X2: Family = Family {
    dir: "cc13x2_cc26x2",
    define: "DeviceFamily_CC26X2",
    target: "thumbv7em-none-eabihf",
    cflags: &["-mcpu=cortex-m4", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard"],
    rf_patches: &["rf_patch_cpe_bt5.c", "rf_patch_cpe_ieee_802_15_4.c"],
};

/// Built secure-only, without TF-M (`TFM_ENABLED` unset), as TI's
/// `SOURCES_SEC_ONLY_CC13X4_CC26X3_CC26X4` libraries are.
const CC13X4_CC26X4: Family = Family {
    dir: "cc13x4_cc26x4",
    define: "DeviceFamily_CC26X4",
    target: "thumbv8m.main-none-eabihf",
    cflags: &["-mcpu=cortex-m33", "-mfpu=fpv5-sp-d16", "-mfloat-abi=hard"],
    rf_patches: &["rf_patch_cpe_multi_protocol.c"],
};

/// The same drivers and nortos DPL serve both families.
const SOURCES: &[&str] = &[
    "source/ti/drivers/GPIO.c",
    "source/ti/drivers/gpio/GPIOCC26XX.c",
    "source/ti/drivers/gpio/GPIOCC26X2.c",
    "source/ti/drivers/dma/UDMACC26XX.c",
    "source/ti/drivers/power/PowerCC26X2.c",
    "source/ti/drivers/power/PowerCC26X2_calibrateRCOSC.c",
    "source/ti/drivers/power/PowerCC26X2_calibrateRCOSC_helpers.c",
    "source/ti/drivers/power/PowerCC26X2_helpers.c",
    "source/ti/drivers/rf/RFCC26X2_multiMode.c",
    "source/ti/drivers/Temperature.c",
    "source/ti/drivers/temperature/TemperatureCC26X2.c",
    "source/ti/drivers/UART2.c",
    "source/ti/drivers/uart2/UART2CC26X2.c",
    "source/ti/drivers/utils/List.c",
    "source/ti/drivers/utils/RingBuf.c",
    "kernel/nortos/NoRTOS.c",
    "kernel/nortos/dpl/ClockPTimer_nortos.c",
    "kernel/nortos/dpl/DebugP_nortos.c",
    "kernel/nortos/dpl/HwiPCC26XX_nortos.c",
    "kernel/nortos/dpl/MutexP_nortos.c",
    "kernel/nortos/dpl/PowerCC26X2_nortos.c",
    "kernel/nortos/dpl/QueueP_nortos.c",
    "kernel/nortos/dpl/SemaphoreP_nortos.c",
    "kernel/nortos/dpl/SwiP_nortos.c",
    "kernel/nortos/dpl/SystemP_nortos.c",
    "kernel/nortos/dpl/TimerPCC26XX_nortos.c",
    "kernel/nortos/dpl/TimestampPCC26XX_nortos.c",
];

fn main() {
    println!("cargo:rerun-if-env-changed=SIMPLELINK_SDK_DIR");
    let sdk = PathBuf::from(env::var("SIMPLELINK_SDK_DIR").unwrap_or_else(|_| {
        panic!(
            "set SIMPLELINK_SDK_DIR to a simplelink-lowpower-f2-sdk checkout \
             (git tag lpf2-{SDK_VERSION})"
        )
    }));
    check_version(&sdk);

    let family = if cfg!(feature = "cc13x2_cc26x2") {
        CC13X2_CC26X2
    } else if cfg!(feature = "cc13x4_cc26x4") {
        CC13X4_CC26X4
    } else {
        panic!("enable one device family feature of simplelink-sys");
    };

    let includes = [
        sdk.join("source"),
        sdk.join("kernel/nortos"),
        sdk.join("kernel/nortos/posix"),
    ];

    let mut build = cc::Build::new();
    build
        .includes(&includes)
        .define(family.define, None)
        .flag("-std=gnu11")
        .flag("-ffunction-sections")
        .flag("-fdata-sections")
        // TI's sources are not warning-clean; their warnings are not ours to fix.
        .warnings(false)
        .opt_level_str("s");
    for flag in family.cflags {
        build.flag(flag);
    }
    let devices = sdk.join("source/ti/devices").join(family.dir);
    let driverlib = devices.join("driverlib");
    let mut driverlib_sources: Vec<PathBuf> = std::fs::read_dir(&driverlib)
        .expect("reading driverlib")
        .map(|e| e.expect("reading driverlib").path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    driverlib_sources.sort();
    build
        .files(SOURCES.iter().map(|s| sdk.join(s)))
        .files(
            family
                .rf_patches
                .iter()
                .map(|p| devices.join("rf_patches").join(p)),
        )
        .files(driverlib_sources)
        .file("c/aes.c")
        .file("c/pre_init.c")
        .file("c/early_uart.c");
    build.compile("simplelink");
    println!("cargo:rerun-if-changed=c");

    // For dependents compiling SysConfig output against the same headers.
    let include_list = env::join_paths(&includes).expect("include paths");
    println!("cargo:include={}", include_list.to_string_lossy());
    println!("cargo:define={}", family.define);
    println!("cargo:cflags={}", family.cflags.join(" "));

    let mut bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .use_core()
        .ctypes_prefix("core::ffi")
        .clang_arg(format!("--target={}", family.target))
        // clang's own stdint.h etc. suffice; without this it include_nexts the
        // host's glibc headers.
        .clang_arg("-ffreestanding")
        // arm-none-eabi-gcc defaults to short enums (Tag_ABI_enum_size: small),
        // clang's thumb targets do not; struct layouts such as UART2_Params
        // must match the C objects.
        .clang_arg("-fshort-enums")
        .clang_arg(format!("-D{}", family.define))
        .allowlist_file(r".*/ti/drivers/(GPIO|Power|UART2|dpl/HwiP|dpl/SwiP|rf/RF|rf/RFCC26X2)\.h")
        .allowlist_file(r".*/driverlib/rf_[a-z_]+\.h")
        .allowlist_file(r".*/NoRTOS\.h")
        .layout_tests(false)
        .generate_comments(false)
        .prepend_enum_name(false)
        .derive_default(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));
    for include in &includes {
        bindings = bindings.clang_arg(format!("-I{}", include.display()));
    }
    for include in libc_includes() {
        bindings = bindings.clang_arg(format!("-isystem{}", include.display()));
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .generate()
        .expect("generating bindings")
        .write_to_file(out.join("bindings.rs"))
        .expect("writing bindings");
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

fn check_version(sdk: &Path) {
    let product = sdk.join(".metadata/product.json");
    println!("cargo:rerun-if-changed={}", product.display());
    let text = std::fs::read_to_string(&product)
        .unwrap_or_else(|e| panic!("reading {}: {e}", product.display()));
    // Avoids a JSON dependency for one string field.
    let wanted = format!("\"version\": \"{SDK_VERSION}\"");
    let found = text
        .lines()
        .any(|line| line.trim().trim_end_matches(',') == wanted);
    assert!(
        found,
        "{} is not SDK {SDK_VERSION}; check out git tag lpf2-{SDK_VERSION}",
        sdk.display()
    );
}
