// SPDX-License-Identifier: MIT OR Apache-2.0

//! Build-script support for the Silicon Labs crates.
//!
//! A board's build script calls [`compile`] with its part, the slc-generated
//! configuration headers and its crystal's tuning: the SDK's platform sources
//! and the C glue behind silabs-sys's `silabs_*` functions depend on all
//! three. silabs-sys itself (RAIL bindings, librail, the vector table)
//! depends only on the family, so boards with different parts share one
//! workspace.
//!
//! The SDK is not vendored: `SIMPLICITY_SDK_DIR` must point at Simplicity SDK
//! [`SDK_VERSION`].

use std::env;
use std::path::{Path, PathBuf};

pub const SDK_VERSION: &str = "2026.6.2";

pub struct Family {
    /// `platform_core/platform/Device/SiliconLabs/<dir>`.
    pub device_dir: &'static str,
    /// The SDK's startup file in the device directory's `Source`.
    pub startup: &'static str,
    /// `rail_library/plugin/sl_rail_util_built_in_phys/<dir>`, and the
    /// librail variant.
    pub rail_chip: &'static str,
    sources: &'static [&'static str],
}

pub const EFR32XG24: Family = Family {
    device_dir: "EFR32MG24",
    startup: "startup_efr32mg24.c",
    rail_chip: "efr32xg24",
    sources: &[
        "platform_core/platform/Device/SiliconLabs/EFR32MG24/Source/system_efr32mg24.c",
        "platform_core/platform/service/device_manager/clocks/sl_device_clock_efr32xg24.c",
        "platform_core/platform/service/device_manager/devices/sl_device_peripheral_hal_efr32xg24.c",
    ],
};

pub struct Part {
    /// The part's define, which selects its header in `em_device.h`.
    pub define: &'static str,
    pub family: &'static Family,
}

pub const EFR32MG24A020F1024IM48: Part = Part {
    define: "EFR32MG24A020F1024IM48",
    family: &EFR32XG24,
};

pub const EFR32MG24B220F1536IM48: Part = Part {
    define: "EFR32MG24B220F1536IM48",
    family: &EFR32XG24,
};

/// What slc lists for the components in `sl_component_catalog.h`, less
/// `sl_main` (Rust owns `main`), newlib syscalls, the memory manager and the
/// startup file (cortex-m-rt provides reset and the vector table).
const SOURCES: &[&str] = &[
    "platform_core/platform/common/src/sl_assert.c",
    "platform_core/platform/common/src/sl_core_cortexm.c",
    "platform_core/platform/common/src/sl_slist.c",
    "platform_core/platform/driver/gpio/src/sl_gpio.c",
    "platform_core/platform/emlib/src/em_burtc.c",
    "platform_core/platform/emlib/src/em_cmu.c",
    "platform_core/platform/emlib/src/em_emu.c",
    "platform_core/platform/emlib/src/em_gpio.c",
    "platform_core/platform/emlib/src/em_msc.c",
    "platform_core/platform/emlib/src/em_prs.c",
    "platform_core/platform/emlib/src/em_system.c",
    "platform_core/platform/emlib/src/em_timer.c",
    "platform_core/platform/peripheral/src/sl_hal_eusart.c",
    "platform_core/platform/peripheral/src/sl_hal_gpio.c",
    "platform_core/platform/peripheral/src/sl_hal_ldma.c",
    "platform_core/platform/peripheral/src/sl_hal_prs.c",
    "platform_core/platform/peripheral/src/sl_hal_syscfg.c",
    "platform_core/platform/peripheral/src/sl_hal_sysrtc.c",
    "platform_core/platform/peripheral/src/sl_hal_sysrtc_subsystem.c",
    "platform_core/platform/peripheral/src/sl_hal_system.c",
    "platform_core/platform/service/clock_manager/src/sl_clock_manager.c",
    "platform_core/platform/service/clock_manager/src/sl_clock_manager_hal_s2.c",
    "platform_core/platform/service/clock_manager/src/sl_clock_manager_init.c",
    "platform_core/platform/service/clock_manager/src/sl_clock_manager_init_hal_s2.c",
    "platform_core/platform/service/device_init/src/sl_device_init_dcdc_s2.c",
    "platform_core/platform/service/device_manager/dma/sl_device_dma_s2.c",
    "platform_core/platform/service/device_manager/src/sl_device_clock.c",
    "platform_core/platform/service/device_manager/src/sl_device_dma.c",
    "platform_core/platform/service/device_manager/src/sl_device_gpio.c",
    "platform_core/platform/service/device_manager/src/sl_device_peripheral.c",
    "platform_core/platform/service/hfxo_manager/src/sl_hfxo_manager.c",
    "platform_core/platform/service/hfxo_manager/src/sl_hfxo_manager_hal_s2.c",
    "platform_core/platform/service/interrupt_manager/src/sl_interrupt_manager_cortexm.c",
    "platform_core/platform/service/power_manager/src/common/sl_power_manager_common.c",
    "platform_core/platform/service/power_manager/src/common/sl_power_manager_em4.c",
    "platform_core/platform/service/power_manager/src/sleep_loop/sl_power_manager.c",
    "platform_core/platform/service/power_manager/src/sleep_loop/sl_power_manager_debug.c",
    "platform_core/platform/service/power_manager/src/sleep_loop/sl_power_manager_hal_s2.c",
    "platform_core/platform/service/sleeptimer/src/sl_sleeptimer.c",
    "platform_core/platform/service/sleeptimer/src/sl_sleeptimer_hal_burtc.c",
    "platform_core/platform/service/sleeptimer/src/sl_sleeptimer_hal_sysrtc.c",
    "platform_core/platform/service/sleeptimer/src/sl_sleeptimer_hal_timer.c",
    "platform_core/platform/service/udelay/src/sl_udelay.c",
    "platform_core/platform/security/sl_component/se_manager/src/sl_se_manager.c",
    "platform_core/platform/security/sl_component/se_manager/src/sl_se_manager_entropy.c",
    "platform_core/platform/security/sl_component/se_manager/src/sli_se_manager_device_data.c",
    "platform_core/platform/security/sl_component/se_manager/src/sli_se_manager_mailbox.c",
    "platform_core/platform/security/sl_component/sl_protocol_crypto/src/sli_protocol_crypto_radioaes.c",
    "platform_core/platform/security/sl_component/sl_protocol_crypto/src/sli_radioaes_management.c",
    "rail_library/plugin/sl_rail_util_built_in_phys/sl_rail_util_built_in_phys.c",
    "rail_library/plugin/sl_rail_util_pa_conversions/sl_rail_util_pa_conversions.c",
    "rail_library/plugin/sl_rail_util_pa_conversions/sl_rail_util_pa_tables.c",
    "rail_library/plugin/sl_rail_util_power_manager_init/sl_rail_util_power_manager_init.c",
    "rail_library/plugin/sl_rail_util_protocol/sl_rail_util_protocol.c",
    "rail_library/plugin/sl_rail_util_sequencer/sl_rail_util_sequencer.c",
];

/// slc's include path, less sl_main and the chip-specific directories.
const INCLUDES: &[&str] = &[
    "cmsis/Core/Include",
    "cmsis/Core/Include/m-profile",
    "platform_core/platform/common/inc",
    "platform_core/platform/driver/gpio/inc",
    "platform_core/platform/emlib/inc",
    "platform_core/platform/peripheral/inc",
    "platform_core/platform/security/sl_component/se_manager/inc",
    "platform_core/platform/security/sl_component/se_manager/src",
    "platform_core/platform/security/sl_component/sl_protocol_crypto/src",
    "platform_core/platform/security/sl_component/sli_psec_common/inc",
    "platform_core/platform/security/sl_component/sli_psec_osal/inc",
    "platform_core/platform/service/clock_manager/inc",
    "platform_core/platform/service/clock_manager/src",
    "platform_core/platform/service/device_init/inc",
    "platform_core/platform/service/device_manager/inc",
    "platform_core/platform/service/hfxo_manager/inc",
    "platform_core/platform/service/hfxo_manager/src",
    "platform_core/platform/service/interrupt_manager/inc",
    "platform_core/platform/service/interrupt_manager/inc/arm",
    "platform_core/platform/service/interrupt_manager/src",
    "platform_core/platform/service/memory_manager/inc",
    "platform_core/platform/service/power_manager/inc",
    "platform_core/platform/service/power_manager/src/common",
    "platform_core/platform/service/power_manager/src/sleep_loop",
    "platform_core/platform/service/sleeptimer/inc",
    "platform_core/platform/service/sleeptimer/src",
    "platform_core/platform/service/udelay/inc",
    "rail_library/common",
    "rail_library/chip/efr32/efr32xg2x",
    "rail_library/protocol/ble",
    "rail_library/protocol/ieee802154",
    "rail_library/protocol/sidewalk",
    "rail_library/protocol/wmbus",
    "rail_library/protocol/zwave",
    "rail_library/plugin/sl_rail_util_compatible_pa",
    "rail_library/plugin/sl_rail_util_pa_conversions",
    "rail_library/plugin/sl_rail_util_power_manager_init",
    "rail_library/plugin/sl_rail_util_protocol",
];

const CFLAGS: &[&str] = &[
    "-mcpu=cortex-m33",
    "-mfpu=fpv5-sp-d16",
    "-mfloat-abi=hard",
    // system_efr32mg24.c's SAU set-up needs the CMSE intrinsics.
    "-mcmse",
];

/// The SDK's root, checked to be [`SDK_VERSION`].
///
/// # Panics
///
/// If `SIMPLICITY_SDK_DIR` is unset or names another version.
pub fn sdk() -> PathBuf {
    println!("cargo:rerun-if-env-changed=SIMPLICITY_SDK_DIR");
    let sdk = PathBuf::from(env::var("SIMPLICITY_SDK_DIR").unwrap_or_else(|_| {
        panic!("set SIMPLICITY_SDK_DIR to Simplicity SDK {SDK_VERSION} (slt where simplicity-sdk)")
    }));
    check_version(&sdk);
    sdk
}

pub fn device_dir(sdk: &Path, family: &Family) -> PathBuf {
    sdk.join("platform_core/platform/Device/SiliconLabs")
        .join(family.device_dir)
}

/// The C glue: `silabs_*`, and the headers slc would generate for the
/// components the SDK is built with.
fn glue() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("c")
}

/// The include path for `family` without a board's configuration, in slc's
/// order.
pub fn includes(sdk: &Path, family: &Family) -> Vec<PathBuf> {
    let mut includes = vec![glue(), device_dir(sdk, family).join("Include")];
    includes.extend(INCLUDES.iter().map(|i| sdk.join(i)));
    let rail_plugins = sdk.join("rail_library/plugin");
    includes.push(
        rail_plugins
            .join("sl_rail_util_built_in_phys")
            .join(family.rail_chip),
    );
    includes.push(
        rail_plugins
            .join("sl_rail_util_pa_tables")
            .join(family.rail_chip),
    );
    includes
}

/// The defines slc gives these components, plus our own.
pub fn defines(part: &Part) -> Vec<(&'static str, &'static str)> {
    vec![
        (part.define, "1"),
        ("SL_COMPONENT_CATALOG_PRESENT", "1"),
        ("SL_RAIL_LIB_MULTIPROTOCOL_SUPPORT", "0"),
        ("CMSIS_NVIC_VIRTUAL", "1"),
        ("CMSIS_NVIC_VIRTUAL_HEADER_FILE", "\"cmsis_nvic_virtual.h\""),
        (
            "SL_RAIL_UTIL_PA_CONFIG_HEADER",
            "<sl_rail_util_pa_config.h>",
        ),
        (
            "SL_RAIL_UTIL_PA_PLUGIN_HEADER",
            "<sl_rail_util_pa_conversions.h>",
        ),
        (
            "SL_RAIL_UTIL_PA_TABLES_CONFIG_HEADER",
            "<sl_rail_util_pa_tables_config.h>",
        ),
        ("SL_CODE_COMPONENT_SYSTEM", "system"),
        ("SL_CODE_COMPONENT_CLOCK_MANAGER", "clock_manager"),
        ("SL_CODE_COMPONENT_DEVICE_PERIPHERAL", "device_peripheral"),
        ("SL_CODE_COMPONENT_GPIO", "gpio"),
        ("SL_CODE_COMPONENT_HAL_COMMON", "hal_common"),
        ("SL_CODE_COMPONENT_HAL_GPIO", "hal_gpio"),
        ("SL_CODE_COMPONENT_HAL_LDMA", "hal_ldma"),
        ("SL_CODE_COMPONENT_HAL_SYSRTC", "hal_sysrtc"),
        ("SL_CODE_COMPONENT_INTERRUPT_MANAGER", "interrupt_manager"),
        ("SL_CODE_COMPONENT_POWER_MANAGER", "power_manager"),
        ("SL_CODE_COMPONENT_CORE", "core"),
        ("SL_CODE_COMPONENT_SLEEPTIMER", "sleeptimer"),
        (
            "SL_CODE_COMPONENT_SLI_PROTOCOL_CRYPTO",
            "sli_protocol_crypto",
        ),
        ("SLI_RADIOAES_REQUIRES_MASKING", "1"),
        // cortex-m-rt's link.x has no RAM text section to copy; flash
        // writes (em_msc) are the only users and the firmware never does any.
        ("SL_RAMFUNC_DISABLE", "1"),
        // The startup file is not built; SystemInit points VTOR at
        // cortex-m-rt's table.
        ("__VECTOR_TABLE", "__vector_table"),
    ]
}

/// Compiles the SDK's platform sources and the C glue for `part` against the
/// slc-generated headers in `config` (relative to the calling package), with
/// `hfxo_ctune` as the board's HFXO load capacitance setting, and links them
/// into the calling package. Call from a board's build script.
pub fn compile(part: &Part, config: impl AsRef<Path>, hfxo_ctune: u8) {
    let sdk = sdk();
    let config = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join(config);
    println!("cargo:rerun-if-changed={}", config.display());
    let glue = glue();
    println!("cargo:rerun-if-changed={}", glue.display());

    let mut includes = includes(&sdk, part.family);
    includes.insert(1, config);

    let mut build = cc::Build::new();
    build
        .includes(&includes)
        .flag("-std=gnu18")
        .flag("-ffunction-sections")
        .flag("-fdata-sections")
        // The SDK's warnings are not ours to fix.
        .warnings(false)
        .opt_level_str("s");
    for (name, value) in defines(part) {
        build.define(name, Some(value));
    }
    // Takes precedence over the configuration header's value.
    build.define(
        "SL_CLOCK_MANAGER_HFXO_CTUNE",
        Some(hfxo_ctune.to_string().as_str()),
    );
    for flag in CFLAGS {
        build.flag(flag);
    }
    let phys = sdk
        .join("rail_library/plugin/sl_rail_util_built_in_phys")
        .join(part.family.rail_chip);
    let mut phy_sources: Vec<PathBuf> = std::fs::read_dir(&phys)
        .unwrap_or_else(|e| panic!("reading {}: {e}", phys.display()))
        .map(|e| e.expect("reading built-in PHYs").path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    phy_sources.sort();
    build
        .files(
            SOURCES
                .iter()
                .chain(part.family.sources)
                .map(|s| sdk.join(s)),
        )
        .files(phy_sources)
        .file(glue.join("init.c"))
        .file(glue.join("eusart.c"))
        .file(glue.join("crypto.c"))
        // The SDK defines weak placeholders (sl_device_clock.c's bus clocks
        // are 0xFFFFFFFF) for the chip files to override. From a plain
        // archive the linker never extracts the overriding member, as the
        // weak symbol already resolves the reference; slc links objects.
        .link_lib_modifier("+whole-archive");
    build.compile("silabs");
}

fn check_version(sdk: &Path) {
    let slcs = sdk.join("simplicity_sdk.slcs");
    println!("cargo:rerun-if-changed={}", slcs.display());
    let text = std::fs::read_to_string(&slcs)
        .unwrap_or_else(|e| panic!("reading {}: {e}", slcs.display()));
    let found = text
        .lines()
        .any(|line| line.trim() == format!("sdk_version: {SDK_VERSION}"));
    assert!(
        found,
        "{} is not Simplicity SDK {SDK_VERSION}",
        sdk.display()
    );
}
