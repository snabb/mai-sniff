// SPDX-License-Identifier: MIT OR Apache-2.0

//! Chip identification, flash layout and CCFG checks for the two families.
//!
//! CC13x2/CC26x2 from TRM SWCU185G chapters 8 and 11, CC13x4/CC26x4 from
//! SWCU194 chapters 10 and 11 and the SDK's `inc/hw_ccfg.h`.

use std::fmt;
use std::io::{Read, Write};

use crate::bsl::{self, Bsl};

/// `0xC5` is the only "enabled" value of the CCFG enable fields.
const CCFG_ENABLE: u8 = 0xC5;

/// A chip family. The identification registers sit at different addresses
/// in each, so the family has to be known before talking to the chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// CC13x2/CC26x2 (Cortex-M4F), e.g. CC2652P: CCFG is the tail of the
    /// top main flash sector.
    Cc26x2,
    /// CC13x4/CC26x4 (Cortex-M33), e.g. CC2674P10: CCFG has a flash sector
    /// of its own outside the main bank.
    Cc26x4,
}

impl Family {
    /// Flash erase granularity.
    pub fn sector_size(self) -> u32 {
        match self {
            Self::Cc26x2 => 8192,
            Self::Cc26x4 => 2048,
        }
    }

    /// CCFG length in bytes.
    pub fn ccfg_size(self) -> u32 {
        match self {
            Self::Cc26x2 => 0x58,
            Self::Cc26x4 => 0x7C,
        }
    }

    /// Address of the first CCFG byte on a chip with `flash_size` bytes of
    /// main flash.
    pub fn ccfg_address(self, flash_size: u32) -> u32 {
        match self {
            Self::Cc26x2 => flash_size - self.ccfg_size(),
            Self::Cc26x4 => 0x5000_0000,
        }
    }

    /// Address of the sector holding CCFG. Erasing it resets CCFG to
    /// factory values, which keep the bootloader reachable.
    pub fn ccfg_sector(self, flash_size: u32) -> u32 {
        match self {
            Self::Cc26x2 => flash_size - self.sector_size(),
            Self::Cc26x4 => 0x5000_0000,
        }
    }

    /// Whether the CCFG sector lies outside the main flash bank.
    pub fn separate_ccfg(self) -> bool {
        self == Self::Cc26x4
    }

    fn fcfg1(self) -> u32 {
        match self {
            Self::Cc26x2 => 0x5000_1000,
            Self::Cc26x4 => 0x5000_0800,
        }
    }

    /// `FLASH:FLASH_SIZE`, which the TRMs mark internal but reads fine.
    fn flash_size_register(self) -> u32 {
        match self {
            Self::Cc26x2 => 0x4003_002C,
            Self::Cc26x4 => 0x5803_002C,
        }
    }

    /// Main flash size in bytes from `FLASH_SIZE`.
    fn flash_size(self, register: u32) -> u32 {
        match self {
            // SECTORS, 7:0, in sectors.
            Self::Cc26x2 => (register & 0xFF) * self.sector_size(),
            // SECTORS, 9:7, in 256 KB units (driverlib's FlashSizeGet and
            // SMLIGHT's flasher agree).
            Self::Cc26x4 => ((register >> 7) & 0x7) * 256 * 1024,
        }
    }

    /// `ICEPICK_DEVICE_ID.WAFER_ID` of the family's die.
    fn wafer_id(self) -> u16 {
        match self {
            Self::Cc26x2 => 0xBB41,
            Self::Cc26x4 => 0xBB78,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cc26x2 => "CC13x2/CC26x2",
            Self::Cc26x4 => "CC13x4/CC26x4",
        })
    }
}

/// What the bootloader can tell about the chip.
#[derive(Debug, Clone, Copy)]
pub struct ChipInfo {
    /// The family the board says it carries, confirmed by the wafer ID.
    pub family: Family,
    /// `AON_PMCTL:JTAGUSERCODE`, from `COMMAND_GET_CHIP_ID`.
    pub user_code: u32,
    /// `FCFG1:ICEPICK_DEVICE_ID.WAFER_ID`.
    pub wafer_id: u16,
    /// `FCFG1:ICEPICK_DEVICE_ID.PG_REV`.
    pub pg_rev: u8,
    /// `FCFG1:USER_ID`.
    pub user_id: u32,
    /// Main flash bank size in bytes.
    pub flash_size: u32,
}

impl ChipInfo {
    /// Read the identification registers of a chip of `family` through the
    /// bootloader.
    pub fn read<P: Read + Write>(bsl: &mut Bsl<P>, family: Family) -> Result<Self, Error> {
        let user_code = bsl.chip_id()?;
        let device_id = bsl.read_u32(family.fcfg1() + 0x318)?;
        let user_id = bsl.read_u32(family.fcfg1() + 0x294)?;
        let flash_size = family.flash_size(bsl.read_u32(family.flash_size_register())?);
        let info = Self {
            family,
            user_code,
            wafer_id: ((device_id >> 12) & 0xFFFF) as u16,
            pg_rev: (device_id >> 28) as u8,
            user_id,
            flash_size,
        };
        if info.wafer_id != family.wafer_id() {
            return Err(Error::UnsupportedChip {
                wafer_id: info.wafer_id,
                family,
            });
        }
        if info.flash_size == 0 {
            return Err(Error::NoFlashSize);
        }
        Ok(info)
    }

    /// Address of the first CCFG byte.
    pub fn ccfg_address(&self) -> u32 {
        self.family.ccfg_address(self.flash_size)
    }

    /// Address of the sector that holds CCFG.
    pub fn ccfg_sector(&self) -> u32 {
        self.family.ccfg_sector(self.flash_size)
    }

    /// `USER_ID.PROTOCOL`: 0x1 BLE, 0x2 RF4CE, 0x4 Zigbee/6LoWPAN,
    /// 0x8 proprietary.
    pub fn protocols(&self) -> u8 {
        ((self.user_id >> 12) & 0xF) as u8
    }
}

impl fmt::Display for ChipInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wafer ID {:#06x} ({}), PG_REV {}, user code {:#010x}, \
             FCFG1 USER_ID {:#010x}, flash {} KB",
            self.wafer_id,
            self.family,
            self.pg_rev,
            self.user_code,
            self.user_id,
            self.flash_size / 1024
        )
    }
}

/// Identification failures.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bootloader exchange failed.
    #[error(transparent)]
    Bsl(#[from] bsl::Error),
    /// Not a die of the board's family.
    #[error(
        "unsupported chip: wafer ID {wafer_id:#06x}, expected {family} ({:#06x})",
        family.wafer_id()
    )]
    UnsupportedChip {
        /// What the chip reported.
        wafer_id: u16,
        /// The family the board carries.
        family: Family,
    },
    /// `FLASH_SIZE` read as zero.
    #[error("the chip reports no flash size")]
    NoFlashSize,
}

/// The customer configuration area (TRM chapter 11), the fields that decide
/// whether the device boots the image and stays reachable over USB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ccfg {
    /// `BL_CONFIG`.
    pub bl_config: u32,
    /// `ERASE_CONF`.
    pub erase_conf: u32,
    /// `ERASE_CONF_1`, CC26x4 only: bit 0 `WEPROT_CCFG_N` cleared write- and
    /// erase-protects CCFG for good.
    pub erase_conf_1: Option<u32>,
    /// `IMAGE_VALID_CONF`.
    pub image_valid_conf: u32,
    /// `CCFG_PROT_*` (CC26x2) or `CCFG_WEPROT_*` (CC26x4): a cleared bit
    /// write- and erase-protects sectors.
    pub prot: [u32; 4],
}

impl Ccfg {
    /// Decode CCFG from its in-flash bytes, [`Family::ccfg_size`] of them.
    ///
    /// # Panics
    ///
    /// If `bytes` is shorter than that.
    pub fn parse(family: Family, bytes: &[u8]) -> Self {
        assert!(bytes.len() >= family.ccfg_size() as usize, "short CCFG");
        let word = |offset: usize| {
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4 bytes"))
        };
        match family {
            // Offsets from EXT_LF_CLK, the first register (0x1FA8 in the
            // TRM's sector-relative numbering).
            Family::Cc26x2 => Self {
                bl_config: word(0x30),
                erase_conf: word(0x34),
                erase_conf_1: None,
                image_valid_conf: word(0x44),
                prot: [word(0x48), word(0x4C), word(0x50), word(0x54)],
            },
            Family::Cc26x4 => Self {
                bl_config: word(0x28),
                erase_conf: word(0x2C),
                erase_conf_1: Some(word(0x30)),
                image_valid_conf: word(0x40),
                prot: [word(0x44), word(0x48), word(0x4C), word(0x50)],
            },
        }
    }

    /// `BL_CONFIG.BOOTLOADER_ENABLE == 0xC5`.
    pub fn bootloader_enabled(&self) -> bool {
        (self.bl_config >> 24) as u8 == CCFG_ENABLE
    }

    /// `BL_CONFIG.BL_ENABLE == 0xC5`.
    pub fn backdoor_enabled(&self) -> bool {
        self.bl_config as u8 == CCFG_ENABLE
    }

    /// `BL_CONFIG.BL_PIN_NUMBER`.
    pub fn backdoor_pin(&self) -> u8 {
        (self.bl_config >> 8) as u8
    }

    /// `BL_CONFIG.BL_LEVEL`: the level that opens the backdoor.
    pub fn backdoor_active_high(&self) -> bool {
        self.bl_config & (1 << 16) != 0
    }

    /// The ROM boots the flash image only when this is 0, the vector table
    /// address.
    pub fn image_valid(&self) -> bool {
        self.image_valid_conf == 0
    }

    /// Whether any flash sector is write- or erase-protected.
    pub fn any_sector_protected(&self) -> bool {
        self.prot.iter().any(|&word| word != u32::MAX)
    }

    /// Whether CCFG itself is permanently write-protected (CC26x4).
    pub fn ccfg_locked(&self) -> bool {
        self.erase_conf_1.is_some_and(|word| word & 1 == 0)
    }

    /// Reasons this CCFG would make the device unreachable over USB, or
    /// keep the image from booting. Empty when it is safe to flash.
    pub fn problems(&self, backdoor: Backdoor) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.bootloader_enabled() {
            problems.push(format!(
                "ROM bootloader disabled (BOOTLOADER_ENABLE = {:#04x})",
                self.bl_config >> 24
            ));
        }
        if !self.backdoor_enabled() {
            problems.push(format!(
                "bootloader backdoor disabled (BL_ENABLE = {:#04x})",
                self.bl_config & 0xFF
            ));
        }
        if self.backdoor_pin() != backdoor.pin {
            problems.push(format!(
                "backdoor on DIO{}, the board needs DIO{}",
                self.backdoor_pin(),
                backdoor.pin
            ));
        }
        if self.backdoor_active_high() != backdoor.active_high {
            problems.push(format!(
                "backdoor active {}, the board needs active {}",
                level(self.backdoor_active_high()),
                level(backdoor.active_high)
            ));
        }
        if self.any_sector_protected() {
            problems.push(format!(
                "flash sectors write-protected (CCFG_PROT = {:#010x?})",
                self.prot
            ));
        }
        if self.ccfg_locked() {
            problems
                .push("CCFG permanently write-protected (ERASE_CONF_1.WEPROT_CCFG_N = 0)".into());
        }
        if !self.image_valid() {
            problems.push(format!(
                "image not marked valid (IMAGE_VALID_CONF = {:#010x}); it would not boot",
                self.image_valid_conf
            ));
        }
        problems
    }
}

impl fmt::Display for Ccfg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BL_CONFIG {:#010x} (bootloader {}, backdoor {} on DIO{} active {}), \
             IMAGE_VALID_CONF {:#010x}{}{}",
            self.bl_config,
            enabled(self.bootloader_enabled()),
            enabled(self.backdoor_enabled()),
            self.backdoor_pin(),
            level(self.backdoor_active_high()),
            self.image_valid_conf,
            if self.any_sector_protected() {
                ", some sectors protected"
            } else {
                ""
            },
            if self.ccfg_locked() {
                ", CCFG locked"
            } else {
                ""
            }
        )
    }
}

/// How a board enters the bootloader: the DIO and level CCFG must name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backdoor {
    /// DIO number.
    pub pin: u8,
    /// Level that opens the backdoor.
    pub active_high: bool,
}

fn enabled(on: bool) -> &'static str {
    if on { "enabled" } else { "disabled" }
}

fn level(high: bool) -> &'static str {
    if high { "high" } else { "low" }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIO15_LOW: Backdoor = Backdoor {
        pin: 15,
        active_high: false,
    };

    fn cc26x2_ccfg(bl_config: u32, image_valid_conf: u32) -> Vec<u8> {
        let mut bytes = vec![0xFFu8; Family::Cc26x2.ccfg_size() as usize];
        bytes[0x30..0x34].copy_from_slice(&bl_config.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&image_valid_conf.to_le_bytes());
        bytes
    }

    /// The CCFG of SMLIGHT's SLZB-07p10 images (ZeroStack 1.0.2,
    /// 2026-12-09), from `0x5000_0000`.
    const SLZB_07P10_FACTORY: [u32; 31] = [
        0x007C_FFFD,
        0xF1F9_D5FF,
        0xFFC0_0010,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0x0180_0000,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xC5FE_0FC5,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFC5_0000,
        0xFFC5_C500,
        0xFF00_0000,
        0x0000_0000,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFE_0400,
        0xFFFC_0000,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
    ];

    fn slzb_factory_ccfg() -> Vec<u8> {
        SLZB_07P10_FACTORY
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    /// TI's `ccfg.c` macro leaves unused bits set: bootloader and backdoor
    /// enabled on DIO15, active low.
    #[test]
    fn a_safe_ccfg_has_no_problems() {
        let ccfg = Ccfg::parse(Family::Cc26x2, &cc26x2_ccfg(0xC5FE_0FC5, 0));
        assert!(
            ccfg.problems(DIO15_LOW).is_empty(),
            "{:?}",
            ccfg.problems(DIO15_LOW)
        );
    }

    /// The defaults in the SDK's `ccfg.c`: bootloader 0x00, backdoor 0xFF.
    #[test]
    fn the_sdk_default_ccfg_is_refused() {
        let ccfg = Ccfg::parse(Family::Cc26x2, &cc26x2_ccfg(0x00FF_FFFF, 0));
        let problems = ccfg.problems(DIO15_LOW);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("ROM bootloader disabled"))
        );
        assert!(problems.iter().any(|p| p.contains("backdoor disabled")));
        assert!(problems.iter().any(|p| p.contains("DIO255")));
    }

    #[test]
    fn a_wrong_level_is_refused() {
        let ccfg = Ccfg::parse(Family::Cc26x2, &cc26x2_ccfg(0xC5FF_0FC5, 0));
        assert!(
            ccfg.problems(DIO15_LOW)
                .iter()
                .any(|p| p.contains("active high"))
        );
    }

    #[test]
    fn protected_sectors_are_refused() {
        let mut bytes = cc26x2_ccfg(0xC5FE_0FC5, 0);
        bytes[0x48] = 0xFE;
        let ccfg = Ccfg::parse(Family::Cc26x2, &bytes);
        assert!(
            ccfg.problems(DIO15_LOW)
                .iter()
                .any(|p| p.contains("write-protected"))
        );
    }

    #[test]
    fn an_invalid_image_is_refused() {
        let ccfg = Ccfg::parse(Family::Cc26x2, &cc26x2_ccfg(0xC5FE_0FC5, 0xFFFF_FFFF));
        assert!(
            ccfg.problems(DIO15_LOW)
                .iter()
                .any(|p| p.contains("not boot"))
        );
    }

    #[test]
    fn the_slzb_07p10_factory_ccfg_is_safe() {
        let ccfg = Ccfg::parse(Family::Cc26x4, &slzb_factory_ccfg());
        assert_eq!(ccfg.bl_config, 0xC5FE_0FC5);
        assert_eq!(ccfg.erase_conf_1, Some(u32::MAX));
        assert!(
            ccfg.problems(DIO15_LOW).is_empty(),
            "{:?}",
            ccfg.problems(DIO15_LOW)
        );
    }

    #[test]
    fn a_locked_cc26x4_ccfg_is_refused() {
        let mut bytes = slzb_factory_ccfg();
        bytes[0x30] = 0xFE;
        let ccfg = Ccfg::parse(Family::Cc26x4, &bytes);
        assert!(ccfg.ccfg_locked());
        assert!(
            ccfg.problems(DIO15_LOW)
                .iter()
                .any(|p| p.contains("WEPROT_CCFG_N"))
        );
    }

    #[test]
    fn cc26x4_flash_size_counts_256_kb_units() {
        // 1 MB: SECTORS (9:7) = 4.
        assert_eq!(Family::Cc26x4.flash_size(4 << 7), 1024 * 1024);
        assert_eq!(Family::Cc26x2.flash_size(44), 352 * 1024);
    }
}
