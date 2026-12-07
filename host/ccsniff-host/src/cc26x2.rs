// SPDX-License-Identifier: MIT OR Apache-2.0

//! CC13x2/CC26x2 identification, flash layout and CCFG checks.
//!
//! Register addresses and CCFG layout are from TRM SWCU185G chapters 8 and 11.

use std::fmt;
use std::io::{Read, Write};

use crate::bsl::{self, Bsl};

/// Flash erase granularity.
pub const SECTOR_SIZE: u32 = 8192;

/// CCFG occupies the last 0x58 bytes of the top flash sector.
pub const CCFG_SIZE: u32 = 0x58;

const FCFG1_ICEPICK_DEVICE_ID: u32 = 0x5000_1318;
const FCFG1_USER_ID: u32 = 0x5000_1294;
/// `FLASH:FLASH_SIZE`. TRM marks it internal; its `SECTORS` field is the
/// flash size in [`SECTOR_SIZE`] units.
const FLASH_SIZE: u32 = 0x4003_002C;

/// `ICEPICK_DEVICE_ID.WAFER_ID` of the CC13x2/CC26x2 die.
const WAFER_ID_CC13X2_CC26X2: u16 = 0xBB41;

/// `0xC5` is the only "enabled" value of the CCFG enable fields.
const CCFG_ENABLE: u8 = 0xC5;

/// What the bootloader can tell about the chip.
#[derive(Debug, Clone, Copy)]
pub struct ChipInfo {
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
    /// Read the identification registers through the bootloader.
    pub fn read<P: Read + Write>(bsl: &mut Bsl<P>) -> Result<Self, Error> {
        let user_code = bsl.chip_id()?;
        let device_id = bsl.read_u32(FCFG1_ICEPICK_DEVICE_ID)?;
        let user_id = bsl.read_u32(FCFG1_USER_ID)?;
        let sectors = bsl.read_u32(FLASH_SIZE)? & 0xFF;
        let info = Self {
            user_code,
            wafer_id: ((device_id >> 12) & 0xFFFF) as u16,
            pg_rev: (device_id >> 28) as u8,
            user_id,
            flash_size: sectors * SECTOR_SIZE,
        };
        if info.wafer_id != WAFER_ID_CC13X2_CC26X2 {
            return Err(Error::UnsupportedChip(info.wafer_id));
        }
        if info.flash_size == 0 {
            return Err(Error::NoFlashSize);
        }
        Ok(info)
    }

    /// Address of the first CCFG byte.
    pub fn ccfg_address(&self) -> u32 {
        self.flash_size - CCFG_SIZE
    }

    /// Address of the sector that holds CCFG.
    pub fn top_sector(&self) -> u32 {
        self.flash_size - SECTOR_SIZE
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
            "wafer ID {:#06x} (CC13x2/CC26x2), PG_REV {}, user code {:#010x}, \
             FCFG1 USER_ID {:#010x}, flash {} KB",
            self.wafer_id,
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
    /// Not a CC13x2/CC26x2 die.
    #[error(
        "unsupported chip: wafer ID {0:#06x}, expected CC13x2/CC26x2 ({WAFER_ID_CC13X2_CC26X2:#06x})"
    )]
    UnsupportedChip(u16),
    /// `FLASH_SIZE` read as zero.
    #[error("the chip reports no flash size")]
    NoFlashSize,
}

/// The customer configuration area (TRM 11.2), decoded from its 0x58 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ccfg {
    /// `BL_CONFIG`.
    pub bl_config: u32,
    /// `ERASE_CONF`.
    pub erase_conf: u32,
    /// `IMAGE_VALID_CONF`.
    pub image_valid_conf: u32,
    /// `CCFG_PROT_31_0` .. `CCFG_PROT_127_96`: a cleared bit write- and
    /// erase-protects that sector.
    pub prot: [u32; 4],
}

impl Ccfg {
    /// Decode CCFG from its in-flash bytes.
    pub fn parse(bytes: &[u8; CCFG_SIZE as usize]) -> Self {
        let word = |offset: usize| {
            u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        // Offsets relative to EXT_LF_CLK, the first CCFG register (0x1FA8 in
        // the TRM's sector-relative numbering).
        Self {
            bl_config: word(0x30),
            erase_conf: word(0x34),
            image_valid_conf: word(0x44),
            prot: [word(0x48), word(0x4C), word(0x50), word(0x54)],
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
             IMAGE_VALID_CONF {:#010x}{}",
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

    const DONGLE: Backdoor = Backdoor {
        pin: 15,
        active_high: false,
    };

    fn ccfg_with(bl_config: u32, image_valid_conf: u32) -> [u8; CCFG_SIZE as usize] {
        let mut bytes = [0xFFu8; CCFG_SIZE as usize];
        bytes[0x30..0x34].copy_from_slice(&bl_config.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&image_valid_conf.to_le_bytes());
        bytes
    }

    /// TI's `ccfg.c` macro leaves unused bits set: bootloader and backdoor
    /// enabled on DIO15, active low.
    #[test]
    fn a_safe_ccfg_has_no_problems() {
        let ccfg = Ccfg::parse(&ccfg_with(0xC5FE_0FC5, 0));
        assert!(
            ccfg.problems(DONGLE).is_empty(),
            "{:?}",
            ccfg.problems(DONGLE)
        );
    }

    /// The defaults in the SDK's `ccfg.c`: bootloader 0x00, backdoor 0xFF.
    #[test]
    fn the_sdk_default_ccfg_is_refused() {
        let ccfg = Ccfg::parse(&ccfg_with(0x00FF_FFFF, 0));
        let problems = ccfg.problems(DONGLE);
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
        let ccfg = Ccfg::parse(&ccfg_with(0xC5FF_0FC5, 0));
        assert!(
            ccfg.problems(DONGLE)
                .iter()
                .any(|p| p.contains("active high"))
        );
    }

    #[test]
    fn protected_sectors_are_refused() {
        let mut bytes = ccfg_with(0xC5FE_0FC5, 0);
        bytes[0x48] = 0xFE;
        let ccfg = Ccfg::parse(&bytes);
        assert!(
            ccfg.problems(DONGLE)
                .iter()
                .any(|p| p.contains("write-protected"))
        );
    }

    #[test]
    fn an_invalid_image_is_refused() {
        let ccfg = Ccfg::parse(&ccfg_with(0xC5FE_0FC5, 0xFFFF_FFFF));
        assert!(ccfg.problems(DONGLE).iter().any(|p| p.contains("not boot")));
    }
}
