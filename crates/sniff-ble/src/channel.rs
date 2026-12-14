// SPDX-License-Identifier: MIT OR Apache-2.0

/// The RF channel (0 to 39 in frequency order, Vol 6 Part A §2) of a Link
/// Layer channel index (Vol 6 Part B §1.4.1).
///
/// The primary advertising channels sit at the band's edges and middle:
/// index 37 is RF channel 0, 38 is 12 and 39 is 39. Out-of-range indices
/// come back unchanged.
pub const fn rf_channel(channel_index: u8) -> u8 {
    match channel_index {
        37 => 0,
        38 => 12,
        39 => 39,
        0..=10 => channel_index + 1,
        11..=36 => channel_index + 2,
        _ => channel_index,
    }
}

/// Centre frequency of a Link Layer channel index in MHz.
pub const fn frequency_mhz(channel_index: u8) -> u16 {
    2402 + 2 * rf_channel(channel_index) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertising_channels() {
        assert_eq!(frequency_mhz(37), 2402);
        assert_eq!(frequency_mhz(38), 2426);
        assert_eq!(frequency_mhz(39), 2480);
    }

    #[test]
    fn data_channels_skip_the_advertising_ones() {
        assert_eq!(frequency_mhz(0), 2404);
        assert_eq!(frequency_mhz(10), 2424);
        assert_eq!(frequency_mhz(11), 2428);
        assert_eq!(frequency_mhz(36), 2478);
        let mut seen = [false; 40];
        for index in 0..40 {
            let rf = rf_channel(index) as usize;
            assert!(!seen[rf], "RF channel {rf} twice");
            seen[rf] = true;
        }
    }
}
