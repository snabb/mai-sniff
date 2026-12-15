// SPDX-License-Identifier: MIT OR Apache-2.0

//! `scan`: IEEE 802.15.4 energy detect over channels 11 to 26.

use anyhow::{Context, Result};
use clap::Args;
use sniff_host::board::Dongle;
use sniff_host::device::Device;
use sniff_proto::{Antenna, EnergyScan, Ieee802154Rx};

use crate::capture::ieee802154_frequency_mhz;
use crate::{check_antenna, parse_antenna};

/// Options of `scan`.
#[derive(Args)]
pub struct ScanArgs {
    /// Listening time per channel and sweep, in milliseconds.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
    dwell_ms: u32,
    /// Number of sweeps over all channels; bursty traffic needs several.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..))]
    sweeps: u32,
    /// Antenna to receive with, on boards that can switch (XIAO MG24):
    /// `onboard`, part of the board, or `external`, on its connector.
    /// Onboard by default.
    #[arg(long, value_parser = parse_antenna)]
    antenna: Option<Antenna>,
}

/// Shown as an empty bar; below the receiver's noise floor.
const FLOOR_DBM: i8 = -100;

/// Sweep all channels `args.sweeps` times and print, per channel, the
/// strongest signal seen and the mean of each sweep's strongest: close to
/// the maximum for a steady signal, well below it for bursts.
pub fn run(dongle: &Dongle, args: &ScanArgs) -> Result<()> {
    check_antenna(dongle.board, args.antenna)?;
    let (mut device, _hello) = Device::open(dongle)
        .with_context(|| format!("talking to the firmware on {}", dongle.path.display()))?;
    let channels: Vec<u8> = Ieee802154Rx::CHANNELS.collect();
    let mut max = vec![None::<i8>; channels.len()];
    let mut sum = vec![0i64; channels.len()];
    for _ in 0..args.sweeps {
        for (i, &channel) in channels.iter().enumerate() {
            let scan = EnergyScan {
                channel,
                duration_us: args.dwell_ms * 1000,
                antenna: args.antenna,
            };
            let rssi = device
                .energy_scan(&scan)?
                .with_context(|| format!("the device refused to scan channel {channel}"))?;
            max[i] = max[i].max(Some(rssi));
            sum[i] += i64::from(rssi);
        }
    }
    println!(
        "channel   MHz  max dBm  mean dBm  (strongest per {} ms, {} sweeps)",
        args.dwell_ms, args.sweeps
    );
    for (i, &channel) in channels.iter().enumerate() {
        let rssi = max[i].unwrap_or(i8::MIN);
        let mean = sum[i] / i64::from(args.sweeps);
        println!(
            "{channel:>7} {:>5} {rssi:>8} {mean:>9}  {}",
            ieee802154_frequency_mhz(channel),
            bar(rssi)
        );
    }
    Ok(())
}

/// One `#` per 2 dB above [`FLOOR_DBM`].
fn bar(rssi: i8) -> String {
    "#".repeat(usize::try_from((i16::from(rssi) - i16::from(FLOOR_DBM)) / 2).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_scales_from_the_floor() {
        assert_eq!(bar(i8::MIN), "");
        assert_eq!(bar(FLOOR_DBM), "");
        assert_eq!(bar(-60), "#".repeat(20));
    }
}
