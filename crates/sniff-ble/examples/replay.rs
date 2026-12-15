// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replay a capture through [`Connection`] the way the firmware drives it,
//! printing each planned event and each packet's direction.
//!
//! Input on stdin, one packet per line: `t_ns channel crc_ok aa pdu_hex phy`
//! (PDU without CRC; PHY `1m`, `2m`, `s8` or `s2`), as extracted from a
//! pcapng capture.

use std::io::{self, BufRead};

use sniff_ble::{AdvPdu, Advertisers, ConnEvent, Connection, Phy, air_time_ns};

/// As in the firmware: events queued ahead in the radio.
const QUEUED: usize = 3;
const LATE_NS: u64 = 500_000;
const ADVERTISING_ACCESS_ADDRESS: u32 = 0x8e89_bed6;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let mut connection: Option<Connection> = None;
    let mut queued: Vec<ConnEvent> = Vec::new();
    let mut advertisers = Advertisers::default();
    let mut t0 = None;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        let [t, ch, crc, aa, pdu, phy] = f[..] else {
            continue;
        };
        let (phy, s8) = match phy {
            "2m" => (Phy::Le2M, false),
            "s8" => (Phy::LeCoded, true),
            "s2" => (Phy::LeCoded, false),
            _ => (Phy::Le1M, false),
        };
        let t: u64 = t.parse().unwrap();
        let ch: u8 = ch.parse().unwrap();
        let crc_ok = crc == "1";
        let aa = u32::from_str_radix(aa, 16).unwrap();
        let pdu = hex(pdu);
        let t0 = *t0.get_or_insert(t);
        let ms = |ns: u64| ns.wrapping_sub(t0) as f64 / 1e6;

        if let Some(ended) = connection.as_ref().and_then(|c| c.ended(t)) {
            println!("{:12.3} ended {ended:?}", ms(t));
            connection = None;
            queued.clear();
        }
        if let Some(c) = &mut connection {
            queued.retain(|e| e.end_ns > t);
            for _ in 0..16 {
                if queued.len() >= QUEUED {
                    break;
                }
                let e = c.next_event();
                if e.end_ns <= t + LATE_NS {
                    println!("{:12.3}   skip #{} (late)", ms(t), e.counter);
                    continue;
                }
                println!(
                    "{:12.3}   plan #{} ch{} {:.3}..{:.3}",
                    ms(t),
                    e.counter,
                    e.channel,
                    ms(e.start_ns),
                    ms(e.end_ns)
                );
                queued.push(e);
            }
            if aa == c.access_address {
                let open = queued
                    .iter()
                    .any(|e| e.channel == ch && (e.start_ns..e.end_ns).contains(&t));
                let end = t + air_time_ns(phy, s8, pdu.len());
                let (d, _) = c.on_packet(t, end, &mut pdu.clone(), crc_ok, &mut NoKeys);
                println!(
                    "{:12.3} ch{ch:<2} {d:?}{}{}",
                    ms(t),
                    if open { "" } else { " (no window open)" },
                    if crc_ok { "" } else { " CRC!" }
                );
            }
            continue;
        }
        if aa != ADVERTISING_ACCESS_ADDRESS || !crc_ok || ch < 37 {
            continue;
        }
        let Some(adv) = AdvPdu::parse(&pdu) else {
            continue;
        };
        advertisers.note(&adv);
        let Some(request) = adv.connect_ind().filter(|r| r.ll.timing_valid()) else {
            continue;
        };
        let csa2 = advertisers.csa2(&request);
        let end = t + air_time_ns(Phy::Le1M, false, pdu.len());
        println!(
            "{:12.3} CONNECT_IND aa {:08x} csa2 {csa2}",
            ms(t),
            request.ll.access_address
        );
        connection = Some(Connection::new(&request, end, false, Phy::Le1M, csa2));
    }
}

/// No LTK is set, so nothing is decrypted.
struct NoKeys;

impl sniff_ble::Aes128 for NoKeys {
    fn encrypt(&mut self, _: &[u8; 16], _: &mut [u8; 16]) {
        unreachable!()
    }
}

impl sniff_ble::Ccm for NoKeys {
    fn decrypt(
        &mut self,
        _: &[u8; 16],
        _: &[u8; 13],
        _: u8,
        _: &[u8],
        _: &[u8; 4],
        _: &mut [u8],
    ) -> bool {
        unreachable!()
    }
}
