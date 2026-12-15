# Development

## Host tool

Needs a current stable Rust toolchain.

```sh
cargo build --release -p mai-sniff
install -Dm755 target/release/mai-sniff ~/.local/bin/mai-sniff
```

## Firmware

Besides Rust, all firmware needs `arm-none-eabi-gcc` with newlib, and libclang.
On Debian and Ubuntu:

```sh
sudo apt install --no-install-recommends gcc-arm-none-eabi libnewlib-arm-none-eabi libclang-dev
rustup target add thumbv7em-none-eabihf thumbv8m.main-none-eabihf
```

Each vendor's SDK is also needed, in exactly the version given here.

All builds, host and firmware, share the `target/` directory at the top of the
repository. `mai-sniff flash` takes the ELF files found there.

### ZBDongle-P and SLZB-07p10

Fetch TI's
[SimpleLink SDK](https://github.com/TexasInstruments/simplelink-lowpower-f2-sdk).
The sparse checkout gets only the parts the build reads, as the whole SDK is
several gigabytes:

```sh
git clone --depth 1 --branch lpf2-8.33.00.16 --filter=blob:none --sparse \
    https://github.com/TexasInstruments/simplelink-lowpower-f2-sdk ~/src/simplelink-lowpower-f2-sdk
git -C ~/src/simplelink-lowpower-f2-sdk sparse-checkout set \
    .metadata kernel/nortos source/ti/devices/cc13x2_cc26x2 \
    source/ti/devices/cc13x4_cc26x4 source/ti/drivers source/ti/log
export SIMPLELINK_SDK_DIR=~/src/simplelink-lowpower-f2-sdk
```

```sh
# ZBDongle-P
(cd firmware/targets/cc13x2-cc26x2 && cargo build --release)
mai-sniff flash target/thumbv7em-none-eabihf/release/mai-sniff-zbdongle-p

# SLZB-07p10
(cd firmware/targets/cc13x4-cc26x4 && cargo build --release)
mai-sniff flash target/thumbv8m.main-none-eabihf/release/mai-sniff-slzb-07p10
```

### SLZB-07Mg24 and XIAO MG24

Install Silicon Labs' Simplicity SDK with its `slt` tool. This also installs
toolchains the build doesn't use, several gigabytes in all:

```sh
slt install simplicity-sdk/2026.6.2
export SIMPLICITY_SDK_DIR=$(slt where simplicity-sdk)
```

```sh
(cd firmware/targets/efr32xg24 && cargo build --release)    # both boards
mai-sniff flash target/thumbv8m.main-none-eabihf/release/mai-sniff-slzb-07mg24
mai-sniff flash target/thumbv8m.main-none-eabihf/release/mai-sniff-xiao-mg24
```

`-p mai-sniff-slzb-07mg24` or `-p mai-sniff-xiao-mg24` builds one of them.
`mai-sniff gbl <elf> <output.gbl>` makes the GBL file that releases include for
the SLZB-07Mg24.

## Code layout

| Path | Contents |
|---|---|
| `host/mai-sniff/` | Host tool: command line, flashing, pcapng, Wireshark extcap |
| `crates/sniff-ble/` | Bluetooth LE decoding, connection following, decryption and filters; `no_std`, used by the host and the firmware |
| `crates/sniff-proto/` | Messages and framing between the host and the firmware |
| `firmware/shared/sniff-app/` | Firmware application, the same on every chip |
| `firmware/shared/sniff-radio/` | The `Radio` and `Link` traits that `sniff-app` runs on |
| `firmware/shared/simplelink-*/` | TI: SDK bindings (`sys`), radio (`rf`), start-up, UART and AES (`rt`) |
| `firmware/shared/silabs-*/` | Silicon Labs: the same, and `silabs-build`, with which board build scripts compile the SDK |
| `firmware/targets/<family>/` | A Cargo workspace per chip family, with its boards in `boards/` |
| `tools/` | Generators, and the [BLE test rig](../tools/ble-rig/README.md) |

Design decisions that matter across these:

- Anything that depends on timing runs on the dongle: channel hopping, following
  advertisers and connections, filtering and decryption. During a capture
  the host only prints and saves packets.
- Protocol logic belongs in `sniff-ble`, which has no hardware dependencies, so
  that it can be tested on the host.
- `sniff-proto` is compiled into both sides. Bump `PROTO_VERSION` on any
  incompatible change to the messages.

The specifications and manuals the code follows are listed under
[Sources](../README.md#sources) in the README.

## Checks

CI runs these at the top of the repository:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

and these in each workspace under `firmware/targets/`:

```sh
cargo fmt --all -- --check
cargo clippy --release --locked -- -D warnings
cargo build --release --locked
```

The [BLE test rig](../tools/ble-rig/README.md) tests connection following and
decryption on the air, with two Bluetooth adapters as the devices.

## Generated files

| Files | Regenerate when | With |
|---|---|---|
| `THIRD_PARTY_NOTICES.md`, crate section | any `Cargo.lock` changes; CI fails if it is stale | `uv run tools/gen-notices.py` |
| `boards/<board>/generated/` (TI) | the board's `.syscfg` file changes | `tools/gen-board-config.sh <board directory>`; see below |
| `firmware/targets/efr32xg24/config/` | the SDK or its components change | Silicon Labs' `slc` tool; not scripted |

`tools/gen-board-config.sh` needs TI's
[SysConfig](https://www.ti.com/tool/SYSCONFIG), and more of the SimpleLink SDK
than the build does:

```sh
git -C "$SIMPLELINK_SDK_DIR" sparse-checkout add source/ti/devices/.meta \
    source/ti/devices/radioconfig source/ti/boards/.meta
SYSCONFIG=/path/to/sysconfig_cli.sh tools/gen-board-config.sh \
    firmware/targets/cc13x2-cc26x2/boards/zbdongle-p
```

## Adding a board

For a board with an already supported chip family:

1. Add a crate under `firmware/targets/<family>/boards/`, modelled on an existing
   one, and list it in the workspace's `Cargo.toml`. It sets the pins and, if the
   board has one, the antenna switch.
2. Add a `Board` to `BOARDS` in `host/mai-sniff/src/board.rs`: its USB name and
   how its bootloader is reached.
3. Add it to the matrix in `.github/workflows/release.yml`, the README's hardware
   table and [Flashing](flashing.md).

On TI boards, the bootloader backdoor in CCFG must match the board's wiring. If
it doesn't, the chip can no longer be flashed over USB.

## Releasing

1. Set the same `version` in the top `Cargo.toml` and in each
   `firmware/targets/*/Cargo.toml`, update the lockfiles and regenerate the
   notices.
2. Push a tag `v<version>`. The release workflow fails if the tag differs from
   the host tool's version, and otherwise builds and publishes everything.
