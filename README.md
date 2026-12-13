# lsdk

[![CI](https://github.com/KarpelesLab/lsdk/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/lsdk/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/lsdk.svg)](https://crates.io/crates/lsdk)
[![docs.rs](https://img.shields.io/docsrs/lsdk)](https://docs.rs/lsdk)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Web console](https://img.shields.io/badge/web%20console-GitHub%20Pages-0f766e.svg)](https://karpeleslab.github.io/lsdk/)

**Web console: <https://karpeleslab.github.io/lsdk/>** (Chrome / Edge, WebHID)

A Rust SDK and browser console for hardware wallets running the BOLOS
operating system (Nano S, Nano S Plus, Nano X, Stax, Flex, Nano Gen5), over
USB HID natively or through WebHID in the browser.

* **Detect** devices, read firmware / hardware / onboarding state
* **Genuine check**, online (vendor HSM) or **offline** (local attestation check), **install / uninstall / update apps**, **firmware updates**
  (through the vendor HSM secure channel, over websocket)
* **List apps**, open / quit apps, rename, battery status and charge limit,
  Bluetooth MAC, language packs, screensaver, raw APDUs
* **Dashboard secure channel**: custom CA (regular and Recover channels),
  **sideloading apps from their ELF**, memory info, delete apps, firmware hash;
  endorsement keys (your owner key, or vendor endorsement through the HSM),
  host onboarding (test devices) and factory commands
* **Legacy HW.1 / original Nano** (BTChip firmware): setup, PIN, addresses,
  message and P2PKH transaction signing with the keyboard confirmation
* **App clients** to derive addresses, **generate transactions**
  (with [outscript](https://crates.io/crates/outscript)) and sign them on the
  device: Ethereum / EVM, Bitcoin (PSBT, wallet policies), Solana

> **What a genuine check establishes**
> The offline check verifies a certificate against the configured issuer keys
> and checks a fresh signature proving possession of the certified private key.
> The default trust list contains a pinned vendor issuer. `--issuer-key` adds
> another issuer and `--no-default-issuer` uses only your supplied keys.
> The online result comes from the configured HSM. A virtual device with a
> copy of the key can pass. Neither verdict independently measures the installed
> firmware or establishes the physical integrity of the wallet.

This project is not affiliated with or endorsed by the device manufacturer.

## Web console

Live at **<https://karpeleslab.github.io/lsdk/>**.

The [`web/`](web) directory is a Vue app built on the wasm build of the crate.
It is deployed to GitHub Pages by [`.github/workflows/pages.yml`](.github/workflows/pages.yml).
It needs a Chromium based browser (WebHID).

Tabs: **Device** (info, genuine check, rename, battery), **Apps** (installed
apps, catalog, install / update / uninstall), **Firmware** (check and update),
**Advanced** (EVM, Bitcoin and Solana: addresses, build + sign + broadcast
transactions, message signing, PSBT signing; raw APDU console; host onboarding
with known test phrases, for test devices only).

```sh
cd web
npm ci
npm run wasm    # wasm-pack build of the crate into web/src/pkg
npm test        # mocked devices, RPC calls and browser interaction tests
npm run dev
```

The transaction panels keep the signed bytes, network and transaction details
together. Editing the form or changing accounts clears the result. Review the
summary and the device display before broadcasting. A cancelled or timed-out
operation may have reached the device. Reconnect and check its state before
trying again. WebHID waits up to five minutes per command by default. Use
`HwDevice.setTimeoutMs(ms)` to adjust that limit.

## Rust crate

Everything is behind cargo features:

| Feature | Content |
|---|---|
| *(none)* | APDU types, HID framing, device models, `Transport` trait, dashboard commands (`Device`), native Speculos TCP client and bridge |
| `hid` *(default)* | native USB transport (`hidapi`) |
| `webhid` | WebHID transport (`wasm32`) |
| `manager-api` | app catalog / firmware metadata HTTP client (rsurl) |
| `hsm` | HSM secure channel (websocket over [rsurl](https://crates.io/crates/rsurl): its own sockets and TLS natively, `WebSocket` in the browser) |
| `manager` | genuine check, app install / uninstall, firmware update (`manager-api` + `hsm`) |
| `attestation` | offline genuine check: device attestation verified locally against pinned issuer keys |
| `scp` | dashboard secure channel: secure commands, custom CA management |
| `loader` | app images from ELF / Intel HEX, sideloading through the secure channel |
| `recover` | self-hosted seed backup through the Recover protocol (3 shares, your CA as backup service) |
| `eth`, `btc`, `sol` | app clients using outscript for transactions |
| `btchip` | legacy HW.1 and original Nano setup, signing and firmware planner. Add `manager-api` for script downloads |
| `apps` | `eth` + `btc` + `sol` + `btchip` |
| `serde` | serde derives on public types |
| `full` | `hid` + `manager` + `apps` + `attestation` + `scp` + `loader` + `recover` |
| `wasm` | JS bindings used by the web console |
| `cli` | the `lsdk` command line tool |

The native example requires `hid` and `manager`. Run it with one device
connected and approve the requested actions on its display.

```rust,no_run
use lsdk::{Device, transport::hid::HidTransport, manager::Manager};

# async fn demo() -> lsdk::Result<()> {
let device = Device::new(HidTransport::open_first()?);
let version = device.get_version().await?;
println!("{:?} {}", version.model(), version.se_version);

let manager = Manager::default();
let genuine = manager.genuine_check(&device, &mut |ev| println!("{ev:?}")).await?;
if genuine {
    manager.install_app_with_deps(&device, "Bitcoin", None, &mut |_, ev| println!("{ev:?}")).await?;
}
# Ok(()) }
```

Native builds include `transport::tcp::TcpTransport` even with default features
disabled. Its blocking reads and writes have no deadline until you call
`set_timeout`. A custom transport only needs to implement `lsdk::Transport`.

```rust,no_run
use lsdk::{Device, transport::tcp::TcpTransport};
use std::time::Duration;

# async fn demo() -> lsdk::Result<()> {
let transport = TcpTransport::connect("127.0.0.1:9999")?;
transport.set_timeout(Some(Duration::from_secs(30)))?;
let device = Device::new(transport);
println!("{:?}", device.get_version().await?);
# Ok(()) }
```

### Signing

This example requires `eth`. With outscript 0.4.2, `eth::parse_units` returns
`eth::U256` and `erc20_transfer_data` takes `&U256`. Replace previous
`BigInt` amount fields with `U256` and handle overflow errors.

```rust,no_run
use lsdk::apps::eth::{EthApp, EvmTx, EvmTxType, parse_units};

# async fn demo<T: lsdk::Transport>(device: &lsdk::Device<T>) -> lsdk::Result<()> {
let mut tx = EvmTx::default();
tx.tx_type = EvmTxType::Eip1559;
tx.chain_id = 1;
tx.nonce = 0;
tx.to = "0x0000000000000000000000000000000000000001".into();
tx.value = parse_units("0.01", 18)?;
tx.gas = 21_000;
tx.gas_tip_cap = parse_units("1", 9)?;
tx.gas_fee_cap = parse_units("30", 9)?;
EthApp::new(device).sign_tx(&"m/44'/60'/0'/0/0".parse()?, &mut tx).await?;
let raw = tx.to_bytes().map_err(|e| lsdk::Error::App(format!("{e:?}")))?;
# Ok(()) }
```

Bitcoin: `BtcApp` handles the app's merkleized client-command protocol,
default and registered wallet policies, message signing and PSBT v0 and v2
signing. `apps::btc::psbt::build_psbt` builds a v0 PSBT from UTXOs.
Legacy inputs require the previous transaction. Native SegWit, nested SegWit
and Taproot inputs include their respective spending metadata.
The signer preserves the input PSBT version and
`finalize_and_extract` produces the network transaction. Addresses returned
by the device for default policies are checked against a local BIP-32
derivation.

## CLI

```sh
cargo install --path . --features cli
lsdk list
lsdk info
lsdk genuine
lsdk genuine --offline        # no network: local attestation check
lsdk apps
lsdk update Bitcoin --dry-run
lsdk firmware check
lsdk lang available
lsdk endorse info 1
lsdk firmware hash
lsdk eth address --display
lsdk btc address --kind taproot --display
lsdk --tcp 127.0.0.1:9999 info
```

Select a path from `lsdk list` with `--device` when several wallets are present.
`lsdk serve` exposes the selected device to one Speculos client at a time
on `127.0.0.1:9999`. Use `--listen` to change the address. Only use a trusted
network. The bridge has no client authentication. `--tcp-timeout` sets the
read and write inactivity limit in seconds for TCP clients and the bridge
(default 180). A lost reply ends the connection without resending the APDU.
`list` and `hw1` require HID. Onboarding can collect a pending reply after a USB
reconnect. Over TCP, check the device if the connection drops during onboarding.

### App and firmware changes

* `lsdk install Bitcoin` installs an app and its parent if needed. Preview a
  replacement with `lsdk update Bitcoin`. The preview lists removals, installs,
  versions and hashes. `lsdk update Bitcoin --apply` authorizes those operations,
  including replacement of dependencies. The app list may need two approvals.
  The SDK's `Manager::plan_app_update` and `apply_app_update` use the same checks
  as the CLI and console. Unresolved installed hashes or dependencies stop the
  operation. If a step fails, review the completed steps and refresh `lsdk apps`
  before retrying. There is no automatic rollback.
* `lsdk lang install french` replaces the current language pack.
  `lsdk endorse setup 1` changes an endorsement slot. See the vendor option below.
* `lsdk firmware check` only inspects the device and catalog. `lsdk firmware update`
  starts installation. Compare the updater hash shown on the device with the
  expected hash when available. Use `lsdk firmware repair` only for intentional
  MCU or bootloader repair.
* After an interruption, reconnect the same device and inspect its status.
  `lsdk firmware update --resume` continues or verifies the saved plan in
  `$XDG_CONFIG_HOME/lsdk/pending-update.json` (normally under `~/.config`).
  A resume does not resend the initial updater. The CLI checks the hardware
  and firmware context plus the USB serial, falling back to the path, or the
  TCP endpoint. A path or endpoint alone cannot identify a physical wallet.
  When an old USB bootloader reports neither a serial nor a secure element
  target, explicitly select its current path with `--device` for resume.
  `lsdk firmware discard-pending` removes the local plan without repairing or
  reverting the device. Older unbound plans require a fresh assessment.
  The browser keeps its plan in memory until verification, discard or reload.
* `app download` and `firmware download` require an explicit mode.
  `--device-key FILE` uses a virtual device, producing decrypted capture and
  wire log files. Only this mode accepts `--as-version`. **`--install` writes
  to the selected device** and captures wire traffic only. Firmware installation
  accepts one component at a time. Use fresh output filenames, including
  `plan.json`. Captures can include ephemeral keys. Keep all key files,
  captures and logs private. An explicit `--log` appends to the selected log.

> **Vendor endorsement (`endorse setup --vendor`)** runs the vendor HSM's
> `/endorse` script (as `endorsementSetupLedger2.py` does). It did not work
> as of 2026-11. On a Stax (SE 1.6.2, `perso_11`, `attest_1`) the HSM
> opened the secure channel and had the device create the slot key, but then
> sent a commit **without a certificate**. A Nano S Plus (SE 1.7.0) and a
> Nano X (SE 2.8.0), both on their latest firmware, got the same empty commit,
> on both slots (in recovery mode the HSM hung up earlier, right after the
> secure channel was allowed). lsdk refuses
> to forward an empty commit, because the device
> would store the empty certificate and keep the slot unusable until
> `lsdk endorse reset`. The `attest_1` owner key was reportedly removed at
> some point, which would explain the empty certificate. On devices whose vendor certificate is checked against the root
> CA (seen on a Stax), vendor HSM sessions are refused while a custom CA is
> installed.

### Sideloading apps (app development)

The device only installs apps from its vendor, or from a **custom CA** you
install once. With `lsdk`:

```sh
lsdk ca keygen                           # once: CA key in ~/.config/lsdk/ca.key (0600)
lsdk ca install --name "dev"             # once, with the device in recovery mode (Recover channel)
lsdk ca install --name "dev" --regular   # firmware older than Ledger Recover (answers 0x650e)
lsdk app load build/nanos2/bin/app.elf   # after every build (replaces the previous one)
lsdk app list
lsdk meminfo
lsdk console                             # interactive secure channel: install, apps, load primitives, raw INS (`help`)
```

`app load` reads everything from the ELF built by the C or Rust SDK (name,
version, flags, API level, target id, NVRAM and install parameters sizes): no
manifest, no Python. The app's API level must match the firmware's (e.g.
API level 27 for Nano S Plus 1.7.0). `--dry-run` checks the layout and reserve
padding before replacement. When the target is unknown, final alignment and
hash checks depend on the connected device.
Intel HEX files work too, with `--name`, `--flags`, `--api-level`,
`--data-size` and `--install-params-size`. Firmware older than API levels (e.g.
Nano S Plus 1.0.x, which answers 0x6512) needs `--legacy-layout`: CREATE APP
without the API level byte.

Recovery mode: hold the right button while plugging in (Nano S Plus) or
powering on (Nano X). `lsdk ca remove --recover --name "dev"` deletes the CA
(name and key must match the installed CA).

### Removing apps

**These commands delete installed applications.** Use `lsdk app delete "My App"`
for one sideloaded app. `lsdk app delete-all` removes every installed app.

### Self-hosted seed backup (Recover protocol)

The dashboard can split the seed into 3 encrypted shares (any 2 restore it)
for backup providers certified by a CA. With your own CA, you are the backup
service:

```sh
lsdk ca install --name "backup CA"             # recovery mode
lsdk recover init --first-name John --last-name Doe --birth "1 January 1980"   # conf.json
lsdk recover backup -c conf.json -o shares/    # Backup_N.json + DeleteBackup_N.json
lsdk recover verify -c conf.json shares/Backup_1.json shares/Backup_2.json
```

`recover init` refuses to overwrite a configuration. Keep that file and your CA
key private. `recover backup` requires a new output directory (default `shares`).
It checks filenames before contacting the device and publishes the six files
together. On Unix, files are private to the owner and the new directory uses
mode 0700. Encrypt and separate the shares for storage. Vendor app installs
can fail while the CA is set. Remove it with `lsdk ca remove --recover --name "backup CA"`
when finished.

`recover verify` checks two or three shares offline without a CA or a device.
It validates the configuration, provider names, distinct indices, word counts,
hashes and verifiable secret sharing commitments. The legacy format carries no
authenticated link to the backup ID. A successful check cannot confirm which
wallet or CA the files belong to, or guarantee a successful restore.
The console also offers offline verification while disconnected. Pass its
downloaded files directly to the CLI using their full filenames.

**Restoring requires the original matching configuration, CA and a device.**
During onboarding choose “restore from a backup”. Setting a PIN clears the CA.
Reboot into recovery mode, install the CA again, then run
`lsdk recover restore -c conf.json shares/Backup_1.json shares/Backup_2.json`
while still in recovery mode. The CLI rechecks the shares before starting
the session. Remove the CA when finished. For an intentional deletion,
`lsdk recover delete -c conf.json shares/DeleteBackup_*.json` requests and
verifies deletion proofs.

### HW.1 / original Nano (BTChip)

The 2014-2015 dongles (USB vendor `2581`) run the BTChip firmware: no screen,
no apps, legacy Base58 (P2PKH) addresses only. The PIN is typed on the
computer, and operations are confirmed by unplugging the dongle: plugged into a
computer with a text editor focused, it **types** a summary and a one-time
code, then goes back and the code is entered. **3 wrong PINs erase it.**

```sh
lsdk hw1 info                                    # firmware, setup state, PIN attempts, attestation
lsdk hw1 setup --pin 1234                        # new / wiped dongle: it generates and types its seed
lsdk hw1 setup --pin 1111 --words "..." --i-understand-the-seed-travels-over-usb   # test devices
lsdk hw1 address --pin 1234 --path "44'/0'/0'/0/0"
lsdk hw1 sign-message --pin 1234 "message"       # asks for the typed code
lsdk hw1 sign-tx --pin 1234 --input PREV_TX_HEX_OR_FILE:VOUT:PATH --to 1... --amount 50000 --fee 1000
```

`sign-tx` prints the signed transaction; nothing is broadcast. The web console
shows a dedicated HW.1 view when one is connected.

For English recovery phrases, `btchip::bip39_seed` and `hw1 setup --words`
now apply [BIP 39](https://bips.dev/39/) Unicode NFKD normalization to the
passphrase. Wallets created through lsdk 0.3.1 used the original UTF-8 bytes.
If those bytes differed from NFKD, use `--legacy-raw-passphrase` with the
original spelling, the console's legacy option, or `btchip::bip39_seed_legacy`.
Check a known receive address before using the restored wallet. The legacy
setup protocol transmits seed material in clear over USB.

```sh
lsdk hw1 update --dry-run          # read the dongle, fetch and check the files
```

The dry run checks every file identifiable in the current mode. Bootloader
images depend on the customer ID read after reboot. **`lsdk hw1 update --erase`
authorizes erasing the seed and PIN** on a configured dongle that requires
erasure. Check your recovery phrase first. Unsupported OS versions and failed
script checks stop the update before that step.

The update replays Ledger's signed images from its Chrome wallet repository
(pinned commit, each file checked against a pinned SHA-256) through the
dongle's bootloader, rebooting a few times. A dongle set up on a firmware
older than 1.1.0 is erased first with wrong PINs: replug it when asked. After a
dry run in bootloader mode, replug the dongle before updating (reading the
bootloader version leaves it accepting only the load commands).

### Linux: udev rules

On Linux the device node is root-only by default; both the CLI and the
browser (WebHID) need a udev rule:

As root:

```sh
cat > /etc/udev/rules.d/20-hw1.rules <<'EOF'
SUBSYSTEMS=="usb", ATTRS{idVendor}=="2c97", MODE="0660", TAG+="uaccess", TAG+="udev-acl"
KERNEL=="hidraw*", ATTRS{idVendor}=="2c97", MODE="0660", TAG+="uaccess", TAG+="udev-acl"
SUBSYSTEMS=="usb", ATTRS{idVendor}=="2581", MODE="0660", TAG+="uaccess", TAG+="udev-acl"
KERNEL=="hidraw*", ATTRS{idVendor}=="2581", MODE="0660", TAG+="uaccess", TAG+="udev-acl"
EOF
udevadm control --reload-rules && udevadm trigger
```

Then replug the device. Without (e)logind seat management, use `MODE="0666"`.

When the hidraw node isn't accessible but the USB device node is (for
instance, you are in a group that owns `/dev/bus/usb`), the native transport
falls back to raw USB through usbfs, using [rawusb](https://crates.io/crates/rawusb).
It detaches the kernel HID driver from the interface while in use and re-attaches
it when the transport is dropped. `lsdk --usbfs …` (or `HidTransport::open_usbfs`)
forces this path. The browser always needs the hidraw rule.

## Requirements

Rust 1.95+ (edition 2024). Native HID on Linux needs `libudev`. For the
console, install the `wasm32-unknown-unknown` target, wasm-pack and Node.js
22.15+ with npm. Run `cargo test --features cli` for SDK, CLI and README tests.
The TCP tests bind local loopback sockets. Live HSM tests are opt-in.

## License

MIT, see [LICENSE](LICENSE). The Bitcoin client-command interpreter
(`src/apps/btc/merkle.rs`) is a port of the vendor's Apache-2.0 reference
client.
