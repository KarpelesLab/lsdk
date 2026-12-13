//! `lsdk` command line tool.

#[path = "lsdk/recover_files.rs"]
mod recover_files;

use std::io::Write;
use std::time::Duration;

use clap::{Parser, Subcommand};
use lsdk::apps::{btc, eth, sol};
use lsdk::btchip;
use lsdk::hsm::HsmEvent;
use lsdk::manager::Manager;
use lsdk::path::DerivationPath;
use lsdk::transport::hid::{HidDeviceInfo, HidTransport};
use lsdk::transport::tcp::TcpTransport;
use lsdk::{Device, Error, Result};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "lsdk",
    version,
    about = "Manage and use hardware wallets over USB HID"
)]
struct Cli {
    /// Device path (from `lsdk list`). Required when multiple devices are attached.
    #[arg(long, global = true)]
    device: Option<String>,
    /// Linux: talk to the device over raw USB (usbfs) instead of hidraw. Used
    /// automatically when hidraw access is denied.
    #[cfg(target_os = "linux")]
    #[arg(long, global = true)]
    usbfs: bool,
    /// Talk to a device over TCP (Speculos's APDU protocol, e.g. Speculos or
    /// ledger_console) at host:port instead of USB.
    #[arg(long, global = true, conflicts_with = "device")]
    #[cfg_attr(target_os = "linux", arg(conflicts_with = "usbfs"))]
    tcp: Option<String>,
    /// TCP read and write inactivity timeout in seconds (client and serve).
    #[arg(long, global = true, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..))]
    tcp_timeout: u64,
    /// Manager API base URL.
    #[arg(long, global = true, default_value = lsdk::manager::api::DEFAULT_BASE_URL)]
    api: String,
    /// HSM websocket base URL.
    #[arg(long, global = true, default_value = lsdk::hsm::DEFAULT_BASE_URL)]
    hsm: String,
    #[command(subcommand)]
    cmd: Cmd,
}

impl Cli {
    /// The usbfs note is only worth printing when the fallback kicked in.
    fn usbfs_quiet(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self.usbfs;
        #[cfg(not(target_os = "linux"))]
        false
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// List connected devices.
    List,
    /// Firmware, app and device information.
    Info,
    /// Installed apps (asks for consent on the device).
    Apps,
    /// App catalog for the connected device (or a given target id / version).
    Catalog {
        #[arg(long)]
        target_id: Option<String>,
        #[arg(long)]
        version: Option<String>,
    },
    /// Genuine check (through the vendor HSM, or --offline).
    Genuine {
        /// Verify the device attestation locally against pinned issuer keys,
        /// without contacting the vendor (the device asks to allow the
        /// manager: the custom CA if its key is used, else a foreign one).
        #[arg(long)]
        offline: bool,
        /// Root key file for --offline (defaults to the CA key if present,
        /// else a random key).
        #[arg(long, requires = "offline")]
        key: Option<std::path::PathBuf>,
        /// Run the check against a dumped SE attestation key instead of a
        /// connected device (an emulated "virtual device" from that file),
        /// either --offline or online through the vendor HSM. The file holds
        /// private keys: keep it safe.
        #[arg(long)]
        device_key: Option<std::path::PathBuf>,
        /// Extra trusted issuer public key (hex, uncompressed, or a file
        /// holding it), checked after the pinned vendor keys; repeatable.
        #[arg(long = "issuer-key", requires = "offline")]
        issuer_keys: Vec<String>,
        /// Don't trust the pinned vendor issuer keys: check only against the
        /// --issuer-key ones (your own authority).
        #[arg(long, requires = "issuer_keys")]
        no_default_issuer: bool,
    },
    /// Install an app (and its parent app if needed).
    Install { name: String },
    /// Uninstall an app.
    Uninstall { name: String },
    /// Open an app.
    Open { name: String },
    /// Quit the running app.
    Quit,
    /// Device name (asks for consent on the device).
    Name,
    /// Rename the device.
    Rename { name: String },
    /// Battery status.
    Battery,
    /// Restart the dashboard.
    Reset,
    /// Bluetooth MAC address.
    Mac,
    /// Set the battery charge limit (percent).
    ChargeLimit { percent: u8 },
    /// Language packs.
    Lang {
        #[command(subcommand)]
        cmd: LangCmd,
    },
    /// Endorsement (user attestation keys).
    Endorse {
        #[command(subcommand)]
        cmd: EndorseCmd,
    },
    /// Onboard from the host (test devices: the seed travels over USB).
    Onboard {
        /// main, alternate or temporary
        #[arg(long, default_value = "main")]
        identity: String,
        #[arg(long, default_value = "")]
        pin: String,
        /// Recovery phrase (empty to reuse the main one for alternate identities).
        #[arg(long, default_value = "")]
        words: String,
        #[arg(long, default_value = "")]
        passphrase: String,
        /// Seed derivation prefix (empty = BIP-39 "mnemonic").
        #[arg(long, default_value = "")]
        prefix: String,
        /// Required: acknowledges the PIN and phrase are sent in clear over USB.
        #[arg(long)]
        i_understand_the_seed_travels_over_usb: bool,
    },
    /// Self-hosted seed backup through the Recover protocol (your CA as backup service).
    Recover {
        #[command(subcommand)]
        cmd: RecoverCmd,
    },
    /// Factory commands (devices not yet personalized only).
    Factory {
        #[command(subcommand)]
        cmd: FactoryCmd,
    },
    /// Custom certificate authority (needed to sideload apps).
    Ca {
        #[command(subcommand)]
        cmd: CaCmd,
    },
    /// Sideload / manage apps through the secure channel.
    App {
        #[command(subcommand)]
        cmd: AppCmd,
    },
    /// Memory usage (secure channel).
    Meminfo {
        /// Root key file (defaults to the CA key if present, else a random key).
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Interactive console over the secure channel (type `help` at the prompt).
    /// Reads commands from stdin, so it can also be scripted.
    Console {
        /// Root key file (defaults to the CA key if present, else a random key).
        #[arg(long)]
        key: Option<std::path::PathBuf>,
        /// Open the Recover channel (AES-SIV, recovery mode) instead of the regular one.
        #[arg(long)]
        recover: bool,
    },
    /// Custom screensaver (Nano X / Nano S Plus, recovery mode only).
    Screensaver {
        #[command(subcommand)]
        cmd: ScreensaverCmd,
    },
    /// Firmware update.
    Firmware {
        #[command(subcommand)]
        cmd: FirmwareCmd,
    },
    /// Send a raw APDU (hex).
    Apdu { hex: String },
    /// Expose the device on a TCP port in Speculos's APDU protocol, so tools
    /// made for Speculos (`--tcp`, ledgerblue, hw-transport-node-speculos...)
    /// can use real hardware. On device loss the client is dropped. Check the
    /// device state before resending a command, as only its reply may be lost.
    Serve {
        /// Address to listen on. Anything that can connect can drive the
        /// device: keep it on loopback unless the network is trusted.
        #[arg(long, default_value = "127.0.0.1:9999")]
        listen: String,
        /// Log every exchange (hex APDUs and responses) to this file.
        #[arg(long)]
        log: Option<std::path::PathBuf>,
    },
    /// Ethereum app.
    Eth {
        #[command(subcommand)]
        cmd: EthCmd,
    },
    /// Bitcoin app.
    Btc {
        #[command(subcommand)]
        cmd: BtcCmd,
    },
    /// Solana app.
    Sol {
        #[command(subcommand)]
        cmd: SolCmd,
    },
    /// Legacy HW.1 / original Nano (BTChip firmware, USB vendor 0x2581).
    Hw1 {
        #[command(subcommand)]
        cmd: Hw1Cmd,
    },
}

#[derive(Subcommand)]
enum Hw1Cmd {
    /// Firmware, setup state, PIN attempts and attestation.
    Info,
    /// First setup of a new or wiped dongle. Without --words the dongle
    /// generates a seed and types it (as a keyboard) on later power-ups
    /// until the PIN is entered: have a text editor focused.
    Setup {
        /// PIN, 4 to 32 characters (sent in clear: that's how this device works).
        #[arg(long)]
        pin: String,
        /// Restore this BIP-39 phrase instead (test devices: it travels in clear).
        #[arg(long)]
        words: Option<String>,
        /// BIP-39 passphrase for --words.
        #[arg(long, default_value = "")]
        passphrase: String,
        /// Use the original UTF-8 passphrase bytes for wallets created by lsdk <= 0.3.1.
        #[arg(long, requires = "words")]
        legacy_raw_passphrase: bool,
        /// Secondary PIN (up to 4 characters) opening a random decoy wallet.
        #[arg(long)]
        secondary_pin: Option<String>,
        /// Bitcoin testnet address versions.
        #[arg(long)]
        testnet: bool,
        /// Required with --words: acknowledges the phrase is sent in clear over USB.
        #[arg(long)]
        i_understand_the_seed_travels_over_usb: bool,
    },
    /// Public key and Base58 address of a path.
    Address {
        #[arg(long, default_value = "44'/0'/0'/0/0")]
        path: String,
        #[arg(long)]
        pin: String,
    },
    /// Sign a message (ASCII, up to 140 characters; keyboard confirmation).
    SignMessage {
        #[arg(long, default_value = "44'/0'/0'/0/0")]
        path: String,
        #[arg(long)]
        pin: String,
        message: String,
    },
    /// Update the firmware (to OS 1.0.4) through the bootloader, with Ledger's
    /// signed images from its Chrome app repository (checked against pinned
    /// hashes). A set-up dongle on firmware < 1.1.0 is erased first.
    Update {
        /// Only read the dongle and fetch the files: show what would be sent.
        #[arg(long)]
        dry_run: bool,
        /// Allow erasing a set-up dongle (its seed and PIN): have its recovery phrase.
        #[arg(long)]
        erase: bool,
        /// Read the firmware files from this directory (`app/firmwares` of
        /// ledger-wallet-chrome) instead of downloading them.
        #[arg(long)]
        firmware_dir: Option<std::path::PathBuf>,
    },
    /// Sign a P2PKH transaction to one address, change back to --change-path.
    /// Prints the signed transaction (hex); nothing is broadcast.
    SignTx {
        #[arg(long)]
        pin: String,
        /// Input to spend: RAW_TX_HEX_OR_FILE:VOUT:PATH (repeat for more).
        #[arg(long = "input", required = true)]
        inputs: Vec<String>,
        /// Destination (Base58 address).
        #[arg(long)]
        to: String,
        /// Amount in satoshis.
        #[arg(long)]
        amount: u64,
        /// Fee in satoshis.
        #[arg(long)]
        fee: u64,
        #[arg(long, default_value = "44'/0'/0'/1/0")]
        change_path: String,
    },
}

#[derive(Subcommand)]
enum LangCmd {
    /// Packs available for this firmware.
    Available,
    /// Installed packs.
    List,
    /// Install a pack (e.g. french); replaces the installed one.
    Install { language: String },
    /// Remove the installed packs (back to English).
    Remove,
    /// Install a pack from its signed APDU script file.
    InstallFile { file: std::path::PathBuf },
}

#[derive(Subcommand)]
enum EndorseCmd {
    /// Show the endorsement key of a slot (1 or 2).
    Info { slot: u8 },
    /// Create the slot key and certify it (your owner key, or --vendor).
    Setup {
        slot: u8,
        /// Owner private key file (default: the lsdk CA key).
        #[arg(long)]
        owner_key: Option<std::path::PathBuf>,
        /// Use this DER certificate (hex) instead of signing with the owner key.
        #[arg(long)]
        certificate: Option<String>,
        /// Have the vendor HSM certify the key instead (vendor endorsement).
        #[arg(long, conflicts_with_all = ["owner_key", "certificate"])]
        vendor: bool,
        /// Vendor endorsement owner key reference (with --vendor).
        #[arg(long, requires = "vendor", default_value = "attest_1")]
        vendor_key: String,
    },
    /// Erase the endorsement keys (secure channel, confirmed on device).
    Reset {
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum RecoverCmd {
    /// Create a configuration (identity + fresh orchestrator / provider keys).
    Init {
        #[arg(long)]
        first_name: String,
        #[arg(long)]
        last_name: String,
        /// Date of birth, as it should appear on the device.
        #[arg(long)]
        birth: String,
        #[arg(long, default_value = "")]
        city: String,
        #[arg(long, default_value = "lsdk backup")]
        name: String,
        #[arg(short, long, default_value = "conf.json")]
        output: std::path::PathBuf,
    },
    /// Back up the seed into 3 shares (Backup_N.json + DeleteBackup_N.json).
    Backup {
        #[arg(short, long, default_value = "conf.json")]
        config: std::path::PathBuf,
        /// CA private key file (default: the lsdk CA key).
        #[arg(long)]
        ca: Option<std::path::PathBuf>,
        /// New directory to publish as a complete, private backup set.
        #[arg(short, long, default_value = "shares")]
        output: std::path::PathBuf,
    },
    /// Verify share consistency offline, without a CA or a connected device.
    Verify {
        #[arg(short, long, default_value = "conf.json")]
        config: std::path::PathBuf,
        #[arg(required = true, num_args = 2..=3)]
        backups: Vec<std::path::PathBuf>,
    },
    /// Restore the seed from 2 or 3 Backup_N.json files (device onboarding: restore from backup).
    Restore {
        #[arg(short, long, default_value = "conf.json")]
        config: std::path::PathBuf,
        #[arg(long)]
        ca: Option<std::path::PathBuf>,
        backups: Vec<std::path::PathBuf>,
    },
    /// Delete backups (DeleteBackup_N.json files).
    Delete {
        #[arg(short, long, default_value = "conf.json")]
        config: std::path::PathBuf,
        #[arg(long)]
        ca: Option<std::path::PathBuf>,
        files: Vec<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum FactoryCmd {
    /// FACTORY_TEST (E0 44), raw: P1, P2 and data in hex. P1 may also be one
    /// of the sub-test names below (start-stop, screen, ...). Prefer the named
    /// subcommands, which check their arguments.
    Test {
        p1: String,
        #[arg(default_value = "0")]
        p2: String,
        #[arg(default_value = "")]
        data: String,
    },
    /// Factory test UX start / stop (FACTORY_TEST P1=00, P2=<param>). The
    /// device boots its "FACTORY TEST" screen with param 1.
    StartStop {
        /// Parameter passed to the factory UX (hex).
        #[arg(default_value = "1")]
        param: String,
    },
    /// Screen test (FACTORY_TEST P1=10).
    Screen {
        #[command(subcommand)]
        cmd: FactoryScreenCmd,
    },
    /// Read the button state (FACTORY_TEST P1=20).
    Button,
    /// Read one battery metric (FACTORY_TEST P1=30, P2=<metric>).
    Battery {
        /// percentage, voltage, temperature, current, flags, or a hex P2.
        #[arg(default_value = "percentage")]
        metric: String,
    },
    /// Secure element serial, 7 bytes (FACTORY_TEST P1=D0).
    SeSerial,
    /// MCU unique id, 12 bytes (FACTORY_TEST P1=F2).
    McuSerial,
    /// Reset the secure element (FACTORY_TEST P1=E0).
    Reset,
    /// Read the device serial number (FACTORY_TEST P1=F0, P2=01), or write it
    /// with --set (P2=00). Writing is one-shot: once a serial is set the
    /// device leaves factory test for good and resets.
    Serial {
        /// Serial number to write (ASCII).
        #[arg(long)]
        set: Option<String>,
        /// Serial number to write, as hex bytes.
        #[arg(long, conflicts_with = "set")]
        set_hex: Option<String>,
    },
    /// Read the backup serial number (FACTORY_TEST P1=F1, P2=01), or write it
    /// with --set (P2=00; stored as '%' + serial, which the OS still treats as
    /// "no serial number").
    ///
    /// Reading it while no serial is stored corrupts the 2.2.x dashboard
    /// (length underflow in its memmove: 6F00, then every APDU fails until a
    /// reset), so the read is refused in that case unless --force.
    BackupSerial {
        /// Backup serial number to write (ASCII).
        #[arg(long)]
        set: Option<String>,
        /// Backup serial number to write, as hex bytes.
        #[arg(long, conflicts_with = "set")]
        set_hex: Option<String>,
        /// Read even when no serial is stored.
        #[arg(long)]
        force: bool,
    },
    /// GET_DEVICE_PUBLIC_KEY (personalization).
    PublicKey,
    /// GET_CXPORT (E0 C5).
    Cxport,
    /// SET_CXPORT (E0 C4) with a raw payload (hex). Factory personalization write.
    SetCxport { data: String },
    /// SET_CERTIFICATE (E0 41) with a raw payload (hex). Factory personalization
    /// write, likely one-shot.
    SetCertificate {
        data: String,
        /// P2 (hex).
        #[arg(long, default_value = "0")]
        p2: String,
    },
}

#[derive(Subcommand)]
enum FactoryScreenCmd {
    /// Screen on (P2=01).
    On,
    /// Screen off (P2=00).
    Off,
    /// Set the brightness (P2=10, one data byte).
    Brightness { level: u8 },
    /// Draw a raw bitmap (P2=20): x, y, width, height, then the pixel data
    /// (hex), at most 247 bytes.
    Bitmap {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        data: String,
    },
}

#[derive(Subcommand)]
enum CaCmd {
    /// Generate the CA key (stored in the lsdk config directory).
    Keygen {
        /// Overwrite an existing key.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Show the CA public key.
    Show {
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Install the CA on the device (recovery mode, confirmed on device).
    Install {
        /// Name shown by the device when the CA connects.
        #[arg(long, default_value = "lsdk dev")]
        name: String,
        /// CA key file (default: the lsdk CA key).
        #[arg(long)]
        key: Option<std::path::PathBuf>,
        /// Install this public key (hex) instead of the key file's.
        #[arg(long)]
        public: Option<String>,
        /// Use the regular secure channel instead of the Recover one: firmware
        /// older than Ledger Recover (e.g. Nano S Plus 1.0.x answers 0x650e).
        #[arg(long)]
        regular: bool,
    },
    /// Remove the custom CA from the device (recovery mode, confirmed on device).
    Remove {
        /// Use the Recover secure channel (needs the installed CA name and key).
        #[arg(long)]
        recover: bool,
        #[arg(long, default_value = "lsdk dev")]
        name: String,
        #[arg(long)]
        key: Option<std::path::PathBuf>,
        #[arg(long)]
        public: Option<String>,
    },
}

#[derive(Subcommand)]
enum AppCmd {
    /// Install an app from its ELF (or Intel HEX with --name and friends).
    Load {
        #[command(flatten)]
        args: LoadArgs,
        /// CA key file (default: the lsdk CA key).
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Delete an app by name (or --hash).
    Delete {
        name: String,
        /// Treat NAME as the app's full hash (hex).
        #[arg(long)]
        hash: bool,
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Delete every app (confirmed on device).
    DeleteAll {
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// List apps through the secure channel.
    List {
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Capture an app install on an emulated device or explicitly install it
    /// on the selected device while logging the wire traffic.
    Download {
        /// App name as in `lsdk catalog` (e.g. "Bitcoin"). Matched
        /// case-insensitively against the catalog name and display name.
        name: String,
        #[command(flatten)]
        mode: DownloadMode,
        /// Directory to write the captured `.fw` / `.log` into.
        #[arg(long, default_value = ".")]
        out: std::path::PathBuf,
        /// Output file base name (default: the app's firmware file name).
        #[arg(long)]
        label: Option<String>,
    },
}

#[derive(clap::Args)]
struct DownloadMode {
    /// Capture only. Emulate a device from a dumped SE key (decrypted .fw and .log).
    #[arg(long, required_unless_present = "install", conflicts_with_all = ["install", "device", "tcp"])]
    #[cfg_attr(target_os = "linux", arg(conflicts_with = "usbfs"))]
    device_key: Option<std::path::PathBuf>,
    /// Install on the selected USB or TCP device. Records a wire log only.
    #[arg(long)]
    install: bool,
    /// Override the emulated GET_VERSION response (hex without status word).
    #[arg(long, requires = "device_key", conflicts_with = "install")]
    as_version: Option<String>,
}

impl DownloadMode {
    fn open(&self, cli: &Cli) -> Result<Device<Link>> {
        if let Some(path) = &self.device_key {
            let mut t = lsdk::transport::keyfile::KeyFileTransport::open(path)?;
            if let Some(v) = &self.as_version {
                let raw = hex::decode(v.trim_start_matches("0x"))
                    .map_err(|e| Error::InvalidInput(format!("--as-version: {e}")))?;
                t.set_get_version(raw);
            }
            apdu_log::note(format_args!("emulating a device from {}", path.display()));
            return Ok(Device::new(Link::Keyfile(Box::new(t))));
        }
        if !self.install {
            return Err(Error::InvalidInput(
                "specify --device-key or --install".into(),
            ));
        }
        eprintln!("> --install will change the connected device and record a wire log only");
        open(cli)
    }
}

/// App image and install options (`app load`, console `install`).
#[derive(clap::Args)]
struct LoadArgs {
    file: std::path::PathBuf,
    /// Keep an installed app with the same name (fails if present).
    #[arg(long)]
    no_replace: bool,
    /// Only print what would be installed.
    #[arg(long)]
    dry_run: bool,
    /// Sign the app hash with the CA key (in the console: the channel
    /// key), or --sign-key, at commit.
    #[arg(long)]
    sign: bool,
    /// Key file to sign the app with (implies --sign).
    #[arg(long)]
    sign_key: Option<std::path::PathBuf>,
    /// HEX input: app name.
    #[arg(long)]
    name: Option<String>,
    /// HEX input: app version (install parameters, firmware 1.4+).
    #[arg(long)]
    app_version: Option<String>,
    /// HEX input: app flags (e.g. 0x200).
    #[arg(long)]
    flags: Option<String>,
    /// HEX input: API level.
    #[arg(long)]
    api_level: Option<u8>,
    /// HEX input: NVRAM data size.
    #[arg(long)]
    data_size: Option<u32>,
    /// HEX input: install parameters size.
    #[arg(long)]
    install_params_size: Option<u32>,
    /// Old CREATE APP layout, without the API level byte: firmware older
    /// than API levels (e.g. Nano S Plus 1.0.x, which answers 0x6512).
    #[arg(long)]
    legacy_layout: bool,
    /// Firmware before 1.4 (e.g. Nano S 1.3.x): dashboard icon, hex
    /// (`icon.py <gif> hexbitmaponly`). Defaults to the icon of the
    /// install parameters, if any.
    #[arg(long)]
    icon: Option<String>,
    /// Extra bytes declared without loading them (experimental). Before
    /// 1.4: after the image. From 1.4 on: more NVRAM data after the
    /// app's data, before its install parameters (multiple of the flash
    /// page: 64 on Nano S, 256 on Nano X, 512 on newer models).
    #[arg(long, default_value_t = 0)]
    reserve: u32,
    /// Bytes actually loaded at the end of the
    /// reserved area (at most --reserve), zeros unless
    /// --reserve-pad-pattern is given.
    #[arg(long, default_value_t = 0)]
    reserve_pad: u32,
    /// Hex pattern repeated over the reserve pad (e.g. ff, deadbeef).
    #[arg(long)]
    reserve_pad_pattern: Option<String>,
    /// Experimental: skip FLUSH after each 64 KiB window of LOADs.
    #[arg(long)]
    no_flush: bool,
    /// Experimental: skip the CRC check after each 64 KiB window.
    #[arg(long)]
    no_crc: bool,
}

#[derive(Subcommand)]
enum ScreensaverCmd {
    /// Show the current setting.
    Get,
    /// Set a custom scrolling text (1-52 printable ASCII characters).
    Set {
        text: String,
        /// classic, circle-rl, circle-lr
        #[arg(long, default_value = "classic")]
        animation: String,
        /// fast, normal, slow
        #[arg(long, default_value = "normal")]
        speed: String,
    },
    /// Restore the default screensaver.
    Reset,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum DownloadStep {
    /// Only the OS updater (OSU) image.
    Osu,
    /// Only the final firmware image.
    Final,
    /// OSU then final (the device must report the matching state for each;
    /// the final step reuses the same key file, so its get_version should be
    /// the post-OSU report).
    Both,
}

#[derive(Subcommand)]
enum FirmwareCmd {
    /// Check whether an update is available.
    Check {
        /// OS updater to use instead of the latest (e.g. 1.4.2-osu-hidden).
        #[arg(long)]
        osu: Option<String>,
    },
    /// Install the latest firmware (OSU, then MCU if needed).
    Update {
        /// OS updater to use instead of the latest (e.g. 1.4.2-osu-hidden).
        #[arg(long)]
        osu: Option<String>,
        /// Append every APDU exchanged with the device (both directions,
        /// timestamped, across reconnects) and the update steps to this file.
        #[arg(long)]
        log: Option<std::path::PathBuf>,
        /// Skip the MCU flash even when the target firmware does not list the
        /// installed MCU. For an MCU newer than the target supports, whose
        /// bootloader cannot be downgraded (e.g. MCU 1.7 with the 1.4.2 OS
        /// updater). The final firmware then runs with the current MCU: the
        /// device may not work until updated further. Use at your own risk.
        #[arg(long)]
        skip_mcu: bool,
    },
    /// List the update paths from the installed firmware (OSUs, with the
    /// catalog's script names, hashes and sizes).
    Paths {
        /// How many updates deep to follow.
        #[arg(long, default_value_t = 1)]
        depth: usize,
        /// Also list OSUs not distributed to this device's provider.
        #[arg(long)]
        all_providers: bool,
        /// Print the full data as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Capture firmware on an emulated device or explicitly install one
    /// component on the selected device while logging the wire traffic.
    Download {
        #[command(flatten)]
        mode: DownloadMode,
        /// OS updater to use instead of the latest (e.g. 1.4.2-osu-hidden).
        #[arg(long)]
        osu: Option<String>,
        /// Which components to fetch.
        #[arg(long, value_enum, default_value_t = DownloadStep::Osu)]
        step: DownloadStep,
        /// Directory to write the captured streams and plan into.
        #[arg(long)]
        out: std::path::PathBuf,
        /// Fetch one explicit catalog component instead of resolving the plan:
        /// the firmware script name. Requires --firmware-key and --perso.
        #[arg(long, requires_all = ["firmware_key", "perso"], conflicts_with_all = ["osu", "step"])]
        firmware: Option<String>,
        #[arg(long, requires = "firmware")]
        firmware_key: Option<String>,
        #[arg(long, requires = "firmware")]
        perso: Option<String>,
        /// Target id (hex) for an explicit --firmware fetch (default: the
        /// device's reported one).
        #[arg(long, requires = "firmware")]
        target_id: Option<String>,
        /// Output basename for an explicit --firmware fetch (default: derived).
        #[arg(long, requires = "firmware")]
        label: Option<String>,
    },
    /// Version compatibility table from the manager API, as CSV: one line
    /// per (device, final firmware, accepted MCU, MCU's bootloader). No
    /// device needed.
    Table {
        /// Only firmwares and MCUs distributed to this provider (1 = public
        /// releases). Default: every provider.
        #[arg(long)]
        provider: Option<u32>,
        /// Write to this file instead of stdout.
        #[arg(long, short)]
        out: Option<std::path::PathBuf>,
    },
    /// Rebuild a `.fw` command stream from a decrypted session log (the
    /// `.log` written by `firmware download --device-key`). Offline.
    FromLog {
        /// Decrypted session log.
        log: std::path::PathBuf,
        /// Output file (default: the log path with a `.fw` extension).
        #[arg(long, short)]
        out: Option<std::path::PathBuf>,
    },
    /// Flash a given MCU (or with --bootloader, bootloader) version from
    /// bootloader mode, with no compatibility check: e.g. an MCU downgrade.
    /// A wrong bootloader can leave the device unrecoverable.
    Mcu {
        /// Version as the vendor HSM names it (e.g. 1.5, or 0.6 with --bootloader).
        version: String,
        /// Flash a bootloader instead of an MCU firmware.
        #[arg(long)]
        bootloader: bool,
        /// Append every APDU exchanged with the device to this file.
        #[arg(long)]
        log: Option<std::path::PathBuf>,
    },
    /// Device stuck in bootloader mode: flash the MCU its firmware needs.
    Repair {
        /// Append every APDU exchanged with the device to this file (as
        /// `firmware update --log`).
        #[arg(long)]
        log: Option<std::path::PathBuf>,
    },
    /// Firmware integrity hash (vendor HSM sessions only: refused with a custom CA).
    Hash {
        #[arg(long)]
        key: Option<std::path::PathBuf>,
        /// Start address (hex).
        #[arg(long, default_value = "0")]
        address: String,
        /// Length (hex).
        #[arg(long, default_value = "0")]
        length: String,
    },
}

#[derive(Subcommand)]
enum EthCmd {
    /// Show an address.
    Address {
        #[arg(long, default_value = eth::DEFAULT_PATH)]
        path: String,
        #[arg(long)]
        display: bool,
    },
    /// Build and sign a transaction (EIP-1559 unless --gas-price is given).
    SignTx {
        #[arg(long, default_value = eth::DEFAULT_PATH)]
        path: String,
        #[arg(long, default_value_t = 1)]
        chain_id: u64,
        #[arg(long)]
        nonce: u64,
        #[arg(long)]
        to: String,
        /// Amount in ETH (or in token units with --token).
        #[arg(long, default_value = "0")]
        value: String,
        #[arg(long, default_value_t = 21000)]
        gas: u64,
        /// Max fee per gas, in gwei.
        #[arg(long)]
        max_fee: Option<String>,
        /// Priority fee per gas, in gwei.
        #[arg(long, default_value = "1")]
        priority_fee: String,
        /// Legacy gas price in gwei (legacy transaction).
        #[arg(long)]
        gas_price: Option<String>,
        /// Calldata hex.
        #[arg(long)]
        data: Option<String>,
        /// ERC-20 token contract: send `value` tokens to `to`.
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value_t = 18)]
        decimals: u32,
    },
    /// Sign an unsigned raw transaction (hex).
    SignRaw {
        #[arg(long, default_value = eth::DEFAULT_PATH)]
        path: String,
        hex: String,
    },
    /// personal_sign a message.
    SignMessage {
        #[arg(long, default_value = eth::DEFAULT_PATH)]
        path: String,
        message: String,
    },
}

#[derive(Subcommand)]
enum BtcCmd {
    /// Account xpub.
    Xpub {
        #[arg(long, default_value = "segwit")]
        kind: String,
        #[arg(long, default_value_t = 0)]
        account: u32,
        #[arg(long)]
        testnet: bool,
        #[arg(long)]
        display: bool,
    },
    /// Receive / change address.
    Address {
        #[arg(long, default_value = "segwit")]
        kind: String,
        #[arg(long, default_value_t = 0)]
        account: u32,
        #[arg(long, default_value_t = 0)]
        index: u32,
        #[arg(long)]
        change: bool,
        #[arg(long)]
        testnet: bool,
        #[arg(long)]
        display: bool,
    },
    /// Sign a message.
    SignMessage {
        #[arg(long, default_value = "m/84'/0'/0'/0/0")]
        path: String,
        message: String,
    },
    /// Sign a PSBT (base64) with a default single-sig account.
    SignPsbt {
        #[arg(long, default_value = "segwit")]
        kind: String,
        #[arg(long, default_value_t = 0)]
        account: u32,
        #[arg(long)]
        testnet: bool,
        /// Output the signed PSBT instead of the finalized transaction.
        #[arg(long)]
        no_finalize: bool,
        psbt: String,
    },
}

#[derive(Subcommand)]
enum SolCmd {
    /// Show an address.
    Address {
        #[arg(long, default_value = sol::DEFAULT_PATH)]
        path: String,
        #[arg(long)]
        display: bool,
    },
    /// Build and sign a SOL transfer.
    Transfer {
        #[arg(long, default_value = sol::DEFAULT_PATH)]
        path: String,
        #[arg(long)]
        to: String,
        /// Amount in SOL.
        #[arg(long)]
        amount: String,
        #[arg(long)]
        blockhash: String,
    },
}

const GENUINE_NOTE: &str = "A successful genuine check proves the secure element is authentic and its firmware unmodified. It does not prove the rest of the device is clean: extra hardware (a spy implant, a modified screen, USB or Bluetooth chip...) can sit next to a genuine secure element. Only a device bought directly from the manufacturer guarantees nothing was added.";

fn print<T: Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn print_firmware_paths(p: &lsdk::manager::ops::FirmwarePaths) {
    use lsdk::manager::api::CatalogFinal;
    fn opt(v: &Option<String>) -> &str {
        v.as_deref().filter(|s| !s.is_empty()).unwrap_or("-")
    }
    fn final_line(f: &CatalogFinal) -> String {
        format!(
            "{} (final id {}, OS {} bytes, providers {:?}, device versions {:?})",
            f.name,
            f.id,
            f.bytes.map(|b| b.to_string()).unwrap_or_else(|| "?".into()),
            f.providers,
            f.device_versions
        )
    }
    fn walk(paths: &[lsdk::manager::ops::FirmwarePath], indent: &str) {
        for (i, x) in paths.iter().enumerate() {
            let last = i + 1 == paths.len();
            let (branch, cont) = if last {
                ("└─ ", "   ")
            } else {
                ("├─ ", "│  ")
            };
            let sub = format!("{indent}{cont}");
            let o = &x.osu;
            println!(
                "{indent}{branch}{} (OSU id {}){} → {}",
                o.name,
                o.id,
                if x.available {
                    ""
                } else {
                    " [not distributed to this provider]"
                },
                final_line(&x.target)
            );
            println!("{sub}  osu script   {}", opt(&o.firmware));
            println!("{sub}  osu key      {}", opt(&o.firmware_key));
            match lsdk::manager::api::osu_hash_override(o.id) {
                Some(h) => println!(
                    "{sub}  osu hash     {h} (corrected; manager API says {})",
                    opt(&o.hash)
                ),
                None => println!("{sub}  osu hash     {}", opt(&o.hash)),
            }
            println!(
                "{sub}  osu          perso {}, providers {:?}, device versions {:?}, created {}, modified {}",
                opt(&o.perso),
                o.providers,
                o.device_versions,
                opt(&o.date_creation),
                opt(&o.date_last_modified)
            );
            let t = &x.target;
            println!("{sub}  final script {}", opt(&t.firmware));
            println!("{sub}  final key    {}", opt(&t.firmware_key));
            println!("{sub}  final hash   {}", opt(&t.hash));
            let mcus: Vec<String> = t
                .mcu_versions
                .iter()
                .zip(&x.target_mcu_names)
                .map(|(id, n)| format!("{n} (id {id})"))
                .collect();
            println!(
                "{sub}  final        perso {}, MCU {}",
                opt(&t.perso),
                if mcus.is_empty() {
                    "-".into()
                } else {
                    mcus.join(", ")
                }
            );
            walk(&x.next, &sub);
        }
    }
    println!(
        "{} (device version {}, provider {})",
        final_line(&p.current),
        p.device_version,
        p.provider
    );
    if p.paths.is_empty() {
        println!("└─ no update path");
    }
    walk(&p.paths, "");
}

fn progress(ev: HsmEvent) {
    match ev {
        HsmEvent::Installing { name } => {
            apdu_log::note(format_args!("hsm: installing {name}"));
            eprintln!("> installing {name}")
        }
        HsmEvent::PermissionRequested => {
            apdu_log::note(format_args!(
                "hsm: waiting for the user to allow the secure connection"
            ));
            eprintln!("> allow the secure connection on the device")
        }
        HsmEvent::PermissionGranted => {
            apdu_log::note(format_args!("hsm: secure connection allowed"));
            eprintln!("> secure connection allowed")
        }
        HsmEvent::Progress {
            index,
            total,
            bytes,
            total_bytes,
        } => {
            if index == 0 {
                apdu_log::note(format_args!(
                    "hsm: bulk started: {total} APDUs, {total_bytes} data bytes (websocket closed)"
                ));
            } else if index == total {
                apdu_log::note(format_args!("hsm: bulk done: {total} APDUs, {bytes} bytes"));
            }
            eprint!("\r> {index}/{total} APDUs, {bytes}/{total_bytes} bytes");
            if index == total {
                eprintln!();
            }
            let _ = std::io::stderr().flush();
        }
        HsmEvent::Warning { message } => {
            apdu_log::note(format_args!("hsm warning: {message}"));
            eprintln!("> warning: {message}")
        }
        // LSDK_DEBUG=1: log the APDUs the HSM sends through us.
        HsmEvent::Exchange { apdu, status } if std::env::var_os("LSDK_DEBUG").is_some() => {
            eprintln!("> hsm apdu {} -> {status:04x}", hex::encode(&apdu));
        }
        HsmEvent::Opened => apdu_log::note(format_args!("hsm: websocket connected")),
        _ => {}
    }
}

/// `--log`: every APDU through a [`Link`], appended to a file with a
/// timestamp and the time since the log started. Lines:
/// `[unix time] +elapsed > apdu`, `... < response (ms)`, `... ! error`,
/// `... # note`. Each line is flushed, so a crash or a power cut keeps it.
mod apdu_log {
    use std::io::Write;
    use std::sync::Mutex;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    struct Log {
        file: std::fs::File,
        start: Instant,
    }

    static LOG: Mutex<Option<Log>> = Mutex::new(None);

    pub fn enabled() -> bool {
        LOG.lock().map(|l| l.is_some()).unwrap_or(false)
    }

    pub fn start(path: &std::path::Path) -> lsdk::Result<()> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| lsdk::Error::InvalidInput(format!("{}: {e}", path.display())))?;
        *LOG.lock().unwrap_or_else(|e| e.into_inner()) = Some(Log {
            file,
            start: Instant::now(),
        });
        note(format_args!(
            "log started: lsdk {} {}",
            env!("CARGO_PKG_VERSION"),
            std::env::args().skip(1).collect::<Vec<_>>().join(" ")
        ));
        eprintln!("> logging device exchanges to {}", path.display());
        Ok(())
    }

    fn line(tag: char, msg: std::fmt::Arguments) {
        let mut g = LOG.lock().unwrap_or_else(|e| e.into_inner());
        let Some(l) = g.as_mut() else { return };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let el = l.start.elapsed();
        let _ = writeln!(
            l.file,
            "[{}.{:03}] +{}.{:03} {tag} {msg}",
            now.as_secs(),
            now.subsec_millis(),
            el.as_secs(),
            el.subsec_millis()
        );
        let _ = l.file.flush();
    }

    pub fn note(msg: std::fmt::Arguments) {
        line('#', msg)
    }

    pub fn out(apdu: &[u8]) {
        line('>', format_args!("{}", hex::encode(apdu)))
    }

    pub fn reply(resp: &lsdk::Result<Vec<u8>>, took: std::time::Duration) {
        let ms = took.as_millis();
        match resp {
            Ok(r) => line('<', format_args!("{} ({ms} ms)", hex::encode(r))),
            Err(e) => line('!', format_args!("{e} ({ms} ms)")),
        }
    }
}

/// The transport `open` picked: USB HID, TCP with `--tcp`, or a virtual
/// device emulated from a dumped SE key with `--device-key`.
enum Link {
    Hid(HidTransport),
    Tcp(TcpTransport),
    Keyfile(Box<lsdk::transport::keyfile::KeyFileTransport>),
}

impl Link {
    fn product(&self) -> Option<String> {
        match self {
            Link::Hid(t) => t.info().product.clone(),
            Link::Tcp(_) | Link::Keyfile(_) => None,
        }
    }

    /// Legacy HW.1 / original Nano (never over TCP).
    fn legacy(&self) -> bool {
        matches!(self, Link::Hid(t) if t.info().legacy)
    }

    /// Secure command stream (SET_LOAD_OFFSET, LOAD, CRC, ...) captured by the
    /// emulated device, as text, cleared for the next component. `None` for real transports
    /// or when nothing was loaded.
    fn take_firmware_stream(&self) -> Option<String> {
        match self {
            Link::Keyfile(t) => t.take_firmware_stream(),
            _ => None,
        }
    }

    /// Session trace from an emulated device (wire + decrypted + ephemeral key),
    /// cleared for the next component. `None` for real transports.
    fn take_trace(&self) -> Option<String> {
        match self {
            Link::Keyfile(t) => t.take_trace(),
            _ => None,
        }
    }
}

impl lsdk::Transport for Link {
    async fn exchange(&self, apdu: &[u8]) -> Result<Vec<u8>> {
        let logged = apdu_log::enabled();
        if logged {
            apdu_log::out(apdu);
        }
        let start = std::time::Instant::now();
        let r = match self {
            Link::Hid(t) => t.exchange(apdu).await,
            Link::Tcp(t) => t.exchange(apdu).await,
            Link::Keyfile(t) => t.exchange(apdu).await,
        };
        if logged {
            apdu_log::reply(&r, start.elapsed());
        }
        r
    }
}

/// Run the offline genuine check, reporting its progress on stderr. Works
/// against any transport (a real device, or an emulated one from a key file).
async fn run_offline_genuine<T: lsdk::Transport>(
    device: &Device<T>,
    root: &lsdk::attestation::RootKey,
    issuers: &[(String, Vec<u8>)],
) -> Result<lsdk::attestation::Attestation> {
    lsdk::attestation::offline_genuine_check(device, root, issuers, &mut |ev| {
        use lsdk::attestation::AttestationEvent::*;
        match ev {
            PermissionRequested { host_public_key } => eprintln!(
                "> the device shows this manager key, check it matches, then allow:\n  {host_public_key}"
            ),
            PermissionGranted => eprintln!("> allowed"),
            Attesting => eprintln!("> device is signing its attestation..."),
        }
    })
    .await
}

/// Build a virtual device from a dumped SE key file (for `--device-key`),
/// going through [`Link`] so `--log` capture works the same as for hardware.
fn open_device_key(path: &std::path::Path) -> Result<Device<Link>> {
    let t = lsdk::transport::keyfile::KeyFileTransport::open(path)?;
    apdu_log::note(format_args!("emulating a device from {}", path.display()));
    Ok(Device::new(Link::Keyfile(Box::new(t))))
}

/// Write the emulated device's secure command stream (if any): one
/// `NAME <args hex>` line per command, in stream order. It always goes to
/// `<path>~` first and is renamed to `path` only when `complete` (the
/// download finished successfully), so a `.fw` is never a partial stream.
fn write_firmware(dev: &Device<Link>, path: &std::path::Path, complete: bool) -> Result<()> {
    let Some(text) = dev.transport().take_firmware_stream() else {
        return Ok(());
    };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push("~");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, &text).map_err(|e| Error::App(format!("{}: {e}", tmp.display())))?;
    let dst = if complete {
        std::fs::rename(&tmp, path)
            .map_err(|e| Error::App(format!("{} -> {}: {e}", tmp.display(), path.display())))?;
        path
    } else {
        &tmp
    };
    eprintln!(
        "> firmware -> {} ({} commands{})",
        dst.display(),
        text.lines().count(),
        if complete { "" } else { ", incomplete" }
    );
    Ok(())
}

/// Write the emulated device's session trace (wire APDUs, decrypted secure
/// commands, and the ephemeral key / nonces) to `path`. No-op for a real
/// transport (those are captured by `apdu_log` instead).
fn write_log(dev: &Device<Link>, path: &std::path::Path) -> Result<()> {
    if let Some(trace) = dev.transport().take_trace() {
        std::fs::write(path, &trace).map_err(|e| Error::App(format!("{}: {e}", path.display())))?;
    }
    Ok(())
}

/// Keep reconnects on the same transport. USB paths may change during a
/// reboot, so prefer a nonempty serial when one was present initially.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
enum DeviceIdentity {
    Usb {
        path: String,
        serial: Option<String>,
        model: Option<lsdk::model::DeviceModel>,
    },
    Tcp(String),
}

impl DeviceIdentity {
    fn of(cli: &Cli, device: &Device<Link>) -> Self {
        match device.transport() {
            Link::Hid(t) => Self::usb(t.info()),
            Link::Tcp(_) => Self::Tcp(cli.tcp.clone().expect("TCP endpoint")),
            Link::Keyfile(_) => unreachable!("emulated devices do not reconnect"),
        }
    }

    fn usb(info: &HidDeviceInfo) -> Self {
        Self::Usb {
            path: info.path.clone(),
            serial: info.serial.clone().filter(|s| !s.trim().is_empty()),
            model: info.model,
        }
    }

    fn check(&self, other: &Self) -> Result<()> {
        let same = match (self, other) {
            (Self::Tcp(a), Self::Tcp(b)) => a == b,
            (
                Self::Usb {
                    path,
                    serial,
                    model,
                },
                Self::Usb {
                    path: p,
                    serial: s,
                    model: m,
                },
            ) => {
                let matches_id = match serial {
                    Some(_) => serial == s,
                    None => path == p,
                };
                matches_id && (model.is_none() || m.is_none() || model == m)
            }
            _ => false,
        };
        if same {
            Ok(())
        } else {
            Err(Error::InvalidInput(
                "device changed, refusing to continue".into(),
            ))
        }
    }
}

fn select_device(mut list: Vec<HidDeviceInfo>, path: Option<&str>) -> Result<HidDeviceInfo> {
    if let Some(path) = path {
        list.retain(|d| d.path == path);
    }
    match list.len() {
        0 => Err(Error::NoDevice),
        1 => Ok(list.remove(0)),
        _ => Err(Error::InvalidInput(
            "multiple devices connected, select one with --device (see lsdk list)".into(),
        )),
    }
}

fn open(cli: &Cli) -> Result<Device<Link>> {
    if let Some(addr) = &cli.tcp {
        let t = TcpTransport::connect(addr.as_str())?;
        t.set_timeout(Some(Duration::from_secs(cli.tcp_timeout)))?;
        apdu_log::note(format_args!("connected to {addr} (tcp)"));
        return Ok(Device::new(Link::Tcp(t)));
    }
    let info = select_device(HidTransport::list()?, cli.device.as_deref())?;
    #[cfg(target_os = "linux")]
    let t = if cli.usbfs {
        HidTransport::open_usbfs(&info)?
    } else {
        HidTransport::open(&info)?
    };
    #[cfg(not(target_os = "linux"))]
    let t = HidTransport::open(&info)?;
    if t.backend() == "usbfs" && !cli.usbfs_quiet() {
        eprintln!("note: {} is not accessible, using raw USB", info.path);
    }
    apdu_log::note(format_args!(
        "opened {} ({:04x}:{:04x} {}, {})",
        info.path,
        info.vendor_id,
        info.product_id,
        info.product.as_deref().unwrap_or("?"),
        t.backend()
    ));
    Ok(Device::new(Link::Hid(t)))
}

/// Reopen the device the way `open` does (USB, or `--tcp`), retrying until
/// `wait` elapses: it reboots between firmware update steps.
fn reopen(cli: &Cli, expected: &DeviceIdentity, wait: Duration) -> Result<Device<Link>> {
    let start = std::time::Instant::now();
    loop {
        match open(cli) {
            Ok(d) => {
                expected.check(&DeviceIdentity::of(cli, &d))?;
                return Ok(d);
            }
            Err(e @ Error::InvalidInput(_)) => return Err(e),
            Err(e) if start.elapsed() > wait => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

/// `lsdk serve`: answer Speculos-protocol clients on `listen` with the device.
async fn serve(cli: &Cli, listen: &str) -> Result<()> {
    let listener = std::net::TcpListener::bind(listen)
        .map_err(|e| Error::Transport(format!("{listen}: {e}")))?;
    let local = listener
        .local_addr()
        .map_err(|e| Error::Transport(e.to_string()))?;
    // Opened up front so a missing device shows now, not at the first client.
    let first = open(cli)?;
    let expected = DeviceIdentity::of(cli, &first);
    let mut dev = Some(first);
    eprintln!("> serving the device on {local} (Speculos APDU protocol), ctrl-c to stop");
    if !local.ip().is_loopback() {
        eprintln!(
            "> warning: {local} is reachable from the network, and anyone who connects can drive the device"
        );
    }
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                eprintln!("> accept: {e}");
                continue;
            }
        };
        let peer = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "?".into());
        let timeout = Some(Duration::from_secs(cli.tcp_timeout));
        stream
            .set_read_timeout(timeout)
            .and_then(|()| stream.set_write_timeout(timeout))
            .map_err(|e| Error::Transport(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        eprintln!("> {peer} connected");
        apdu_log::note(format_args!("serve: {peer} connected"));
        let r = lsdk::transport::tcp::serve(stream, async |apdu: &[u8]| {
            let d = match &dev {
                Some(d) => d,
                None => dev.insert(reopen(cli, &expected, Duration::from_secs(10))?),
            };
            // A lost reply does not imply that sending the command failed.
            // Drop this client. Only a new request can initiate another APDU.
            d.exchange_raw(apdu).await
        })
        .await;
        match r {
            Ok(()) => eprintln!("> {peer} disconnected"),
            Err(e) => {
                eprintln!("> {peer} dropped: {e}");
                // Reopen on the next client rather than reuse a device in
                // an unknown state.
                if matches!(
                    e,
                    Error::Disconnected | Error::Transport(_) | Error::Timeout | Error::NoDevice
                ) {
                    eprintln!("> command outcome unknown, check the device before retrying");
                    dev = None;
                }
            }
        }
        apdu_log::note(format_args!("serve: {peer} gone"));
    }
    Ok(())
}

/// Unlock a HW.1 with --pin, refusing to burn the last attempt blindly.
async fn hw1_unlock<T: lsdk::Transport>(w: &btchip::BtchipWallet<'_, T>, pin: &str) -> Result<()> {
    match w.pin_attempts().await? {
        None => {
            return Err(Error::App(
                "the dongle is not set up: run `lsdk hw1 setup` first".into(),
            ));
        }
        Some(n) if n < 3 => {
            eprintln!("> warning: {n} PIN attempt(s) left before the dongle erases itself")
        }
        _ => {}
    }
    w.verify_pin(pin).await.map(|_| ())
}

/// Keyboard confirmation: the user power cycles the dongle, which types a
/// summary and a code, then plugs it back. Returns the code and the reopened
/// device.
fn hw1_confirm(cli: &Cli, c: &btchip::Confirmation) -> Result<(String, Device<Link>)> {
    if c.kind != 0x01 {
        return Err(Error::App(format!(
            "confirmation type 0x{:02x} (security card / secure screen) is not supported, only keyboard confirmation",
            c.kind
        )));
    }
    eprintln!("> confirmation needed:");
    eprintln!(
        "  1. unplug the dongle and open a text editor (ideally on another computer), cursor in it"
    );
    eprintln!(
        "  2. plug the dongle in: it types a summary of the operation and a 4-digit code - check the summary"
    );
    eprintln!("  3. plug the dongle back into this computer, then type the code here");
    eprint!("code: ");
    let _ = std::io::stderr().flush();
    let mut code = String::new();
    std::io::stdin()
        .read_line(&mut code)
        .map_err(|e| Error::InvalidInput(e.to_string()))?;
    let code = code.trim().to_string();
    if code.is_empty() {
        return Err(Error::UserRefused);
    }
    // Wait for the dongle to be back.
    let start = std::time::Instant::now();
    loop {
        if let Ok(d) = open(cli) {
            return Ok((code, d));
        }
        if start.elapsed() > Duration::from_secs(60) {
            return Err(Error::NoDevice);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Wait for a legacy dongle (any mode) and open it. Returns the device and
/// whether it is in bootloader mode.
async fn hw1_open_any(cli: &Cli, wait: Duration) -> Result<(Device<HidTransport>, bool)> {
    use lsdk::framing::{LegacyFraming, legacy_framing};
    let start = std::time::Instant::now();
    let info = loop {
        let mut matches = HidTransport::list()?
            .into_iter()
            .filter(|d| d.legacy && cli.device.as_ref().is_none_or(|p| &d.path == p));
        if let Some(i) = matches.next() {
            if matches.next().is_some() {
                return Err(Error::InvalidInput(
                    "multiple legacy devices, select one with --device".into(),
                ));
            }
            break i;
        }
        if start.elapsed() > wait {
            return Err(Error::NoDevice);
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    // Give a freshly enumerated dongle a moment.
    std::thread::sleep(Duration::from_millis(300));
    let open = |plain: bool, timeout: u64| -> Result<Device<HidTransport>> {
        let mut t = HidTransport::open(&info)?;
        t.set_plain(plain);
        t.set_timeout(Some(Duration::from_secs(timeout)));
        Ok(Device::new(t))
    };
    match legacy_framing(info.product_id) {
        Some(LegacyFraming::Plain) if info.product_id == 0x1807 => Ok((open(true, 10)?, true)),
        Some(LegacyFraming::Plain) => Ok((open(true, 10)?, false)),
        _ => {
            // 0x3b7c: the OS (channel framing) or a bootloader (plain framing).
            // Retried: a dongle that just enumerated may not answer yet.
            let mut last = String::new();
            for _ in 0..4 {
                let os = {
                    let d = open(false, 2)?;
                    // Any status (even 0x6faa, halted) means the OS framing works.
                    match btchip::BtchipWallet::new(&d).firmware().await {
                        Ok(_) | Err(Error::Status(_)) => {
                            drop(d);
                            return Ok((open(false, 10)?, false));
                        }
                        Err(e) => e,
                    }
                };
                let d = open(true, 2)?;
                match lsdk::btchip_update::is_bootloader(&d).await {
                    Ok(true) => {
                        drop(d);
                        return Ok((open(true, 10)?, true));
                    }
                    Ok(false) => last = format!("OS probe: {os}; bootloader probe: OS reply"),
                    Err(e) => last = format!("OS probe: {os}; bootloader probe: {e}"),
                }
                drop(d);
                std::thread::sleep(Duration::from_millis(700));
            }
            Err(Error::App(format!(
                "the dongle answers neither as an OS nor as a bootloader ({last})"
            )))
        }
    }
}

/// Wait for the dongle to go away (reboot or unplug).
fn hw1_wait_gone(cli: &Cli, wait: Duration) -> Result<()> {
    let start = std::time::Instant::now();
    while HidTransport::list()?
        .iter()
        .any(|d| cli.device.as_ref().map_or(d.legacy, |p| &d.path == p))
    {
        if start.elapsed() > wait {
            return Err(Error::Timeout);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Ok(())
}

async fn hw1_script(dir: &Option<std::path::PathBuf>, name: &str) -> Result<Vec<Vec<u8>>> {
    use lsdk::btchip_update::{fetch_script, load_script};
    match dir {
        Some(d) => {
            let p = d.join(format!("btchipfirmware-{name}.js"));
            let text = std::fs::read_to_string(&p)
                .map_err(|e| Error::InvalidInput(format!("{}: {e}", p.display())))?;
            load_script(name, &text)
        }
        None => fetch_script(name).await,
    }
}

/// Erase a set-up dongle with wrong PINs (it erases itself after 3). After
/// each wrong PIN the dongle answers 0x6faa (halted) until it is replugged.
async fn hw1_erase(cli: &Cli, expected: &btchip::FirmwareInfo, serial: Option<&str>) -> Result<()> {
    let mut asked = false;
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > Duration::from_secs(30 * 60) {
            return Err(Error::Timeout);
        }
        let (d, bootloader) = match hw1_open_any(cli, Duration::from_secs(5)).await {
            Ok(x) => x,
            Err(Error::NoDevice) => continue,
            Err(e) => return Err(e),
        };
        if bootloader {
            return Ok(());
        }
        let w = btchip::BtchipWallet::new(&d);
        let left = match w.pin_attempts().await {
            Err(Error::Timeout) | Err(Error::Status(lsdk::StatusWord(0x6faa))) => {
                if !asked {
                    eprintln!("> unplug the dongle and plug it back");
                    asked = true;
                }
                drop(d);
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            r => r?,
        };
        let Some(left) = left else {
            eprintln!("> the dongle is erased");
            return Ok(());
        };
        if serial.is_some_and(|s| d.transport().info().serial.as_deref() != Some(s))
            || &w.firmware().await? != expected
        {
            return Err(Error::App(
                "legacy device or firmware changed during erase".into(),
            ));
        }
        // Two digits: never a valid PIN (4 to 32 characters).
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|t| t.subsec_nanos())
            .unwrap_or(0)
            % 100;
        let _ = w.verify_pin(&format!("{n:02}")).await;
        eprintln!("> wrong PIN sent ({left} attempt(s) were left)");
        asked = false;
    }
}

async fn hw1_update(
    cli: &Cli,
    dry_run: bool,
    erase: bool,
    dir: &Option<std::path::PathBuf>,
) -> Result<()> {
    use lsdk::btchip_update::{
        Step, bootloader_info, is_slow_bootloader, plan_bootloader, plan_os, run_script,
        version_string,
    };
    let mut scripts = std::collections::BTreeMap::new();
    let mut os_loaded = false;
    for _ in 0..12 {
        let (d, bootloader) = hw1_open_any(cli, Duration::from_secs(90)).await?;
        let (steps, slow, source) = if bootloader {
            let info = bootloader_info(&d).await?;
            eprintln!(
                "> bootloader {}, customer id {:04x}",
                version_string(info.version),
                info.customer_id
            );
            (
                vec![plan_bootloader(&info)?],
                is_slow_bootloader(&info),
                None,
            )
        } else {
            let w = btchip::BtchipWallet::new(&d);
            let halted = |e: &Error| matches!(e, Error::Status(sw) if sw.0 == 0x6faa);
            let (fw, set_up) = match async {
                let fw = w.firmware().await?;
                let set_up = w.operation_mode().await?.is_some();
                Ok::<_, Error>((fw, set_up))
            }
            .await
            {
                Err(e) if halted(&e) => {
                    return Err(Error::App(
                        "the dongle is halted after a wrong PIN: unplug it and plug it back".into(),
                    ));
                }
                r => r?,
            };
            let (a, b, c) = lsdk::model::parse_version(&fw.version);
            eprintln!(
                "> OS {} (architecture 0x{:02x}), {}",
                fw.version,
                fw.architecture,
                if set_up { "set up" } else { "not set up" }
            );
            let steps = plan_os(
                (fw.architecture, lsdk::btchip_update::v(a, b, c)),
                set_up,
                os_loaded,
            )?;
            (steps, false, Some(fw))
        };
        for file in lsdk::btchip_update::preflight_files(&steps)? {
            if !scripts.contains_key(&file) {
                let script = hw1_script(dir, &file).await?;
                eprintln!("> verified {file} ({} APDUs)", script.len());
                scripts.insert(file, script);
            }
        }
        if dry_run {
            for s in &steps {
                match s.file() {
                    Some(f) => {
                        let apdus = &scripts[f];
                        eprintln!("> would send {f} ({} APDUs, hash checked)", apdus.len());
                    }
                    None => eprintln!("> {s:?}"),
                }
            }
            if bootloader {
                eprintln!(
                    "> note: the bootloader now only accepts the load commands; replug the dongle before running the update"
                );
            } else if steps.iter().any(Step::reboots) {
                eprintln!(
                    "> then, after the reboot into the bootloader: the bootloader reloader, bootloader or OS image matching its customer id"
                );
            }
            println!("dry run: nothing was written");
            return Ok(());
        }
        for step in steps {
            match &step {
                Step::UpToDate => {
                    println!(
                        "firmware {} is up to date",
                        version_string(lsdk::btchip_update::LATEST_OS.1)
                    );
                    return Ok(());
                }
                Step::Erase => {
                    if !erase {
                        return Err(Error::App(
                            "the dongle is set up: updating erases its seed and PIN first; pass --erase (keep its recovery phrase)"
                                .into(),
                        ));
                    }
                    let fw = source
                        .as_ref()
                        .ok_or_else(|| Error::App("missing OS version".into()))?;
                    let serial = d.transport().info().serial.clone();
                    drop(d);
                    hw1_erase(cli, fw, serial.as_deref()).await?;
                    break;
                }
                _ => {
                    let name = step.file().unwrap_or_default().to_string();
                    let apdus = &scripts[&name];
                    let mut progress = |i: usize, n: usize| {
                        eprint!("\r> {name}: {i}/{n}");
                        if i == n {
                            eprintln!();
                        }
                        let _ = std::io::stderr().flush();
                    };
                    run_script(&d, apdus, step.options(slow), &mut progress).await?;
                    if matches!(step, Step::LoadOs(_)) {
                        os_loaded = true;
                    }
                    if matches!(step, Step::InitOs(_)) {
                        println!(
                            "updated to {}: set it up again (lsdk hw1 setup)",
                            version_string(lsdk::btchip_update::LATEST_OS.1)
                        );
                        return Ok(());
                    }
                    if step.reboots() {
                        eprintln!("> the dongle reboots...");
                        drop(d);
                        // It may re-enumerate faster than we poll.
                        let _ = hw1_wait_gone(cli, Duration::from_secs(10));
                        break;
                    }
                }
            }
        }
    }
    Err(Error::App(
        "the update did not finish after 12 steps".into(),
    ))
}

/// `RAW_TX_HEX_OR_FILE:VOUT:PATH`.
fn hw1_input(s: &str) -> Result<btchip::SpendInput> {
    let mut it = s.rsplitn(3, ':');
    let (path_s, vout, tx_s) = match (it.next(), it.next(), it.next()) {
        (Some(p), Some(v), Some(t)) => (p, v, t),
        _ => {
            return Err(Error::InvalidInput(format!(
                "input \"{s}\": expected RAW_TX_HEX_OR_FILE:VOUT:PATH"
            )));
        }
    };
    let raw = match std::fs::read_to_string(tx_s) {
        Ok(t) => t,
        Err(_) => tx_s.to_string(),
    };
    let raw = hex::decode(raw.trim())
        .map_err(|e| Error::InvalidInput(format!("input transaction hex: {e}")))?;
    Ok(btchip::SpendInput {
        prev_tx: btchip::Tx::parse(&raw)?,
        vout: vout
            .parse()
            .map_err(|_| Error::InvalidInput(format!("bad output index {vout}")))?,
        path: path(path_s)?,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Hw1Info {
    family: &'static str,
    product: Option<String>,
    firmware: btchip::FirmwareInfo,
    set_up: bool,
    operation_mode: Option<u8>,
    pin_attempts: Option<u8>,
    attestation: Option<btchip::Attestation>,
}

async fn hw1_info(d: &Device<Link>) -> Result<Hw1Info> {
    let w = btchip::BtchipWallet::new(d);
    let firmware = w.firmware().await?;
    let operation_mode = w.operation_mode().await?;
    let pin_attempts = w.pin_attempts().await?;
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_nanos())
        .unwrap_or(0)
        ^ u128::from(std::process::id());
    let mut blob = [0u8; 8];
    blob.copy_from_slice(&seed.to_le_bytes()[..8]);
    Ok(Hw1Info {
        family: "BTChip (HW.1 / Nano 2014)",
        product: d.transport().product(),
        set_up: operation_mode.is_some(),
        firmware,
        operation_mode,
        pin_attempts,
        attestation: w.attestation(blob).await.ok(),
    })
}

fn path(s: &str) -> Result<DerivationPath> {
    s.parse()
}

fn wei(gwei: &str) -> Result<eth::U256> {
    eth::parse_units(gwei, 9)
}

#[derive(Serialize)]
struct Info {
    version: lsdk::os::OsVersion,
    model: Option<&'static str>,
    app: Option<lsdk::os::AppAndVersion>,
}

async fn run(cli: Cli) -> Result<()> {
    let manager = Manager::new(cli.api.clone(), cli.hsm.clone());
    match &cli.cmd {
        Cmd::List => print(&HidTransport::list()?),
        Cmd::Info => {
            let d = open(&cli)?;
            if d.transport().legacy() {
                print(&hw1_info(&d).await?);
                return Ok(());
            }
            let app = d.get_app_and_version().await.ok();
            if let Some(a) = app.as_ref().filter(|a| !a.is_dashboard()) {
                print(a);
                eprintln!("(app {} is open: quit it to see firmware details)", a.name);
                return Ok(());
            }
            let version = d.get_version().await?;
            print(&Info {
                model: version.model().map(|m| m.name()),
                version,
                app,
            });
        }
        Cmd::Apps => print(&manager.installed_apps(&open(&cli)?).await?),
        Cmd::Catalog { target_id, version } => {
            let apps = match (target_id, version) {
                (Some(t), Some(v)) => {
                    let t = if let Some(h) = t.strip_prefix("0x") {
                        u32::from_str_radix(h, 16)
                    } else {
                        t.parse()
                    }
                    .map_err(|_| Error::InvalidInput("bad target id".into()))?;
                    manager.api.get_apps_by_target(t, v, 1).await?
                }
                _ => manager.catalog(&open(&cli)?.get_version().await?).await?,
            };
            let mut out = std::io::stdout().lock();
            for a in apps {
                let line = format!(
                    "{:<32} {:<10} {:>8} {}",
                    a.version_name,
                    a.version,
                    a.bytes.unwrap_or(0),
                    a.hash
                );
                if writeln!(out, "{line}").is_err() {
                    break;
                }
            }
        }
        Cmd::Genuine {
            offline: true,
            key,
            device_key,
            issuer_keys,
            no_default_issuer,
        } => {
            let parse = |label: &str, v: &String| -> Result<Vec<u8>> {
                let p = std::path::Path::new(v);
                let s = if p.is_file() {
                    std::fs::read_to_string(p)
                        .map_err(|e| Error::InvalidInput(format!("{}: {e}", p.display())))?
                } else {
                    v.clone()
                };
                hex::decode(s.trim().trim_start_matches("0x"))
                    .map_err(|e| Error::InvalidInput(format!("{label}: {e}")))
            };
            let mut issuers = if *no_default_issuer {
                Vec::new()
            } else {
                lsdk::attestation::known_issuers()
            };
            for (i, k) in issuer_keys.iter().enumerate() {
                let n = format!("--issuer-key #{}", i + 1);
                issuers.push((n.clone(), parse(&n, k)?));
            }
            let root = root_key(key.as_ref())?;
            let att = if let Some(path) = device_key {
                eprintln!("> emulating a device from {}", path.display());
                run_offline_genuine(&open_device_key(path)?, &root, &issuers).await?
            } else {
                run_offline_genuine(&open(&cli)?, &root, &issuers).await?
            };
            print(&att);
            println!(
                "{}",
                if att.genuine {
                    "genuine (offline attestation)"
                } else {
                    "NOT VERIFIED"
                }
            );
            if att.genuine {
                eprintln!("note: {GENUINE_NOTE}");
            }
            if !att.genuine {
                std::process::exit(2);
            }
        }
        Cmd::Genuine {
            device_key: Some(path),
            ..
        } => {
            // Online check against an emulated device (through the vendor HSM).
            eprintln!(
                "> emulating a device from {} (contacting the vendor HSM)",
                path.display()
            );
            let ok = manager
                .genuine_check(&open_device_key(path)?, &mut progress)
                .await?;
            println!("{}", if ok { "genuine" } else { "NOT GENUINE" });
            if ok {
                eprintln!("note: {GENUINE_NOTE}");
            }
            if !ok {
                std::process::exit(2);
            }
        }
        Cmd::Genuine { .. } => {
            let ok = manager.genuine_check(&open(&cli)?, &mut progress).await?;
            println!("{}", if ok { "genuine" } else { "NOT GENUINE" });
            if ok {
                eprintln!("note: {GENUINE_NOTE}");
            }
            if !ok {
                std::process::exit(2);
            }
        }
        Cmd::Install { name } => {
            manager
                .install_app_with_deps(&open(&cli)?, name, None, &mut |app, ev| {
                    if matches!(ev, HsmEvent::Opened) {
                        eprintln!("installing {app}");
                    }
                    progress(ev)
                })
                .await?;
            println!("installed {name}");
        }
        Cmd::Uninstall { name } => {
            manager
                .uninstall_app_by_name(&open(&cli)?, name, &mut progress)
                .await?;
            println!("uninstalled {name}");
        }
        Cmd::Open { name } => open(&cli)?.open_app(name).await?,
        Cmd::Quit => open(&cli)?.quit_app().await?,
        Cmd::Name => println!("{}", open(&cli)?.get_device_name().await?),
        Cmd::Rename { name } => open(&cli)?.set_device_name(name).await?,
        Cmd::Reset => {
            open(&cli)?.reset().await?;
            println!("dashboard reset");
        }
        Cmd::Mac => println!("{}", open(&cli)?.get_device_mac().await?),
        Cmd::ChargeLimit { percent } => {
            open(&cli)?.set_battery_charge_limit(*percent).await?;
            println!("charge limit set to {percent}%");
        }
        Cmd::Lang { cmd } => {
            let d = open(&cli)?;
            match cmd {
                LangCmd::Available => {
                    let os = d.get_version().await?;
                    for p in manager.language_packs(&os).await? {
                        println!(
                            "{:<12} {:<8} {:>6} bytes",
                            p.language,
                            p.version,
                            p.bytes.unwrap_or(0)
                        );
                    }
                }
                LangCmd::List => {
                    for p in d.list_language_packs().await? {
                        println!(
                            "{} ({}) {} bytes",
                            lsdk::os::language_name(p.id),
                            p.id,
                            p.size
                        );
                    }
                }
                LangCmd::Install { language } => {
                    let os = d.get_version().await?;
                    let pack = manager
                        .language_packs(&os)
                        .await?
                        .into_iter()
                        .find(|p| p.language.eq_ignore_ascii_case(language))
                        .ok_or_else(|| {
                            Error::NotFound(format!("no {language} pack for this firmware"))
                        })?;
                    eprintln!("> confirm on the device if asked");
                    manager
                        .install_language_pack(&d, &pack, &mut |i, n| {
                            eprint!("\r> {i}/{n}");
                            if i == n {
                                eprintln!();
                            }
                        })
                        .await?;
                    println!("{} {} installed", pack.language, pack.version);
                }
                LangCmd::InstallFile { file } => {
                    let script = std::fs::read_to_string(file)
                        .map_err(|e| Error::InvalidInput(format!("{}: {e}", file.display())))?;
                    eprintln!("> confirm on the device if asked");
                    d.install_language_script(&script, &mut |i, n| {
                        eprint!("\r> {i}/{n}");
                        if i == n {
                            eprintln!();
                        }
                    })
                    .await?;
                    println!("language pack installed");
                }
                LangCmd::Remove => {
                    manager.remove_language_packs(&d).await?;
                    println!("language packs removed");
                }
            }
        }
        Cmd::Endorse { cmd } => {
            use lsdk::os::EndorsementSlot;
            let slot = |n: u8| match n {
                1 => Ok(EndorsementSlot::Slot1),
                2 => Ok(EndorsementSlot::Slot2),
                _ => Err(Error::InvalidInput("slot must be 1 or 2".into())),
            };
            let d = open(&cli)?;
            match cmd {
                EndorseCmd::Reset { key } => {
                    let root = root_key(key.as_ref())?;
                    let mut chan =
                        lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
                    eprintln!("> confirm on the device");
                    chan.reset_endorsement().await?;
                    println!("endorsement reset");
                }
                EndorseCmd::Info { slot: n } => print(&d.endorsement_info(slot(*n)?).await?),
                EndorseCmd::Setup {
                    slot: n,
                    vendor: true,
                    vendor_key,
                    ..
                } => {
                    let result = manager
                        .vendor_endorse(&d, slot(*n)?, Some(vendor_key), &mut progress)
                        .await?;
                    if let Some(r) = result.filter(|r| !r.is_null()) {
                        eprintln!("HSM result: {r}");
                    }
                    print(&d.endorsement_info(slot(*n)?).await?);
                    println!("slot {n} endorsed by the vendor");
                }
                EndorseCmd::Setup {
                    slot: n,
                    owner_key,
                    certificate,
                    ..
                } => {
                    let (public, _device_sig) = d.endorse_start(slot(*n)?).await?;
                    eprintln!("endorsement key: {}", hex::encode(&public));
                    let cert = match certificate {
                        Some(c) => hex::decode(c.trim_start_matches("0x"))
                            .map_err(|e| Error::InvalidInput(e.to_string()))?,
                        None => {
                            let owner =
                                read_key(&owner_key.clone().unwrap_or_else(default_ca_path))?;
                            lsdk::scp::endorsement_certificate(&owner, &public)?
                        }
                    };
                    d.endorse_commit(&cert).await?;
                    println!("slot {n} endorsed, certificate {}", hex::encode(&cert));
                }
            }
        }
        Cmd::Onboard {
            identity,
            pin,
            words,
            passphrase,
            prefix,
            i_understand_the_seed_travels_over_usb,
        } => {
            use lsdk::os::OnboardIdentity;
            if !i_understand_the_seed_travels_over_usb {
                return Err(Error::InvalidInput(
                    "host onboarding sends the PIN and recovery phrase in clear over USB; \
                     pass --i-understand-the-seed-travels-over-usb (test devices only)"
                        .into(),
                ));
            }
            let id = match identity.as_str() {
                "main" => OnboardIdentity::Main,
                "alternate" => OnboardIdentity::Alternate,
                "temporary" => OnboardIdentity::Temporary,
                _ => {
                    return Err(Error::InvalidInput(
                        "identity: main, alternate or temporary".into(),
                    ));
                }
            };
            eprintln!(
                "> onboarding (no confirmation on a wiped device); it can take a few minutes: keep it plugged in"
            );
            let d = open(&cli)?;
            let expected = DeviceIdentity::of(&cli, &d);
            match d.onboard(id, pin, prefix, passphrase, words).await {
                Ok(()) => {}
                // The device re-enumerates once the PIN is entered, while it
                // derives the seed: reopen it and collect its answer.
                Err(Error::Disconnected | Error::Transport(_))
                    if matches!(expected, DeviceIdentity::Usb { .. }) =>
                {
                    drop(d);
                    eprintln!("> device re-enumerated, waiting for it to finish processing...");
                    std::thread::sleep(Duration::from_secs(1));
                    let d = reopen(&cli, &expected, Duration::from_secs(120))?;
                    let Link::Hid(t) = d.transport() else {
                        unreachable!()
                    };
                    let raw = t.read_pending_response(Duration::from_secs(180))?;
                    let r = lsdk::Response::from_raw(raw)?;
                    match r.sw {
                        lsdk::StatusWord::OK => {}
                        sw if sw.is_refused() => return Err(Error::UserRefused),
                        sw => return Err(sw.into()),
                    }
                }
                Err(e @ (Error::Transport(_) | Error::Disconnected | Error::Timeout)) => {
                    return Err(Error::App(format!(
                        "onboarding outcome unknown ({e}), verify the device before retrying"
                    )));
                }
                Err(e) => return Err(e),
            }
            println!("onboarded ({identity})");
        }
        Cmd::Recover { cmd } => {
            use lsdk::recover::{self, RecoverConfig, RecoverEvent, UserInfo};
            let read_json = |p: &std::path::Path| -> Result<serde_json::Value> {
                let s = std::fs::read_to_string(p)
                    .map_err(|e| Error::InvalidInput(format!("{}: {e}", p.display())))?;
                serde_json::from_str(&s)
                    .map_err(|e| Error::InvalidInput(format!("{}: {e}", p.display())))
            };
            let load_conf = |p: &std::path::Path| -> Result<RecoverConfig> {
                serde_json::from_value(read_json(p)?)
                    .map_err(|e| Error::InvalidInput(format!("{}: {e}", p.display())))
            };
            let mut events = |ev: RecoverEvent| match ev {
                RecoverEvent::Channel { event } => scp_progress(event),
                RecoverEvent::Provider { name } => eprintln!("> provider {name}"),
                RecoverEvent::ConfirmOnDevice => {
                    eprintln!("> check the identity shown on the device and confirm")
                }
                RecoverEvent::ShareVerified { name } => eprintln!("> {name}: done"),
            };
            let hint = |e: Error| match e {
                Error::Status(sw) if (sw.0 >> 8) == 0x55 || sw.0 == 0x6982 => Error::App(format!(
                    "{e}: is the CA installed? (lsdk ca install, in recovery mode)"
                )),
                e => e,
            };
            match cmd {
                RecoverCmd::Init {
                    first_name,
                    last_name,
                    birth,
                    city,
                    name,
                    output,
                } => {
                    let conf = RecoverConfig::generate(
                        UserInfo {
                            first_name: first_name.clone(),
                            last_name: last_name.clone(),
                            birth: birth.clone(),
                            city: city.clone(),
                        },
                        name,
                    )?;
                    recover_files::save_config(output, &conf)?;
                    println!(
                        "configuration written to {} (keep it secret: it holds the provider keys)",
                        output.display()
                    );
                }
                RecoverCmd::Backup { config, ca, output } => {
                    let conf = load_conf(config)?;
                    let pending = recover_files::Output::prepare(output, &conf)?;
                    let ca = read_key(&ca.clone().unwrap_or_else(default_ca_path))?;
                    let d = open(&cli)?;
                    let backups = recover::backup(&d, &ca, &conf, &mut events)
                        .await
                        .map_err(hint)?;
                    pending.publish(&backups)?;
                    println!(
                        "{} shares written to {} (encrypt them before storing them)",
                        backups.len(),
                        output.display()
                    );
                }
                RecoverCmd::Verify { config, backups }
                | RecoverCmd::Restore {
                    config, backups, ..
                } => {
                    let conf = load_conf(config)?;
                    let files = backups
                        .iter()
                        .map(|p| {
                            serde_json::from_value(read_json(p)?)
                                .map_err(|e| Error::InvalidInput(format!("{}: {e}", p.display())))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let shares = recover::merge_files(files)?;
                    let RecoverCmd::Restore { ca, .. } = cmd else {
                        print(&recover::verify_backup(&conf, &shares)?);
                        return Ok(());
                    };
                    let ca = read_key(&ca.clone().unwrap_or_else(default_ca_path))?;
                    let d = open(&cli)?;
                    recover::restore(&d, &ca, &conf, &shares, &mut events)
                        .await
                        .map_err(hint)?;
                    println!("seed restored from {} shares", shares.len());
                }
                RecoverCmd::Delete { config, ca, files } => {
                    let conf = load_conf(config)?;
                    let ca = read_key(&ca.clone().unwrap_or_else(default_ca_path))?;
                    let mut keys = std::collections::BTreeMap::new();
                    for p in files {
                        let v: std::collections::BTreeMap<String, serde_json::Value> =
                            serde_json::from_value(read_json(p)?)
                                .map_err(|e| Error::InvalidInput(e.to_string()))?;
                        for (name, entry) in v {
                            let pk = entry["public_key"].as_str().unwrap_or_default().to_string();
                            if keys.insert(name, pk).is_some() {
                                return Err(Error::InvalidInput(
                                    "duplicate provider in delete files".into(),
                                ));
                            }
                        }
                    }
                    let d = open(&cli)?;
                    recover::delete(&d, &ca, &conf, &keys, &mut events)
                        .await
                        .map_err(hint)?;
                    println!("{} backups deleted", keys.len());
                }
            }
        }
        Cmd::Factory { cmd } => {
            use lsdk::os::factory as f;
            let d = open(&cli)?;
            let num = |s: &str| {
                u8::from_str_radix(s.trim_start_matches("0x"), 16)
                    .map_err(|e| Error::InvalidInput(e.to_string()))
            };
            let hexarg =
                |s: &str| hex::decode(s.trim()).map_err(|e| Error::InvalidInput(e.to_string()));
            let serial_arg = |set: &Option<String>, set_hex: &Option<String>| -> Result<_> {
                Ok(match (set, set_hex) {
                    (Some(s), _) => Some(s.as_bytes().to_vec()),
                    (_, Some(h)) => Some(hexarg(h)?),
                    _ => None,
                })
            };
            // Printed as hex, plus the ASCII form when it is printable.
            let show_serial = |b: &[u8]| {
                if b.is_empty() {
                    println!("(none)");
                } else if b.iter().all(|c| c.is_ascii_graphic()) {
                    println!("{} ({})", hex::encode(b), String::from_utf8_lossy(b));
                } else {
                    println!("{}", hex::encode(b));
                }
            };
            match cmd {
                FactoryCmd::Test { p1, p2, data } => {
                    let p1 = match p1.as_str() {
                        "start-stop" => f::START_STOP,
                        "screen" => f::SCREEN,
                        "button" => f::BUTTON,
                        "battery" => f::BATTERY,
                        "se-serial" => f::GET_SE_SERIAL,
                        "reset" => f::RESET,
                        "serial" => f::SERIAL_NUMBER,
                        "backup-serial" => f::BACKUP_SERIAL_NUMBER,
                        "mcu-serial" => f::MCU_SERIAL_NUMBER,
                        other => num(other)?,
                    };
                    let out = d.factory_test(p1, num(p2)?, &hexarg(data)?).await?;
                    println!("{}", hex::encode(out));
                }
                FactoryCmd::StartStop { param } => {
                    d.factory_test(f::START_STOP, num(param)?, &[]).await?;
                    println!("ok");
                }
                FactoryCmd::Screen { cmd } => {
                    let (p2, data) = match cmd {
                        FactoryScreenCmd::On => (0x01, vec![]),
                        FactoryScreenCmd::Off => (0x00, vec![]),
                        FactoryScreenCmd::Brightness { level } => (0x10, vec![*level]),
                        FactoryScreenCmd::Bitmap {
                            x,
                            y,
                            width,
                            height,
                            data,
                        } => {
                            let mut v = Vec::new();
                            for n in [x, y, width, height] {
                                v.extend_from_slice(&n.to_be_bytes());
                            }
                            v.extend_from_slice(&hexarg(data)?);
                            if v.len() > 255 {
                                return Err(Error::InvalidInput(
                                    "bitmap data too long (247 bytes max)".into(),
                                ));
                            }
                            (0x20, v)
                        }
                    };
                    d.factory_test(f::SCREEN, p2, &data).await?;
                    println!("ok");
                }
                FactoryCmd::Button => {
                    println!("{}", hex::encode(d.factory_test(f::BUTTON, 0, &[]).await?));
                }
                FactoryCmd::Battery { metric } => {
                    let p2 = match metric.as_str() {
                        "percentage" => 0,
                        "voltage" => 1,
                        "temperature" => 2,
                        "current" => 3,
                        "flags" => 4,
                        other => num(other)?,
                    };
                    let out = d.factory_test(f::BATTERY, p2, &[]).await?;
                    println!("{}", hex::encode(out));
                }
                FactoryCmd::SeSerial => {
                    let out = d.factory_test(f::GET_SE_SERIAL, 0, &[]).await?;
                    println!("{}", hex::encode(out));
                }
                FactoryCmd::McuSerial => {
                    let out = d.factory_test(f::MCU_SERIAL_NUMBER, 0, &[]).await?;
                    println!("{}", hex::encode(out));
                }
                FactoryCmd::Reset => {
                    d.factory_test(f::RESET, 0, &[]).await?;
                    println!("ok");
                }
                FactoryCmd::Serial { set, set_hex } => match serial_arg(set, set_hex)? {
                    Some(sn) => {
                        let out = d.factory_test(f::SERIAL_NUMBER, 0x00, &sn).await?;
                        show_serial(&out);
                    }
                    None => show_serial(&d.factory_test(f::SERIAL_NUMBER, 0x01, &[]).await?),
                },
                FactoryCmd::BackupSerial {
                    set,
                    set_hex,
                    force,
                } => match serial_arg(set, set_hex)? {
                    Some(sn) => {
                        let out = d.factory_test(f::BACKUP_SERIAL_NUMBER, 0x00, &sn).await?;
                        show_serial(&out);
                    }
                    None => {
                        if !force
                            && d.factory_test(f::SERIAL_NUMBER, 0x01, &[])
                                .await?
                                .is_empty()
                        {
                            return Err(Error::InvalidInput(
                                "no serial number stored: reading the backup serial now \
                                 corrupts the dashboard until reset (--force to send it anyway)"
                                    .into(),
                            ));
                        }
                        show_serial(&d.factory_test(f::BACKUP_SERIAL_NUMBER, 0x01, &[]).await?);
                    }
                },
                FactoryCmd::PublicKey => {
                    println!("{}", hex::encode(d.factory_get_device_public_key().await?))
                }
                FactoryCmd::Cxport => println!("{}", hex::encode(d.factory_get_cxport().await?)),
                FactoryCmd::SetCxport { data } => {
                    println!(
                        "{}",
                        hex::encode(d.factory_set_cxport(&hexarg(data)?).await?)
                    )
                }
                FactoryCmd::SetCertificate { data, p2 } => {
                    let out = d.factory_set_certificate(num(p2)?, &hexarg(data)?).await?;
                    println!("{}", hex::encode(out));
                }
            }
        }
        Cmd::Ca { cmd } => {
            match cmd {
                CaCmd::Keygen { force, key } => {
                    let path = key.clone().unwrap_or_else(default_ca_path);
                    if path.exists() && !force {
                        return Err(Error::InvalidInput(format!(
                            "{} exists (use --force to replace it)",
                            path.display()
                        )));
                    }
                    let k = lsdk::scp::RootKey::generate()?;
                    write_key(&path, &k)?;
                    println!("CA key written to {}", path.display());
                    println!("public key: {}", hex::encode(k.public_key()));
                }
                CaCmd::Show { key } => {
                    let k = read_key(&key.clone().unwrap_or_else(default_ca_path))?;
                    println!("{}", hex::encode(k.public_key()));
                }
                CaCmd::Install {
                    name,
                    key,
                    public,
                    regular,
                } => {
                    let public = match public {
                        Some(p) => hex::decode(p.trim_start_matches("0x"))
                            .map_err(|e| Error::InvalidInput(e.to_string()))?,
                        None => read_key(&key.clone().unwrap_or_else(default_ca_path))?
                            .public_key()
                            .to_vec(),
                    };
                    let d = open(&cli)?;
                    // Any root key works here: the device asks to allow it. The
                    // Recover channel by default: recent firmware no longer has the
                    // regular CA command (0x6d01), old firmware has no Recover one.
                    let root = lsdk::scp::RootKey::generate()?;
                    let mode = if *regular {
                        lsdk::scp::ScpMode::Default
                    } else {
                        lsdk::scp::ScpMode::Recover
                    };
                    let mut chan =
                    lsdk::scp::SecureChannel::open_mode(&d, &root, mode, &mut scp_progress)
                        .await
                        .map_err(|e| match e {
                            Error::Status(sw) if sw.0 == 0x650e && !*regular => Error::App(format!(
                                "{e}: this firmware has no Recover channel, use `lsdk ca install --regular`"
                            )),
                            e => e,
                        })?;
                    eprintln!("> confirm installing the CA \"{name}\" on the device");
                    if *regular {
                        chan.setup_custom_ca(name, &public).await.map_err(ca_hint)?;
                    } else {
                        chan.recover_set_ca(name, &public).await.map_err(ca_hint)?;
                    }
                    println!("custom CA \"{name}\" installed: {}", hex::encode(&public));
                }
                CaCmd::Remove {
                    recover,
                    name,
                    key,
                    public,
                } => {
                    let d = open(&cli)?;
                    let root = lsdk::scp::RootKey::generate()?;
                    if *recover {
                        let public = match public {
                            Some(p) => hex::decode(p.trim_start_matches("0x"))
                                .map_err(|e| Error::InvalidInput(e.to_string()))?,
                            None => read_key(&key.clone().unwrap_or_else(default_ca_path))?
                                .public_key()
                                .to_vec(),
                        };
                        let mut chan = lsdk::scp::SecureChannel::open_mode(
                            &d,
                            &root,
                            lsdk::scp::ScpMode::Recover,
                            &mut scp_progress,
                        )
                        .await?;
                        eprintln!("> confirm removing the custom CA on the device");
                        chan.recover_delete_ca(name, &public)
                            .await
                            .map_err(ca_hint)?;
                    } else {
                        let mut chan =
                            lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
                        eprintln!("> confirm removing the custom CA on the device");
                        chan.reset_custom_ca().await.map_err(ca_hint)?;
                    }
                    println!("custom CA removed");
                }
            }
        }
        Cmd::App { cmd } => match cmd {
            AppCmd::Load { args, key } => {
                let img = load_image(args)?;
                if args.dry_run {
                    return print_load_dry_run(args, &img);
                }
                let root = read_key(&key.clone().unwrap_or_else(default_ca_path)).map_err(|e| {
                    Error::InvalidInput(format!(
                        "{e}\nSideloading needs the custom CA key: run `lsdk ca keygen`, then `lsdk ca install` with the device in recovery mode"
                    ))
                })?;
                let d = open(&cli)?;
                let mut chan = lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
                install_loaded(&mut chan, args, &img, &root).await?;
            }
            AppCmd::Delete { name, hash, key } => {
                let d = open(&cli)?;
                let root = root_key(key.as_ref())?;
                let mut chan = lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
                if *hash {
                    let h: [u8; 32] = hex::decode(name)
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .ok_or_else(|| Error::InvalidInput("hash must be 32 bytes hex".into()))?;
                    chan.delete_app_by_hash(&h).await?;
                } else {
                    chan.delete_app(name).await?;
                }
                println!("deleted {name}");
            }
            AppCmd::DeleteAll { key } => {
                let d = open(&cli)?;
                let root = root_key(key.as_ref())?;
                let mut chan = lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
                eprintln!("> confirm deleting all apps on the device");
                chan.delete_all_apps().await?;
                println!("all apps deleted");
            }
            AppCmd::List { key } => {
                let d = open(&cli)?;
                let root = root_key(key.as_ref())?;
                let mut chan = lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
                print(&chan.list_apps().await?);
            }
            AppCmd::Download {
                name,
                mode,
                out,
                label,
            } => {
                std::fs::create_dir_all(out)
                    .map_err(|e| Error::App(format!("{}: {e}", out.display())))?;
                let dev = mode.open(&cli)?;
                let emulated = !mode.install;
                let os = dev.get_version().await?;
                let apps = manager.catalog(&os).await?;
                let app = apps
                    .iter()
                    .find(|a| {
                        a.version_name.eq_ignore_ascii_case(name)
                            || a.version_display_name
                                .as_deref()
                                .is_some_and(|d| d.eq_ignore_ascii_case(name))
                    })
                    .ok_or_else(|| {
                        Error::App(format!(
                            "app {name:?} not in the catalog for {} (target {:#x}); see `lsdk catalog`",
                            os.se_version, os.target_id
                        ))
                    })?;
                let base = label.clone().unwrap_or_else(|| {
                    app.firmware.rsplit('/').next().unwrap_or("app").to_string()
                });
                let log = out.join(format!("{base}.log"));
                if !emulated {
                    apdu_log::start(&log)?;
                }
                apdu_log::note(format_args!(
                    "download app {} (perso {}, target {:#x})",
                    app.firmware, app.perso, os.target_id
                ));
                eprintln!("> downloading {} -> {}", app.version_name, log.display());
                let r = manager
                    .install_component(
                        &dev,
                        os.target_id,
                        &app.perso,
                        &app.firmware,
                        &app.firmware_key,
                        &mut progress,
                    )
                    .await;
                write_firmware(&dev, &out.join(format!("{base}.fw")), r.is_ok())?;
                write_log(&dev, &log)?;
                eprintln!("> stream captured to {}", log.display());
                r?;
            }
        },
        Cmd::Meminfo { key } => {
            let d = open(&cli)?;
            let root = root_key(key.as_ref())?;
            let mut chan = lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
            print(&chan.get_memory_info().await?);
        }
        Cmd::Console { key, recover } => {
            let d = open(&cli)?;
            let root = root_key(key.as_ref())?;
            let mode = if *recover {
                lsdk::scp::ScpMode::Recover
            } else {
                lsdk::scp::ScpMode::Default
            };
            let mut chan =
                lsdk::scp::SecureChannel::open_mode(&d, &root, mode, &mut scp_progress).await?;
            scp_console(&mut chan, &root).await?;
        }
        Cmd::Screensaver { cmd } => {
            use lsdk::os::{ScreenSaverAnimation, ScreenSaverSpeed};
            let d = open(&cli)?;
            match cmd {
                ScreensaverCmd::Get => match d.get_screen_saver().await? {
                    Some(s) => print(&s),
                    None => println!("default screensaver"),
                },
                ScreensaverCmd::Set {
                    text,
                    animation,
                    speed,
                } => {
                    eprintln!("> confirm on the device");
                    d.set_screen_saver(
                        text,
                        ScreenSaverAnimation::parse(animation)?,
                        ScreenSaverSpeed::parse(speed)?,
                    )
                    .await?;
                    println!("screensaver set");
                }
                ScreensaverCmd::Reset => {
                    eprintln!("> confirm on the device");
                    d.reset_screen_saver().await?;
                    println!("default screensaver restored");
                }
            }
        }
        Cmd::Battery => print(&open(&cli)?.get_battery_status().await?),
        Cmd::Firmware {
            cmd:
                FirmwareCmd::Hash {
                    key,
                    address,
                    length,
                },
        } => {
            let hexnum = |s: &str| {
                u32::from_str_radix(s.trim_start_matches("0x"), 16)
                    .map_err(|e| Error::InvalidInput(e.to_string()))
            };
            let (address, length) = (hexnum(address)?, hexnum(length)?);
            let d = open(&cli)?;
            let root = root_key(key.as_ref())?;
            let mut chan = lsdk::scp::SecureChannel::open(&d, &root, &mut scp_progress).await?;
            println!(
                "{}",
                hex::encode(chan.hash_firmware(address, length).await?)
            );
        }
        Cmd::Firmware {
            cmd:
                FirmwareCmd::Paths {
                    depth,
                    all_providers,
                    json,
                },
        } => {
            let os = open(&cli)?.get_version().await?;
            let p = manager.firmware_paths(&os, *depth, *all_providers).await?;
            if *json {
                print(&p);
            } else {
                print_firmware_paths(&p);
            }
        }
        Cmd::Firmware {
            cmd:
                FirmwareCmd::Mcu {
                    version,
                    bootloader,
                    log,
                },
        } => {
            if let Some(p) = log {
                apdu_log::start(p)?;
            }
            let d = open(&cli)?;
            let os = d.get_version().await?;
            if !os.is_bootloader {
                return Err(Error::App(
                    "the device must be in bootloader mode (hold the left button while plugging it in)".into(),
                ));
            }
            let kind = if *bootloader {
                lsdk::manager::ops::FlashKind::Bootloader
            } else {
                lsdk::manager::ops::FlashKind::Mcu
            };
            eprintln!("> bootloader {}: flashing {kind:?} {version}", os.maj_min());
            apdu_log::note(format_args!(
                "step: flash {kind:?} {version} from bootloader {}",
                os.maj_min()
            ));
            manager
                .flash_mcu_version(&d, version, kind, &mut progress)
                .await?;
            let expected = DeviceIdentity::of(&cli, &d);
            drop(d);
            eprintln!("> transfer sent, waiting for the device to restart...");
            std::thread::sleep(Duration::from_secs(5));
            let d = reopen(&cli, &expected, Duration::from_secs(120))?;
            let os = d.get_version().await?;
            println!(
                "device: {}{} (MCU {}, bootloader {})",
                os.raw_version,
                if os.is_bootloader {
                    " [bootloader]"
                } else if os.is_osu {
                    " [OS updater]"
                } else {
                    ""
                },
                os.mcu_seph_version,
                os.mcu_bootloader_version
            );
        }
        Cmd::Firmware {
            cmd: FirmwareCmd::Table { provider, out },
        } => {
            let rows = manager.version_table(*provider).await?;
            let mut csv = String::from(
                "device,version,mcu,bootloader,firmware_created,firmware_modified,name\n",
            );
            for r in &rows {
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{}\n",
                    r.device,
                    r.version,
                    r.mcu,
                    r.bootloader,
                    r.firmware_created,
                    r.firmware_modified,
                    r.name
                ));
            }
            match out {
                Some(p) => {
                    std::fs::write(p, csv)
                        .map_err(|e| Error::App(format!("{}: {e}", p.display())))?;
                    eprintln!("> {} relations written to {}", rows.len(), p.display());
                }
                None => print!("{csv}"),
            }
        }
        Cmd::Firmware {
            cmd: FirmwareCmd::FromLog { log, out },
        } => {
            let text = std::fs::read_to_string(log)
                .map_err(|e| Error::App(format!("{}: {e}", log.display())))?;
            let cmds = lsdk::scp::parse_decrypted_log(&text)?;
            if cmds.is_empty() {
                return Err(Error::App(format!(
                    "{}: no decrypted secure commands (`cmd` lines) in this log",
                    log.display()
                )));
            }
            let out = out.clone().unwrap_or_else(|| log.with_extension("fw"));
            std::fs::write(&out, lsdk::scp::format_stream(&cmds))
                .map_err(|e| Error::App(format!("{}: {e}", out.display())))?;
            eprintln!(
                "> {} -> {} ({} commands)",
                log.display(),
                out.display(),
                cmds.len()
            );
        }
        Cmd::Firmware {
            cmd:
                FirmwareCmd::Download {
                    mode,
                    osu,
                    step,
                    out,
                    firmware,
                    firmware_key,
                    perso,
                    target_id,
                    label,
                },
        } => {
            if mode.install && matches!(step, DownloadStep::Both) {
                return Err(Error::InvalidInput(
                    "--install accepts a single step. Use firmware update for a full update".into(),
                ));
            }
            std::fs::create_dir_all(out)
                .map_err(|e| Error::App(format!("{}: {e}", out.display())))?;
            let dev = mode.open(&cli)?;
            let emulated = !mode.install;
            let os = dev.get_version().await?;

            // Explicit single component: download exactly this firmware,
            // bypassing catalog resolution (useful in OSU mode or to probe one
            // component). Dumps the log first; the image may be encrypted.
            if let (Some(fw), Some(key), Some(perso)) = (firmware, firmware_key, perso) {
                let tid = match target_id {
                    Some(s) => u32::from_str_radix(s.trim_start_matches("0x"), 16)
                        .map_err(|e| Error::InvalidInput(format!("--target-id: {e}")))?,
                    None => os.target_id,
                };
                if mode.install && tid != os.target_id {
                    return Err(Error::InvalidInput(
                        "target id differs from the connected device".into(),
                    ));
                }
                let base = label
                    .clone()
                    .unwrap_or_else(|| fw.rsplit('/').next().unwrap_or("firmware").to_string());
                let log = out.join(format!("{base}.log"));
                if !emulated {
                    apdu_log::start(&log)?;
                }
                apdu_log::note(format_args!(
                    "download {fw} (perso {perso}, target {tid:#x})"
                ));
                eprintln!("> downloading {fw} -> {}", log.display());
                let r = manager
                    .install_component(&dev, tid, perso, fw, key, &mut progress)
                    .await;
                write_firmware(&dev, &out.join(format!("{base}.fw")), r.is_ok())?;
                write_log(&dev, &log)?;
                eprintln!("> stream captured to {}", log.display());
                r?;
                return Ok(());
            }

            let update = manager
                .firmware_update_via(&os, osu.as_deref())
                .await?
                .ok_or_else(|| Error::App(format!("no update offered for {}", os.se_version)))?;
            std::fs::write(
                out.join("plan.json"),
                serde_json::to_string_pretty(&update).unwrap_or_default(),
            )
            .map_err(|e| Error::App(format!("{e}")))?;
            eprintln!(
                "> plan: OSU {} ({}), final {} ({})",
                update.osu.name,
                update.osu.firmware,
                update.final_firmware.name,
                update.final_firmware.firmware.as_deref().unwrap_or("none"),
            );

            let want_osu = matches!(step, DownloadStep::Osu | DownloadStep::Both);
            let want_final = matches!(step, DownloadStep::Final | DownloadStep::Both);

            if mode.install && (want_osu == os.is_osu) {
                return Err(Error::InvalidInput(
                    "choose the OSU step on the dashboard and the final step in the OS updater"
                        .into(),
                ));
            }
            if want_osu {
                let log = out.join("osu.log");
                if !emulated {
                    apdu_log::start(&log)?;
                }
                apdu_log::note(format_args!("download OSU {}", update.osu.firmware));
                eprintln!("> downloading OSU -> {}", log.display());
                let r = manager
                    .install_component(
                        &dev,
                        os.target_id,
                        &update.osu.perso,
                        &update.osu.firmware,
                        &update.osu.firmware_key,
                        &mut progress,
                    )
                    .await;
                write_firmware(&dev, &out.join("osu.fw"), r.is_ok())?;
                write_log(&dev, &log)?;
                r?;
                eprintln!("> OSU captured to {}", log.display());
            }
            if want_final {
                // A single-image update (e.g. Nano S 2.x, Nano X 2.2.3) has no
                // separate final image: the catalog gives empty firmware names.
                let final_fw = update
                    .final_firmware
                    .firmware
                    .as_deref()
                    .filter(|s| !s.is_empty());
                let final_key = update
                    .final_firmware
                    .firmware_key
                    .as_deref()
                    .filter(|s| !s.is_empty());
                match (final_fw, final_key) {
                    (Some(fw), Some(key)) => {
                        let log = out.join("final.log");
                        if !emulated {
                            apdu_log::start(&log)?;
                        }
                        apdu_log::note(format_args!("download final {fw}"));
                        eprintln!("> downloading final firmware -> {}", log.display());
                        let r = manager
                            .install_component(
                                &dev,
                                os.target_id,
                                &update.final_firmware.perso,
                                fw,
                                key,
                                &mut progress,
                            )
                            .await;
                        write_firmware(&dev, &out.join("final.fw"), r.is_ok())?;
                        write_log(&dev, &log)?;
                        r?;
                        eprintln!("> final firmware captured to {}", log.display());
                    }
                    _ => eprintln!("> final firmware has no separate image to download"),
                }
            }
            return Ok(());
        }
        Cmd::Firmware {
            cmd: FirmwareCmd::Check { osu },
        } => {
            check_update(&manager, &open(&cli)?, osu.as_deref()).await?;
        }
        Cmd::Firmware { cmd } => {
            if let FirmwareCmd::Update { log: Some(p), .. } | FirmwareCmd::Repair { log: Some(p) } =
                cmd
            {
                apdu_log::start(p)?;
            }
            let d = open(&cli)?;
            let os = d.get_version().await?;
            let expected = DeviceIdentity::of(&cli, &d);
            // An update interrupted in bootloader mode resumes from its saved
            // plan: old bootloaders don't report the target firmware.
            let pending_path = config_dir().join("pending-update.json");
            let pending: Option<lsdk::manager::ops::FirmwareUpdate> =
                std::fs::read_to_string(&pending_path)
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok());
            let update = if os.is_bootloader
                && matches!(cmd, FirmwareCmd::Update { .. })
                && let Some(p) = pending
            {
                eprintln!(
                    "> resuming the update to {} (saved in {})",
                    p.final_firmware.name,
                    pending_path.display()
                );
                Some(p)
            } else if os.is_bootloader || matches!(cmd, FirmwareCmd::Repair { .. }) {
                drop(d);
                repair_loop(&cli, &manager, &expected).await?;
                return Ok(());
            } else {
                let osu = match cmd {
                    FirmwareCmd::Check { osu } | FirmwareCmd::Update { osu, .. } => osu.as_deref(),
                    _ => None,
                };
                if osu.is_some() && os.is_osu {
                    eprintln!(
                        "> the device already runs the OS updater {}: --osu ignored",
                        os.raw_version
                    );
                }
                manager.firmware_update_via(&os, osu).await?
            };
            match (cmd, update) {
                (
                    FirmwareCmd::Repair { .. }
                    | FirmwareCmd::Hash { .. }
                    | FirmwareCmd::Paths { .. }
                    | FirmwareCmd::Download { .. }
                    | FirmwareCmd::FromLog { .. }
                    | FirmwareCmd::Table { .. }
                    | FirmwareCmd::Mcu { .. },
                    _,
                ) => {
                    unreachable!()
                }
                (_, None) => println!("firmware {} is up to date", os.se_version),
                (FirmwareCmd::Check { .. }, Some(u)) => print(&u),
                (FirmwareCmd::Update { skip_mcu, .. }, Some(mut u)) => {
                    if *skip_mcu && u.should_flash_mcu {
                        eprintln!(
                            "> --skip-mcu: keeping MCU {} although {} lists MCU ids {:?}",
                            os.mcu_version(),
                            u.final_firmware.name,
                            u.final_firmware.mcu_versions
                        );
                        u.should_flash_mcu = false;
                    }
                    eprintln!(
                        "updating {} -> {} (OSU {}, id {})",
                        os.se_version, u.final_firmware.name, u.osu.name, u.osu.id
                    );
                    apdu_log::note(format_args!(
                        "update plan: {}",
                        serde_json::to_string(&u).unwrap_or_default()
                    ));
                    if let Some(dir) = pending_path.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    let _ = std::fs::write(
                        &pending_path,
                        serde_json::to_string(&u).unwrap_or_default(),
                    );
                    eprintln!(
                        "> plan: {}, {}, {}",
                        if os.is_osu || os.is_bootloader {
                            "OS updater already installed"
                        } else {
                            "install the OS updater"
                        },
                        if u.should_flash_mcu {
                            format!(
                                "flash the MCU (device has {}, the target needs MCU ids {:?})",
                                os.mcu_version(),
                                u.final_firmware.mcu_versions
                            )
                        } else {
                            "no MCU flash".into()
                        },
                        if lsdk::manager::Manager::needs_final_install(&u) {
                            "then the final firmware"
                        } else {
                            "no separate final firmware"
                        }
                    );
                    // Already in the OS updater with nothing to flash: the open
                    // connection is the one the final firmware goes through.
                    let mut ready = if os.is_osu && !u.should_flash_mcu {
                        Some(d)
                    } else {
                        if !os.is_osu && !os.is_bootloader {
                            match &u.expected_hash {
                                Some(h) => {
                                    eprintln!(
                                        "> the device will show the OSU hash, compare it with:"
                                    );
                                    eprintln!(">   {h}");
                                    if let Some(api) = u.osu.hash.as_deref().filter(|a| a != h) {
                                        eprintln!(
                                            ">   (manager API says {api}, known to be wrong for {})",
                                            u.osu.name
                                        );
                                    }
                                }
                                None => eprintln!(
                                    "> the manager API gives no hash for {}: nothing to compare against",
                                    u.osu.name
                                ),
                            }
                            eprintln!("> installing the OS updater: confirm on the device");
                            apdu_log::note(format_args!(
                                "step: install the OS updater {}",
                                u.osu.name
                            ));
                            manager.install_osu(&d, &u, &mut progress).await?;
                        }
                        drop(d);
                        None
                    };
                    // Reopen the device (it reboots between steps) and read its state.
                    // Each new state seen is logged, so waits are visible.
                    async fn state(
                        cli: &Cli,
                        expected: &DeviceIdentity,
                        wait: Duration,
                    ) -> Result<(Device<Link>, lsdk::os::OsVersion)> {
                        static LAST: std::sync::Mutex<String> =
                            std::sync::Mutex::new(String::new());
                        // A TCP connect failure counts as "not there yet".
                        let d = reopen(cli, expected, wait).map_err(|e| match e {
                            Error::Transport(_) => Error::NoDevice,
                            e => e,
                        })?;
                        let os = d.get_version().await?;
                        let seen = format!(
                            "{}{} (MCU {})",
                            os.raw_version,
                            if os.is_bootloader {
                                " [bootloader]"
                            } else if os.is_osu {
                                " [OS updater]"
                            } else {
                                ""
                            },
                            if os.is_bootloader {
                                &os.mcu_bootloader_version
                            } else {
                                os.mcu_version()
                            }
                        );
                        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
                        if *last != seen {
                            apdu_log::note(format_args!("device state: {seen}"));
                            eprintln!("> device: {seen}");
                            *last = seen;
                        }
                        drop(last);
                        Ok((d, os))
                    }
                    if ready.is_none() {
                        eprintln!("> waiting for the device to come back");
                    }
                    if u.should_flash_mcu {
                        // The device must be put in bootloader mode by hand.
                        let start = std::time::Instant::now();
                        let mut asked = false;
                        let mut flashed = 0;
                        loop {
                            if start.elapsed() > Duration::from_secs(15 * 60) {
                                return Err(Error::App(
                                    "the device never entered bootloader mode".into(),
                                ));
                            }
                            let (d, os) =
                                match state(&cli, &expected, Duration::from_secs(60)).await {
                                    Ok(x) => x,
                                    Err(Error::NoDevice) => continue,
                                    Err(e) => return Err(e),
                                };
                            if os.is_bootloader {
                                apdu_log::note(format_args!("step: flash the MCU"));
                                let kind = manager.flash_mcu(&d, &u, &mut progress).await?;
                                eprintln!("> flashed {kind:?}");
                                flashed += 1;
                                if flashed > 6 {
                                    return Err(Error::App(
                                        "still in bootloader mode after 6 flashes".into(),
                                    ));
                                }
                                drop(d);
                                std::thread::sleep(Duration::from_secs(3));
                                continue;
                            }
                            if flashed > 0 {
                                break;
                            }
                            if !asked {
                                eprintln!(
                                    "> the MCU must be updated from bootloader mode: unplug the device, then hold its left button while plugging it back in, until it shows \"Bootloader\""
                                );
                                asked = true;
                            }
                            drop(d);
                            std::thread::sleep(Duration::from_secs(2));
                        }
                    }
                    if lsdk::manager::Manager::needs_final_install(&u) {
                        // Back in the OS updater ("Update"): send the final firmware.
                        let start = std::time::Instant::now();
                        let d = loop {
                            if let Some(d) = ready.take() {
                                break d;
                            }
                            if start.elapsed() > Duration::from_secs(5 * 60) {
                                return Err(Error::App(
                                    "the device did not come back to the OS updater (\"Update\")"
                                        .into(),
                                ));
                            }
                            match state(&cli, &expected, Duration::from_secs(60)).await {
                                Ok((d, os)) if os.is_osu => break d,
                                Ok((_, os)) if os.is_bootloader => {
                                    return Err(Error::App(
                                        "the device is still in bootloader mode: run the update again".into(),
                                    ));
                                }
                                Ok((_, os)) => {
                                    let _ = std::fs::remove_file(&pending_path);
                                    println!(
                                        "the device runs {}: nothing left to do",
                                        os.se_version
                                    );
                                    return Ok(());
                                }
                                Err(Error::NoDevice) => continue,
                                Err(e) => return Err(e),
                            }
                        };
                        eprintln!("> installing the final firmware {}", u.final_firmware.name);
                        apdu_log::note(format_args!(
                            "step: install the final firmware {}",
                            u.final_firmware.name
                        ));
                        manager
                            .install_final_firmware(&d, &u, &mut progress)
                            .await?;
                        let _ = std::fs::remove_file(&pending_path);
                        println!(
                            "firmware {} installed: the device restarts; follow its instructions",
                            u.final_firmware.name
                        );
                    } else {
                        let _ = std::fs::remove_file(&pending_path);
                        println!("update sent, follow the instructions on the device");
                    }
                }
            }
        }
        Cmd::Apdu { hex } => {
            let raw = hex::decode(hex.replace(' ', ""))
                .map_err(|e| Error::InvalidInput(e.to_string()))?;
            println!("{}", hex::encode(open(&cli)?.exchange_raw(&raw).await?));
        }
        Cmd::Serve { listen, log } => {
            if let Some(p) = log {
                apdu_log::start(p)?;
            }
            serve(&cli, listen).await?;
        }
        Cmd::Eth { cmd } => {
            let d = open(&cli)?;
            let app = eth::EthApp::new(&d);
            match cmd {
                EthCmd::Address { path: p, display } => {
                    print(&app.get_address(&path(p)?, *display, false).await?)
                }
                EthCmd::SignTx {
                    path: p,
                    chain_id,
                    nonce,
                    to,
                    value,
                    gas,
                    max_fee,
                    priority_fee,
                    gas_price,
                    data,
                    token,
                    decimals,
                } => {
                    let mut tx = eth::EvmTx::default();
                    tx.chain_id = *chain_id;
                    tx.nonce = *nonce;
                    tx.gas = *gas;
                    match token {
                        Some(token) => {
                            tx.to = token.clone();
                            tx.data =
                                eth::erc20_transfer_data(to, &eth::parse_units(value, *decimals)?)?;
                        }
                        None => {
                            tx.to = to.clone();
                            tx.value = eth::parse_units(value, 18)?;
                            if let Some(h) = data {
                                tx.data = hex::decode(h.trim_start_matches("0x"))
                                    .map_err(|e| Error::InvalidInput(e.to_string()))?;
                            }
                        }
                    }
                    if let Some(gp) = gas_price {
                        tx.tx_type = eth::EvmTxType::Legacy;
                        tx.gas_fee_cap = wei(gp)?;
                    } else {
                        tx.tx_type = eth::EvmTxType::Eip1559;
                        tx.gas_tip_cap = wei(priority_fee)?;
                        tx.gas_fee_cap = wei(max_fee.as_deref().ok_or_else(|| {
                            Error::InvalidInput(
                                "--max-fee (gwei) or --gas-price is required".into(),
                            )
                        })?)?;
                    }
                    app.sign_tx(&path(p)?, &mut tx).await?;
                    let raw = tx.to_bytes().map_err(|e| Error::App(format!("{e:?}")))?;
                    println!("0x{}", hex::encode(raw));
                }
                EthCmd::SignRaw { path: p, hex } => {
                    let raw = hex::decode(hex.trim_start_matches("0x"))
                        .map_err(|e| Error::InvalidInput(e.to_string()))?;
                    let sig = app.sign_transaction(&path(p)?, &raw).await?;
                    println!("0x{}", hex::encode(eth::assemble_signed(&raw, &sig)?));
                }
                EthCmd::SignMessage { path: p, message } => {
                    let sig = app
                        .sign_personal_message(&path(p)?, message.as_bytes())
                        .await?;
                    println!("0x{}", hex::encode(sig.to_rsv()));
                }
            }
        }
        Cmd::Btc { cmd } => {
            let d = open(&cli)?;
            let app = btc::BtcApp::new(&d);
            match cmd {
                BtcCmd::Xpub {
                    kind,
                    account,
                    testnet,
                    display,
                } => {
                    let kind = btc::AddressType::parse(kind)?;
                    let p = kind.account_path(*testnet, *account);
                    let xpub = app.get_extended_pubkey(&p, *display).await?;
                    let fpr = app.get_master_fingerprint().await?;
                    println!("{}", btc::KeyInfo::new(fpr, p, xpub));
                }
                BtcCmd::Address {
                    kind,
                    account,
                    index,
                    change,
                    testnet,
                    display,
                } => {
                    let kind = btc::AddressType::parse(kind)?;
                    let key = app.get_account_key(kind, *testnet, *account).await?;
                    println!(
                        "{}",
                        app.get_wallet_address_checked(
                            kind, *testnet, &key, *change, *index, *display
                        )
                        .await?
                    );
                }
                BtcCmd::SignMessage { path: p, message } => {
                    let sig = app.sign_message(&path(p)?, message.as_bytes()).await?;
                    println!("{}", outscript::base64::encode(&sig));
                }
                BtcCmd::SignPsbt {
                    kind,
                    account,
                    testnet,
                    no_finalize,
                    psbt,
                } => {
                    let kind = btc::AddressType::parse(kind)?;
                    let bytes = outscript::base64::decode(psbt.trim())
                        .map_err(|e| Error::InvalidInput(format!("{e:?}")))?;
                    let policy = app.default_policy(kind, *testnet, *account).await?;
                    let signed = app.sign_psbt_into(&bytes, &policy, None).await?;
                    if *no_finalize {
                        println!("{}", outscript::base64::encode(&signed));
                    } else {
                        println!("{}", hex::encode(btc::psbt::finalize_and_extract(&signed)?));
                    }
                }
            }
        }
        Cmd::Hw1 {
            cmd:
                Hw1Cmd::Update {
                    dry_run,
                    erase,
                    firmware_dir,
                },
        } => hw1_update(&cli, *dry_run, *erase, firmware_dir).await?,
        Cmd::Hw1 { cmd } => {
            let d = open(&cli)?;
            if !d.transport().legacy() {
                return Err(Error::InvalidInput(
                    "not a HW.1 / original Nano (BTChip, USB vendor 0x2581)".into(),
                ));
            }
            let w = btchip::BtchipWallet::new(&d);
            match cmd {
                Hw1Cmd::Info => print(&hw1_info(&d).await?),
                Hw1Cmd::Update { .. } => unreachable!(),
                Hw1Cmd::Setup {
                    pin,
                    words,
                    passphrase,
                    legacy_raw_passphrase,
                    secondary_pin,
                    testnet,
                    i_understand_the_seed_travels_over_usb,
                } => {
                    if w.operation_mode().await?.is_some() {
                        return Err(Error::App(
                            "the dongle is already set up (3 wrong PINs wipe it)".into(),
                        ));
                    }
                    let seed = match words {
                        Some(phrase) => {
                            if !i_understand_the_seed_travels_over_usb {
                                return Err(Error::InvalidInput(
                                    "--words sends the recovery phrase's seed in clear over USB; pass --i-understand-the-seed-travels-over-usb (test devices only)"
                                        .into(),
                                ));
                            }
                            let derive = if *legacy_raw_passphrase {
                                btchip::bip39_seed_legacy
                            } else {
                                btchip::bip39_seed
                            };
                            Some(derive(phrase, passphrase)?.to_vec())
                        }
                        None => None,
                    };
                    let mut s = btchip::Setup::new(pin.clone(), seed);
                    s.secondary_pin = secondary_pin.clone();
                    if *testnet {
                        s.key_version = 111;
                        s.p2sh_version = 196;
                    }
                    let typed = w.setup(&s).await?;
                    println!("set up");
                    if typed || words.is_none() {
                        eprintln!(
                            "> the dongle generated a seed: on the next power-ups it types it (as a keyboard) until the PIN is entered; open a text editor before replugging and back it up"
                        );
                    }
                }
                Hw1Cmd::Address { path: p, pin } => {
                    hw1_unlock(&w, pin).await?;
                    print(&w.wallet_public_key(&path(p)?).await?);
                }
                Hw1Cmd::SignMessage {
                    path: p,
                    pin,
                    message,
                } => {
                    hw1_unlock(&w, pin).await?;
                    let compressed = w.firmware().await?.compressed_keys;
                    let path = path(p)?;
                    let address = w.wallet_public_key(&path).await?.address;
                    let der = match w.sign_message_prepare(&path, message.as_bytes()).await? {
                        None => w.sign_message_finish("").await?,
                        Some(c) => {
                            let (code, d2) = hw1_confirm(&cli, &c)?;
                            btchip::BtchipWallet::new(&d2)
                                .sign_message_finish(&code)
                                .await?
                        }
                    };
                    print(&serde_json::json!({
                        "address": address,
                        "message": message,
                        "signature": btchip::message_signature_base64(&der, compressed)?,
                    }));
                }
                Hw1Cmd::SignTx {
                    pin,
                    inputs,
                    to,
                    amount,
                    fee,
                    change_path,
                } => {
                    let inputs = inputs
                        .iter()
                        .map(|s| hw1_input(s))
                        .collect::<Result<Vec<_>>>()?;
                    let mut signer = btchip::TxSigner::new(
                        inputs,
                        btchip::Payment {
                            to: to.clone(),
                            amount: *amount,
                            fee: *fee,
                            change_path: path(change_path)?,
                        },
                    )?;
                    let (change, total) = signer.summary();
                    eprintln!(
                        "> spending {total} sat: {amount} to {to}, {fee} fee, {change} change to {change_path}"
                    );
                    hw1_unlock(&w, pin).await?;
                    let mut step = signer.step(&w).await?;
                    let mut reopened;
                    loop {
                        match step {
                            btchip::TxStep::Done(tx) => {
                                println!("{}", hex::encode(tx));
                                break;
                            }
                            btchip::TxStep::NeedsConfirmation(c) => {
                                let (code, d2) = hw1_confirm(&cli, &c)?;
                                reopened = d2;
                                signer.set_code(code);
                                let w2 = btchip::BtchipWallet::new(&reopened);
                                step = match signer.step(&w2).await {
                                    Err(Error::Status(sw)) if sw.0 == 0x6982 => {
                                        w2.verify_pin(pin).await?;
                                        signer.step(&w2).await?
                                    }
                                    r => r?,
                                };
                            }
                        }
                    }
                }
            }
        }
        Cmd::Sol { cmd } => {
            let d = open(&cli)?;
            let app = sol::SolApp::new(&d);
            match cmd {
                SolCmd::Address { path: p, display } => {
                    println!("{}", app.get_address(&path(p)?, *display).await?)
                }
                SolCmd::Transfer {
                    path: p,
                    to,
                    amount,
                    blockhash,
                } => {
                    let p = path(p)?;
                    let from = app.get_address(&p, false).await?;
                    let lamports: u64 = eth::parse_units(amount, 9)?
                        .to_u64()
                        .ok_or_else(|| Error::InvalidInput("amount too large".into()))?;
                    let mut tx = sol::build_transfer(&from, to, lamports, blockhash)?;
                    app.sign_tx(&p, &mut tx).await?;
                    let raw = tx.to_bytes().map_err(|e| Error::App(format!("{e:?}")))?;
                    println!("{}", outscript::base64::encode(&raw));
                }
            }
        }
    }
    Ok(())
}

/// Read-only by construction. This path never accesses a pending plan.
async fn check_update<T: lsdk::Transport>(
    manager: &Manager,
    d: &Device<T>,
    osu: Option<&str>,
) -> Result<()> {
    let os = d.get_version().await?;
    match manager.firmware_update_via(&os, osu).await? {
        Some(update) => print(&update),
        None => println!("firmware {} is up to date", os.se_version),
    }
    Ok(())
}

/// Flash MCU / bootloader while the device stays in bootloader mode.
async fn repair_loop(cli: &Cli, manager: &Manager, expected: &DeviceIdentity) -> Result<()> {
    for _ in 0..6 {
        let d = reopen(cli, expected, Duration::from_secs(300))?;
        let os = d.get_version().await?;
        if !os.is_bootloader {
            println!(
                "device is out of bootloader mode (firmware {})",
                os.se_version
            );
            return Ok(());
        }
        eprintln!(
            "bootloader {}, installed firmware {}",
            os.maj_min(),
            os.se_version
        );
        apdu_log::note(format_args!(
            "step: repair the MCU from bootloader {}",
            os.maj_min()
        ));
        let kind = manager.repair_mcu(&d, &mut progress).await?;
        eprintln!("flashed {kind:?}, waiting for the device to restart...");
        drop(d);
        std::thread::sleep(Duration::from_secs(5));
    }
    Err(Error::App(
        "device still in bootloader mode after several flashes".into(),
    ))
}

fn config_dir() -> std::path::PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| ".".into())
        .join("lsdk")
}

fn default_ca_path() -> std::path::PathBuf {
    config_dir().join("ca.key")
}

fn write_key(path: &std::path::Path, key: &lsdk::scp::RootKey) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| Error::App(format!("{}: {e}", dir.display())))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| Error::App(format!("{}: {e}", path.display())))?;
    writeln!(f, "{}", hex::encode(key.to_bytes())).map_err(|e| Error::App(e.to_string()))
}

fn read_key(path: &std::path::Path) -> Result<lsdk::scp::RootKey> {
    let s = std::fs::read_to_string(path)
        .map_err(|e| Error::InvalidInput(format!("{}: {e}", path.display())))?;
    lsdk::scp::RootKey::from_hex(&s)
}

/// The CA key when present (no foreign-key prompt), else a random key.
fn root_key(key: Option<&std::path::PathBuf>) -> Result<lsdk::scp::RootKey> {
    match key {
        Some(p) => read_key(p),
        None if default_ca_path().exists() => read_key(&default_ca_path()),
        None => lsdk::scp::RootKey::generate(),
    }
}

fn scp_progress(ev: lsdk::scp::ScpEvent) {
    match ev {
        lsdk::scp::ScpEvent::PermissionRequested { host_public_key } => {
            eprintln!("> allow the manager on the device; it shows this key:\n  {host_public_key}")
        }
        lsdk::scp::ScpEvent::PermissionGranted => eprintln!("> allowed"),
        lsdk::scp::ScpEvent::Opened => {}
    }
}

fn opt_hex(v: &Option<String>, what: &str) -> Result<Option<Vec<u8>>> {
    v.as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|e| Error::InvalidInput(format!("{what}: {e}")))
}

/// Read an app image (ELF or Intel HEX) and apply the `LoadArgs` overrides.
fn load_image(a: &LoadArgs) -> Result<lsdk::loader::AppImage> {
    let raw = std::fs::read(&a.file)
        .map_err(|e| Error::InvalidInput(format!("{}: {e}", a.file.display())))?;
    let mut img = if raw.starts_with(b"\x7fELF") {
        lsdk::loader::AppImage::from_elf(&raw)?
    } else {
        let name = a
            .name
            .clone()
            .ok_or_else(|| Error::InvalidInput("--name is required for HEX files".into()))?;
        lsdk::loader::AppImage::from_ihex(&String::from_utf8_lossy(&raw), &name)?
    };
    if let Some(f) = &a.flags {
        img.flags = u32::from_str_radix(f.trim_start_matches("0x"), 16)
            .map_err(|e| Error::InvalidInput(format!("--flags: {e}")))?;
    }
    if a.api_level.is_some() {
        img.api_level = a.api_level;
    }
    if a.app_version.is_some() {
        img.version = a.app_version.clone();
    }
    if let Some(v) = a.data_size {
        img.data_size = v;
    }
    if let Some(v) = a.install_params_size {
        img.install_params_size = v;
    }
    if a.legacy_layout {
        img.api_level = None;
    }
    eprintln!(
        "{} {} (flags 0x{:x}, api {:?}, {} bytes, target {})",
        img.name,
        img.version.as_deref().unwrap_or(""),
        img.flags,
        img.api_level,
        img.image_size(),
        img.target_id
            .map(|t| format!("0x{t:08x}"))
            .unwrap_or_else(|| "?".into())
    );
    Ok(img)
}

/// `--dry-run`: what CREATE APP would carry, and the app hash.
fn print_load_dry_run(a: &LoadArgs, img: &lsdk::loader::AppImage) -> Result<()> {
    let icon = opt_hex(&a.icon, "--icon")?
        .or_else(|| img.install_params_icon())
        .unwrap_or_default();
    let mut reserved = img.with_default_install_params(Some(&icon))?;
    if a.reserve > 0 {
        // The device isn't known on a dry run: check the page of the image's
        // target (ELF), else none (the install checks it against the device).
        let page = img
            .target_id
            .map(lsdk::loader::reserve_page_size)
            .unwrap_or(1);
        reserved = reserved.with_data_reserve(a.reserve, page)?;
    }
    println!("create_app {}", hex::encode(reserved.create_app_params()?));
    println!(
        "create_app (pre-1.4) {}",
        hex::encode(img.create_app_params_pre_1_4(&icon, a.reserve)?)
    );
    if let Some(t) = img.target_id {
        println!("app hash {}", hex::encode(reserved.app_hash(t)?));
    }
    Ok(())
}

/// Install `img` over an open channel; `--sign` signs with `root`.
async fn install_loaded(
    chan: &mut lsdk::scp::SecureChannel<'_, Link>,
    a: &LoadArgs,
    img: &lsdk::loader::AppImage,
    root: &lsdk::scp::RootKey,
) -> Result<()> {
    let icon = opt_hex(&a.icon, "--icon")?;
    let pattern = opt_hex(&a.reserve_pad_pattern, "--reserve-pad-pattern")?;
    let signer = match (&a.sign_key, a.sign) {
        (Some(p), _) => Some(read_key(p)?),
        (None, true) => Some(root.clone()),
        (None, false) => None,
    };
    let opts = lsdk::loader::InstallOptions {
        replace: !a.no_replace,
        signer: signer.as_ref(),
        icon: icon.as_deref(),
        reserve: a.reserve,
        reserve_pad: a.reserve_pad,
        reserve_pad_pattern: pattern.as_deref(),
        no_flush: a.no_flush,
        no_crc: a.no_crc,
    };
    lsdk::loader::install_app_with(chan, img, &opts, &mut |sent, total| {
        eprint!("\r> loading {sent}/{total}");
        if sent == total {
            eprintln!();
        }
    })
    .await
    .map_err(|e| match e {
        Error::Status(sw) if sw.0 == 0x6512 && !a.legacy_layout => Error::App(format!(
            "{e}: CREATE APP has the wrong layout for this firmware; if it predates API levels (e.g. Nano S Plus 1.0.x), retry with --legacy-layout"
        )),
        e => e,
    })?;
    println!("installed {}", img.name);
    Ok(())
}

/// One console line (`lsdk console`).
#[derive(Parser)]
#[command(
    no_binary_name = true,
    disable_help_flag = true,
    override_usage = "COMMAND [ARGS]   (or a raw secure command in hex: INS [DATA])",
    after_help = "A line made only of hex is a raw secure command: its first byte is the \
secure INS, the rest its data (e.g. `10`, `0c 04414243`); the decrypted answer is printed. \
`help COMMAND` shows a command's options."
)]
struct ConsoleLine {
    #[command(subcommand)]
    cmd: ConsoleCmd,
}

#[derive(Subcommand)]
enum ConsoleCmd {
    /// Firmware version (through the channel).
    Version,
    /// Memory usage.
    Meminfo,
    /// Installed apps.
    #[command(alias = "list")]
    Apps,
    /// Install an app from its ELF or Intel HEX (same options as `app load`).
    #[command(alias = "load")]
    Install(LoadArgs),
    /// Delete an app (confirmed on the device).
    Delete { name: String },
    /// Delete an app by its full hash (hex).
    DeleteHash { hash: String },
    /// Delete every app (confirmed on the device).
    DeleteAll,
    /// Firmware hash over ADDR..ADDR+LEN (hex; vendor HSM sessions only).
    Hash { address: String, length: String },
    /// Remove the custom CA (confirmed on the device).
    ResetCa,
    /// Erase the endorsement keys (confirmed on the device).
    ResetEndorsement,
    /// Raw secure command: INS and DATA in hex.
    Send {
        ins: String,
        #[arg(num_args = 0.., trailing_var_arg = true)]
        data: Vec<String>,
    },
    /// CREATE APP (0x0b). The layout follows the device: 1.4+ (--code-len,
    /// --api-level...) or pre-1.4 (--length, --name...). Numbers are decimal,
    /// or hex with 0x.
    CreateApp(CreateAppArgs),
    /// SET LOAD OFFSET (0x05): base offset of the next loads (hex).
    SetLoadOffset { offset: String },
    /// LOAD (0x06): DATA (hex) at OFFSET (hex) from the load base.
    LoadChunk { offset: String, data: String },
    /// FLUSH (0x07) the loaded data to flash.
    Flush,
    /// CRC (0x08): check the CRC16 of the LEN bytes loaded from the load base
    /// (both hex; or --data HEX to compute LEN and CRC from those bytes).
    Crc {
        length: Option<String>,
        crc: Option<String>,
        #[arg(long, conflicts_with_all = ["length", "crc"])]
        data: Option<String>,
    },
    /// COMMIT (0x09), with optional raw data (hex: signature, entry point...).
    Commit { data: Option<String> },
    /// MCU BOOTLOADER (0xb0): restart into the MCU bootloader (older models;
    /// ends the session).
    McuBootloader,
    /// Plain APDU outside the channel (CLA INS P1 P2 Lc DATA, hex).
    Apdu {
        #[arg(num_args = 1.., trailing_var_arg = true)]
        hex: Vec<String>,
    },
    /// Close the console (also Ctrl-D).
    #[command(alias = "exit", alias = "q")]
    Quit,
}

/// Console `create-app` fields.
#[derive(clap::Args)]
struct CreateAppArgs {
    /// App flags (e.g. 0x200).
    #[arg(long, default_value = "0")]
    flags: String,
    /// 1.4+: code length (image size minus data and install parameters).
    #[arg(long)]
    code_len: Option<String>,
    /// 1.4+: NVRAM data size.
    #[arg(long, default_value = "0")]
    data_size: String,
    /// 1.4+: install parameters size.
    #[arg(long, default_value = "0")]
    params_size: String,
    /// 1.4+: entry point offset from the image start (bit 0 is set for you).
    #[arg(long, default_value = "0")]
    entry: String,
    /// 1.4+: API level (required unless --legacy-layout).
    #[arg(long)]
    api_level: Option<String>,
    /// 1.4+: old layout without the API level byte (e.g. Nano S Plus 1.0.x).
    #[arg(long, conflicts_with = "api_level")]
    legacy_layout: bool,
    /// Pre-1.4: total length (code and data, plus any reserve).
    #[arg(long)]
    length: Option<String>,
    /// Pre-1.4: app name.
    #[arg(long)]
    name: Option<String>,
    /// Pre-1.4: dashboard icon bitmap (hex).
    #[arg(long, default_value = "")]
    icon: String,
    /// Pre-1.4: derivation restriction (hex; ff = any curve, no path).
    #[arg(long, default_value = "ff")]
    derivation: String,
    /// Pre-1.4: app version (32 bytes max; left out when not given).
    #[arg(long)]
    app_version: Option<String>,
    /// Send this payload (hex) as is instead of building it.
    #[arg(long, conflicts_with_all = [
        "code_len", "api_level", "legacy_layout", "length", "name", "app_version",
    ])]
    raw: Option<String>,
}

/// A number: decimal, or hex with a 0x prefix.
fn console_num(s: &str, what: &str) -> Result<u32> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16),
        None => s.parse(),
    }
    .map_err(|e| Error::InvalidInput(format!("{what} {s}: {e}")))
}

/// Build the CREATE APP payload for the device's layout.
fn create_app_payload(a: &CreateAppArgs, pre_1_4: bool) -> Result<Vec<u8>> {
    if let Some(r) = &a.raw {
        return console_hex(r);
    }
    let flags = console_num(&a.flags, "--flags")?;
    let wrong = |opt: &str| {
        Error::InvalidInput(format!(
            "{opt} is for firmware {} 1.4 (this device is {} 1.4)",
            if pre_1_4 { "from" } else { "before" },
            if pre_1_4 { "before" } else { "from" }
        ))
    };
    let mut d = Vec::new();
    if pre_1_4 {
        if a.code_len.is_some() {
            return Err(wrong("--code-len"));
        }
        if a.api_level.is_some() || a.legacy_layout {
            return Err(wrong("--api-level / --legacy-layout"));
        }
        let length = a.length.as_deref().ok_or_else(|| {
            Error::InvalidInput("--length is required (firmware before 1.4)".into())
        })?;
        let name = a.name.as_deref().ok_or_else(|| {
            Error::InvalidInput("--name is required (firmware before 1.4)".into())
        })?;
        let icon = console_hex(&a.icon)?;
        let deriv = console_hex(&a.derivation)?;
        if name.len() > 255 || icon.len() > 255 || deriv.len() > 255 {
            return Err(Error::InvalidInput(
                "name, icon or derivation too long".into(),
            ));
        }
        d.extend_from_slice(&console_num(length, "--length")?.to_be_bytes());
        d.extend_from_slice(&flags.to_be_bytes());
        for f in [name.as_bytes(), &icon, &deriv] {
            d.push(f.len() as u8);
            d.extend_from_slice(f);
        }
        if let Some(v) = &a.app_version {
            if v.len() > 32 {
                return Err(Error::InvalidInput("--app-version is 32 bytes max".into()));
            }
            d.push(v.len() as u8);
            d.extend_from_slice(v.as_bytes());
        }
    } else {
        if a.length.is_some() || a.name.is_some() || a.app_version.is_some() {
            return Err(wrong("--length / --name / --app-version"));
        }
        let code_len = a
            .code_len
            .as_deref()
            .ok_or_else(|| Error::InvalidInput("--code-len is required".into()))?;
        match (&a.api_level, a.legacy_layout) {
            (Some(l), _) => d.push(
                u8::try_from(console_num(l, "--api-level")?)
                    .map_err(|_| Error::InvalidInput("--api-level is one byte".into()))?,
            ),
            (None, true) => {}
            (None, false) => {
                return Err(Error::InvalidInput(
                    "--api-level is required (or --legacy-layout for firmware without API levels)"
                        .into(),
                ));
            }
        }
        for (v, what) in [
            (code_len, "--code-len"),
            (a.data_size.as_str(), "--data-size"),
            (a.params_size.as_str(), "--params-size"),
            (a.flags.as_str(), "--flags"),
        ] {
            d.extend_from_slice(&console_num(v, what)?.to_be_bytes());
        }
        d.extend_from_slice(&(console_num(&a.entry, "--entry")? | 1).to_be_bytes());
    }
    Ok(d)
}

/// Split a console line into words: whitespace separated, with '...' and
/// "..." quoting and backslash escapes.
fn console_words(line: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') | (None, '\\') => {
                cur.extend(chars.next());
                in_word = true;
            }
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                in_word = true;
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, c) => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return Err(Error::InvalidInput("unterminated quote".into()));
    }
    if in_word {
        words.push(cur);
    }
    Ok(words)
}

fn console_hex(s: &str) -> Result<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(s.trim_start_matches("0x")).map_err(|e| Error::InvalidInput(format!("hex: {e}")))
}

fn console_u32(s: &str) -> Result<u32> {
    u32::from_str_radix(s.trim_start_matches("0x"), 16)
        .map_err(|e| Error::InvalidInput(format!("{s}: {e}")))
}

/// Interactive loop over an open secure channel: one command per line on
/// stdin; errors are printed and the console keeps going.
async fn scp_console(
    chan: &mut lsdk::scp::SecureChannel<'_, Link>,
    root: &lsdk::scp::RootKey,
) -> Result<()> {
    use clap::error::ErrorKind;
    use std::io::{BufRead, IsTerminal};
    let tty = std::io::stdin().is_terminal();
    let v = &chan.version;
    eprintln!(
        "secure channel open ({:?}, firmware {}, target {:08x}); type `help`",
        chan.mode(),
        v.se_version,
        v.target_id
    );
    let mut lines = std::io::stdin().lock().lines();
    loop {
        if tty {
            eprint!("scp> ");
            let _ = std::io::stderr().flush();
        }
        let Some(line) = lines.next() else {
            if tty {
                eprintln!();
            }
            return Ok(());
        };
        let line = line.map_err(|e| Error::App(e.to_string()))?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words = match console_words(line) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("error: {e}");
                continue;
            }
        };
        // A line of hex only is a raw secure command.
        let cmd = if words.iter().all(|w| {
            let w = w.trim_start_matches("0x");
            !w.is_empty() && w.chars().all(|c| c.is_ascii_hexdigit())
        }) {
            ConsoleCmd::Send {
                ins: String::new(),
                data: words,
            }
        } else {
            match ConsoleLine::try_parse_from(&words) {
                Ok(l) => l.cmd,
                Err(e)
                    if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) =>
                {
                    print!("{e}");
                    continue;
                }
                Err(e) => {
                    eprint!("{e}");
                    continue;
                }
            }
        };
        match scp_console_cmd(chan, root, cmd).await {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(e) => eprintln!("error: {e}"),
        }
    }
}

/// Run one console command; `Ok(false)` closes the console.
async fn scp_console_cmd(
    chan: &mut lsdk::scp::SecureChannel<'_, Link>,
    root: &lsdk::scp::RootKey,
    cmd: ConsoleCmd,
) -> Result<bool> {
    use lsdk::scp::ins;
    let confirm = || eprintln!("> confirm on the device");
    match cmd {
        ConsoleCmd::Quit => return Ok(false),
        ConsoleCmd::Version => print(&chan.get_version().await?),
        ConsoleCmd::Meminfo => print(&chan.get_memory_info().await?),
        ConsoleCmd::Apps => print(&chan.list_apps().await?),
        ConsoleCmd::Install(a) => {
            let img = load_image(&a)?;
            if a.dry_run {
                print_load_dry_run(&a, &img)?;
            } else {
                install_loaded(chan, &a, &img, root).await?;
            }
        }
        ConsoleCmd::Delete { name } => {
            confirm();
            chan.delete_app(&name).await?;
            println!("deleted {name}");
        }
        ConsoleCmd::DeleteHash { hash } => {
            let h: [u8; 32] = console_hex(&hash)?
                .try_into()
                .map_err(|_| Error::InvalidInput("hash must be 32 bytes".into()))?;
            confirm();
            chan.delete_app_by_hash(&h).await?;
            println!("deleted");
        }
        ConsoleCmd::DeleteAll => {
            eprintln!("> confirm deleting all apps on the device");
            chan.delete_all_apps().await?;
            println!("all apps deleted");
        }
        ConsoleCmd::Hash { address, length } => {
            let (a, l) = (console_u32(&address)?, console_u32(&length)?);
            println!("{}", hex::encode(chan.hash_firmware(a, l).await?));
        }
        ConsoleCmd::ResetCa => {
            confirm();
            chan.reset_custom_ca().await.map_err(ca_hint)?;
            println!("custom CA removed");
        }
        ConsoleCmd::ResetEndorsement => {
            confirm();
            chan.reset_endorsement().await?;
            println!("endorsement keys erased");
        }
        ConsoleCmd::Send { ins, data } => {
            let raw = console_hex(&format!("{ins}{}", data.concat()))?;
            let Some((&ins, data)) = raw.split_first() else {
                return Err(Error::InvalidInput("missing INS".into()));
            };
            println!("{}", hex::encode(chan.exchange(ins, data).await?));
        }
        ConsoleCmd::CreateApp(a) => {
            let d = create_app_payload(&a, lsdk::scp::is_pre_1_4(chan.version.target_id))?;
            eprintln!("> create_app {}", hex::encode(&d));
            let r = chan.exchange(ins::CREATE_APP, &d).await?;
            println!("ok {}", hex::encode(r));
        }
        ConsoleCmd::SetLoadOffset { offset } => {
            let o = console_u32(&offset)?;
            chan.exchange(ins::SET_LOAD_OFFSET, &o.to_be_bytes())
                .await?;
            println!("ok");
        }
        ConsoleCmd::LoadChunk { offset, data } => {
            let o = u16::try_from(console_u32(&offset)?)
                .map_err(|_| Error::InvalidInput("LOAD offset is 16 bits".into()))?;
            let mut d = o.to_be_bytes().to_vec();
            d.extend(console_hex(&data)?);
            chan.exchange(ins::LOAD, &d).await?;
            println!("ok");
        }
        ConsoleCmd::Flush => {
            chan.exchange(ins::FLUSH, &[]).await?;
            println!("ok");
        }
        ConsoleCmd::Crc { length, crc, data } => {
            let (len, crc) = match (data, length, crc) {
                (Some(d), _, _) => {
                    let d = console_hex(&d)?;
                    (d.len() as u32, lsdk::loader::crc16(&d))
                }
                (None, Some(l), Some(c)) => (
                    console_u32(&l)?,
                    u16::try_from(console_u32(&c)?)
                        .map_err(|_| Error::InvalidInput("CRC is 16 bits".into()))?,
                ),
                _ => {
                    return Err(Error::InvalidInput(
                        "usage: crc LEN CRC, or crc --data HEX".into(),
                    ));
                }
            };
            let mut d = vec![0, 0];
            d.extend_from_slice(&len.to_be_bytes());
            d.extend_from_slice(&crc.to_be_bytes());
            chan.exchange(ins::CRC, &d).await?;
            println!("ok (length {len:x}, crc {crc:04x})");
        }
        ConsoleCmd::Commit { data } => {
            let d = data
                .as_deref()
                .map(console_hex)
                .transpose()?
                .unwrap_or_default();
            let r = chan.exchange(ins::COMMIT, &d).await?;
            println!("ok {}", hex::encode(r));
        }
        ConsoleCmd::McuBootloader => {
            let r = chan.exchange(ins::MCU_BOOTLOADER, &[]).await?;
            println!("ok {}", hex::encode(r));
        }
        ConsoleCmd::Apdu { hex } => {
            let raw = console_hex(&hex.concat())?;
            println!("{}", hex::encode(chan.device().exchange_raw(&raw).await?));
        }
    }
    Ok(true)
}

fn ca_hint(e: Error) -> Error {
    match e {
        Error::Status(sw) if sw.0 == 0x661e => {
            Error::App("the device must be in recovery mode".into())
        }
        Error::Status(sw) if sw.0 == 0x6982 => {
            Error::App("a custom CA is already installed: remove it first (lsdk ca remove)".into())
        }
        Error::Status(sw) if sw.0 == 0x6a84 => Error::App("no custom CA is installed".into()),
        e => e,
    }
}

fn main() {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let r = rt.block_on(run(cli));
    match &r {
        Ok(()) => apdu_log::note(format_args!("done")),
        Err(e) => apdu_log::note(format_args!("error: {e}")),
    }
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[tokio::test]
    async fn bootloader_check_only_reads_the_version() {
        let transport = lsdk::transport::mock::MockTransport::new()
            .expect("e001000000", "0100000103302e37080030009000");
        let device = Device::new(&transport);
        let err = check_update(&Manager::default(), &device, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("bootloader"));
        assert_eq!(transport.sent(), [vec![0xe0, 1, 0, 0, 0]]);
    }

    #[test]
    fn download_requires_explicit_transport() {
        let parse = |s: &str| Cli::try_parse_from(s.split_whitespace());
        for base in [
            "lsdk app download Bitcoin",
            "lsdk firmware download --out dir",
        ] {
            for invalid in [
                "",
                " --tcp localhost:9999",
                " --install --device-key file",
                " --install --as-version 00",
                " --device-key file --device usb",
                " --device-key file --tcp localhost:9999",
            ] {
                assert!(
                    parse(&format!("{base}{invalid}")).is_err(),
                    "{base}{invalid}"
                );
            }
            let capture = parse(&format!("{base} --device-key file --as-version 00")).unwrap();
            let live = parse(&format!("{base} --install --tcp localhost:9999")).unwrap();
            for (cli, install) in [(capture, false), (live, true)] {
                let mode = match cli.cmd {
                    Cmd::App {
                        cmd: AppCmd::Download { mode, .. },
                    }
                    | Cmd::Firmware {
                        cmd: FirmwareCmd::Download { mode, .. },
                    } => mode,
                    _ => unreachable!(),
                };
                assert_eq!(mode.install, install);
                assert_eq!(mode.device_key.is_none(), install);
            }
        }
        assert!(parse("lsdk firmware download --out dir --install --perso p").is_err());
        assert!(parse("lsdk firmware download --out dir --device-key file --firmware fw --firmware-key k --perso p").is_ok());
        assert!(parse("lsdk --tcp-timeout 0 info").is_err());
        assert!(parse("lsdk --device usb --tcp host:9999 info").is_err());
    }

    #[test]
    fn reconnect_rejects_another_device() {
        let usb = |path: &str, serial: &str| HidDeviceInfo {
            path: path.into(),
            vendor_id: 1,
            product_id: 1,
            model: None,
            product: None,
            serial: Some(serial.into()),
            bootloader: false,
            legacy: false,
        };
        let first = usb("a", "one");
        let second = usb("b", "two");
        let list = vec![second.clone(), first.clone()];
        assert!(select_device(list.clone(), None).is_err());
        let selected = select_device(list, Some("a")).unwrap();
        let expected = DeviceIdentity::usb(&selected);
        assert!(expected.check(&DeviceIdentity::usb(&second)).is_err());
        assert!(
            expected
                .check(&DeviceIdentity::usb(&usb("a", "two")))
                .is_err()
        );
        assert!(
            expected
                .check(&DeviceIdentity::usb(&usb("b", "one")))
                .is_ok()
        );
        assert!(
            expected
                .check(&DeviceIdentity::Tcp("host:99".into()))
                .is_err()
        );
        assert!(
            DeviceIdentity::usb(&usb("a", ""))
                .check(&DeviceIdentity::usb(&usb("b", "")))
                .is_err()
        );
    }

    #[test]
    fn console_parsing() {
        ConsoleLine::command().debug_assert();
        Cli::command().debug_assert();
        assert_eq!(
            console_words(r#"delete "My App" a\ b 'x y'"#).unwrap(),
            ["delete", "My App", "a b", "x y"]
        );
        assert!(console_words("delete \"oops").is_err());
        let p = |l: &str| ConsoleLine::try_parse_from(console_words(l).unwrap()).map(|l| l.cmd);
        assert!(
            matches!(p("delete 'My App'"), Ok(ConsoleCmd::Delete { name }) if name == "My App")
        );
        assert!(matches!(
            p("install app.elf --sign --reserve 512"),
            Ok(ConsoleCmd::Install(a)) if a.sign && a.reserve == 512
        ));
        assert!(
            matches!(p("send 0c 04 41"), Ok(ConsoleCmd::Send { ins, data }) if ins == "0c" && data.len() == 2)
        );
        assert!(matches!(
            p("crc --data 0102"),
            Ok(ConsoleCmd::Crc { data: Some(_), .. })
        ));
        assert!(matches!(p("exit"), Ok(ConsoleCmd::Quit)));
        assert!(p("bogus").is_err());

        // create-app builds what the loader sends for the same app.
        let img = lsdk::loader::AppImage {
            name: "Test".into(),
            version: None,
            api_level: Some(22),
            flags: 0x200,
            target_id: None,
            data_size: 64,
            install_params_size: 64,
            entry: 0xc0de0100,
            areas: vec![lsdk::loader::Area {
                address: 0xc0de0000,
                data: vec![0; 1024],
            }],
        };
        let ca = |l: &str| match p(l) {
            Ok(ConsoleCmd::CreateApp(a)) => a,
            _ => panic!("{l}"),
        };
        let a = ca(
            "create-app --api-level 22 --code-len 896 --data-size 0x40 --params-size 64 --flags 0x200 --entry 0x100",
        );
        assert_eq!(
            create_app_payload(&a, false).unwrap(),
            img.create_app_params().unwrap()
        );
        assert!(create_app_payload(&a, true).is_err());
        let mut legacy = img.clone();
        legacy.api_level = None;
        let a = ca(
            "create-app --legacy-layout --code-len 896 --data-size 64 --params-size 64 --flags 0x200 --entry 256",
        );
        assert_eq!(
            create_app_payload(&a, false).unwrap(),
            legacy.create_app_params().unwrap()
        );
        assert!(create_app_payload(&ca("create-app --code-len 896"), false).is_err());
        let a = ca("create-app --length 960 --flags 0x200 --name Test --icon 0102");
        assert_eq!(
            create_app_payload(&a, true).unwrap(),
            img.create_app_params_pre_1_4(&[1, 2], 0).unwrap()
        );
        assert!(create_app_payload(&a, false).is_err());
        let mut versioned = img.clone();
        versioned.version = Some("1.2.3".into());
        let a =
            ca("create-app --length 960 --flags 0x200 --name Test --icon 0102 --app-version 1.2.3");
        let d = create_app_payload(&a, true).unwrap();
        assert_eq!(d, versioned.create_app_params_pre_1_4(&[1, 2], 0).unwrap());
        assert!(d.ends_with(b"\x01\xff\x051.2.3"));
        assert_eq!(
            create_app_payload(&ca("create-app --raw 0a0b"), false).unwrap(),
            [10, 11]
        );
    }
}
