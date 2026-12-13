//! Multi-stage firmware update. Never replay a write after losing its reply.
//! A saved plan is usable only on explicit resume and after checking the device.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lsdk::manager::ops::{FirmwareUpdate, FlashKind};
use lsdk::os::OsVersion;

use super::*;

#[derive(Serialize, serde::Deserialize)]
struct Pending {
    device: DeviceIdentity,
    update: FirmwareUpdate,
}

fn pending_path() -> PathBuf {
    config_dir().join("pending-update.json")
}

fn file_error(e: impl std::fmt::Display) -> Error {
    Error::App(format!("pending update: {e}"))
}

fn locked(path: &Path) -> Result<File> {
    let file = File::open(path).map_err(file_error)?;
    file.try_lock().map_err(file_error)?;
    Ok(file)
}

pub(super) fn discard() -> Result<()> {
    let path = pending_path();
    let _guard = locked(&path)?;
    std::fs::remove_file(&path).map_err(file_error)?;
    println!("removed {}", path.display());
    Ok(())
}

impl Pending {
    /// Write before the first transfer so an unexpected interruption leaves
    /// enough context for old bootloaders. Never overwrite another plan.
    fn save(&self, path: &Path) -> Result<File> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir).map_err(file_error)?;
        // Publish a complete, private file and carry its lock across the
        // rename, so a second process cannot race an unfinished plan.
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(file_error)?;
        tmp.as_file().try_lock().map_err(file_error)?;
        serde_json::to_writer(&mut tmp, self).map_err(file_error)?;
        tmp.as_file().sync_all().map_err(file_error)?;
        tmp.persist_noclobber(path).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                file_error("another plan exists. Use `firmware update --resume` or `firmware discard-pending`")
            } else {
                file_error(e)
            }
        })
    }

    /// An old bootloader can omit both serial and SE target. A recycled
    /// USB path alone is insufficient to select it for a write.
    fn check_bootloader(&self, selected: Option<&str>, os: &OsVersion) -> Result<()> {
        if let DeviceIdentity::Usb {
            path, serial: None, ..
        } = &self.device
            && os.se_target_id.is_none()
            && selected != Some(path.as_str())
        {
            return Err(Error::InvalidInput(
                "the bootloader reports no serial or SE target. Verify the path in `lsdk list` and resume with `--device <path>`".into()
            ));
        }
        Ok(())
    }

    fn load(path: &Path, device: &DeviceIdentity, os: &OsVersion) -> Result<(Self, File)> {
        let file = locked(path)?;
        let pending: Self = serde_json::from_reader(&file).map_err(|e| {
            file_error(format!(
                "invalid or unbound legacy plan ({e}). Inspect it before using `firmware discard-pending`"
            ))
        })?;
        pending.device.check(device)?;
        pending.update.check_device(os)?;
        Ok((pending, file))
    }
}

/// Verify an explicit MCU or bootloader transfer against the fresh report.
pub(super) fn verify_mcu(os: &OsVersion, kind: FlashKind, requested: &str) -> Result<()> {
    let reported = match kind {
        FlashKind::Mcu => os.mcu_version(),
        FlashKind::Bootloader => &os.mcu_bootloader_version,
    };
    // Old bootloaders can omit a trailing zero patch (0.6 vs 0.6.0).
    let same = reported == requested
        || (kind == FlashKind::Bootloader
            && (reported.strip_suffix(".0") == Some(requested)
                || requested.strip_suffix(".0") == Some(reported)));
    if !reported.is_empty() && same && !(kind == FlashKind::Mcu && os.is_bootloader) {
        Ok(())
    } else {
        Err(Error::App(format!(
            "cannot confirm {kind:?} {requested}, device reported {reported:?}"
        )))
    }
}

/// Verify only a fresh report. The caller retains the plan on every
/// inconclusive result, including failure to read a locked device.
async fn verify<T: lsdk::Transport>(d: &Device<T>, update: &FirmwareUpdate) -> Result<()> {
    let os = d.get_version().await?;
    update.check_device(&os)?;
    if !update.is_installed(&os) {
        return Err(unconfirmed(&os, update));
    }
    Ok(())
}

fn unconfirmed(os: &OsVersion, update: &FirmwareUpdate) -> Error {
    Error::App(format!(
        "cannot confirm firmware {}: device reports {} (MCU {})",
        update.final_firmware.name,
        os.raw_version,
        os.mcu_version()
    ))
}

pub(super) async fn update(
    cli: &Cli,
    manager: &Manager,
    osu: Option<&str>,
    skip_mcu: bool,
    resume: bool,
) -> Result<()> {
    let path = pending_path();
    let d = open(cli)?;
    let device = DeviceIdentity::of(cli, &d);
    let os = d.get_version().await?;
    let (mut pending, _guard) = if resume {
        Pending::load(&path, &device, &os)?
    } else {
        if os.is_bootloader {
            return Err(Error::App(
                "bootloader mode: use `firmware update --resume` for a saved plan or `firmware repair` for MCU repair".into()
            ));
        }
        if os.is_osu && osu.is_some() {
            return Err(Error::InvalidInput(
                "already running the OS updater, omit --osu".into(),
            ));
        }
        let Some(update) = manager.firmware_update_via(&os, osu).await? else {
            println!("firmware {} is up to date", os.se_version);
            return Ok(());
        };
        update.check_device(&os)?;
        let pending = Pending { device, update };
        let file = pending.save(&path)?;
        (pending, file)
    };
    let u = &mut pending.update;
    if skip_mcu && u.should_flash_mcu {
        eprintln!("> --skip-mcu: leaving the current MCU despite the catalog requirements");
        // This override applies only to the current invocation.
        u.should_flash_mcu = false;
    }
    eprintln!(
        "> {} update to {} via {} (id {}), MCU step {}, separate final image {}",
        if resume { "resuming" } else { "starting" },
        u.final_firmware.name,
        u.osu.name,
        u.osu.id,
        u.should_flash_mcu,
        Manager::needs_final_install(u)
    );
    apdu_log::note(format_args!("update plan: {}", serde_json::to_string(u)?));
    let ready = if !resume && !os.is_osu {
        match &u.expected_hash {
            Some(h) => {
                eprintln!("> compare the OSU hash on the device with:\n>   {h}");
                if let Some(api) = u.osu.hash.as_deref().filter(|a| a != h) {
                    eprintln!(
                        "> catalog hash {api} is known to be incorrect for {}",
                        u.osu.name
                    );
                }
            }
            None => eprintln!(
                "> the catalog supplies no hash to compare for {}",
                u.osu.name
            ),
        }
        eprintln!("> installing the OS updater, confirm on the device");
        apdu_log::note(format_args!("step: install the OS updater {}", u.osu.name));
        let mut started = false;
        let sent = manager
            .install_osu(&d, u, &mut |ev| {
                started |= matches!(ev, HsmEvent::Progress { .. });
                progress(ev);
            })
            .await;
        if let Err(err) = sent {
            return finish(&path, u, Err(err), !started);
        }
        drop(d);
        reboot();
        None
    } else {
        Some((d, os))
    };
    let result = transfer(cli, manager, &pending, ready).await;
    finish(&path, &pending.update, result, false)
}

fn finish(
    path: &Path,
    update: &FirmwareUpdate,
    result: Result<()>,
    before_transfer: bool,
) -> Result<()> {
    match result {
        Ok(()) => {
            std::fs::remove_file(path).map_err(file_error)?;
            println!("verified firmware {}", update.final_firmware.name);
            Ok(())
        }
        Err(e @ (Error::UserRefused | Error::Cancelled)) if before_transfer => {
            std::fs::remove_file(path).map_err(file_error)?;
            Err(e)
        }
        Err(e) => Err(Error::App(format!(
            "{e}. Plan retained at {}. Check the device before running `firmware update --resume`",
            path.display()
        ))),
    }
}

fn reboot() {
    eprintln!("> waiting for the device to restart, unlock it if prompted");
    std::thread::sleep(Duration::from_secs(5));
}

async fn transfer(
    cli: &Cli,
    manager: &Manager,
    pending: &Pending,
    mut ready: Option<(Device<Link>, OsVersion)>,
) -> Result<()> {
    let u = &pending.update;
    let deadline = Instant::now() + Duration::from_secs(15 * 60);
    let mut asked = false;
    let mut flashed_mcu = false;
    let mut bootloaders = Vec::new();
    loop {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let (d, os) = match ready.take() {
            Some(state) => state,
            None => {
                let d = reopen(cli, &pending.device, Duration::from_secs(120))?;
                let os = d.get_version().await?;
                (d, os)
            }
        };
        u.check_device(&os)?;
        apdu_log::note(format_args!(
            "device state: {} (MCU {})",
            os.raw_version,
            os.mcu_version()
        ));
        if u.is_installed(&os) {
            return Ok(());
        }
        if os.is_bootloader {
            if !u.should_flash_mcu
                || flashed_mcu
                || bootloaders.len() >= 6
                || bootloaders.contains(&os.raw_version)
            {
                return Err(unconfirmed(&os, u));
            }
            pending.check_bootloader(cli.device.as_deref(), &os)?;
            bootloaders.push(os.raw_version);
            apdu_log::note(format_args!("step: flash the MCU"));
            let kind = manager.flash_mcu(&d, u, &mut progress).await?;
            flashed_mcu = kind == FlashKind::Mcu;
            drop(d);
            reboot();
            continue;
        }
        if !os.is_osu
            && os.se_version != u.final_firmware.name
            && os.se_version != u.final_firmware.version
        {
            // A cancelled or interrupted OSU can leave the original OS.
            // Never reinstall it automatically, even on an explicit resume.
            return Err(unconfirmed(&os, u));
        }
        if !u.mcu_ready(&os) {
            if flashed_mcu {
                return Err(unconfirmed(&os, u));
            }
            if !asked {
                eprintln!(
                    "> the MCU needs an update. Unplug the device and hold the left button while reconnecting until it shows Bootloader"
                );
                asked = true;
            }
            drop(d);
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        if !os.is_osu || !Manager::needs_final_install(u) {
            return Err(unconfirmed(&os, u));
        }
        eprintln!("> installing the final firmware {}", u.final_firmware.name);
        apdu_log::note(format_args!(
            "step: install the final firmware {}",
            u.final_firmware.name
        ));
        manager.install_final_firmware(&d, u, &mut progress).await?;
        drop(d);
        reboot();
        let d = reopen(cli, &pending.device, Duration::from_secs(120))?;
        return verify(&d, u).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lsdk::transport::mock::MockTransport;
    use serde_json::json;

    fn plan() -> Pending {
        Pending {
            device: DeviceIdentity::Tcp("host:123".into()),
            update: serde_json::from_value(json!({
                "source":{"targetId":0x31100001,"deviceVersion":2,"provider":1,"version":"1.3.1"},
                "osu":{"id":1,"name":"1.4.2-osu","perso":"p","firmware":"upgrade","firmware_key":"k","next_se_firmware_final_version":2},
                "final":{"id":2,"name":"1.4.2","version":"1.4.2","perso":"p"},
                "shouldFlashMcu":false
            })).unwrap(),
        }
    }

    #[tokio::test]
    async fn verify_and_remove_only_the_completed_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pending-update.json");
        let pending = plan();
        let _guard = pending.save(&path).unwrap();
        for (report, completed) in [
            ("31100001 05 312e332e31 9000", false),         // Original OS
            ("31100001 09 312e342e322d6f7375 9000", false), // Updater
            ("01000001 03 302e37 9000", false),             // Bootloader
            ("5515", false),                                // Locked
            ("33100001 05 312e342e32 9000", false),         // Another target
            ("31100001 05 312e342e32 9000", true),
        ] {
            let t = MockTransport::new().expect("e001000000", report);
            let result = verify(&Device::new(&t), &pending.update).await;
            assert_eq!(
                finish(&path, &pending.update, result, false).is_ok(),
                completed
            );
            assert_eq!(path.exists(), !completed);
            assert_eq!(t.sent().len(), 1);
        }
    }

    #[test]
    fn plans_are_exclusive_and_bound_to_the_device() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pending-update.json");
        let pending = plan();
        let os = OsVersion::parse(&[1, 0, 0, 1]).unwrap();
        let guard = pending.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        assert!(pending.save(&path).is_err());
        assert!(Pending::load(&path, &pending.device, &os).is_err());
        drop(guard);
        let other = DeviceIdentity::Tcp("host:124".into());
        assert!(Pending::load(&path, &other, &os).is_err());
        assert!(Pending::load(&path, &pending.device, &os).is_ok());
        std::fs::write(&path, serde_json::to_vec(&pending.update).unwrap()).unwrap();
        assert!(Pending::load(&path, &pending.device, &os).is_err());
    }

    #[test]
    fn unidentified_bootloader_requires_explicit_selection() {
        let mut pending = plan();
        pending.device = DeviceIdentity::Usb {
            path: "A".into(),
            serial: None,
            model: None,
        };
        let os = OsVersion::parse(b"\x01\x00\x00\x01\x030.6").unwrap();
        assert!(pending.check_bootloader(None, &os).is_err());
        assert!(pending.check_bootloader(Some("B"), &os).is_err());
        pending.check_bootloader(Some("A"), &os).unwrap();
        verify_mcu(&os, FlashKind::Bootloader, "0.6.0").unwrap();
        assert!(verify_mcu(&os, FlashKind::Bootloader, "0.7").is_err());
        assert!(verify_mcu(&os, FlashKind::Mcu, "1.7").is_err());
        let os = OsVersion::parse(b"\x31\x10\x00\x01\x051.4.2\x00\x031.5").unwrap();
        verify_mcu(&os, FlashKind::Mcu, "1.5").unwrap();
        assert!(verify_mcu(&os, FlashKind::Mcu, "1.6").is_err());
    }

    #[test]
    fn only_an_explicit_refusal_before_transfer_discards_the_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pending-update.json");
        let pending = plan();
        let _guard = pending.save(&path).unwrap();
        assert!(finish(&path, &pending.update, Err(Error::Disconnected), true).is_err());
        assert!(path.exists());
        assert!(finish(&path, &pending.update, Err(Error::UserRefused), false).is_err());
        assert!(path.exists());
        assert!(finish(&path, &pending.update, Err(Error::UserRefused), true).is_err());
        assert!(!path.exists());
    }
}
