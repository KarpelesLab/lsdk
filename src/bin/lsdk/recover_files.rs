//! Private, no-overwrite storage for Recover files.
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use lsdk::recover::{ProviderBackup, RecoverConfig};
use lsdk::{Error, Result};
use serde::Serialize;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn write_json(file: &mut File, value: &impl Serialize) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    file.write_all(&bytes)?;
    file.sync_all()
}

pub fn save_config(path: &Path, conf: &RecoverConfig) -> Result<()> {
    conf.validate()?;
    let err = |e| Error::App(format!("{}: {e}", path.display()));
    let mut tmp = tempfile::NamedTempFile::new_in(parent(path)).map_err(err)?;
    write_json(tmp.as_file_mut(), conf).map_err(err)?;
    tmp.persist_noclobber(path).map_err(|e| err(e.error))?;
    Ok(())
}

pub struct Output {
    destination: PathBuf,
    files: BTreeMap<String, (File, File)>,
    staging: tempfile::TempDir,
}

fn check_new(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::App(format!("{}: {e}", path.display()))),
        Ok(_) => Err(Error::InvalidInput(format!(
            "{} already exists, choose a new backup directory",
            path.display()
        ))),
    }
}

impl Output {
    /// Reserve all six filenames before asking the device to export shares.
    pub fn prepare(path: &Path, conf: &RecoverConfig) -> Result<Self> {
        conf.validate()?;
        check_new(path)?;
        let err = |e| Error::App(format!("{}: {e}", path.display()));
        fs::create_dir_all(parent(path)).map_err(err)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".lsdk-shares-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let staging = builder.tempdir_in(parent(path)).map_err(err)?;
        let create = |file| {
            let mut opts = OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.write(true)
                .create_new(true)
                .open(staging.path().join(file))
                .map_err(err)
        };
        let mut files = BTreeMap::new();
        for p in &conf.providers {
            let backup = create(format!("{}.json", p.name))?;
            let delete = create(format!("Delete{}.json", p.name))?;
            files.insert(p.name.clone(), (backup, delete));
        }
        Ok(Self {
            destination: path.into(),
            files,
            staging,
        })
    }

    pub fn publish(mut self, backups: &[ProviderBackup]) -> Result<()> {
        for b in backups {
            let (mut share, mut delete) = self
                .files
                .remove(&b.provider)
                .ok_or_else(|| Error::InvalidInput("unexpected or duplicate provider".into()))?;
            write_json(&mut share, &b.backup_json())
                .and_then(|_| write_json(&mut delete, &b.delete_json()))
                .map_err(|e| Error::App(format!("failed to save {}: {e}", b.provider)))?;
        }
        if !self.files.is_empty() {
            return Err(Error::App("incomplete backup set".into()));
        }
        // Preserve a fully written set even if the destination has since been taken.
        let staging = self.staging.keep();
        check_new(&self.destination)
            .and_then(|_| {
                fs::rename(&staging, &self.destination).map_err(|e| Error::App(e.to_string()))
            })
            .map_err(|e| {
                Error::App(format!(
                    "{e}. Complete backup retained at {}",
                    staging.display()
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lsdk::recover::{ShareBackup, UserInfo};

    #[test]
    fn private_no_clobber_and_all_or_nothing_publication() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("conf.json");
        let dir = root.path().join("shares");
        let conf = RecoverConfig::generate(
            UserInfo {
                first_name: "Test".into(),
                last_name: "User".into(),
                birth: String::new(),
                city: String::new(),
            },
            "test",
        )
        .unwrap();
        save_config(&file, &conf).unwrap();
        let original = fs::read(&file).unwrap();
        assert!(save_config(&file, &conf).is_err());
        assert_eq!(fs::read(&file).unwrap(), original);

        let backups: Vec<_> = conf
            .providers
            .iter()
            .map(|p| ProviderBackup {
                provider: p.name.clone(),
                delete_public_key: "test".into(),
                backup: ShareBackup {
                    share: String::new(),
                    index: String::new(),
                    commitments: String::new(),
                    share_commit: String::new(),
                    hash: String::new(),
                    point: String::new(),
                    words_number: 24,
                },
            })
            .collect();
        let pending = Output::prepare(&dir, &conf).unwrap();
        assert!(!dir.exists());
        assert!(pending.publish(&backups[..1]).is_err());
        assert!(!dir.exists());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        Output::prepare(&dir, &conf)
            .unwrap()
            .publish(&backups)
            .unwrap();
        assert!(Output::prepare(&dir, &conf).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 6);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [
                file,
                dir.clone(),
                dir.join("Backup_1.json"),
                dir.join("DeleteBackup_1.json"),
            ] {
                assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
            }
        }
    }
}
