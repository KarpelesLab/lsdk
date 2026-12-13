//! Review an app replacement before starting any HSM session.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{Application, Manager};
use crate::hsm::HsmEvent;
use crate::os::{InstalledApp, OsVersion};
use crate::{Device, Error, Result, Transport};

/// Ordered operations for updating a catalog app, including any installed
/// dependents and changed or missing parents. A preview contains no HSM commands.
/// [`Manager::apply_app_update`] checks the plan against fresh metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdatePlan {
    pub name: String,
    pub target_id: u32,
    pub firmware: String,
    pub provider: u32,
    /// Dependents first.
    pub remove: Vec<String>,
    /// Dependencies first.
    pub install: Vec<String>,
    /// Current app hashes, in removal order.
    pub old_hashes: Vec<String>,
    /// Replacement app hashes, in installation order.
    pub new_hashes: Vec<String>,
    /// Replacement versions, in installation order.
    pub versions: Vec<String>,
}

type Apps = BTreeMap<String, Application>;

fn index(apps: Vec<Application>) -> Result<Apps> {
    let mut map = Apps::new();
    for app in apps {
        let key = app.version_name.to_ascii_lowercase();
        if key.trim().is_empty() || map.insert(key.clone(), app).is_some() {
            return Err(Error::InvalidResponse(format!(
                "ambiguous catalog name {key:?}"
            )));
        }
    }
    Ok(map)
}

fn parent(a: &Application) -> Result<Option<String>> {
    match a
        .parent_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
    {
        Some(name) => Ok(Some(name.to_ascii_lowercase())),
        None if a.parent.is_some_and(|id| id != 0) => Err(Error::InvalidResponse(format!(
            "unresolved dependency of {}",
            a.version_name
        ))),
        None => Ok(None),
    }
}

fn ordered(apps: &Apps, mut pending: BTreeSet<String>) -> Result<Vec<Application>> {
    let mut result = Vec::new();
    while !pending.is_empty() {
        let mut ready = Vec::new();
        for name in &pending {
            let app = &apps[name];
            if parent(app)?.is_none_or(|p| !pending.contains(&p)) {
                ready.push(name.clone());
            }
        }
        if ready.is_empty() {
            return Err(Error::InvalidResponse("cyclic app dependencies".into()));
        }
        for name in ready {
            pending.remove(&name);
            result.push(apps[&name].clone());
        }
    }
    Ok(result)
}

struct Resolved {
    name: String,
    remove: Vec<Application>,
    install: Vec<Application>,
}

fn resolve(name: &str, old: &Apps, latest: &Apps) -> Result<Resolved> {
    let name = name.to_ascii_lowercase();
    let current = old
        .get(&name)
        .ok_or_else(|| Error::NotFound(format!("{name} is not installed")))?;
    let lookup = |key: &str| {
        latest
            .get(key)
            .ok_or_else(|| Error::NotFound(format!("cannot reinstall {key} on this firmware")))
    };
    let mut replace = BTreeSet::new();
    let mut pending = vec![name.clone()];
    while let Some(key) = pending.pop() {
        let next = lookup(&key)?;
        if !replace.insert(key.clone()) {
            continue;
        }
        if [
            &next.hash,
            &next.firmware,
            &next.perso,
            &next.firmware_key,
            &next.delete_key,
        ]
        .iter()
        .any(|s| s.trim().is_empty())
        {
            return Err(Error::InvalidResponse(format!(
                "incomplete installation metadata for {key}"
            )));
        }
        if let Some(installed) = old.get(&key) {
            if [
                &installed.delete,
                &installed.delete_key,
                &installed.perso,
                &installed.hash,
            ]
            .iter()
            .any(|s| s.trim().is_empty())
            {
                return Err(Error::InvalidResponse(format!(
                    "incomplete removal metadata for {key}"
                )));
            }
            if key == name && installed.hash.eq_ignore_ascii_case(&next.hash) {
                return Err(Error::App(format!("{name} is already up to date")));
            }
            for (child, app) in old {
                if parent(app)?.as_ref() == Some(&key) {
                    pending.push(child.clone());
                }
            }
        }
        if let Some(p) = parent(next)? {
            let candidate = lookup(&p)?;
            if old
                .get(&p)
                .is_none_or(|a| !a.hash.eq_ignore_ascii_case(&candidate.hash))
            {
                pending.push(p);
            }
        }
    }
    let removals = replace
        .iter()
        .filter(|k| old.contains_key(*k))
        .cloned()
        .collect();
    let mut remove = ordered(old, removals)?;
    remove.reverse();
    Ok(Resolved {
        name: current.version_name.clone(),
        remove,
        install: ordered(latest, replace)?,
    })
}

impl Resolved {
    fn preview(&self, os: &OsVersion) -> AppUpdatePlan {
        AppUpdatePlan {
            name: self.name.clone(),
            target_id: os.target_id,
            firmware: os.version(),
            provider: os.provider_id(),
            remove: self.remove.iter().map(|a| a.version_name.clone()).collect(),
            install: self
                .install
                .iter()
                .map(|a| a.version_name.clone())
                .collect(),
            old_hashes: self.remove.iter().map(|a| a.hash.clone()).collect(),
            new_hashes: self.install.iter().map(|a| a.hash.clone()).collect(),
            versions: self.install.iter().map(|a| a.version.clone()).collect(),
        }
    }
}

fn installed_metadata(
    installed: &[InstalledApp],
    metadata: Vec<Option<Application>>,
) -> Result<Apps> {
    if metadata.len() != installed.len() {
        return Err(Error::InvalidResponse(
            "incomplete installed app catalog".into(),
        ));
    }
    let mut apps = Vec::new();
    for (actual, catalog) in installed.iter().zip(metadata) {
        let entry = catalog
            .filter(|a| {
                a.hash.eq_ignore_ascii_case(&actual.hash)
                    && a.version_name.eq_ignore_ascii_case(&actual.name)
            })
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "cannot verify dependencies of installed app {}",
                    actual.name
                ))
            })?;
        apps.push(entry);
    }
    index(apps)
}

impl Manager {
    async fn resolve_update<T: Transport>(
        &self,
        device: &Device<T>,
        name: &str,
    ) -> Result<(OsVersion, Resolved)> {
        if !device.is_on_dashboard().await? {
            return Err(Error::DashboardExpected);
        }
        let os = device.get_version().await?;
        let installed = device.list_apps().await?;
        if !installed.iter().any(|a| a.name.eq_ignore_ascii_case(name)) {
            return Err(Error::NotFound(format!("{name} is not installed")));
        }
        // Use the installed versions' actual deletion keys and dependency
        // graph, which may differ from those of the current releases.
        let hashes: Vec<_> = installed.iter().map(|a| a.hash.clone()).collect();
        let old = installed_metadata(&installed, self.api.get_apps_by_hash(&hashes).await?)?;
        let latest = index(self.catalog(&os).await?)?;
        Ok((os, resolve(name, &old, &latest)?))
    }

    /// Preview removals and replacements. Requires approval to list apps.
    pub async fn plan_app_update<T: Transport>(
        &self,
        device: &Device<T>,
        name: &str,
    ) -> Result<AppUpdatePlan> {
        let (os, plan) = self.resolve_update(device, name).await?;
        Ok(plan.preview(&os))
    }

    /// Re-read the installed apps and catalog before executing the approved
    /// plan. Stops at the first failure and reports completed operations.
    /// Device changes are not transactional. Refresh the app list after errors.
    pub async fn apply_app_update<T: Transport>(
        &self,
        device: &Device<T>,
        plan: &AppUpdatePlan,
        on_event: &mut dyn FnMut(&str, HsmEvent),
    ) -> Result<()> {
        let (os, fresh) = self.resolve_update(device, &plan.name).await?;
        if fresh.preview(&os) != *plan {
            return Err(Error::InvalidInput(
                "app update plan changed, review a fresh preview".into(),
            ));
        }
        let mut completed = Vec::new();
        for (install, apps) in [(false, fresh.remove), (true, fresh.install)] {
            let action = if install { "install" } else { "remove" };
            for app in apps {
                let label = format!("{action} {}", app.version_name);
                let mut cb = |ev| on_event(&label, ev);
                let result = if install {
                    self.install_app(device, &os, &app, &mut cb).await
                } else {
                    self.uninstall_app(device, &os, &app, &mut cb).await
                };
                result.map_err(|e| partial(&label, &completed, e))?;
                completed.push(label);
            }
        }
        Ok(())
    }
}

fn partial(label: &str, completed: &[String], err: Error) -> Error {
    let done = if completed.is_empty() {
        "none".to_owned()
    } else {
        completed.join(", ")
    };
    Error::App(format!(
        "could not confirm {label} ({err}). Completed operations: {done}. Refresh installed apps before retrying."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, hash: &str, parent: Option<&str>) -> Application {
        serde_json::from_value(serde_json::json!({
            "versionId": 1, "versionName": name, "version": "1", "hash": hash,
            "parentName": parent, "perso": "p", "firmware": "f", "firmwareKey": "k",
            "delete": "d", "deleteKey": "dk"
        }))
        .unwrap()
    }

    #[test]
    fn dependencies_are_removed_and_reinstalled_in_order() {
        let old = index(vec![
            app("A", "a1", None),
            app("B", "b1", Some("A")),
            app("C", "c1", Some("B")),
        ])
        .unwrap();
        let mut latest = old.clone();
        latest.insert("a".into(), app("A", "a2", Some("D")));
        latest.insert("d".into(), app("D", "d1", None));
        let resolved = resolve("a", &old, &latest).unwrap();
        let names =
            |list: Vec<Application>| list.into_iter().map(|a| a.version_name).collect::<Vec<_>>();
        assert_eq!(names(resolved.remove), ["C", "B", "A"]);
        assert_eq!(names(resolved.install), ["D", "A", "B", "C"]);
        latest.remove("c");
        assert!(resolve("A", &old, &latest).is_err());
    }

    #[test]
    fn reject_invalid_plans_before_any_removal() {
        let old = index(vec![app("App", "old", None)]).unwrap();
        assert!(resolve("App", &old, &old).is_err());
        assert!(index(vec![app("app", "a", None), app("App", "b", None)]).is_err());
        let mut latest = index(vec![app("App", "new", Some("Missing"))]).unwrap();
        assert!(resolve("App", &old, &latest).is_err());
        latest.insert("missing".into(), app("Missing", "parent", Some("App")));
        assert!(resolve("App", &old, &latest).is_err());
        latest.insert("missing".into(), app("Missing", "parent", None));
        latest.get_mut("app").unwrap().firmware_key.clear();
        assert!(resolve("App", &old, &latest).is_err());
        let err = partial(
            "install App",
            &["remove App".to_string()],
            Error::Disconnected,
        );
        assert!(err.to_string().contains("Completed operations: remove App"));
    }
}
