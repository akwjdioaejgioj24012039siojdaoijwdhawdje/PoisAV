//! Installer helpers behind `poisav service install` and `poisav service
//! uninstall --purge`: setting install-time options in `config.toml`, and
//! removing PoisAV's data on uninstall without losing quarantined files by
//! accident.

use std::path::{Path, PathBuf};

use poisav_decoys::DecoyManager;

/// Settings an installer may pass (the MSI's `WATCHONLYDAYS` and
/// `DECOYFOLDERS`). Empty text means "leave the config as it is".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallSettings {
    pub watch_only_days: Option<u32>,
    pub decoy_folders: Option<Vec<String>>,
}

impl InstallSettings {
    /// Parses the raw texts. Folders are separated by `;`.
    pub fn parse(days: Option<&str>, folders: Option<&str>) -> Result<Self, String> {
        let days = match days.map(str::trim).filter(|d| !d.is_empty()) {
            None => None,
            Some(d) => Some(d.parse::<u32>().map_err(|_| {
                format!("the watch-only trial length must be a whole number of days, not {d:?}")
            })?),
        };
        let folders = folders.map(str::trim).filter(|f| !f.is_empty()).map(|f| {
            f.split(';')
                .map(|p| p.trim().trim_matches('"').to_string())
                .filter(|p| !p.is_empty())
                .collect()
        });
        Ok(InstallSettings {
            watch_only_days: days,
            decoy_folders: folders,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.watch_only_days.is_none() && self.decoy_folders.is_none()
    }

    /// The `(key, TOML value)` pairs to write.
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if let Some(d) = self.watch_only_days {
            out.push(("watch_only_days", d.to_string()));
        }
        if let Some(f) = &self.decoy_folders {
            let array = toml::Value::Array(f.iter().cloned().map(toml::Value::String).collect());
            out.push(("decoy_folders", array.to_string()));
        }
        out
    }
}

/// `line` sets `key` (`key = ...`), or is the commented sample of it
/// (`# key = ...`). Returns `Some(true)` for an active line.
fn sets_key(line: &str, key: &str) -> Option<bool> {
    let t = line.trim_start();
    let (active, rest) = match t.strip_prefix('#') {
        Some(r) => (false, r.trim_start()),
        None => (true, t),
    };
    let after = rest.strip_prefix(key)?;
    after.trim_start().starts_with('=').then_some(active)
}

/// Sets keys in config text, keeping every comment. An existing line for
/// the key is replaced; failing that, its commented sample line; failing
/// that, the key is added at the end.
pub fn set_config_keys(text: &str, pairs: &[(&str, String)]) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    for (key, value) in pairs {
        let new = format!("{key} = {value}");
        let active = lines.iter().position(|l| sets_key(l, key) == Some(true));
        let sample = lines.iter().position(|l| sets_key(l, key) == Some(false));
        match active.or(sample) {
            Some(i) => lines[i] = new,
            None => lines.push(new),
        }
    }
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

/// What [`purge`] did.
#[derive(Debug, Default)]
pub struct PurgeReport {
    /// Decoys deleted (their contents still matched the registry).
    pub decoys_removed: Vec<PathBuf>,
    /// Decoys left on disk because they changed.
    pub decoys_kept: Vec<PathBuf>,
    /// Files and folders deleted from the data folder.
    pub removed: Vec<PathBuf>,
    /// Kept on purpose (the quarantine vault).
    pub kept: Vec<PathBuf>,
    /// Things that went wrong; the rest still went ahead.
    pub problems: Vec<String>,
}

fn same(a: &Path, b: &Path) -> bool {
    let n = |p: &Path| {
        std::path::absolute(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    n(a) == n(b)
}

/// Whether deleting `path` would delete a quarantine vault: the configured one,
/// or any folder with a vault key in it (the configured path is only the default
/// if the config could not be read). Links are not followed.
fn holds_vault(path: &Path, vault_dir: &Path) -> bool {
    if same(path, vault_dir) || vault_dir.ancestors().skip(1).any(|a| same(a, path)) {
        return true;
    }
    if !path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return false;
    }
    path.join(poisav_vault::KEY_FILE).exists()
        || std::fs::read_dir(path)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| holds_vault(&e.path(), vault_dir))
}

/// The decoy list `uninstall --purge` may delete files from: only one inside the
/// data folder, and only when that folder's config could be trusted (see
/// `poisav_service::acl::config_trust_problem`). A list anywhere else could have
/// been written by anyone, naming any file.
pub fn purge_registry<'a>(
    config_trusted: bool,
    registry: &'a Path,
    data_dir: &Path,
) -> Option<&'a Path> {
    let inside = std::path::absolute(registry)
        .ok()
        .zip(std::path::absolute(data_dir).ok())
        .is_some_and(|(r, d)| r.starts_with(d));
    (config_trusted && inside).then_some(registry)
}

/// Removes PoisAV's data: first the decoys listed in `registry` whose
/// contents are unchanged (none if `registry` is `None`, because the list
/// can't be trusted), then everything in `data_dir` except `vault_dir`
/// (unless `remove_vault`). The data folder itself goes once it is empty.
/// It never stops at the first problem: everything it can remove, it does.
pub fn purge(
    data_dir: &Path,
    registry: Option<&Path>,
    vault_dir: &Path,
    remove_vault: bool,
) -> PurgeReport {
    let mut report = PurgeReport::default();
    if let Some(registry) = registry.filter(|r| r.exists()) {
        match DecoyManager::open(registry).and_then(|mut m| m.remove_all()) {
            Ok(r) => {
                report.decoys_removed = r.removed;
                report.decoys_kept = r.kept_modified;
            }
            Err(e) => report.problems.push(format!("removing decoys: {e}")),
        }
    }
    let entries = match std::fs::read_dir(data_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return report,
        Err(e) => {
            report.problems.push(format!("{}: {e}", data_dir.display()));
            return report;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !remove_vault && holds_vault(&path, vault_dir) {
            report.kept.push(path);
            continue;
        }
        let result = match entry.file_type() {
            Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
            _ => std::fs::remove_file(&path),
        };
        match result {
            Ok(()) => report.removed.push(path),
            Err(e) => report.problems.push(format!("{}: {e}", path.display())),
        }
    }
    if remove_vault && vault_dir.exists() && !vault_dir.starts_with(data_dir) {
        report.problems.push(format!(
            "the quarantine vault {} is outside {}; remove it by hand if you want it gone",
            vault_dir.display(),
            data_dir.display()
        ));
    }
    let empty = std::fs::read_dir(data_dir).is_ok_and(|mut rd| rd.next().is_none());
    if empty {
        if let Err(e) = std::fs::remove_dir(data_dir) {
            report.problems.push(format!("{}: {e}", data_dir.display()));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use poisav_service::config::Config;

    const SAMPLE: &str =
        "# comment\nwatch_only_days = 7\n# decoy_folders = ['C:\\x']\nreport_opens = false\n";

    #[test]
    fn parses_installer_properties() {
        assert!(InstallSettings::parse(Some(""), Some("  "))
            .unwrap()
            .is_empty());
        assert!(InstallSettings::parse(None, None).unwrap().is_empty());
        let s = InstallSettings::parse(Some("3"), Some(r#"C:\A; "D:\B c" ;"#)).unwrap();
        assert_eq!(s.watch_only_days, Some(3));
        assert_eq!(
            s.decoy_folders,
            Some(vec![r"C:\A".to_string(), r"D:\B c".to_string()])
        );
        assert!(InstallSettings::parse(Some("seven"), None).is_err());
        assert!(InstallSettings::parse(Some("-1"), None).is_err());
    }

    #[test]
    fn replaces_keys_and_keeps_comments() {
        let s =
            InstallSettings::parse(Some("0"), Some(r"C:\Shares\Finance;D:\HR's files")).unwrap();
        let out = set_config_keys(SAMPLE, &s.pairs());
        assert!(out.contains("# comment"));
        assert!(out.contains("watch_only_days = 0"));
        assert!(!out.contains("watch_only_days = 7"));
        assert!(
            !out.contains("# decoy_folders"),
            "the sample line became the setting"
        );
        let c = Config::parse(&out, Path::new(r"C:\ProgramData\PoisAV")).unwrap();
        assert_eq!(c.watch_only_days, 0);
        assert_eq!(
            c.decoy_folders,
            vec![
                PathBuf::from(r"C:\Shares\Finance"),
                PathBuf::from(r"D:\HR's files")
            ]
        );
        assert!(!c.report_opens);
    }

    #[test]
    fn adds_missing_keys_and_doesnt_confuse_similar_names() {
        let text = "watch_only = false\n";
        let out = set_config_keys(text, &[("watch_only_days", "2".into())]);
        assert!(out.contains("watch_only = false"));
        assert!(out.contains("watch_only_days = 2"));
        let c = Config::parse(&out, Path::new(r"C:\x")).unwrap();
        assert_eq!(c.watch_only, Some(false));
        assert_eq!(c.watch_only_days, 2);
    }

    #[test]
    fn the_shipped_sample_takes_installer_settings() {
        let s = InstallSettings::parse(Some("14"), Some(r"C:\Users\Public\Documents")).unwrap();
        let out = set_config_keys(crate::admin::DEFAULT_CONFIG, &s.pairs());
        let c = Config::parse(&out, Path::new(r"C:\ProgramData\PoisAV")).unwrap();
        assert_eq!(c.watch_only_days, 14);
        assert_eq!(
            c.decoy_folders,
            vec![PathBuf::from(r"C:\Users\Public\Documents")]
        );
    }

    /// A data folder like the service's, with decoys in another folder.
    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, Vec<PathBuf>) {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("PoisAV");
        let docs = root.path().join("Docs");
        std::fs::create_dir_all(data.join("Logs")).unwrap();
        std::fs::create_dir_all(data.join("Quarantine")).unwrap();
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::write(data.join("config.toml"), "").unwrap();
        std::fs::write(data.join("Logs").join("poisav-2026-12-02.jsonl"), "{}").unwrap();
        std::fs::write(data.join("Quarantine").join("item.bin"), "evidence").unwrap();
        std::fs::write(docs.join("mine.txt"), "the user's own file").unwrap();
        let registry = data.join("decoys.json");
        let mut m = DecoyManager::open(&registry).unwrap().with_seed(7);
        m.plant(&docs, 3).unwrap();
        let decoys = m.list().iter().map(|d| d.path.clone()).collect();
        (root, data, docs, registry, decoys)
    }

    #[test]
    fn purge_keeps_the_vault_and_changed_decoys() {
        let (_root, data, docs, registry, decoys) = setup();
        std::fs::write(&decoys[0], "someone saved real data here").unwrap();
        let r = purge(&data, Some(&registry), &data.join("Quarantine"), false);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.decoys_removed.len(), 2);
        assert_eq!(r.decoys_kept, vec![decoys[0].clone()]);
        assert!(decoys[0].exists() && !decoys[1].exists() && !decoys[2].exists());
        assert!(
            docs.join("mine.txt").exists(),
            "the user's files are never touched"
        );
        let left: Vec<_> = std::fs::read_dir(&data)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["Quarantine"]);
        assert!(data.join("Quarantine").join("item.bin").exists());
    }

    #[test]
    fn purge_keeps_a_vault_nested_in_another_folder() {
        let (_root, data, _docs, registry, _decoys) = setup();
        let vault = data.join("Store").join("Quarantine");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(vault.join("item.bin"), "evidence").unwrap();
        let r = purge(&data, Some(&registry), &vault, false);
        assert!(vault.join("item.bin").exists());
        assert!(r.kept.contains(&data.join("Store")), "{:?}", r.kept);
    }

    #[test]
    fn purge_keeps_a_vault_it_was_not_told_about() {
        // The config could not be read, so the caller fell back to the default
        // vault path, but the real vault is somewhere else in the data folder.
        let (_root, data, _docs, registry, _decoys) = setup();
        let vault = data.join("Store").join("MyVault");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(vault.join("vault.key"), "key").unwrap();
        let r = purge(&data, Some(&registry), &data.join("Quarantine"), false);
        assert!(vault.join("vault.key").exists(), "{:?}", r.removed);
    }

    #[test]
    fn purge_with_remove_vault_removes_the_data_folder() {
        let (_root, data, docs, registry, _decoys) = setup();
        let r = purge(&data, Some(&registry), &data.join("Quarantine"), true);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert!(!data.exists());
        assert_eq!(
            std::fs::read_dir(&docs).unwrap().count(),
            1,
            "only mine.txt"
        );
    }

    #[test]
    fn the_decoy_list_is_used_only_from_a_trusted_data_folder() {
        let data = Path::new("C:/ProgramData/PoisAV");
        let inside = Path::new("C:/ProgramData/PoisAV/decoys.json");
        let outside = Path::new("D:/Shared/decoys.json");
        assert_eq!(purge_registry(true, inside, data), Some(inside));
        assert_eq!(purge_registry(false, inside, data), None);
        assert_eq!(purge_registry(true, outside, data), None);
    }

    #[test]
    fn purge_without_a_trusted_decoy_list_leaves_decoys_alone() {
        let (_root, data, _docs, _registry, decoys) = setup();
        let r = purge(&data, None, &data.join("Quarantine"), false);
        assert!(r.decoys_removed.is_empty());
        assert!(
            decoys.iter().all(|d| d.exists()),
            "nothing outside is deleted"
        );
        assert!(
            !data.join("Logs").exists(),
            "the data folder is still purged"
        );
    }

    #[test]
    fn purge_of_a_missing_folder_does_nothing() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("none");
        let r = purge(
            &data,
            Some(&data.join("decoys.json")),
            &data.join("Quarantine"),
            false,
        );
        assert!(r.problems.is_empty() && r.removed.is_empty());
    }
}
