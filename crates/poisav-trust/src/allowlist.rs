//! Allowlist rules: programs that may touch decoys without an alarm.
//!
//! Every rule needs both a **signer** and a **path pattern**. A rule that names only
//! a program ("explorer.exe") is refused when the file is loaded, because anyone
//! can name their malware explorer.exe and put it in Downloads.

use globset::{GlobBuilder, GlobMatcher};
use serde::Deserialize;

use crate::signature::SignatureStatus;

/// The built-in allowlist, shipped with PoisAV.
pub const DEFAULT_ALLOWLIST: &str = include_str!("../default-allowlist.toml");

/// Why an allowlist file was refused.
#[derive(Debug, thiserror::Error)]
pub enum AllowlistError {
    /// Not valid TOML, or a required field (`name`, `signers`, `path`) is missing.
    #[error("allowlist is not valid: {0}")]
    Parse(#[from] toml::de::Error),
    /// A rule is missing a signer, or has a path pattern that is effectively
    /// name-only.
    #[error("allowlist rule \"{rule}\" is not allowed: {problem}")]
    BadRule {
        /// The rule's name.
        rule: String,
        /// What's wrong with it.
        problem: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, rename = "rule")]
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    name: String,
    signers: Vec<String>,
    path: String,
}

/// One loaded rule.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Human-readable name, shown in reasons.
    pub name: String,
    /// Accepted signer names (subject of the leaf certificate), compared exactly.
    pub signers: Vec<String>,
    /// The path pattern after expanding environment variables.
    pub pattern: String,
    matcher: GlobMatcher,
}

impl Rule {
    /// True if `path` with `signature` satisfies this rule.
    pub fn matches(&self, path: &str, signature: &SignatureStatus) -> bool {
        let Some(signer) = signature.signer() else {
            return false;
        };
        self.signers.iter().any(|s| s == signer) && self.matcher.is_match(glob_path(path))
    }
}

/// A set of rules.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    rules: Vec<Rule>,
}

impl Allowlist {
    /// The built-in allowlist, with `%VARIABLES%` taken from the environment.
    pub fn default_rules() -> Self {
        Self::parse(DEFAULT_ALLOWLIST, |name| std::env::var(name).ok())
            .expect("the built-in allowlist is valid")
    }

    /// Parses TOML. `env` resolves `%NAME%` placeholders in path patterns.
    pub fn parse(text: &str, env: impl Fn(&str) -> Option<String>) -> Result<Self, AllowlistError> {
        let file: File = toml::from_str(text)?;
        let rules = file
            .rules
            .into_iter()
            .map(|raw| build_rule(raw, &env))
            .collect::<Result<_, _>>()?;
        Ok(Allowlist { rules })
    }

    /// The first rule that `path` with `signature` satisfies.
    pub fn find(&self, path: &str, signature: &SignatureStatus) -> Option<&Rule> {
        self.rules.iter().find(|r| r.matches(path, signature))
    }

    /// All rules.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Adds `other`'s rules after these (for an extra allowlist set by policy).
    pub fn extend(&mut self, other: Allowlist) {
        self.rules.extend(other.rules);
    }
}

fn build_rule(raw: RawRule, env: &impl Fn(&str) -> Option<String>) -> Result<Rule, AllowlistError> {
    let bad = |problem: &str| AllowlistError::BadRule {
        rule: raw.name.clone(),
        problem: problem.to_string(),
    };
    if raw.signers.iter().all(|s| s.trim().is_empty()) {
        return Err(bad(
            "it has no signer; every rule needs a signer and a path",
        ));
    }
    let expanded =
        expand_env(&raw.path, env).map_err(|v| bad(&format!("unknown variable %{v}%")))?;
    let pattern = glob_path(&expanded);
    // Must start with a literal drive (or share) and a literal first folder, so a
    // rule can't become "any file called X anywhere".
    let bytes = pattern.as_bytes();
    let drive_ok =
        bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
    let unc_ok = pattern.starts_with("//");
    if !(drive_ok || unc_ok) {
        return Err(bad(
            "its path must be a full path starting with a drive letter; a program name alone is not enough",
        ));
    }
    let rest = if drive_ok {
        &pattern[3..]
    } else {
        &pattern[2..]
    };
    let first = rest.split('/').next().unwrap_or("");
    if first.is_empty() || first.contains(['*', '?', '[', '{']) || !rest.contains('/') {
        return Err(bad(
            "its path must name a specific folder, not a wildcard right under the drive",
        ));
    }
    let matcher = GlobBuilder::new(&pattern)
        .case_insensitive(true)
        .literal_separator(true)
        .build()
        .map_err(|e| bad(&format!("bad path pattern: {e}")))?
        .compile_matcher();
    Ok(Rule {
        name: raw.name,
        signers: raw.signers,
        pattern: expanded,
        matcher,
    })
}

/// Replaces `%NAME%` with its value.
fn expand_env(s: &str, env: &impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%').ok_or_else(|| after.to_string())?;
        let name = &after[..end];
        out.push_str(&env(name).ok_or_else(|| name.to_string())?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Paths and patterns are compared with forward slashes (a backslash is an escape
/// character in glob syntax) and without the `\\?\` prefix.
fn glob_path(p: &str) -> String {
    let p = p.strip_prefix(r"\\?\").unwrap_or(p);
    p.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::SignatureSource;

    fn env(name: &str) -> Option<String> {
        match name {
            "SystemRoot" => Some(r"C:\Windows".into()),
            "ProgramFiles" => Some(r"C:\Program Files".into()),
            "ProgramData" => Some(r"C:\ProgramData".into()),
            _ => None,
        }
    }

    fn signed(by: &str) -> SignatureStatus {
        SignatureStatus::Signed {
            signer: by.into(),
            source: SignatureSource::Catalog,
            revocation_unchecked: false,
        }
    }

    #[test]
    fn extend_adds_rules_after_existing_ones() {
        let mut list = Allowlist::parse("", |_| None).unwrap();
        let extra = Allowlist::parse(
            "[[rule]]\nname = \"backup\"\nsigners = [\"Backup Co\"]\npath = 'C:\\Program Files\\Backup\\agent.exe'\n",
            |_| None,
        )
        .unwrap();
        list.extend(extra);
        assert_eq!(list.rules().len(), 1);
        assert!(list
            .find(r"C:\Program Files\Backup\agent.exe", &signed("Backup Co"))
            .is_some());
    }

    #[test]
    fn default_allowlist_loads_and_matches_explorer() {
        let list = Allowlist::parse(DEFAULT_ALLOWLIST, env).unwrap();
        let rule = list
            .find(r"C:\WINDOWS\explorer.exe", &signed("Microsoft Windows"))
            .unwrap();
        assert_eq!(rule.name, "Windows Explorer");
        assert!(list
            .find(
                r"C:\Windows\System32\SearchProtocolHost.exe",
                &signed("Microsoft Windows")
            )
            .is_some());
        assert!(list
            .find(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe",
                &signed("Microsoft Windows Publisher")
            )
            .is_some());
    }

    /// Microsoft signs Defender's updates under either name (4.18.26110 came with the
    /// first). Without a match, PoisAV would freeze Defender when it scans a decoy.
    #[test]
    fn defender_matches_with_both_of_its_signers() {
        let list = Allowlist::parse(DEFAULT_ALLOWLIST, env).unwrap();
        for folder in [
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0",
            r"C:\Program Files\Windows Defender",
        ] {
            for signer in ["Microsoft Windows", "Microsoft Windows Publisher"] {
                let path = format!(r"{folder}\MsMpEng.exe");
                assert!(
                    list.find(&path, &signed(signer)).is_some(),
                    "{path} {signer}"
                );
            }
        }
    }

    #[test]
    fn right_path_wrong_or_no_signer_does_not_match() {
        let list = Allowlist::parse(DEFAULT_ALLOWLIST, env).unwrap();
        let path = r"C:\Windows\explorer.exe";
        assert!(list.find(path, &signed("Evil Corp")).is_none());
        assert!(list.find(path, &SignatureStatus::Unsigned).is_none());
    }

    #[test]
    fn right_signer_wrong_path_does_not_match() {
        let list = Allowlist::parse(DEFAULT_ALLOWLIST, env).unwrap();
        let s = signed("Microsoft Windows");
        assert!(list
            .find(r"C:\Users\pois\Downloads\explorer.exe", &s)
            .is_none());
        // `*` does not cross folders.
        assert!(list
            .find(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\x\y\MsMpEng.exe",
                &signed("Microsoft Windows Publisher")
            )
            .is_none());
    }

    #[test]
    fn name_only_rules_are_rejected() {
        for path in [
            "explorer.exe",
            "**/explorer.exe",
            r"C:\**\explorer.exe",
            r"C:\explorer.exe",
        ] {
            let text = format!(
                "[[rule]]\nname = \"x\"\nsigners = [\"Microsoft Windows\"]\npath = '{path}'\n"
            );
            let err = Allowlist::parse(&text, env).unwrap_err();
            assert!(
                matches!(err, AllowlistError::BadRule { .. }),
                "{path}: {err}"
            );
        }
    }

    #[test]
    fn missing_signer_or_path_is_rejected() {
        let no_path = "[[rule]]\nname = \"x\"\nsigners = [\"Microsoft Windows\"]\n";
        assert!(matches!(
            Allowlist::parse(no_path, env),
            Err(AllowlistError::Parse(_))
        ));
        let no_signer = "[[rule]]\nname = \"x\"\npath = 'C:\\Windows\\explorer.exe'\n";
        assert!(matches!(
            Allowlist::parse(no_signer, env),
            Err(AllowlistError::Parse(_))
        ));
        let empty_signer =
            "[[rule]]\nname = \"x\"\nsigners = [\"\"]\npath = 'C:\\Windows\\explorer.exe'\n";
        assert!(matches!(
            Allowlist::parse(empty_signer, env),
            Err(AllowlistError::BadRule { .. })
        ));
    }

    #[test]
    fn unknown_variable_is_rejected() {
        let text = "[[rule]]\nname = \"x\"\nsigners = [\"A\"]\npath = '%Nope%\\a.exe'\n";
        assert!(matches!(
            Allowlist::parse(text, env),
            Err(AllowlistError::BadRule { .. })
        ));
    }
}
