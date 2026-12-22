//! Checks the Group Policy template in `packaging/admx`: both files are
//! well-formed XML, every `$(string.X)` and `$(presentation.X)` the ADMX
//! uses exists in the ADML, and the registry values it writes are exactly
//! the ones `policy::apply` reads.

use std::collections::BTreeSet;
use std::path::PathBuf;

use poisav_service::policy::POLICY_KEY;

fn admx_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packaging/admx")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(admx_dir().join(rel)).unwrap_or_else(|e| panic!("reading {rel}: {e}"))
}

/// Ids defined by `<tag id="...">` in the ADML.
fn ids(doc: &roxmltree::Document, tag: &str) -> BTreeSet<String> {
    doc.descendants()
        .filter(|n| n.has_tag_name(tag))
        .filter_map(|n| n.attribute("id").map(str::to_string))
        .collect()
}

/// Every `$(kind.X)` reference in any attribute of the ADMX.
fn refs(doc: &roxmltree::Document, kind: &str) -> BTreeSet<String> {
    let prefix = format!("$({kind}.");
    doc.descendants()
        .flat_map(|n| {
            n.attributes()
                .map(|a| a.value().to_string())
                .collect::<Vec<_>>()
        })
        .filter_map(|v| {
            v.strip_prefix(&prefix)
                .and_then(|r| r.strip_suffix(')'))
                .map(str::to_string)
        })
        .collect()
}

#[test]
fn admx_and_adml_are_well_formed_and_consistent() {
    let admx_text = read("PoisAV.admx");
    let adml_text = read("en-US/PoisAV.adml");
    let admx = roxmltree::Document::parse(&admx_text).expect("PoisAV.admx is well-formed XML");
    let adml =
        roxmltree::Document::parse(&adml_text).expect("en-US/PoisAV.adml is well-formed XML");

    assert!(admx.root_element().has_tag_name("policyDefinitions"));
    assert!(adml
        .root_element()
        .has_tag_name("policyDefinitionResources"));

    let strings = ids(&adml, "string");
    for r in refs(&admx, "string") {
        assert!(strings.contains(&r), "ADML has no string {r}");
    }
    let presentations = ids(&adml, "presentation");
    for r in refs(&admx, "presentation") {
        assert!(presentations.contains(&r), "ADML has no presentation {r}");
    }

    // Each presentation control points at an element the ADMX defines.
    let element_ids: BTreeSet<String> = admx
        .descendants()
        .filter(|n| n.parent().is_some_and(|p| p.has_tag_name("elements")))
        .filter_map(|n| n.attribute("id").map(str::to_string))
        .collect();
    for n in adml
        .descendants()
        .filter(|n| n.attribute("refId").is_some())
    {
        let id = n.attribute("refId").unwrap();
        assert!(element_ids.contains(id), "ADMX has no element {id}");
    }
}

#[test]
fn admx_writes_exactly_the_values_the_service_reads() {
    let text = read("PoisAV.admx");
    let admx = roxmltree::Document::parse(&text).unwrap();
    let mut values = BTreeSet::new();
    for policy in admx.descendants().filter(|n| n.has_tag_name("policy")) {
        assert_eq!(policy.attribute("key"), Some(POLICY_KEY));
        assert_eq!(policy.attribute("class"), Some("Machine"));
        if let Some(v) = policy.attribute("valueName") {
            values.insert(v.to_string());
        }
        for e in policy
            .descendants()
            .filter(|n| n.attribute("valueName").is_some())
        {
            if e != policy {
                values.insert(e.attribute("valueName").unwrap().to_string());
            }
        }
    }
    let expected: BTreeSet<String> = [
        "WatchOnly",
        "WatchOnlyDays",
        "DecoyFolders",
        "ExtraAllowlist",
        "DisableAutostartCleanup",
        "LogRetentionDays",
        "ScanPrograms",
        "ClamdPort",
        "SnapshotHours",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(values, expected);
}
