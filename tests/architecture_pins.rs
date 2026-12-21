//! Drift checks for `ARCHITECTURE.md` and `docs/architecture/`: the codemap has a row for every `src/*.rs` and
//! `tests/*.rs` file, the feature table names the `Cargo.toml` features, and a sequence participant tagged
//! `[module]` names a real `src/` module.

#![expect(
    clippy::expect_used,
    reason = "a failing test should panic with its cause"
)]

use std::collections::BTreeSet;
use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).expect(path)
}

/// File names (without extension) of `dir/*.rs`.
fn rust_files(dir: &str) -> BTreeSet<String> {
    fs::read_dir(dir)
        .expect(dir)
        .filter_map(|e| {
            let name = e.expect("entry").file_name().to_string_lossy().into_owned();
            name.strip_suffix(".rs").map(str::to_owned)
        })
        .collect()
}

/// First-cell paths (`` `dir/name.rs` ``) of the table rows in `ARCHITECTURE.md` under `dir/`.
fn codemap(dir: &str) -> BTreeSet<String> {
    let prefix = format!("| `{dir}/");
    read("ARCHITECTURE.md")
        .lines()
        .filter_map(|l| l.strip_prefix(&prefix))
        .filter_map(|l| l.split('`').next())
        .filter_map(|p| p.strip_suffix(".rs").map(str::to_owned))
        .collect()
}

#[test]
fn codemap_lists_every_source_file() {
    assert_eq!(codemap("src"), rust_files("src"));
}

#[test]
fn codemap_lists_every_test_file() {
    assert_eq!(codemap("tests"), rust_files("tests"));
}

#[test]
fn feature_table_matches_cargo_features() {
    let cargo = read("Cargo.toml");
    let section = cargo
        .split("[features]")
        .nth(1)
        .and_then(|s| s.split("\n[").next())
        .expect("features section");
    let declared: BTreeSet<String> = section
        .lines()
        .filter(|l| !l.starts_with('#') && l.contains(" = ["))
        .filter_map(|l| l.split(" = ").next())
        .filter(|n| *n != "default")
        .map(str::to_owned)
        .collect();
    let documented: BTreeSet<String> = read("ARCHITECTURE.md")
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .map(str::to_owned)
        .filter(|n| declared.contains(n))
        .collect();
    assert!(!declared.is_empty());
    assert_eq!(documented, declared);
}

fn pages() -> Vec<String> {
    let mut found = vec!["docs/architecture/second-factor.md".to_owned()];
    for entry in fs::read_dir("docs/architecture/flows").expect("flows") {
        found.push(entry.expect("entry").path().to_string_lossy().into_owned());
    }
    found
}

#[test]
fn flow_pages_are_dated_and_name_real_modules() {
    let modules = rust_files("src");
    for page in pages() {
        let text = read(&page);
        assert!(
            text.contains("Reviewed against the code on 20"),
            "{page}: no review date"
        );
        for line in text
            .lines()
            .filter(|l| l.trim_start().starts_with("participant "))
        {
            if let Some(tag) = line.split_once(" as ").map(|(_, t)| t.trim())
                && let Some(name) = tag.strip_suffix(" [module]")
            {
                assert!(modules.contains(name), "{page}: no module {name}");
            }
        }
    }
}
