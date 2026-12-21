//! Drift check for the context map in `ARCHITECTURE.md`: every `src/` module is owned by exactly one context,
//! every listed module exists, and an `identity` module imports nothing from `factors` or `sessions`.

#![expect(
    clippy::expect_used,
    reason = "a failing test should panic with its cause"
)]

use std::collections::BTreeMap;
use std::fs;

fn contexts() -> BTreeMap<String, Vec<String>> {
    let doc = fs::read_to_string("ARCHITECTURE.md").expect("ARCHITECTURE.md");
    let start = doc
        .split("<!-- context-map:start -->")
        .nth(1)
        .expect("start marker");
    let table = start
        .split("<!-- context-map:end -->")
        .next()
        .expect("end marker");
    table
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Context") && !l.starts_with("| ---"))
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let mods = cells[2]
                .split(',')
                .map(|m| m.trim().trim_matches('`').to_owned())
                .collect();
            (cells[1].to_owned(), mods)
        })
        .collect()
}

/// The module's source without comment lines (docs may name other modules).
fn code_of(module: &str) -> String {
    let text = fs::read_to_string(format!("src/{module}.rs")).expect("module");
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_module_is_in_exactly_one_context() {
    let map = contexts();
    let mut owned: Vec<&String> = map.values().flatten().collect();
    owned.sort();
    let mut files: Vec<String> = fs::read_dir("src")
        .expect("src")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter_map(|n| n.strip_suffix(".rs").map(str::to_owned))
        .filter(|n| n != "lib")
        .collect();
    files.sort();
    assert_eq!(owned.into_iter().cloned().collect::<Vec<_>>(), files);
}

#[test]
fn identity_imports_neither_factors_nor_sessions() {
    let map = contexts();
    let outside: Vec<&String> = map
        .iter()
        .filter(|(c, _)| *c != "identity")
        .flat_map(|(_, m)| m)
        .collect();
    for module in &map["identity"] {
        let text = code_of(module);
        for other in &outside {
            for form in [format!("crate::{other}"), format!("super::{other}")] {
                assert!(
                    !text.contains(&form),
                    "identity module {module} uses {form}"
                );
            }
        }
    }
}

#[test]
fn sessions_do_not_import_factors() {
    let map = contexts();
    for module in &map["sessions"] {
        let text = code_of(module);
        for other in &map["factors"] {
            assert!(
                !text.contains(&format!("crate::{other}")),
                "{module} uses factors::{other}"
            );
        }
    }
}
