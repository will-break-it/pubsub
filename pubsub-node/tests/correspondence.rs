//! The CIP correspondence table (`specs/018-cip-reference-node/correspondence.md`)
//! names, for every MUST of the CIP's Specification, the functions that
//! implement it and the tests that check it. These tests hold the table to
//! the code and to the CIP text in this repository: every name it gives is
//! a function in the file it names, every CIP line it cites holds a MUST,
//! and every MUST of the Specification is cited.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn table() -> String {
    read(&crate_dir().join("specs/018-cip-reference-node/correspondence.md"))
}

fn cip() -> String {
    read(&crate_dir().join("../docs/cip/README.md"))
}

/// The code spans of `text` written `PATH::NAME`, with PATH ending in
/// `.rs`.
fn named_functions(text: &str) -> Vec<(String, String)> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .filter_map(|span| {
            let (path, name) = span.split_once("::")?;
            let name_is_ident =
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            (std::path::Path::new(path)
                .extension()
                .is_some_and(|ext| ext == "rs")
                && name_is_ident)
                .then(|| (path.to_owned(), name.to_owned()))
        })
        .collect()
}

/// Whether `source` declares a function `name`.
fn declares(source: &str, name: &str) -> bool {
    let wanted = format!("fn {name}");
    source.match_indices(&wanted).any(|(at, _)| {
        let after = source[at + wanted.len()..].chars().next();
        let before = source[..at].chars().next_back();
        after.is_some_and(|c| c == '(' || c == '<' || c.is_whitespace())
            && before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The cells of each row of the table's rule tables: those with five
/// columns whose second cites CIP lines.
fn rows(table: &str) -> Vec<Vec<String>> {
    table
        .lines()
        .filter(|line| line.starts_with('|'))
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|cells| cells.len() == 5 && cells[1].starts_with("l."))
        .collect()
}

/// The CIP line numbers a cell cites, written `l.NNN`.
fn cited_lines(cell: &str) -> Vec<usize> {
    cell.split("l.")
        .skip(1)
        .filter_map(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect()
}

// Every function and test the table names is declared in the file it
// names.
#[test]
fn every_function_and_test_the_table_names_exists() {
    let table = table();
    let named = named_functions(&table);
    assert!(
        named.len() > 100,
        "the table names {} functions",
        named.len()
    );
    let mut missing = Vec::new();
    for (path, name) in &named {
        let file = crate_dir().join(path);
        let Ok(source) = std::fs::read_to_string(&file) else {
            missing.push(format!("{path} (no such file)"));
            continue;
        };
        if !declares(&source, name) {
            missing.push(format!("{path}::{name}"));
        }
    }
    assert!(missing.is_empty(), "not found: {missing:#?}");
}

// Every row names a test, or says why it has none.
#[test]
fn every_implemented_rule_names_a_test() {
    let table = table();
    let rows = rows(&table);
    assert!(!rows.is_empty());
    for row in &rows {
        if row[4].starts_with("Implemented") || row[4].starts_with("Partial") {
            assert!(
                !named_functions(&row[3]).is_empty() || row[3] == "—",
                "a rule with no test cell: {}",
                row[0]
            );
            if row[3] == "—" {
                assert!(
                    row[4].to_lowercase().contains("no test"),
                    "a rule with no test that does not say so: {}",
                    row[0]
                );
            }
        }
    }
}

// The table cites only lines of the CIP's Specification that hold a MUST,
// and every such line but the one that defines the key words.
#[test]
fn the_table_cites_every_must_of_the_specification_and_nothing_else() {
    let cip = cip();
    let lines: Vec<&str> = cip.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "## Specification")
        .expect("the Specification heading");
    let end = lines
        .iter()
        .position(|line| line.starts_with("## Rationale"))
        .expect("the Rationale heading");
    let musts: BTreeSet<usize> = (start..end)
        .filter(|&i| lines[i].contains("MUST") && !lines[i].contains("RFC 2119"))
        .map(|i| i + 1)
        .collect();

    let table = table();
    let mut cited = BTreeSet::new();
    for row in rows(&table) {
        for line in cited_lines(&row[1]) {
            assert!(
                musts.contains(&line),
                "l.{line} is not a MUST of the Specification ({})",
                row[0]
            );
            cited.insert(line);
        }
    }
    let uncited: Vec<usize> = musts.difference(&cited).copied().collect();
    assert!(uncited.is_empty(), "MUSTs with no row: {uncited:?}");
}
