// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! `lore-postgres` carries no AWS SDK.
//!
//! Every S3 call goes through `src/s3_native/`, the adapter onto `lore-aws`'s own client. The SDK
//! crates are allowed in `[dev-dependencies]` only, for the live fixtures' bucket administration.
//! Two checks: the manifest names no SDK crate outside `[dev-dependencies]`, and no file under
//! `src/` names the SDK or the deleted `s3_sdk` module in code. A comment that tells the history is\n//! not code and is not scanned.

use std::path::Path;
use std::path::PathBuf;

/// Crate-name prefixes that make up the AWS SDK.
const SDK_CRATE_PREFIXES: [&str; 4] = ["aws-sdk", "aws-smithy", "aws-config", "aws-types"];

/// Source tokens that name the SDK or the module that wrapped it.
const SDK_SOURCE_TOKENS: [&str; 5] = [
    "s3_sdk",
    "aws_sdk_s3",
    "aws_smithy",
    "aws_config",
    "aws_types",
];

fn manifest() -> toml::Table {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{} must be readable: {error}", path.display()))
        .parse()
        .expect("Cargo.toml parses")
}

/// The names in every dependency table that is not `[dev-dependencies]`.
fn normal_dependency_names(manifest: &toml::Table) -> Vec<String> {
    let mut names = Vec::new();
    let mut collect = |table: Option<&toml::Value>| {
        if let Some(table) = table.and_then(toml::Value::as_table) {
            names.extend(table.keys().cloned());
        }
    };
    collect(manifest.get("dependencies"));
    collect(manifest.get("build-dependencies"));
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values().filter_map(toml::Value::as_table) {
            collect(target.get("dependencies"));
            collect(target.get("build-dependencies"));
        }
    }
    names
}

fn sdk_named(names: &[String]) -> Vec<&str> {
    names
        .iter()
        .map(String::as_str)
        .filter(|name| {
            SDK_CRATE_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
        })
        .collect()
}

#[test]
fn no_aws_sdk_crate_is_a_normal_or_build_dependency() {
    let names = normal_dependency_names(&manifest());
    assert!(
        names.iter().any(|name| name == "lore-aws"),
        "the gate must see the real dependency tables: {names:?}"
    );
    assert_eq!(
        sdk_named(&names),
        Vec::<&str>::new(),
        "an AWS SDK crate outside [dev-dependencies]"
    );
}

#[test]
fn the_gate_sees_a_planted_sdk_dependency() {
    let names = vec!["lore-aws".to_owned(), "aws-sdk-s3".to_owned()];
    assert_eq!(sdk_named(&names), vec!["aws-sdk-s3"]);
}

fn rust_sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The SDK tokens that appear in `text`'s code lines. A `//` comment line is not code.
fn sdk_tokens_in_code(text: &str) -> Vec<&'static str> {
    let code: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    SDK_SOURCE_TOKENS
        .into_iter()
        .filter(|token| code.contains(token))
        .collect()
}

#[test]
fn a_planted_sdk_use_in_code_is_found_and_a_comment_is_not() {
    assert_eq!(
        sdk_tokens_in_code("use aws_sdk_s3::Client;"),
        vec!["aws_sdk_s3"]
    );
    assert!(sdk_tokens_in_code("/// the old s3_sdk module").is_empty());
}

#[test]
fn no_source_file_names_the_sdk_or_the_deleted_module_in_code() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_sources(&src, &mut files);
    assert!(
        files.len() > 50,
        "the scan must see the crate: {}",
        files.len()
    );
    assert!(!src.join("s3_sdk").exists(), "src/s3_sdk is deleted");
    let offenders: Vec<String> = files
        .iter()
        .flat_map(|file| {
            let text = std::fs::read_to_string(file).expect("read source");
            sdk_tokens_in_code(&text)
                .into_iter()
                .map(|token| format!("{} names {token}", file.display()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(offenders.is_empty(), "{offenders:#?}");
}
