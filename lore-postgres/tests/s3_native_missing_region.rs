// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! `build_one_shot` refuses a missing region or endpoint, and the message names the setting.
//!
//! Its own test binary on purpose: the checks read `AWS_REGION`, `AWS_DEFAULT_REGION`,
//! `AWS_ENDPOINT_URL` and `AWS_ENDPOINT_URL_S3`, which are process-global. Every test here is
//! `#[serial]` and sets all of them itself, so nothing depends on the ambient environment, and no
//! other test binary shares this process.

use std::sync::Arc;

use lore_aws::aws::creds::Credentials;
use lore_aws::aws::creds::ProvideCredentials;
use lore_aws::aws::creds::StaticProvider;
use lore_postgres::s3_native::NativeS3BuildError;
use lore_postgres::s3_native::build_one_shot;
use lore_postgres::store::immutable_store::ObjectStoreSettings;
use serial_test::serial;

const ENV: [&str; 5] = [
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
];

/// Clear every variable the build reads, then set `set`.
fn environment(set: &[(&str, &str)]) {
    // SAFETY: the tests are `#[serial]` and none starts a thread before it has set its environment.
    unsafe {
        for name in ENV {
            std::env::remove_var(name);
        }
        for (name, value) in set {
            std::env::set_var(name, value);
        }
    }
}

fn settings(region: Option<&str>, endpoint: Option<&str>) -> ObjectStoreSettings {
    ObjectStoreSettings {
        bucket: "bucket".to_owned(),
        endpoint_url: endpoint.map(str::to_owned),
        region: region.map(str::to_owned),
        force_path_style: true,
        slow_operation_threshold_millis: 1_000,
        timeout_millis: 1_000,
        validate_bucket_on_startup: false,
    }
}

fn credentials() -> Option<Arc<dyn ProvideCredentials>> {
    Some(Arc::new(StaticProvider::new(Credentials::new(
        "AKID", "SECRET", None, None,
    ))))
}

const ENDPOINT: &str = "http://127.0.0.1:9";

#[test]
#[serial]
fn a_missing_region_is_refused_and_names_the_setting() {
    environment(&[]);

    for blank in [None, Some(""), Some("  ")] {
        let error = build_one_shot(&settings(blank, Some(ENDPOINT)), credentials())
            .expect_err("no region must not default to one");
        assert_eq!(error, NativeS3BuildError::MissingRegion, "{blank:?}");
        assert!(
            error.to_string().contains("object_store.region"),
            "the message must name the setting: {error}"
        );
    }
}

#[test]
#[serial]
fn the_environment_supplies_a_region_and_an_explicit_setting_wins() {
    environment(&[("AWS_DEFAULT_REGION", "eu-west-1")]);

    let sender = build_one_shot(&settings(None, Some(ENDPOINT)), credentials())
        .expect("env region resolves");
    assert_eq!(sender.region(), "eu-west-1");

    let sender =
        build_one_shot(&settings(Some("us-east-2"), Some(ENDPOINT)), credentials()).unwrap();
    assert_eq!(sender.region(), "us-east-2");
}

#[test]
#[serial]
fn a_blank_region_setting_does_not_hide_the_environment() {
    environment(&[("AWS_REGION", "eu-west-1")]);

    for blank in [Some(""), Some("  ")] {
        let sender = build_one_shot(&settings(blank, Some(ENDPOINT)), credentials())
            .unwrap_or_else(|error| panic!("{blank:?}: {error}"));
        assert_eq!(sender.region(), "eu-west-1", "{blank:?}");
    }
}

#[test]
#[serial]
fn a_missing_endpoint_is_refused_and_names_the_setting() {
    environment(&[("AWS_REGION", "us-east-1")]);

    for blank in [None, Some("")] {
        let error = build_one_shot(&settings(None, blank), credentials())
            .expect_err("no endpoint must not default to the AWS one");
        assert_eq!(error, NativeS3BuildError::MissingEndpoint, "{blank:?}");
        assert!(
            error.to_string().contains("object_store.endpoint_url"),
            "the message must name the setting: {error}"
        );
    }
}

#[test]
#[serial]
fn the_environment_supplies_an_endpoint() {
    environment(&[
        ("AWS_REGION", "us-east-1"),
        ("AWS_ENDPOINT_URL_S3", "http://127.0.0.1:9"),
    ]);

    let sender = build_one_shot(&settings(None, None), credentials()).expect("env endpoint");
    assert_eq!(sender.endpoint().as_str(), "http://127.0.0.1:9/");
}
