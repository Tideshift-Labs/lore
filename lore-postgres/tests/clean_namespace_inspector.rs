// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The clean-init namespace inspector, through `connect`, against a local stub S3 server.
//!
//! `connect` takes no credentials, so the process environment supplies them. This binary sets
//! them once, before any client is built, and every case sets the same values.

use std::sync::Once;

use lore_postgres::store::immutable_store::ObjectStoreSettings;
use lore_postgres::store::immutable_store::clean_namespace::CleanNamespaceError;
use lore_postgres::store::immutable_store::clean_namespace::CleanObjectNamespaceInspector;

#[path = "support/s3_stub.rs"]
mod s3_stub;

use s3_stub::Reply;
use s3_stub::Stub;

const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

static ENVIRONMENT: Once = Once::new();

fn environment() {
    ENVIRONMENT.call_once(|| {
        // SAFETY: runs once, before any case builds a client, and nothing else here writes the
        // environment.
        unsafe {
            for name in [
                "AWS_ENDPOINT_URL",
                "AWS_ENDPOINT_URL_S3",
                "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
                "AWS_PROFILE",
            ] {
                std::env::remove_var(name);
            }
            std::env::set_var("AWS_ACCESS_KEY_ID", "AKID");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "SECRET");
            std::env::remove_var("AWS_SESSION_TOKEN");
        }
    });
}

fn settings(stub: &Stub, region: &str) -> ObjectStoreSettings {
    ObjectStoreSettings {
        bucket: "bucket".to_owned(),
        endpoint_url: Some(stub.url().to_string()),
        region: Some(region.to_owned()),
        force_path_style: true,
        slow_operation_threshold_millis: 30_000,
        timeout_millis: 5_000,
        validate_bucket_on_startup: false,
    }
}

async fn inspector(stub: &Stub) -> CleanObjectNamespaceInspector {
    environment();
    CleanObjectNamespaceInspector::connect(settings(stub, "us-east-1"))
        .await
        .expect("connect")
}

fn versioning(status: Option<&str>) -> Reply {
    let status = status.map_or_else(String::new, |status| format!("<Status>{status}</Status>"));
    Reply::ok(&format!(
        "<VersioningConfiguration xmlns=\"{NS}\">{status}</VersioningConfiguration>"
    ))
}

fn objects(key_count: u64, truncated: bool, contents: usize) -> Reply {
    let contents: String = (0..contents)
        .map(|index| format!("<Contents><Key>k{index}</Key></Contents>"))
        .collect();
    Reply::ok(&format!(
        "<ListBucketResult xmlns=\"{NS}\"><KeyCount>{key_count}</KeyCount>\
         <IsTruncated>{truncated}</IsTruncated>{contents}</ListBucketResult>"
    ))
}

fn versions(truncated: bool, entries: usize) -> Reply {
    let entries: String = (0..entries)
        .map(|index| {
            format!(
                "<Version><Key>k{index}</Key><VersionId>v{index}</VersionId>\
                 <IsLatest>true</IsLatest></Version>"
            )
        })
        .collect();
    Reply::ok(&format!(
        "<ListVersionsResult xmlns=\"{NS}\"><IsTruncated>{truncated}</IsTruncated>{entries}\
         </ListVersionsResult>"
    ))
}

fn uploads(truncated: bool, entries: usize) -> Reply {
    let entries: String = (0..entries)
        .map(|index| format!("<Upload><Key>u{index}</Key></Upload>"))
        .collect();
    Reply::ok(&format!(
        "<ListMultipartUploadsResult xmlns=\"{NS}\"><IsTruncated>{truncated}</IsTruncated>\
         {entries}</ListMultipartUploadsResult>"
    ))
}

/// Every request this stub saw is a bucket-level GET with exactly the expected query, in order. A
/// request that landed on the wrong stub, or a probe that went elsewhere, fails here rather than
/// being read as a default answer.
fn assert_probe_queries(stub: &Stub, expected: &[&[&str]]) {
    let seen = stub.requests();
    assert_eq!(seen.len(), expected.len(), "{seen:?}");
    for (request, query) in seen.iter().zip(expected) {
        assert_eq!(request.method, "GET", "{request:?}");
        assert_eq!(request.path(), "/bucket", "{request:?}");
        assert_eq!(request.query_params(), *query, "{request:?}");
    }
}

fn error(status: u16, code: &str) -> Reply {
    Reply::status(
        status,
        &format!("<Error><Code>{code}</Code><Message>x</Message></Error>"),
    )
}

// ---------------------------------------------------------------------------------------------
// connect
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn connect_sends_nothing_even_when_bucket_validation_is_configured() {
    environment();
    let stub = Stub::start(vec![Reply::status(500, "")]);
    let mut object = settings(&stub, "us-east-1");
    object.validate_bucket_on_startup = true;

    CleanObjectNamespaceInspector::connect(object)
        .await
        .expect("connect");

    assert_eq!(stub.settled_count().await, 0, "no HeadBucket, no probe");
}

#[tokio::test]
async fn a_region_that_resolves_differently_is_refused_before_any_request() {
    environment();
    let stub = Stub::start(vec![Reply::status(500, "")]);

    let outcome = CleanObjectNamespaceInspector::connect(settings(&stub, " us-east-1 ")).await;

    assert!(
        matches!(outcome, Err(CleanNamespaceError::InvalidConfiguration(_))),
        "{:?}",
        outcome.err()
    );
    assert_eq!(stub.settled_count().await, 0);
}

// ---------------------------------------------------------------------------------------------
// attest_unversioned
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_never_versioned_bucket_is_accepted_with_one_request() {
    let stub = Stub::start(vec![versioning(None)]);

    inspector(&stub)
        .await
        .attest_unversioned()
        .await
        .expect("never enabled is clean");

    let seen = stub.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].query_params(), ["versioning"]);
}

#[tokio::test]
async fn enabled_suspended_and_unknown_versioning_are_all_refused() {
    for status in ["Enabled", "Suspended", "Paused"] {
        let stub = Stub::start(vec![versioning(Some(status))]);

        let outcome = inspector(&stub).await.attest_unversioned().await;

        assert!(
            matches!(outcome, Err(CleanNamespaceError::VersionedNamespace)),
            "{status}: {outcome:?}"
        );
        assert_eq!(stub.settled_count().await, 1, "{status}");
        assert_probe_queries(&stub, &[&["versioning"]]);
    }
}

#[tokio::test]
async fn a_failed_versioning_read_is_an_inspection_failure_and_is_not_resent() {
    for reply in [error(503, "SlowDown"), error(403, "AccessDenied")] {
        let stub = Stub::start(vec![reply]);

        let outcome = inspector(&stub).await.attest_unversioned().await;

        assert!(
            matches!(outcome, Err(CleanNamespaceError::Inspection { .. })),
            "{outcome:?}"
        );
        assert_eq!(stub.settled_count().await, 1, "one request, no resend");
    }
}

// ---------------------------------------------------------------------------------------------
// attest_empty
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_empty_bucket_is_accepted_after_exactly_three_bounded_probes() {
    let stub = Stub::start(vec![
        objects(0, false, 0),
        versions(false, 0),
        uploads(false, 0),
    ]);

    inspector(&stub)
        .await
        .attest_empty()
        .await
        .expect("empty is clean");

    let seen = stub.requests();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|request| request.method == "GET"));
    assert_eq!(seen[0].query_params(), ["list-type=2", "max-keys=1"]);
    assert_eq!(seen[1].query_params(), ["max-keys=1", "versions"]);
    assert_eq!(seen[2].query_params(), ["max-uploads=1", "uploads"]);
}

#[tokio::test]
async fn objects_a_truncated_page_or_a_nonzero_key_count_each_refuse_with_objects_present() {
    for (name, reply) in [
        ("contents", objects(1, false, 1)),
        ("truncated", objects(0, true, 0)),
        ("key count alone", objects(1, false, 0)),
    ] {
        let stub = Stub::start(vec![reply]);

        let outcome = inspector(&stub).await.attest_empty().await;

        assert!(
            matches!(outcome, Err(CleanNamespaceError::ObjectsPresent)),
            "{name}: {outcome:?}"
        );
        assert_eq!(
            stub.settled_count().await,
            1,
            "{name}: refused at the first probe"
        );
    }
}

#[tokio::test]
async fn a_version_or_a_truncated_version_page_refuses_with_versions_present() {
    for (name, reply) in [
        ("entry", versions(false, 1)),
        ("truncated", versions(true, 0)),
    ] {
        let stub = Stub::start(vec![objects(0, false, 0), reply]);

        let outcome = inspector(&stub).await.attest_empty().await;

        assert!(
            matches!(outcome, Err(CleanNamespaceError::VersionsPresent)),
            "{name}: {outcome:?}"
        );
        assert_eq!(stub.settled_count().await, 2, "{name}");
    }
}

#[tokio::test]
async fn an_upload_or_a_truncated_upload_page_refuses_with_uploads_present() {
    for (name, reply) in [
        ("entry", uploads(false, 1)),
        ("truncated", uploads(true, 0)),
    ] {
        let stub = Stub::start(vec![objects(0, false, 0), versions(false, 0), reply]);

        let outcome = inspector(&stub).await.attest_empty().await;

        assert!(
            matches!(outcome, Err(CleanNamespaceError::MultipartUploadsPresent)),
            "{name}: {outcome:?}"
        );
        assert_eq!(stub.settled_count().await, 3, "{name}");
    }
}

#[tokio::test]
async fn only_a_not_implemented_versions_answer_is_exempt() {
    let stub = Stub::start(vec![
        objects(0, false, 0),
        error(501, "NotImplemented"),
        uploads(false, 0),
    ]);
    inspector(&stub)
        .await
        .attest_empty()
        .await
        .expect("a store with no version listing is not refused for it");
    assert_eq!(
        stub.settled_count().await,
        3,
        "the uploads probe still runs"
    );

    for (name, reply) in [
        ("501 with another code", error(501, "InternalError")),
        ("403", error(403, "AccessDenied")),
        ("503", error(503, "SlowDown")),
        ("404 NoSuchBucket", error(404, "NoSuchBucket")),
    ] {
        let stub = Stub::start(vec![objects(0, false, 0), reply, uploads(false, 0)]);

        let outcome = inspector(&stub).await.attest_empty().await;

        assert!(
            matches!(
                outcome,
                Err(CleanNamespaceError::Inspection {
                    operation: "bucket versions and delete markers",
                    ..
                })
            ),
            "{name}: {outcome:?}"
        );
        assert_eq!(
            stub.settled_count().await,
            2,
            "{name}: stops at the versions probe, no resend"
        );
    }
}

#[tokio::test]
async fn a_failing_object_or_upload_probe_is_an_inspection_failure_sent_once() {
    let stub = Stub::start(vec![error(503, "SlowDown")]);
    let outcome = inspector(&stub).await.attest_empty().await;
    assert!(
        matches!(
            outcome,
            Err(CleanNamespaceError::Inspection {
                operation: "bucket objects",
                ..
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(stub.settled_count().await, 1);

    let stub = Stub::start(vec![
        objects(0, false, 0),
        versions(false, 0),
        error(503, "SlowDown"),
    ]);
    let outcome = inspector(&stub).await.attest_empty().await;
    assert!(
        matches!(
            outcome,
            Err(CleanNamespaceError::Inspection {
                operation: "incomplete multipart uploads",
                ..
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(stub.settled_count().await, 3);
}
