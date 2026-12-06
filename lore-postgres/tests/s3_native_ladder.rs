// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The store retry ladder around the native byte client, against a local stub S3 server.
//!
//! `lore-aws`'s client returns a 5xx at once; the ladder is what retries it. Each case counts the
//! requests the stub saw, so "retried", "not retried" and "gave up after N" are all exact.
//!
//! Its own test binary: the ladder's length is a process-wide `OnceLock`, set once below.

use std::sync::Arc;
use std::sync::Once;
use std::time::Duration;
use std::time::Instant;

use lore_aws::aws::creds::Credentials;
use lore_aws::aws::creds::ProvideCredentials;
use lore_aws::aws::creds::StaticProvider;
use lore_aws::aws::error::AwsCallError;
use lore_aws::aws_error::AwsError;
use lore_aws::s3::S3Impl;
use lore_postgres::s3_native::build_native_s3_with_credentials;
use lore_postgres::s3_native::ladder::MAX_ATTEMPTS;
use lore_postgres::s3_native::ladder::is_slow_down;
use lore_postgres::s3_native::ladder::with_backoff;
use lore_postgres::store::immutable_store::ObjectStoreSettings;

#[path = "support/s3_stub.rs"]
mod s3_stub;

use s3_stub::Reply;
use s3_stub::Stub;

const BUCKET: &str = "bucket";
/// Waits the ladder is given in this binary: more than `MAX_ATTEMPTS` needs, so the attempt cap is
/// what stops a request that is shed every time.
const WAITS: usize = 20;
/// A budget no case here comes near.
const BIG: Duration = Duration::from_secs(60);

static LADDER: Once = Once::new();

fn short_ladder() {
    LADDER.call_once(|| {
        lore_storage::STORE_RETRY_ATTEMPTS
            .set(WAITS)
            .expect("nothing has read the ladder length yet");
    });
    assert_eq!(lore_storage::STORE_RETRY_ATTEMPTS.get(), Some(&WAITS));
}

async fn s3_for(stub: &Stub) -> S3Impl {
    short_ladder();
    let credentials: Arc<dyn ProvideCredentials> = Arc::new(StaticProvider::new(Credentials::new(
        "AKID", "SECRET", None, None,
    )));
    let settings = ObjectStoreSettings {
        bucket: BUCKET.to_owned(),
        endpoint_url: Some(stub.url().to_string()),
        region: Some("us-east-1".to_owned()),
        force_path_style: true,
        slow_operation_threshold_millis: 60_000,
        timeout_millis: 10_000,
        validate_bucket_on_startup: false,
    };
    build_native_s3_with_credentials(&settings, Some(credentials))
        .await
        .expect("build the native client")
        .s3
}

fn shed() -> Reply {
    Reply::status(
        503,
        "<Error><Code>SlowDown</Code><Message>shed</Message></Error>",
    )
}

#[tokio::test]
async fn a_shed_answer_is_retried_until_it_succeeds() {
    let stub = Stub::start(vec![
        shed(),
        shed(),
        Reply::ok("body").with_header("x-amz-meta-lore-fragment", "8:4:4"),
    ]);
    let s3 = s3_for(&stub).await;

    let output = with_backoff(BIG, || s3.get_object(BUCKET, "k", None)).await;

    assert!(output.is_ok(), "{:?}", output.err());
    assert_eq!(stub.requests().len(), 3, "two sheds, then the answer");
    assert_eq!(
        stub.settled_count().await,
        3,
        "nothing is sent after success"
    );
}

#[tokio::test]
async fn a_501_is_not_retried_and_is_not_a_slow_down() {
    let stub = Stub::start(vec![Reply::status(501, "")]);
    let s3 = s3_for(&stub).await;

    let error = with_backoff(BIG, || s3.head_object(BUCKET, "k"))
        .await
        .expect_err("501 is a failure");

    assert!(!is_slow_down(&error), "{error:?}");
    assert_eq!(stub.settled_count().await, 1, "a 501 is sent exactly once");
}

#[tokio::test]
async fn a_no_such_key_is_not_retried() {
    let stub = Stub::start(vec![Reply::status(
        404,
        "<Error><Code>NoSuchKey</Code><Message>none</Message></Error>",
    )]);
    let s3 = s3_for(&stub).await;

    let error = with_backoff(BIG, || s3.get_object(BUCKET, "k", None))
        .await
        .expect_err("404 is a failure");

    assert!(!is_slow_down(&error), "{error:?}");
    assert_eq!(stub.settled_count().await, 1);
}

#[tokio::test]
async fn an_answer_that_is_always_shed_stops_at_the_attempt_cap_and_stays_a_slow_down() {
    let stub = Stub::start(vec![shed()]);
    let s3 = s3_for(&stub).await;

    let error = with_backoff(BIG, || s3.get_object(BUCKET, "k", None))
        .await
        .expect_err("every answer is a shed");

    assert!(
        is_slow_down(&error),
        "the last failure is returned as it was: {error:?}"
    );
    assert_eq!(MAX_ATTEMPTS, 5, "the SDK's standard mode made 5 calls");
    assert_eq!(
        stub.settled_count().await,
        MAX_ATTEMPTS as usize,
        "the first call included"
    );
}

#[tokio::test]
async fn a_hung_endpoint_ends_at_the_budget_as_a_timeout_that_reads_as_slow_down() {
    let stub = Stub::start(vec![Reply::Hang]);
    let s3 = s3_for(&stub).await;
    let started = Instant::now();

    let error = with_backoff(Duration::from_millis(300), || s3.head_object(BUCKET, "k"))
        .await
        .expect_err("nothing answers");

    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the budget bounds the whole call: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(error, AwsError::Aws(AwsCallError::Timeout)),
        "{error:?}"
    );
    assert!(is_slow_down(&error));
}

#[tokio::test]
async fn shed_answers_that_outlast_the_budget_stop_at_the_deadline_before_the_cap() {
    let stub = Stub::start(vec![shed()]);
    let s3 = s3_for(&stub).await;
    let started = Instant::now();

    let error = with_backoff(Duration::from_millis(120), || {
        s3.get_object(BUCKET, "k", None)
    })
    .await
    .expect_err("the budget runs out first");

    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert!(
        matches!(error, AwsError::Aws(AwsCallError::Timeout)),
        "{error:?}"
    );
    let sent = stub.settled_count().await;
    assert!(
        (1..MAX_ATTEMPTS as usize).contains(&sent),
        "stopped by the deadline, not the cap: {sent} requests"
    );
}
#[tokio::test]
async fn a_bare_500_and_a_throttle_code_at_400_are_retried() {
    for reply in [
        Reply::status(500, ""),
        Reply::status(
            400,
            "<Error><Code>ThrottlingException</Code><Message>x</Message></Error>",
        ),
    ] {
        let stub = Stub::start(vec![reply, Reply::ok("body")]);
        let s3 = s3_for(&stub).await;

        let output = with_backoff(BIG, || s3.get_object(BUCKET, "k", None)).await;

        assert!(output.is_ok(), "{:?}", output.err());
        assert_eq!(stub.requests().len(), 2);
    }
}
