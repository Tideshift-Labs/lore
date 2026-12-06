// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT

//! Structural pins over the private S3 adapter's opaque authorized inputs.
//!
//! The adapter wraps the single-attempt sender `s3_native::one_shot::OneShotS3`: no SDK client, no
//! retry configuration and no connector counter. What it reports is the sender's own count.

use std::path::PathBuf;

fn source() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/store/fragment_transport.rs"),
    )
    .expect("fragment transport source")
}

fn one_shot_source() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/s3_native/one_shot.rs"),
    )
    .expect("one-shot source")
}

fn function<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).expect("function marker");
    let tail = &source[start..];
    let opening = tail.find('{').expect("opening brace");
    let mut depth = 0usize;
    for (offset, byte) in tail.as_bytes()[opening..].iter().copied().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &tail[..opening + offset + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function")
}

#[test]
fn direct_put_wire_body_comes_only_from_the_opaque_authorized_request() {
    let source = source();
    let issue = function(&source, "async fn issue_direct_put_request(");
    assert!(issue.contains("let Some(body) = request.body() else"));
    assert!(issue.contains("Bytes::copy_from_slice(body)"));
    assert!(!issue.contains("operation.body"));
    assert!(!issue.contains("declared_blake3.to_vec()"));
    assert!(!issue.contains("declared_size.to_le_bytes()"));
}

#[test]
fn a_direct_operation_without_authorized_direct_bytes_is_refused_before_the_sender() {
    let source = source();
    let issue = function(&source, "async fn issue_direct_put_request(");
    let absent = issue
        .find("let Some(body) = request.body() else")
        .expect("body gate");
    let refused = issue[absent..]
        .find("return Self::refused();")
        .map(|offset| absent + offset)
        .expect("refusal");
    let send = issue
        .find(".put_object_if_absent(")
        .expect("one conditional PUT");
    assert!(absent < refused && refused < send);
    assert_eq!(issue.matches(".put_object_if_absent(").count(), 1);

    let refused_fn = function(&source, "fn refused()");
    assert!(refused_fn.contains("provider_requests_issued: 0"));
    assert!(refused_fn.contains("ProviderAttemptOutcome::Decisive"));
}

#[test]
fn the_adapter_has_no_sdk_no_retry_configuration_and_no_connector_counter() {
    let source = source();
    for forbidden in [
        "aws_sdk_s3",
        "aws_smithy",
        "RetryConfig",
        "sdk_client",
        "s3_sdk",
        "count_connector_attempts",
        ".send()",
        "is_retryable_sdk_error",
    ] {
        assert!(
            !source.contains(forbidden),
            "the governed adapter names {forbidden}"
        );
    }
}

#[test]
fn every_exchange_reports_the_senders_own_count_and_outcome() {
    let source = source();
    let exchange = function(&source, "fn exchange<");
    assert!(exchange.contains("outcome: shot.outcome()"));
    assert!(exchange.contains("provider_requests_issued: shot.issued"));

    let get = function(&source, "async fn issue_get_request(");
    assert!(get.contains("let outcome = shot.outcome();"));
    assert!(get.contains("provider_requests_issued: shot.issued"));
    // A body that stops short is ambiguous, and is read before the throttle arm.
    let body = get.find("TransportError::Body(_)").expect("body arm");
    let throttle = get
        .find("FragmentGetResponse::Throttled")
        .expect("throttle arm");
    assert!(body < throttle);
    assert!(get.contains("FragmentGetResponse::AmbiguousFailure"));
    assert!(get.contains("is_retryable(error)"));
}

#[test]
fn the_senders_outcome_makes_a_service_answer_decisive_and_every_other_sent_failure_ambiguous() {
    let one_shot = one_shot_source();
    let outcome = function(&one_shot, "pub fn outcome(");
    assert!(outcome.contains("Err(_) if self.issued == 0 => ProviderAttemptOutcome::Decisive"));
    assert!(outcome.contains("Err(AwsCallError::Service(_)) => ProviderAttemptOutcome::Decisive"));
    assert!(outcome.contains("Err(_) => ProviderAttemptOutcome::Ambiguous"));
}

#[test]
fn startup_attests_versioning_off_with_one_unmetered_read_and_no_head_or_list_oracle() {
    let source = source();
    let constructor = function(&source, "pub(crate) async fn new(");
    assert!(constructor.contains("attest_unversioned_bucket(client).await?"));
    assert!(constructor.contains("client: attestation.client"));
    assert!(constructor.contains("BucketMismatch"));
    assert!(constructor.contains("RegionMismatch"));
    assert!(constructor.contains("EndpointMismatch"));
    // Every target check precedes the one request the attestation sends.
    let attest = constructor.find("attest_unversioned_bucket(").unwrap();
    for check in ["BucketMismatch", "RegionMismatch", "EndpointMismatch"] {
        assert!(constructor.find(check).unwrap() < attest, "{check}");
    }

    let probe = function(&source, "async fn attest_unversioned_bucket(");
    assert_eq!(probe.matches(".bucket_versioning()").count(), 1);
    assert!(probe.contains("shot.issued != 1"));
    assert!(probe.contains("BucketVersioningAttemptCount"));
    assert!(probe.contains("BucketVersioningProbeFailed"));
    assert!(
        probe.contains(
            "BucketVersioning::NeverEnabled => Ok(UnversionedBucketAttestation { client })"
        )
    );
    assert!(probe.contains("BucketVersioning::Enabled"));
    assert!(probe.contains("BucketVersioningEnabled"));
    assert!(probe.contains("BucketVersioning::Suspended"));
    assert!(probe.contains("BucketVersioningSuspended"));
    assert!(probe.contains("BucketVersioning::Other(_)"));
    assert!(probe.contains("BucketVersioningUnknown"));
    for forbidden in [
        ".head_object(",
        ".list_versions_page(",
        "ProviderAttemptLedger",
        "PostgresProviderChargeAuthority",
        "BudgetPin",
    ] {
        assert!(
            !probe.contains(forbidden),
            "versioning probe widened through {forbidden}"
        );
    }
    assert!(!source.contains("put_bucket_versioning"));
}

#[test]
fn direct_put_transport_is_separate_from_standard_and_get_ports() {
    let source = source();
    assert_eq!(source.matches("impl FragmentDirectPutPort").count(), 1);
    assert_eq!(source.matches("impl FragmentTransportPort").count(), 1);
    assert_eq!(source.matches("impl FragmentGetPort").count(), 1);
    assert!(source.contains("Box::pin(self.issue_direct_put_request(request))"));
}

#[test]
fn exact_delete_uses_one_unversioned_delete_without_prefix_head_list_or_version_id() {
    let source = source();
    let issue = function(&source, "async fn issue_request(");
    let start = issue
        .find("FragmentTransportOperation::DeleteExact { object_key }")
        .expect("exact delete arm");
    let arm = &issue[start..];
    assert_eq!(arm.matches(".delete_object(object_key, None)").count(), 1);
    assert!(arm.contains("FragmentTransportResponse::Deleted"));
    for forbidden in [".head_object(", ".list_versions_page(", "Some(version"] {
        assert!(
            !arm.contains(forbidden),
            "exact unversioned deletion widened through {forbidden}"
        );
    }
}
