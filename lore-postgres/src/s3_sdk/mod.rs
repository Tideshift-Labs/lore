// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The AWS SDK S3 client this crate's immutable store and fragment transport run on.
//!
//! A private copy of what `lore-aws` exported before upstream v0.15.0 replaced the AWS SDK there
//! with its own S3 and `DynamoDB` client. Deployed cells run postgres mode, so this path is
//! production; the 2026-12 upstream sync kept its behavior unchanged and moved the S3 half of the
//! old client here instead of migrating it. The `DynamoDB` half had no caller here and was not
//! copied.
//!
//! What lives here, and where it came from (`lore-aws` at the fork's pre-sync tip):
//!
//! - [`aws_error`]: `AwsError` and the fork's `is_retryable_sdk_error` classifier.
//! - [`clients`]: the S3 half of `AwsClientBuilder`, with the fork's `RetrySettings`.
//! - [`net_http_client`]: `NetHttpClient` and the fork's `HttpRequestAttemptCounter`.
//! - [`s3`]: `S3Impl`, with the fork's `resolved_endpoint_url`.
//! - [`object_metadata`]: the SDK's `HashMap` form of `lore-aws`'s object metadata, delegating the
//!   encoding to `lore-aws` so the two clients cannot disagree on the format.
//!
//! The fragment-provider seam's guarantee does not depend on this module: the seam crate still has
//! no `aws-sdk-s3` in its graph, and `domain/fragments/` may not name this module
//! (`tests/fragment_provider_source_pins.rs`).
use std::fmt::Debug;
use std::time::Duration;

use aws_smithy_types::error::metadata::ProvideErrorMetadata;
use aws_types::request_id::RequestId;
use lore_telemetry::LabelArray;
use lore_telemetry::observe::observe_result;
use opentelemetry::KeyValue;
use tracing::warn;

pub mod aws_error;
pub mod clients;
pub mod net_http_client;
pub mod object_metadata;
pub mod s3;

pub type SdkError<E> = ::aws_smithy_runtime_api::client::result::SdkError<
    E,
    ::aws_smithy_runtime_api::client::orchestrator::HttpResponse,
>;
pub type AwsResult<T, E> = Result<T, SdkError<E>>;

const REQUEST_ID_FIELD: &str = "request_id";
const ELAPSED_MS_FIELD: &str = "elapsed_ms";

const AWS_ERROR_CODE_LABEL_KEY: &str = "aws_code";

pub fn observe_aws_operation_callback<T, E>(
    slow_threshold: Duration,
) -> impl Fn(&AwsResult<T, E>, &Duration, &mut LabelArray) + Copy
where
    T: RequestId + Debug,
    E: RequestId + ProvideErrorMetadata + Debug,
{
    move |result: &AwsResult<T, E>, elapsed: &Duration, labels: &mut LabelArray| {
        // base observability
        observe_result(result, elapsed, labels);

        // error code label
        if let Err(e) = &result {
            let label = if let Some(unwrapped_code) = e.code() {
                KeyValue::new(AWS_ERROR_CODE_LABEL_KEY, unwrapped_code.to_string())
            } else {
                // Our wrappers react off Service Error codes. If it isn't a service error
                // i.e. it doesn't have ErrorMeta, then we should log it for further investigation
                // with TAMs
                warn!(
                    {ELAPSED_MS_FIELD} = elapsed.as_millis(),
                    {REQUEST_ID_FIELD} = e.request_id(),
                    error = ?e,
                    "AWS non-ServiceError"
                );

                let label_value = match e {
                    SdkError::TimeoutError(_) => "SdkTimeoutError",
                    SdkError::DispatchFailure(dispatch) => {
                        if dispatch.is_io() {
                            "DispatchFailure_IO"
                        } else if dispatch.is_timeout() {
                            "DispatchFailure_Timeout"
                        } else if dispatch.is_other() {
                            "DispatchFailure_Other"
                        } else {
                            "DispatchFailure"
                        }
                    }
                    _ => "<unknown>",
                };
                KeyValue::new(AWS_ERROR_CODE_LABEL_KEY, label_value)
            };
            labels.push(label);
        }

        // slow label + tracing
        let is_slow = if *elapsed > slow_threshold {
            let request_id = match &result {
                Ok(r) => r.request_id(),
                Err(e) => e.request_id(),
            }
            .unwrap_or("<unknown>");

            warn!(
                {ELAPSED_MS_FIELD} = elapsed.as_millis(),
                slow_threshold = ?slow_threshold,
                {REQUEST_ID_FIELD} = request_id,
                "Operation execution time exceeded slow operation threshold"
            );

            true
        } else {
            false
        };
        labels.push(KeyValue::new("slow", is_slow));
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_s3::operation::head_object::HeadObjectError;
    use aws_sdk_s3::operation::head_object::HeadObjectOutput;
    use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
    use aws_smithy_runtime_api::client::result::ConnectorError;
    use aws_smithy_runtime_api::client::result::DispatchFailure;
    use aws_smithy_runtime_api::client::result::ServiceError;
    use aws_smithy_runtime_api::client::result::TimeoutError;
    use aws_smithy_types::body::SdkBody;
    use aws_smithy_types::error::ErrorMetadata;

    use super::*;

    // Carried from `lore-aws/src/lib.rs`, where these were written against `DynamoDB`'s
    // `GetItem` types. This module serves S3 only, so they run against `HeadObject`; the
    // callback is generic and the cases are the same.

    #[derive(Debug, thiserror::Error)]
    enum StubError {
        #[error("Stub")]
        Stub,
    }

    fn callback()
    -> impl Fn(&AwsResult<HeadObjectOutput, HeadObjectError>, &Duration, &mut LabelArray) {
        observe_aws_operation_callback::<HeadObjectOutput, HeadObjectError>(Duration::from_millis(
            10,
        ))
    }

    fn service_error(code: Option<&str>) -> SdkError<HeadObjectError> {
        let mut meta = ErrorMetadata::builder();
        if let Some(code) = code {
            meta = meta.code(code);
        }
        SdkError::ServiceError(
            ServiceError::builder()
                .source(HeadObjectError::generic(meta.build()))
                .raw(HttpResponse::new(500.try_into().unwrap(), SdkBody::empty()))
                .build(),
        )
    }

    fn observed(
        result: &AwsResult<HeadObjectOutput, HeadObjectError>,
        elapsed_millis: u64,
    ) -> Vec<KeyValue> {
        let mut labels = LabelArray::new();
        callback()(result, &Duration::from_millis(elapsed_millis), &mut labels);
        labels.to_vec()
    }

    #[test]
    fn observes_fast_success() {
        assert_eq!(
            observed(&Ok(HeadObjectOutput::builder().build()), 1),
            vec![KeyValue::new("success", true), KeyValue::new("slow", false)]
        );
    }

    #[test]
    fn observes_slow_success() {
        assert_eq!(
            observed(&Ok(HeadObjectOutput::builder().build()), 100),
            vec![KeyValue::new("success", true), KeyValue::new("slow", true)]
        );
    }

    #[test]
    fn observes_slow_error_with_code() {
        assert_eq!(
            observed(&Err(service_error(Some("my-code"))), 100),
            vec![
                KeyValue::new("success", false),
                KeyValue::new("aws_code", "my-code"),
                KeyValue::new("slow", true),
            ]
        );
    }

    #[test]
    fn observes_fast_error_with_code() {
        assert_eq!(
            observed(&Err(service_error(Some("my-code"))), 1),
            vec![
                KeyValue::new("success", false),
                KeyValue::new("aws_code", "my-code"),
                KeyValue::new("slow", false),
            ]
        );
    }

    #[test]
    fn observes_error_without_code() {
        assert_eq!(
            observed(&Err(service_error(None)), 1),
            vec![
                KeyValue::new("success", false),
                KeyValue::new("aws_code", "<unknown>"),
                KeyValue::new("slow", false),
            ]
        );
    }

    #[test]
    fn observes_timeout_error() {
        let error = SdkError::TimeoutError(
            TimeoutError::builder()
                .source(Box::new(StubError::Stub))
                .build(),
        );

        assert_eq!(
            observed(&Err(error), 1),
            vec![
                KeyValue::new("success", false),
                KeyValue::new("aws_code", "SdkTimeoutError"),
                KeyValue::new("slow", false),
            ]
        );
    }

    #[test]
    fn observes_dispatch_timeout_error() {
        let error = SdkError::DispatchFailure(
            DispatchFailure::builder()
                // source is irrelevant for the test
                .source(ConnectorError::timeout(Box::new(StubError::Stub)))
                .build(),
        );

        assert_eq!(
            observed(&Err(error), 1),
            vec![
                KeyValue::new("success", false),
                KeyValue::new("aws_code", "DispatchFailure_Timeout"),
                KeyValue::new("slow", false),
            ]
        );
    }
}
