// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! How this crate reads a failed call to `lore-aws`'s S3 client.
//!
//! Three questions, each answered from `AwsCallError<S3ErrorCode>`:
//!
//! - [`is_retryable`]: back off and try again, or report a failure. This keeps the allow-list the
//!   SDK path used ([`crate::s3_sdk::aws_error::is_retryable_sdk_error`]), not upstream's
//!   `is_overloaded`, which calls every 5xx a shed request. A `501 Not Implemented` never succeeds
//!   on a retry, so it stays a failure here.
//! - [`is_get_not_found`] and [`is_head_not_found`]: the object is absent. A missing bucket is
//!   not.
//! - Whether a failed governed call is decisive or ambiguous is not answered here: it depends on
//!   whether the request was sent, which only the sender knows. See
//!   [`super::one_shot::OneShot::outcome`].
//!
//! The arms that share an answer stay apart so each carries its own reason.
use lore_aws::aws::error::AwsCallError;
use lore_aws::aws::error::S3ErrorCode;
use lore_aws::aws::error::ServiceErrorCode as _;
use lore_aws::aws::error::TransportError;

/// A failed call to the native S3 client.
pub type S3CallError = AwsCallError<S3ErrorCode>;

/// HTTP statuses that mean a transient server-side condition.
///
/// The same explicit list the SDK path keeps (`s3_sdk/aws_error.rs`), and the list the AWS SDK's
/// own status classifier retries. Not "any 5xx": `501 Not Implemented` and
/// `505 HTTP Version Not Supported` are permanent.
pub const RETRYABLE_STATUS_CODES: &[u16] = &[429, 500, 502, 503, 504];

/// Service error codes that mean "shedding load, back off".
///
/// The SDK path's list, unchanged. `lore-aws` folds `TooManyRequests`, `RequestThrottled` and
/// `ThrottlingException` into [`S3ErrorCode::SlowDown`] when it parses a response, so the code
/// that reaches this list is then `SlowDown`.
const THROTTLE_ERROR_CODES: &[&str] = &[
    "ProvisionedThroughputExceededException",
    "RequestLimitExceeded",
    "RequestThrottled",
    "RequestThrottledException",
    "SlowDown",
    "ThrottledException",
    "Throttling",
    "ThrottlingError",
    "ThrottlingException",
    "ThroughputBelowMinimum",
    "TooManyRequestsException",
];

/// Whether a service error code names a throttling condition.
///
/// A leading Smithy shape-id namespace (`com.amazonaws.s3#SlowDown`) is stripped first: an
/// S3-compatible store may report the qualified form.
fn is_throttle_code(code: &str) -> bool {
    let name = code.rsplit('#').next().unwrap_or(code);
    THROTTLE_ERROR_CODES.contains(&name)
}

/// Whether a failed call is a capacity or transport condition worth a retry with backoff.
///
/// Conservative: an unknown service error is not retryable, so a real client mistake fails fast.
///
/// For a write, a transport failure means the request may or may not have reached the service. A
/// retry is safe only for an idempotent operation. A conditional write decides that for itself
/// with [`super::one_shot::OneShot::outcome`]; this predicate is not permission to resend it.
#[expect(clippy::match_same_arms, reason = "each arm carries its own reason")]
pub fn is_retryable(error: &S3CallError) -> bool {
    match error {
        AwsCallError::Service(service) => {
            RETRYABLE_STATUS_CODES.contains(&service.status.as_u16())
                || is_throttle_code(service.code.as_str())
        }
        // No answer, or no complete answer. The failure says nothing about the object.
        AwsCallError::Transport(TransportError::Io(_) | TransportError::Body(_)) => true,
        // A response arrived that this client could not read: an intermediary answering for the
        // service, or a body cut short. The SDK path retried its equivalent, `ResponseError`.
        AwsCallError::Transport(TransportError::Protocol(_)) => true,
        // The client's own connection limit shed the request, as a service would.
        AwsCallError::Transport(
            TransportError::ConnectionLimit | TransportError::ConnectionLimitTimeout,
        ) => true,
        // The request could not be built. It will not build on a retry either.
        AwsCallError::Transport(TransportError::Build(_)) => false,
        // The whole operation budget is spent. The SDK path retried its `TimeoutError`.
        AwsCallError::Timeout => true,
        // A credential provider that was shed or unreachable is worth a retry. One that answered
        // with a refusal is not.
        AwsCallError::Credentials { transient, .. } => *transient,
    }
}

/// Whether a `GetObject` answer said the object does not exist.
///
/// Only a named `NoSuchKey`, as on the SDK path (`GetObjectError::NoSuchKey`). A bare 404 with no
/// code is not read as an absent object: a misrouted endpoint or a proxy answers that way too.
/// `NoSuchBucket` is a misconfiguration and is not matched either.
pub fn is_get_not_found(error: &S3CallError) -> bool {
    error
        .as_service_error()
        .is_some_and(|service| service.code == S3ErrorCode::NoSuchKey)
}

/// Whether a `HeadObject` answer said the object does not exist.
///
/// A HEAD answer has no body, so S3 names nothing and the 404 reads as `NotFound`, as on the SDK
/// path (`HeadObjectError::NotFound`).
pub fn is_head_not_found(error: &S3CallError) -> bool {
    error
        .as_service_error()
        .is_some_and(|service| service.code == S3ErrorCode::NotFound)
}

/// Whether the service refused a conditional write because the object already exists.
pub fn is_precondition_failed(error: &S3CallError) -> bool {
    error
        .as_service_error()
        .is_some_and(|service| service.code == S3ErrorCode::PreconditionFailed)
}

/// Whether a failure that `HttpClient::send_by` returned means the request was not sent.
///
/// This reads only the error kind. `Build` and `ConnectionLimit` are the two kinds `send_by`
/// returns before it hands the request to the connection. Call it only on a `send_by` result. A
/// failure before `send_by` is called is counted as not sent by the caller itself.
pub(crate) fn never_sent(error: &S3CallError) -> bool {
    matches!(
        error,
        AwsCallError::Transport(TransportError::Build(_) | TransportError::ConnectionLimit)
    )
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use lore_aws::aws::error::ErrorPayload;
    use lore_aws::aws::error::ServiceError;

    use super::*;

    fn service(status: u16, code: &str) -> S3CallError {
        let status = StatusCode::from_u16(status).unwrap();
        AwsCallError::service(ServiceError {
            status,
            code: S3ErrorCode::from_wire(code, status),
            message: None,
            request_id: None,
            payload: ErrorPayload::None,
        })
    }

    fn transport(error: TransportError) -> S3CallError {
        AwsCallError::Transport(error)
    }

    #[test]
    fn retries_the_transient_statuses_with_no_code() {
        for status in [429, 500, 502, 503, 504] {
            assert!(is_retryable(&service(status, "")), "status {status}");
        }
    }

    #[test]
    fn does_not_retry_permanent_statuses_with_no_code() {
        for status in [400, 403, 404, 409, 412, 501, 505] {
            assert!(!is_retryable(&service(status, "")), "status {status}");
        }
    }

    #[test]
    fn keeps_501_a_failure_whatever_code_it_names() {
        assert!(!is_retryable(&service(501, "NotImplemented")));
        assert!(!is_retryable(&service(501, "InternalError")));
    }

    #[test]
    fn retries_a_throttle_code_at_status_400() {
        for code in [
            "SlowDown",
            "TooManyRequests",
            "RequestThrottled",
            "ThrottlingException",
            "com.amazonaws.s3#SlowDown",
        ] {
            assert!(is_retryable(&service(400, code)), "code {code}");
        }
    }

    #[test]
    fn does_not_retry_an_unknown_client_error_code() {
        assert!(!is_retryable(&service(400, "InvalidArgument")));
        assert!(!is_retryable(&service(403, "AccessDenied")));
        assert!(!is_retryable(&service(412, "PreconditionFailed")));
    }

    #[test]
    fn retries_transport_failures_that_say_nothing_about_the_object() {
        for error in [
            TransportError::Io("reset".into()),
            TransportError::Body("cut".into()),
            TransportError::Protocol("junk".into()),
            TransportError::ConnectionLimit,
            TransportError::ConnectionLimitTimeout,
        ] {
            let label = format!("{error:?}");
            assert!(is_retryable(&transport(error)), "{label}");
        }
        assert!(is_retryable(&AwsCallError::Timeout));
    }

    #[test]
    fn does_not_retry_a_request_that_cannot_be_built() {
        assert!(!is_retryable(&transport(TransportError::Build(
            "bad".into()
        ))));
    }

    #[test]
    fn credentials_retry_follows_transient() {
        let credentials = |transient| AwsCallError::Credentials {
            detail: "d".into(),
            transient,
        };
        assert!(is_retryable(&credentials(true)));
        assert!(!is_retryable(&credentials(false)));
    }

    #[test]
    fn a_get_is_not_found_only_on_no_such_key() {
        assert!(is_get_not_found(&service(404, "NoSuchKey")));
        assert!(
            !is_get_not_found(&service(404, "")),
            "a bare 404 on GET is not not-found"
        );
        assert!(!is_get_not_found(&service(404, "NoSuchBucket")));
        assert!(!is_get_not_found(&service(403, "")));
        assert!(!is_get_not_found(&AwsCallError::Timeout));
    }

    #[test]
    fn a_head_is_not_found_only_on_a_bare_404() {
        assert!(is_head_not_found(&service(404, "")));
        assert!(!is_head_not_found(&service(404, "NoSuchBucket")));
        assert!(!is_head_not_found(&service(404, "NoSuchKey")));
        assert!(!is_head_not_found(&service(403, "")));
        assert!(!is_head_not_found(&AwsCallError::Timeout));
    }
    #[test]
    fn reads_only_a_precondition_failed_service_answer_as_one() {
        assert!(is_precondition_failed(&service(412, "PreconditionFailed")));
        assert!(!is_precondition_failed(&service(409, "OperationAborted")));
        assert!(!is_precondition_failed(&transport(TransportError::Io(
            "x".into()
        ))));
    }

    #[test]
    fn only_a_build_failure_or_a_connection_limit_shed_is_never_sent() {
        assert!(never_sent(&transport(TransportError::Build("b".into()))));
        assert!(never_sent(&transport(TransportError::ConnectionLimit)));
        // Credentials are counted by the caller before the send, not by this predicate.
        assert!(!never_sent(&AwsCallError::Credentials {
            detail: "d".into(),
            transient: false,
        }));
        let sent_or_maybe = [
            transport(TransportError::Io("i".into())),
            transport(TransportError::Body("b".into())),
            transport(TransportError::Protocol("p".into())),
            transport(TransportError::ConnectionLimitTimeout),
            AwsCallError::Timeout,
            service(503, "SlowDown"),
        ];
        for error in &sent_or_maybe {
            assert!(!never_sent(error), "{error:?}");
        }
    }
}
