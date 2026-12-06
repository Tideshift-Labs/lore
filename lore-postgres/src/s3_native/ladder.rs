// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The store retry ladder around the byte client.
//!
//! `lore-aws`'s client resends only a request that got no answer. A service that answered with
//! 429, 5xx or a throttle code is returned at once. The SDK path retried those (standard mode, up
//! to 5 attempts, all inside one operation timeout), so the byte client keeps a ladder here with
//! the same two bounds:
//!
//! - at most [`MAX_ATTEMPTS`] calls per store operation, with waits from
//!   `lore_storage::store_retry()`;
//! - one deadline for the whole operation, retries and waits included. Callers pass the
//!   `object_store.timeout_millis` budget, as the SDK's `operation_timeout` covered it. Some
//!   callers hold a Postgres transaction and a per-hash lock across the call, so a hung store must
//!   not hold them longer than it did on the SDK path.
//!
//! The shape copies upstream's `pub(crate)` `with_backoff`. The classifier is this crate's
//! allow-list ([`super::classify::is_retryable`]), so a `501` is never retried.
//!
//! Use it only around idempotent operations: a HEAD, a GET, a PUT of a content-addressed key, a
//! DELETE of one key or version, a listing. The governed fragment transport never uses it: that
//! path sends each request once and the dispatch ledger owns every retry decision.
use std::future::Future;
use std::time::Duration;

use lore_aws::aws::error::AwsCallError;
use lore_aws::aws_error::AwsError;
use lore_aws::s3::S3Error;

use super::classify::is_retryable;

/// Calls per store operation, the first one included. The SDK's standard retry mode made 5.
pub const MAX_ATTEMPTS: u32 = 5;

/// Whether a byte-client failure is worth another try after a wait.
///
/// Only a failed call is. The other `AwsError` variants are local failures that a wait does not
/// change.
pub fn is_slow_down(error: &S3Error) -> bool {
    match error {
        AwsError::Aws(call) => is_retryable(call),
        _ => false,
    }
}

/// Run `operation` again while it fails with [`is_slow_down`], fewer than [`MAX_ATTEMPTS`] calls
/// were made, and the ladder has a wait left, all within `budget`.
///
/// The last failure is returned as it was, so the caller still decides how to report it. When
/// `budget` runs out first, the in-flight call is dropped and the result is `AwsCallError::Timeout`,
/// which reads as a shed call, as the SDK's operation timeout did.
pub async fn with_backoff<T, F, Fut>(budget: Duration, mut operation: F) -> Result<T, S3Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, S3Error>>,
{
    let ladder = async {
        let mut backoff = lore_storage::store_retry();
        let mut attempts = 1;
        loop {
            match operation().await {
                Err(error)
                    if is_slow_down(&error) && attempts < MAX_ATTEMPTS && backoff.wait().await =>
                {
                    attempts += 1;
                }
                outcome => return outcome,
            }
        }
    };
    tokio::time::timeout(budget, ladder)
        .await
        .unwrap_or(Err(AwsError::Aws(AwsCallError::Timeout)))
}
