// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! S3 adapter behind `lore-fragment-provider`'s unforgeable request port.
//!
//! Every provider request goes through [`OneShotS3`], which issues at most one HTTP request per
//! call and reports the count. There is no retry code path under this adapter, so the "retry
//! disabled" property holds by construction rather than by a configuration read.
//!
//! This adapter changes only which client a governed request uses. Write-behind still stages a
//! fragment on the shared NFS spool first, and the drain worker moves it to the object store
//! through this port.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use lore_aws::aws::error::AwsCallError;
use lore_aws::aws::error::TransportError;
use lore_fragment_provider::FragmentDirectPutPort;
use lore_fragment_provider::FragmentDirectPutRequest;
use lore_fragment_provider::FragmentGetExchange;
use lore_fragment_provider::FragmentGetPort;
use lore_fragment_provider::FragmentGetRequest;
use lore_fragment_provider::FragmentGetResponse;
use lore_fragment_provider::FragmentObjectVersion;
use lore_fragment_provider::FragmentTransportExchange;
use lore_fragment_provider::FragmentTransportOperation;
use lore_fragment_provider::FragmentTransportPort;
use lore_fragment_provider::FragmentTransportRequest;
use lore_fragment_provider::FragmentTransportResponse;
use lore_fragment_provider::ProviderAttemptOutcome;

use super::immutable_store::PostgresFragmentTransportConfigError;
use crate::s3_native::OneShot;
use crate::s3_native::OneShotS3;
use crate::s3_native::bucket::BucketVersioning;
use crate::s3_native::classify::is_get_not_found;
use crate::s3_native::classify::is_head_not_found;
use crate::s3_native::classify::is_precondition_failed;
use crate::s3_native::classify::is_retryable;
use crate::s3_native::metadata::from_pairs;
use crate::s3_native::metadata::to_pairs;

#[cfg(test)]
mod tests;

/// A single-attempt S3 client that can be invoked only with a request minted by the
/// fragment-provider seam after admission and charge.
pub(crate) struct PostgresFragmentS3Transport {
    client: OneShotS3,
    region: String,
    endpoint_host: String,
}

/// Proof that the exact single-attempt client observed its exact bucket as never versioned.
///
/// The field is private and the only constructor is the startup `GetBucketVersioning` probe below.
/// Production transport construction must consume this value, so a caller cannot substitute an
/// unprobed client or a different bucket after attestation.
struct UnversionedBucketAttestation {
    client: OneShotS3,
}

impl PostgresFragmentS3Transport {
    /// Bind `client` to the cell's provider target.
    ///
    /// The client's bucket, signing region and endpoint host must all equal the target's. Then the
    /// bucket must attest as never versioned with exactly one request.
    pub(crate) async fn new(
        client: OneShotS3,
        bucket: &str,
        region: &str,
        endpoint_host: &str,
    ) -> Result<Self, PostgresFragmentTransportConfigError> {
        if client.bucket() != bucket {
            return Err(PostgresFragmentTransportConfigError::BucketMismatch);
        }
        let resolved_region = normalize_region(client.region())
            .ok_or(PostgresFragmentTransportConfigError::InvalidResolvedRegion)?;
        let target_region = normalize_region(region)
            .ok_or(PostgresFragmentTransportConfigError::InvalidTargetRegion)?;
        if resolved_region != target_region {
            return Err(PostgresFragmentTransportConfigError::RegionMismatch);
        }
        let resolved_endpoint_host = normalize_endpoint_host(client.endpoint().as_str())
            .ok_or(PostgresFragmentTransportConfigError::MissingResolvedEndpoint)?;
        let target_endpoint_host = normalize_dns_name(endpoint_host)
            .ok_or(PostgresFragmentTransportConfigError::InvalidTargetEndpoint)?;
        if resolved_endpoint_host != target_endpoint_host {
            return Err(PostgresFragmentTransportConfigError::EndpointMismatch);
        }
        let attestation = attest_unversioned_bucket(client).await?;
        Ok(Self {
            client: attestation.client,
            region: target_region,
            endpoint_host: target_endpoint_host,
        })
    }

    fn target_matches(&self, target: lore_fragment_provider::FragmentTransportTarget<'_>) -> bool {
        target.bucket() == self.client.bucket()
            && target.region() == self.region
            && target.endpoint_host() == self.endpoint_host
    }

    /// The exchange for a one-shot call: its count and outcome, and `response`.
    fn exchange<T>(
        shot: &OneShot<T>,
        response: FragmentTransportResponse,
    ) -> FragmentTransportExchange {
        FragmentTransportExchange {
            outcome: shot.outcome(),
            provider_requests_issued: shot.issued,
            response,
        }
    }

    /// The exchange for a request this adapter refused before sending anything.
    fn refused() -> FragmentTransportExchange {
        FragmentTransportExchange {
            outcome: ProviderAttemptOutcome::Decisive,
            provider_requests_issued: 0,
            response: FragmentTransportResponse::DefiniteFailure,
        }
    }

    async fn issue_request(
        &self,
        request: FragmentTransportRequest<'_>,
    ) -> FragmentTransportExchange {
        if !self.target_matches(request.target()) {
            return Self::refused();
        }
        match request.operation() {
            FragmentTransportOperation::Head { object_key } => {
                let shot = self.client.head_object(object_key).await;
                let response = match &shot.result {
                    Ok(head) => FragmentTransportResponse::Head {
                        metadata: to_pairs(&head.metadata),
                        content_length: head.content_length.unwrap_or_default(),
                    },
                    Err(error) if is_head_not_found(error) => FragmentTransportResponse::NotFound,
                    Err(_) => FragmentTransportResponse::DefiniteFailure,
                };
                Self::exchange(&shot, response)
            }
            FragmentTransportOperation::ListVersions { object_key } => {
                // One page, as the SDK path sent one `ListObjectVersions` call. Delete markers are
                // not versions here: the SDK's `versions()` excluded them too.
                let shot = self.client.list_versions_page(Some(object_key), None).await;
                let response = match &shot.result {
                    Ok(page) => FragmentTransportResponse::Versions(
                        page.versions_of(object_key)
                            .filter(|version| !version.is_delete_marker)
                            .filter_map(|version| {
                                Some(FragmentObjectVersion {
                                    version_id: version.version_id.clone()?,
                                    is_latest: version.is_latest,
                                })
                            })
                            .collect(),
                    ),
                    Err(_) => FragmentTransportResponse::DefiniteFailure,
                };
                Self::exchange(&shot, response)
            }
            FragmentTransportOperation::DeleteVersion {
                object_key,
                version_id,
            } => {
                let shot = self
                    .client
                    .delete_object(object_key, Some(version_id))
                    .await;
                let response = match &shot.result {
                    Ok(()) => FragmentTransportResponse::Deleted,
                    Err(_) => FragmentTransportResponse::DefiniteFailure,
                };
                Self::exchange(&shot, response)
            }
            FragmentTransportOperation::DeleteExact { object_key } => {
                let shot = self.client.delete_object(object_key, None).await;
                let response = match &shot.result {
                    Ok(()) => FragmentTransportResponse::Deleted,
                    Err(_) => FragmentTransportResponse::DefiniteFailure,
                };
                Self::exchange(&shot, response)
            }
        }
    }

    async fn issue_direct_put_request(
        &self,
        request: FragmentDirectPutRequest<'_>,
    ) -> FragmentTransportExchange {
        if !self.target_matches(request.target()) {
            return Self::refused();
        }
        let Some(body) = request.body() else {
            return Self::refused();
        };
        let operation = request.operation();
        let shot = self
            .client
            .put_object_if_absent(
                &operation.object_key,
                Bytes::copy_from_slice(body),
                &from_pairs(&operation.metadata),
            )
            .await;
        let response = match &shot.result {
            Ok(()) => FragmentTransportResponse::PutCreated,
            Err(error) if is_precondition_failed(error) => {
                FragmentTransportResponse::PutPreconditionFailed
            }
            Err(_) => FragmentTransportResponse::DefiniteFailure,
        };
        Self::exchange(&shot, response)
    }

    async fn issue_get_request(&self, request: FragmentGetRequest<'_>) -> FragmentGetExchange {
        if !self.target_matches(request.target()) {
            return FragmentGetExchange {
                outcome: ProviderAttemptOutcome::Decisive,
                provider_requests_issued: 0,
                response: FragmentGetResponse::DefiniteFailure,
            };
        }
        let shot = self
            .client
            .get_object(&request.operation().object_key)
            .await;
        let outcome = shot.outcome();
        let response = match &shot.result {
            Ok(object) => FragmentGetResponse::Found {
                bytes: object.bytes.to_vec(),
                metadata: to_pairs(&object.metadata),
            },
            Err(error) if is_get_not_found(error) => FragmentGetResponse::NotFound,
            // The answer started and its body did not arrive whole. The SDK path read the body
            // after `send()` returned and reported this case as ambiguous, not as a throttle.
            Err(AwsCallError::Transport(TransportError::Body(_))) => {
                FragmentGetResponse::AmbiguousFailure
            }
            Err(error) if is_retryable(error) => FragmentGetResponse::Throttled,
            Err(_) if outcome == ProviderAttemptOutcome::Ambiguous => {
                FragmentGetResponse::AmbiguousFailure
            }
            Err(_) => FragmentGetResponse::DefiniteFailure,
        };
        FragmentGetExchange {
            outcome,
            provider_requests_issued: shot.issued,
            response,
        }
    }
}

/// Perform the sole bucket-level provider read used by runtime activation.
///
/// This probe is unmetered and does not enter the dispatch database or charge authority. It must
/// issue exactly one request. Source construction exposes no bucket-versioning mutation operation;
/// an external IAM policy remains responsible for denying that permission.
async fn attest_unversioned_bucket(
    client: OneShotS3,
) -> Result<UnversionedBucketAttestation, PostgresFragmentTransportConfigError> {
    let shot = client.bucket_versioning().await;
    if shot.issued != 1 {
        return Err(PostgresFragmentTransportConfigError::BucketVersioningAttemptCount);
    }
    let status = shot
        .result
        .map_err(|_err| PostgresFragmentTransportConfigError::BucketVersioningProbeFailed)?;
    match status {
        BucketVersioning::NeverEnabled => Ok(UnversionedBucketAttestation { client }),
        BucketVersioning::Enabled => {
            Err(PostgresFragmentTransportConfigError::BucketVersioningEnabled)
        }
        BucketVersioning::Suspended => {
            Err(PostgresFragmentTransportConfigError::BucketVersioningSuspended)
        }
        BucketVersioning::Other(_) => {
            Err(PostgresFragmentTransportConfigError::BucketVersioningUnknown)
        }
    }
}

fn normalize_region(value: &str) -> Option<String> {
    let normalized = value.to_ascii_lowercase();
    if normalized.is_empty()
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || normalized.starts_with('-')
        || normalized.ends_with('-')
    {
        return None;
    }
    Some(normalized)
}

fn normalize_endpoint_host(endpoint_url: &str) -> Option<String> {
    let (scheme, remainder) = endpoint_url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = remainder
        .split(['/', '?', '#'])
        .next()
        .filter(|value| !value.is_empty())?;
    if authority.contains('@') || authority.starts_with('[') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') || port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
                return None;
            }
            host
        }
        None => authority,
    };
    normalize_dns_name(host)
}

fn normalize_dns_name(value: &str) -> Option<String> {
    let normalized = value.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return None;
    }
    for label in normalized.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return None;
        }
    }
    Some(normalized)
}

impl FragmentTransportPort for PostgresFragmentS3Transport {
    fn issue<'a>(
        &'a self,
        request: FragmentTransportRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = FragmentTransportExchange> + Send + 'a>> {
        Box::pin(self.issue_request(request))
    }
}

impl FragmentDirectPutPort for PostgresFragmentS3Transport {
    fn issue_direct_put<'a>(
        &'a self,
        request: FragmentDirectPutRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = FragmentTransportExchange> + Send + 'a>> {
        Box::pin(self.issue_direct_put_request(request))
    }
}

impl FragmentGetPort for PostgresFragmentS3Transport {
    fn issue_get<'a>(
        &'a self,
        request: FragmentGetRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = FragmentGetExchange> + Send + 'a>> {
        Box::pin(self.issue_get_request(request))
    }
}
