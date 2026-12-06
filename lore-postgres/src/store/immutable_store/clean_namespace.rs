// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! Offline provisioning reads. This type has no provider mutation methods and
//! must never be used as the serving fragment provider path.

use lore_aws::aws::error::ServiceErrorCode as _;
use url::Url;

use super::ObjectStoreSettings;
use crate::s3_native::OneShotS3;
use crate::s3_native::bucket::BucketVersioning;

/// Refusals remain distinct from provider failures; the latter retain their cause.
#[derive(Debug, thiserror::Error)]
pub enum CleanNamespaceError {
    #[error("{0}")]
    InvalidConfiguration(&'static str),
    #[error("failed to build S3 client: {0}")]
    Client(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("cannot inspect {operation}: {source}")]
    Inspection {
        operation: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error(
        "clean initialization requires versioning never enabled; Enabled, Suspended and unknown states are refused"
    )]
    VersionedNamespace,
    #[error("clean initialization refused: bucket contains objects")]
    ObjectsPresent,
    #[error("clean initialization refused: bucket contains versions or delete markers")]
    VersionsPresent,
    #[error("clean initialization refused: bucket contains incomplete multipart uploads")]
    MultipartUploadsPresent,
}

/// Stable namespace binding, without loading credentials or issuing provider I/O.
pub fn clean_namespace_identity(
    object: &ObjectStoreSettings,
) -> Result<String, CleanNamespaceError> {
    let (endpoint, region) = namespace_fields(object)?;
    let mut digest = blake3::Hasher::new();
    digest.update(b"lore-clean-object-namespace-v1\0");
    for field in [
        endpoint,
        region,
        object.bucket.as_str(),
        if object.force_path_style {
            "true"
        } else {
            "false"
        },
    ] {
        digest.update(&(field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    Ok(format!("s3-v1:{}", digest.finalize().to_hex()))
}

fn namespace_fields(object: &ObjectStoreSettings) -> Result<(&str, &str), CleanNamespaceError> {
    let endpoint = object
        .endpoint_url
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or(CleanNamespaceError::InvalidConfiguration(
            "clean initialization requires an explicit object_store.endpoint_url",
        ))?;
    let region = object
        .region
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or(CleanNamespaceError::InvalidConfiguration(
            "clean initialization requires an explicit object_store.region",
        ))?;
    if object.bucket.is_empty() {
        return Err(CleanNamespaceError::InvalidConfiguration(
            "clean initialization requires an object_store.bucket",
        ));
    }
    Ok((endpoint, region))
}

/// Read-only, bounded inspection of the entire configured bucket.
///
/// Every probe is one request on the single-attempt sender: no resend, no retry.
pub struct CleanObjectNamespaceInspector {
    client: OneShotS3,
    identity: String,
}

impl CleanObjectNamespaceInspector {
    /// Resolve the same endpoint, region and credential chain as the store.
    /// Explicit endpoint and region configuration is required so the attested
    /// namespace does not depend on a later environment fallback.
    ///
    /// Sends nothing, whatever `validate_bucket_on_startup` says: the SDK path's
    /// `HeadBucket` is gone. A missing or unreadable bucket fails closed at the
    /// first attestation instead, as an [`CleanNamespaceError::Inspection`]. Each
    /// attestation is one request per probe with no resend; the sent count is not
    /// needed here because nothing is charged.
    #[expect(
        clippy::unused_async,
        reason = "callers await it; building the native sender needs no I/O today"
    )]
    pub async fn connect(object: ObjectStoreSettings) -> Result<Self, CleanNamespaceError> {
        let (endpoint, region) = namespace_fields(&object)?;
        let identity = clean_namespace_identity(&object)?;
        if object.timeout_millis == 0 {
            return Err(CleanNamespaceError::InvalidConfiguration(
                "clean initialization requires a bucket and positive object operation timeout",
            ));
        }
        let client = crate::s3_native::build_one_shot(&object, None)
            .map_err(|error| CleanNamespaceError::Client(Box::new(error)))?;
        let configured = Url::parse(endpoint).map_err(|_not_a_url| {
            CleanNamespaceError::InvalidConfiguration(
                "clean initialization requires object_store.endpoint_url to be a URL",
            )
        })?;
        if client.endpoint() != &configured || client.region() != region {
            return Err(CleanNamespaceError::InvalidConfiguration(
                "resolved object namespace differs from its explicit configuration",
            ));
        }
        Ok(Self { client, identity })
    }

    /// Credential-free, framed digest of endpoint, region, bucket and addressing.
    pub fn namespace_identity(&self) -> &str {
        &self.identity
    }

    /// Required on initial activation and every completed rerun. Suspended is
    /// unsafe too: historical versions and delete markers can remain hidden.
    pub async fn attest_unversioned(&self) -> Result<(), CleanNamespaceError> {
        let status = self
            .client
            .bucket_versioning()
            .await
            .result
            .map_err(|source| CleanNamespaceError::Inspection {
                operation: "bucket versioning",
                source: Box::new(source),
            })?;
        match status {
            BucketVersioning::NeverEnabled => Ok(()),
            BucketVersioning::Enabled
            | BucketVersioning::Suspended
            | BucketVersioning::Other(_) => Err(CleanNamespaceError::VersionedNamespace),
        }
    }

    /// Whole-bucket probes, each limited to one result. No prefix, delimiter,
    /// pagination, object writes, deletes or multipart aborts are permitted.
    pub async fn attest_empty(&self) -> Result<(), CleanNamespaceError> {
        let objects = self
            .client
            .list_objects_page(1)
            .await
            .result
            .map_err(|source| CleanNamespaceError::Inspection {
                operation: "bucket objects",
                source: Box::new(source),
            })?;
        if objects.contents != 0
            || objects.truncated
            || objects.key_count.is_some_and(|count| count != 0)
        {
            return Err(CleanNamespaceError::ObjectsPresent);
        }
        match self.client.list_versions_page(None, Some(1)).await.result {
            Ok(versions) => {
                if !versions.versions.is_empty() || versions.truncated {
                    return Err(CleanNamespaceError::VersionsPresent);
                }
            }
            // Only an explicit unsupported-operation response is exempt. Access
            // denial, network errors and generic provider failures are not proof.
            Err(error)
                if error
                    .as_service_error()
                    .is_some_and(|service| service.code.as_str() == "NotImplemented") => {}
            Err(error) => {
                return Err(CleanNamespaceError::Inspection {
                    operation: "bucket versions and delete markers",
                    source: Box::new(error),
                });
            }
        }
        let uploads = self
            .client
            .list_uploads_page(1)
            .await
            .result
            .map_err(|source| CleanNamespaceError::Inspection {
                operation: "incomplete multipart uploads",
                source: Box::new(source),
            })?;
        if uploads.uploads != 0 || uploads.truncated {
            return Err(CleanNamespaceError::MultipartUploadsPresent);
        }
        Ok(())
    }
}
