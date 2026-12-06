// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! Build the native S3 client from [`ObjectStoreSettings`].
//!
//! One build makes two clients over one connection pool, one credential cache and one region:
//!
//! - the byte client, `lore_aws::s3::S3Impl` over `S3Client`, for the legacy store path;
//! - the [`OneShotS3`] sender, for the governed fragment transport and the bucket attestations.
//!
//! The settings keep their meaning: `region`, `endpoint_url`, `force_path_style`, `bucket`,
//! `timeout_millis`, `slow_operation_threshold_millis` and `validate_bucket_on_startup`.
//! Region is now required. The SDK path could fall back to `~/.aws/config`; this client reads the
//! explicit setting, then `AWS_REGION` and `AWS_DEFAULT_REGION`, and refuses to build without one.
//! The region never comes from the EC2 metadata service. Credentials come from upstream's default
//! chain (env, container, web identity, instance metadata, profile) unless a caller passes its own.
use std::sync::Arc;
use std::time::Duration;

use lore_aws::aws::ClientCore;
use lore_aws::aws::configured_endpoint;
use lore_aws::aws::creds::CachedCredentials;
use lore_aws::aws::creds::ProvideCredentials;
use lore_aws::aws::default_credentials_chain;
use lore_aws::aws::default_endpoint;
use lore_aws::aws::http::HttpClient;
use lore_aws::aws::resolve_region;
use lore_aws::aws::s3::S3Client;
use lore_aws::clients::HttpClientSettings;
use lore_aws::s3::S3Impl;
use url::Url;

use super::one_shot::OneShotS3;
use crate::store::immutable_store::ObjectStoreSettings;

/// The S3 service id: the signing scope, and the suffix of `AWS_ENDPOINT_URL_S3`.
const S3_SERVICE: &str = "s3";

/// Why the native client could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NativeS3BuildError {
    #[error(
        "no S3 region is configured: set object_store.region in the postgres plugin config, or \
         AWS_REGION or AWS_DEFAULT_REGION"
    )]
    MissingRegion,
    #[error(
        "no S3 endpoint is configured: set object_store.endpoint_url in the postgres plugin config"
    )]
    MissingEndpoint,
    #[error("the S3 endpoint {endpoint:?} is not a URL: {detail}")]
    InvalidEndpoint { endpoint: String, detail: String },
    #[error("the S3 endpoint {0:?} is not http or https")]
    UnsupportedEndpointScheme(String),
    #[error("the S3 transport could not be built: {0}")]
    Transport(String),
    #[error("the S3 bucket {0:?} does not exist or this identity cannot see it")]
    BucketNotFound(String),
    #[error("the S3 bucket {bucket:?} could not be checked: {detail}")]
    BucketCheck { bucket: String, detail: String },
}

/// Both native clients, built from one set of settings.
pub struct NativeS3 {
    /// The byte client. Concrete, never the `lore_aws::s3::S3` alias, which is a mock under
    /// `lore-aws/test-util`.
    pub s3: S3Impl,
    /// The single-attempt sender, bound to [`Self::bucket`].
    pub one_shot: OneShotS3,
    pub bucket: String,
    /// The region every request is signed for. `ClientCore` does not expose it, so it is kept here.
    pub region: Arc<str>,
    /// The resolved endpoint both clients send to.
    pub endpoint: Url,
}

impl std::fmt::Debug for NativeS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeS3")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

/// Build both native clients from `object`, with the default credential chain.
///
/// `PostgresImmutableStore::connect` uses the byte client; see [`super`].
pub async fn build_native_s3(object: &ObjectStoreSettings) -> Result<NativeS3, NativeS3BuildError> {
    build_native_s3_with_credentials(object, None).await
}

/// [`build_native_s3`], signing with `credentials` when given rather than the default chain.
///
/// For tests and fixtures that point at a stub server or a disposable `MinIO` with known keys.
pub async fn build_native_s3_with_credentials(
    object: &ObjectStoreSettings,
    credentials: Option<Arc<dyn ProvideCredentials>>,
) -> Result<NativeS3, NativeS3BuildError> {
    let Parts {
        http,
        credentials,
        region,
        endpoint,
        timeout,
    } = parts(object, credentials)?;

    let core = Arc::new(ClientCore::new(
        http.clone(),
        credentials.clone(),
        region.clone(),
        endpoint.clone(),
        timeout,
        // A request id is read only by the slow-operation warning.
        object.slow_operation_threshold_millis != u64::MAX,
    ));
    let s3 = S3Impl::new(
        S3Client::new(core, object.force_path_style),
        Duration::from_millis(object.slow_operation_threshold_millis),
    );
    let one_shot = OneShotS3::new(
        http,
        credentials,
        region.clone(),
        endpoint.clone(),
        timeout,
        object.bucket.clone(),
        object.force_path_style,
    );

    if object.validate_bucket_on_startup {
        match s3.bucket_exists(&object.bucket).await {
            Ok(true) => {}
            Ok(false) => return Err(NativeS3BuildError::BucketNotFound(object.bucket.clone())),
            Err(error) => {
                return Err(NativeS3BuildError::BucketCheck {
                    bucket: object.bucket.clone(),
                    detail: error.to_string(),
                });
            }
        }
    }

    Ok(NativeS3 {
        s3,
        one_shot,
        bucket: object.bucket.clone(),
        region,
        endpoint,
    })
}

/// Build only the single-attempt sender from `object`, with the default credential chain when
/// `credentials` is `None`.
///
/// For the governed fragment transport. It sends nothing: no bucket check, no credential fetch.
/// The transport's own versioning attestation is its first request.
///
/// The endpoint must be configured explicitly, as the SDK path required. No AWS default is
/// derived from the region for the governed route.
pub fn build_one_shot(
    object: &ObjectStoreSettings,
    credentials: Option<Arc<dyn ProvideCredentials>>,
) -> Result<OneShotS3, NativeS3BuildError> {
    if configured_endpoint(object.endpoint_url.as_deref(), S3_SERVICE).is_none() {
        return Err(NativeS3BuildError::MissingEndpoint);
    }
    let Parts {
        http,
        credentials,
        region,
        endpoint,
        timeout,
    } = parts(object, credentials)?;
    Ok(OneShotS3::new(
        http,
        credentials,
        region,
        endpoint,
        timeout,
        object.bucket.clone(),
        object.force_path_style,
    ))
}

/// What both clients are built from.
struct Parts {
    http: HttpClient,
    credentials: Arc<CachedCredentials>,
    region: Arc<str>,
    endpoint: Url,
    timeout: Duration,
}

/// Resolve region, endpoint, transport, credentials and budget from `object`. Sends nothing.
fn parts(
    object: &ObjectStoreSettings,
    credentials: Option<Arc<dyn ProvideCredentials>>,
) -> Result<Parts, NativeS3BuildError> {
    // A blank setting is no setting: it must not hide AWS_REGION.
    let explicit = object
        .region
        .as_deref()
        .filter(|region| !region.trim().is_empty());
    let region = require_region(resolve_region(explicit))?;
    let endpoint = resolve_endpoint(
        configured_endpoint(object.endpoint_url.as_deref(), S3_SERVICE),
        &region,
    )?;

    let http = HttpClient::new(&HttpClientSettings::default())
        .map_err(|error| NativeS3BuildError::Transport(error.to_string()))?;
    let credentials = match credentials {
        Some(provider) => Arc::new(CachedCredentials::new(provider)),
        None => default_credentials_chain(&region)
            .map_err(|error| NativeS3BuildError::Transport(error.to_string()))?,
    };

    Ok(Parts {
        http,
        credentials,
        region,
        endpoint,
        timeout: Duration::from_millis(object.timeout_millis),
    })
}

/// The region to sign for, or a refusal when there is none.
pub(crate) fn require_region(resolved: Option<String>) -> Result<Arc<str>, NativeS3BuildError> {
    match resolved {
        Some(region) if !region.trim().is_empty() => Ok(Arc::from(region.trim())),
        _ => Err(NativeS3BuildError::MissingRegion),
    }
}

/// The endpoint URL: the configured one, else the AWS default for `region`.
pub(crate) fn resolve_endpoint(
    configured: Option<String>,
    region: &str,
) -> Result<Url, NativeS3BuildError> {
    let endpoint = configured.unwrap_or_else(|| default_endpoint(S3_SERVICE, region));
    let url = Url::parse(&endpoint).map_err(|error| NativeS3BuildError::InvalidEndpoint {
        endpoint: endpoint.clone(),
        detail: error.to_string(),
    })?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(NativeS3BuildError::UnsupportedEndpointScheme(endpoint));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_blank_region_is_refused() {
        assert_eq!(require_region(None), Err(NativeS3BuildError::MissingRegion));
        assert_eq!(
            require_region(Some("  ".to_owned())),
            Err(NativeS3BuildError::MissingRegion)
        );
        assert_eq!(
            require_region(Some(String::new())),
            Err(NativeS3BuildError::MissingRegion)
        );
    }

    #[test]
    fn a_region_is_trimmed() {
        assert_eq!(
            require_region(Some(" eu-west-1 ".to_owned()))
                .unwrap()
                .as_ref(),
            "eu-west-1"
        );
    }

    #[test]
    fn an_endpoint_that_is_not_a_url_is_refused() {
        assert!(matches!(
            resolve_endpoint(Some("not a url".to_owned()), "us-east-1"),
            Err(NativeS3BuildError::InvalidEndpoint { .. })
        ));
    }

    #[test]
    fn an_endpoint_that_is_not_http_is_refused() {
        assert!(matches!(
            resolve_endpoint(Some("ftp://x".to_owned()), "us-east-1"),
            Err(NativeS3BuildError::UnsupportedEndpointScheme(_))
        ));
    }

    #[test]
    fn the_default_endpoint_is_the_regional_aws_one() {
        assert_eq!(
            resolve_endpoint(None, "us-east-1").unwrap().as_str(),
            "https://s3.us-east-1.amazonaws.com/"
        );
    }

    #[test]
    fn a_configured_endpoint_wins() {
        let url = resolve_endpoint(Some("http://127.0.0.1:9000".to_owned()), "us-east-1").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:9000/");
    }
}
