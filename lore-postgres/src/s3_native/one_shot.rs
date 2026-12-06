// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! An S3 sender that issues at most one HTTP request per call, and reports whether it did.
//!
//! `lore-aws`'s `ClientCore` resends a request that got no answer, re-signs once for a skewed
//! clock and once for expired credentials, and keeps its attempt count private. The governed
//! fragment transport can allow none of that. Its `provider_requests_issued` is dispatch evidence
//! and charge input, and its conditional PUT must never be sent twice. So this sender is built from
//! `lore-aws`'s public pieces instead: `HttpClient::send_by` for exactly one exchange, `sign_request`
//! and `payload_hash` for `SigV4`, `CachedCredentials` for the identity and `S3Protocol::parse_error`
//! for the error body.
//!
//! There is no retry code path here at all. That is the attestation: the old SDK path proved
//! "retries disabled" by reading the client's retry config, and this type has no config to read.
//!
//! The count, per call:
//!
//! - `0`: nothing reached the network. The request could not be built or signed, no credentials
//!   could be resolved, the budget was already spent, or the connection limit held it back.
//! - `1`: the request was handed to the transport. It may have failed to connect; that still
//!   counts, because this layer cannot prove the bytes did not leave. Over-counting a request that
//!   was never sent is safe; under-counting one that was is not.
//!
//! A service that rejects the signature's clock, or names the credentials expired, is reported as
//! that failure. The clock correction and the credential invalidation are still learned, so the
//! *next* call signs correctly, but this call is not sent again.
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::HeaderName;
use http::HeaderValue;
use http::Method;
use lore_aws::aws::ServiceProtocol as _;
use lore_aws::aws::creds::CachedCredentials;
use lore_aws::aws::error::AwsCallError;
use lore_aws::aws::error::Retryable;
use lore_aws::aws::error::ServiceErrorCode as _;
use lore_aws::aws::error::TransportError;
use lore_aws::aws::http::HttpClient;
use lore_aws::aws::http::HttpRequest;
use lore_aws::aws::http::HttpResponse;
use lore_aws::aws::retry::ClockSkew;
use lore_aws::aws::s3::META_PREFIX;
use lore_aws::aws::s3::ObjectMetadata;
use lore_aws::aws::s3::S3Protocol;
use lore_aws::aws::sign::HexDigest;
use lore_aws::aws::sign::SignScratch;
use lore_aws::aws::sign::SigningContext;
use lore_aws::aws::sign::SigningKeyCache;
use lore_aws::aws::sign::payload_hash;
use lore_aws::aws::sign::percent_encode_into;
use lore_aws::aws::sign::sign_request;
use lore_fragment_provider::ProviderAttemptOutcome;
use time::UtcDateTime;
use tokio::time::Instant;
use tracing::warn;
use url::Host;
use url::Url;

use super::bucket;
use super::bucket::BucketVersioning;
use super::bucket::ObjectsPage;
use super::bucket::UploadsPage;
use super::bucket::VersionsPage;
use super::classify::S3CallError;
use super::classify::never_sent;

/// The header carrying a `PutObject` body's CRC32, as `lore-aws`'s own `put_object` sends it.
const CHECKSUM_CRC32_HEADER: &str = "x-amz-checksum-crc32";

/// The result of one call, and how many HTTP requests it issued: 0 or 1.
#[derive(Debug)]
pub struct OneShot<T> {
    pub issued: u32,
    pub result: Result<T, S3CallError>,
}

impl<T> OneShot<T> {
    /// Whether this call's effect is known.
    ///
    /// Decisive when the call succeeded, when nothing was sent (`issued == 0`), or when the
    /// service answered with an error. Ambiguous when a request was sent and no readable answer
    /// came back: a connection, write or read failure, an unreadable response, or a timeout. Then
    /// the provider may have applied it.
    ///
    /// Read from the count, so the count and the outcome cannot disagree.
    #[expect(
        clippy::match_same_arms,
        reason = "each decisive arm has its own reason"
    )]
    pub fn outcome(&self) -> ProviderAttemptOutcome {
        match &self.result {
            Ok(_) => ProviderAttemptOutcome::Decisive,
            Err(_) if self.issued == 0 => ProviderAttemptOutcome::Decisive,
            Err(AwsCallError::Service(_)) => ProviderAttemptOutcome::Decisive,
            Err(_) => ProviderAttemptOutcome::Ambiguous,
        }
    }

    /// A call that failed before anything reached the network.
    fn not_sent(error: S3CallError) -> Self {
        Self {
            issued: 0,
            result: Err(error),
        }
    }

    /// The same count with the success value transformed, or replaced by a failure.
    fn and_then<U>(self, map: impl FnOnce(T) -> Result<U, S3CallError>) -> OneShot<U> {
        OneShot {
            issued: self.issued,
            result: self.result.and_then(map),
        }
    }
}

/// What `HeadObject` answered.
#[derive(Debug, Default)]
pub struct ObjectHead {
    pub metadata: ObjectMetadata,
    pub content_length: Option<u64>,
}

/// What `GetObject` answered, with the whole body read.
#[derive(Debug)]
pub struct ObjectBody {
    pub metadata: ObjectMetadata,
    pub bytes: Bytes,
}

/// A single-attempt S3 sender for one bucket.
///
/// Cheap to clone: the state is shared.
#[derive(Clone)]
pub struct OneShotS3 {
    inner: Arc<Inner>,
}

struct Inner {
    http: HttpClient,
    credentials: Arc<CachedCredentials>,
    signing_keys: SigningKeyCache,
    skew: ClockSkew,
    region: Arc<str>,
    endpoint: Url,
    /// The whole budget of a call. The single attempt may use all of it.
    timeout: Duration,
    bucket: Arc<str>,
    /// Scheme, host and port to send to, with the bucket in the host when it is addressed there.
    base: Url,
    /// The path every key hangs off: the endpoint's own path, then `/{bucket}` when the bucket is
    /// in the path.
    prefix: String,
}

impl std::fmt::Debug for OneShotS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneShotS3")
            .field("bucket", &self.inner.bucket)
            .field("region", &self.inner.region)
            .field("endpoint", &self.inner.endpoint.as_str())
            .field("timeout", &self.inner.timeout)
            .finish_non_exhaustive()
    }
}

impl OneShotS3 {
    /// A sender for `bucket` at `endpoint`, signing for `region`.
    ///
    /// `http` and `credentials` are normally the same ones the byte client uses, so both share one
    /// connection pool and one credential cache.
    ///
    /// The bucket goes in the host only as `lore-aws`'s client puts it there: not when
    /// `force_path_style` is set, not for an IP endpoint, and not for a name that is not a DNS
    /// label.
    pub fn new(
        http: HttpClient,
        credentials: Arc<CachedCredentials>,
        region: Arc<str>,
        endpoint: Url,
        timeout: Duration,
        bucket: String,
        force_path_style: bool,
    ) -> Self {
        let (base, prefix) = bucket_base(&endpoint, &bucket, force_path_style);
        Self {
            inner: Arc::new(Inner {
                http,
                credentials,
                signing_keys: SigningKeyCache::new(),
                skew: ClockSkew::new(),
                region,
                endpoint,
                timeout,
                bucket: Arc::from(bucket),
                base,
                prefix,
            }),
        }
    }

    pub fn bucket(&self) -> &str {
        &self.inner.bucket
    }

    pub fn region(&self) -> &str {
        &self.inner.region
    }

    /// The configured endpoint, before the bucket is placed in it.
    pub fn endpoint(&self) -> &Url {
        &self.inner.endpoint
    }

    pub fn timeout(&self) -> Duration {
        self.inner.timeout
    }

    /// `HeadObject`: metadata and length, no body.
    pub async fn head_object(&self, key: &str) -> OneShot<ObjectHead> {
        let url = match self.object_url(key, None) {
            Ok(url) => url,
            Err(error) => return OneShot::not_sent(error),
        };
        self.send_once(HttpRequest::new(Method::HEAD, url))
            .await
            .and_then(|response| {
                Ok(ObjectHead {
                    metadata: metadata_from_headers(&response.headers),
                    content_length: content_length(&response.headers),
                })
            })
    }

    /// `GetObject`, reading the whole body inside the call's budget.
    pub async fn get_object(&self, key: &str) -> OneShot<ObjectBody> {
        let url = match self.object_url(key, None) {
            Ok(url) => url,
            Err(error) => return OneShot::not_sent(error),
        };
        self.send_once(HttpRequest::new(Method::GET, url))
            .await
            .and_then(|response| {
                Ok(ObjectBody {
                    metadata: metadata_from_headers(&response.headers),
                    bytes: response.body,
                })
            })
    }

    /// `PutObject` with `If-None-Match: *`: create the object only if no object has the key.
    ///
    /// The service refuses an existing key with `412 PreconditionFailed`
    /// ([`super::classify::is_precondition_failed`]). The body's CRC32 and the metadata travel as
    /// signed headers, as `lore-aws`'s own `put_object` sends them.
    ///
    /// `If-None-Match` itself is sent but not signed: `lore-aws`'s signer covers only `host`,
    /// `content-type`, `range` and `x-amz-*`. The AWS SDK path signed it. Over TLS nothing on the
    /// way can strip it; over plain HTTP an intermediary could, and the PUT would then overwrite.
    pub async fn put_object_if_absent(
        &self,
        key: &str,
        body: Bytes,
        metadata: &ObjectMetadata,
    ) -> OneShot<()> {
        let request = match self.put_request(key, body, metadata) {
            Ok(request) => request,
            Err(error) => return OneShot::not_sent(error),
        };
        self.send_once(request).await.and_then(|_| Ok(()))
    }

    /// `DeleteObject`, of one version when `version_id` is given.
    ///
    /// Without a version, a versioned bucket only gains a delete marker.
    pub async fn delete_object(&self, key: &str, version_id: Option<&str>) -> OneShot<()> {
        let query = version_id.map(|version| {
            let mut query = String::from("versionId=");
            percent_encode_into(&mut query, version, false);
            query
        });
        let url = match self.object_url(key, query.as_deref()) {
            Ok(url) => url,
            Err(error) => return OneShot::not_sent(error),
        };
        self.send_once(HttpRequest::new(Method::DELETE, url))
            .await
            .and_then(|_| Ok(()))
    }

    /// One page of `ListObjectVersions`, under `prefix` when given. Never follows the markers.
    pub async fn list_versions_page(
        &self,
        prefix: Option<&str>,
        max_keys: Option<u32>,
    ) -> OneShot<VersionsPage> {
        let query = bucket::versions_query(prefix, max_keys);
        self.send_once(HttpRequest::new(Method::GET, self.bucket_url(&query)))
            .await
            .and_then(|response| {
                bucket::parse_versions_page(&response.body).map_err(protocol_error)
            })
    }

    /// One page of `ListObjectsV2`. Never follows the continuation token.
    pub async fn list_objects_page(&self, max_keys: u32) -> OneShot<ObjectsPage> {
        let query = bucket::objects_query(max_keys);
        self.send_once(HttpRequest::new(Method::GET, self.bucket_url(&query)))
            .await
            .and_then(|response| bucket::parse_objects_page(&response.body).map_err(protocol_error))
    }

    /// One page of `ListMultipartUploads`. Never follows the markers.
    pub async fn list_uploads_page(&self, max_uploads: u32) -> OneShot<UploadsPage> {
        let query = bucket::uploads_query(max_uploads);
        self.send_once(HttpRequest::new(Method::GET, self.bucket_url(&query)))
            .await
            .and_then(|response| bucket::parse_uploads_page(&response.body).map_err(protocol_error))
    }

    /// `GetBucketVersioning`.
    pub async fn bucket_versioning(&self) -> OneShot<BucketVersioning> {
        self.send_once(HttpRequest::new(
            Method::GET,
            self.bucket_url(bucket::VERSIONING_QUERY),
        ))
        .await
        .and_then(|response| {
            bucket::parse_bucket_versioning(&response.body).map_err(protocol_error)
        })
    }

    /// The conditional PUT, built and validated before anything is sent.
    fn put_request(
        &self,
        key: &str,
        body: Bytes,
        metadata: &ObjectMetadata,
    ) -> Result<HttpRequest, S3CallError> {
        let url = self.object_url(key, None)?;
        let mut request = HttpRequest::new(Method::PUT, url);

        request
            .headers
            .insert(http::header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        request.headers.insert(
            HeaderName::from_static(CHECKSUM_CRC32_HEADER),
            crc32_header(&body)?,
        );
        for (name, value) in metadata.iter() {
            let header = HeaderName::from_bytes(format!("{META_PREFIX}{name}").as_bytes())
                .map_err(|_invalid| {
                    build_error(format!(
                        "object metadata key {name:?} is not a valid header name"
                    ))
                })?;
            let value = HeaderValue::from_str(value).map_err(|_invalid| {
                build_error(format!(
                    "object metadata value for {name:?} is not a valid header value"
                ))
            })?;
            request.headers.insert(header, value);
        }

        Ok(request.body(body))
    }

    /// Sign and send `request` once, inside one call budget.
    async fn send_once(&self, mut request: HttpRequest) -> OneShot<HttpResponse> {
        let inner = &*self.inner;
        let deadline = Instant::now() + inner.timeout;

        let credentials =
            match tokio::time::timeout_at(deadline, inner.credentials.get_at(inner.skew.now()))
                .await
            {
                Ok(Ok(credentials)) => credentials,
                Ok(Err(error)) => {
                    return OneShot::not_sent(AwsCallError::Credentials {
                        transient: error.is_transient(),
                        detail: error.to_string(),
                    });
                }
                Err(_elapsed) => return OneShot::not_sent(AwsCallError::Timeout),
            };

        let mut digest: HexDigest = [0u8; 64];
        let hash = payload_hash(
            S3Protocol::UNSIGNED_PAYLOAD_OVER_TLS,
            &request.url,
            &request.body,
            &mut digest,
        );
        let context = SigningContext {
            access_key_id: &credentials.access_key_id,
            secret_access_key: &credentials.secret_access_key,
            session_token: credentials.session_token.as_deref(),
            region: &inner.region,
            service: S3Protocol::SERVICE,
            timestamp: inner.skew.now(),
        };
        let mut scratch = SignScratch::new();
        if let Err(error) = sign_request(
            request.method.as_str(),
            &request.url,
            &mut request.headers,
            hash,
            &context,
            &inner.signing_keys,
            &mut scratch,
        ) {
            return OneShot::not_sent(build_error(error.to_string()));
        }

        let attempt_timeout = deadline.saturating_duration_since(Instant::now());
        if attempt_timeout.is_zero() {
            return OneShot::not_sent(AwsCallError::Timeout);
        }

        let result = match inner.http.send_by(request, attempt_timeout, deadline).await {
            Ok(response) if response.status.is_success() => Ok(response),
            Ok(response) => {
                let error = S3Protocol::parse_error(&response);
                if error.code.retryable() == Retryable::ClockSkew {
                    // Learned for the next call. This one is not signed again.
                    inner.skew.learn(
                        response.header("date").unwrap_or_default(),
                        UtcDateTime::now(),
                    );
                    warn!(
                        code = error.code.as_str(),
                        offset_seconds = inner.skew.offset_seconds(),
                        "S3 rejected a one-shot request's signature time; the next request signs \
                         against the service's clock, this one is not resent"
                    );
                } else if error.code.is_expired_credentials() {
                    inner.credentials.invalidate(&credentials);
                    warn!(
                        code = error.code.as_str(),
                        "S3 rejected a one-shot request's credentials as expired; the next request \
                         refreshes them, this one is not resent"
                    );
                }
                Err(AwsCallError::service(error))
            }
            Err(transport) => Err(AwsCallError::Transport(transport)),
        };

        let issued = match &result {
            Err(error) if never_sent(error) => 0,
            _ => 1,
        };
        OneShot { issued, result }
    }

    /// The URL of `key` in this sender's bucket.
    fn object_url(&self, key: &str, query: Option<&str>) -> Result<Url, S3CallError> {
        check_key(key)?;
        let mut path = String::with_capacity(self.inner.prefix.len() + 1 + key.len());
        path.push_str(&self.inner.prefix);
        path.push('/');
        percent_encode_into(&mut path, key, true);

        let mut url = self.inner.base.clone();
        url.set_path(&path);
        url.set_query(query);
        Ok(url)
    }

    /// The URL of this sender's bucket, with `query`.
    fn bucket_url(&self, query: &str) -> Url {
        let mut url = self.inner.base.clone();
        if !self.inner.prefix.is_empty() {
            url.set_path(&self.inner.prefix);
        }
        url.set_query(Some(query));
        url
    }
}

/// Where a bucket is addressed: the origin to send to, and the path prefix its keys hang off.
///
/// The same rule `lore-aws`'s `S3Client` applies, so both clients address one bucket the same way.
fn bucket_base(endpoint: &Url, bucket: &str, force_path_style: bool) -> (Url, String) {
    let mut url = endpoint.clone();
    url.set_query(None);
    url.set_path("/");

    let mut prefix = String::from(endpoint.path().trim_end_matches('/'));

    let in_host = !force_path_style
        && matches!(endpoint.host(), Some(Host::Domain(_)))
        && is_dns_label(bucket)
        && {
            let host = format!("{bucket}.{}", endpoint.host_str().unwrap_or_default());
            url.set_host(Some(&host)).is_ok()
        };

    if !in_host {
        prefix.push('/');
        percent_encode_into(&mut prefix, bucket, false);
    }

    (url, prefix)
}

/// Whether `bucket` can be the leading label of a host name. Dots are excluded: a dotted bucket in
/// the host does not match a wildcard certificate.
fn is_dns_label(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    let usable = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();

    (3..=63).contains(&bytes.len())
        && bytes.iter().all(|byte| usable(*byte) || *byte == b'-')
        && bytes.first().copied().is_some_and(usable)
        && bytes.last().copied().is_some_and(usable)
}

/// Refuse a key with a `.` or `..` segment: the URL would resolve it away and address a different
/// key, or with the bucket in the path, a different bucket.
fn check_key(key: &str) -> Result<(), S3CallError> {
    if key
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(build_error(format!(
            "object key {key:?} has a `.` or `..` segment, which the request URL would resolve away"
        )));
    }
    Ok(())
}

/// The `x-amz-checksum-crc32` value for `body`: its CRC32, big-endian, base64.
fn crc32_header(body: &[u8]) -> Result<HeaderValue, S3CallError> {
    let encoded = BASE64.encode(crc32fast::hash(body).to_be_bytes());
    HeaderValue::from_str(&encoded)
        .map_err(|error| build_error(format!("the CRC32 header could not be built: {error}")))
}

/// The `x-amz-meta-*` headers, with the prefix stripped.
///
/// A value that is not text is kept as an empty one, as `lore-aws` keeps it: unreadable metadata
/// marks a damaged object, which must not read as an object written without metadata.
fn metadata_from_headers(headers: &http::HeaderMap) -> ObjectMetadata {
    use lore_aws::aws::item::ByteStr;

    let mut metadata = ObjectMetadata::new();
    for (name, value) in headers {
        let Some(name) = name.as_str().strip_prefix(META_PREFIX) else {
            continue;
        };
        let value = value
            .to_str()
            .map_or_else(|_| ByteStr::default(), ByteStr::copy_from_str);
        metadata.insert(ByteStr::copy_from_str(name), value);
    }
    metadata
}

/// `Content-Length`, when the service sent one this client can read.
fn content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

fn build_error(detail: String) -> S3CallError {
    AwsCallError::Transport(TransportError::Build(detail))
}

/// A successful response whose body was not the document expected. The request was answered, so
/// this is never "not sent".
fn protocol_error(error: bucket::BucketXmlError) -> S3CallError {
    AwsCallError::Transport(TransportError::Protocol(error.to_string()))
}
