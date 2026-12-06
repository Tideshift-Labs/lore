// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The AWS SDK client the live fixtures use for bucket administration.
//!
//! The native client has no `CreateBucket`, `DeleteBucket`, `PutBucketVersioning` or `ListObjectsV2`, so
//! a fixture that mints and tears down a bucket needs the SDK. It is a dev-dependency only: the
//! crate's own code and its normal dependencies never name it (`tests/dependency_gate.rs`).
//! Credentials come from the default chain, as the store's own client does.
#![allow(dead_code, reason = "each includer uses a different part")]

use aws_config::BehaviorVersion;
use aws_sdk_s3::config::Region;
use aws_smithy_http_client::Builder as HttpClientBuilder;
use aws_smithy_http_client::tls;
use aws_smithy_http_client::tls::rustls_provider::CryptoMode;

/// An SDK client for `endpoint`, path-style addressed the way `MinIO` needs.
pub async fn admin_client(endpoint: &str, region: &str) -> aws_sdk_s3::Client {
    let http_client = HttpClientBuilder::new()
        .tls_provider(tls::Provider::Rustls(CryptoMode::Ring))
        .build_https();
    let shared = aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(region.to_owned()))
        .endpoint_url(endpoint)
        .http_client(http_client)
        .load()
        .await;
    let config = aws_sdk_s3::config::Builder::from(&shared)
        .force_path_style(true)
        .build();
    aws_sdk_s3::Client::from_conf(config)
}
