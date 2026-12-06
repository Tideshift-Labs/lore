// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! Postgres mode's adapter onto `lore-aws`'s own S3 client.
//!
//! Upstream v0.15.0 replaced the AWS SDK in `lore-aws` with a client of its own. This crate kept a
//! private copy of the SDK client (`s3_sdk`) so the 2026-12 sync changed no behavior. This module
//! replaced it, and the copy is deleted. The governed fragment transport, the byte client of
//! `PostgresImmutableStore` and the clean-init namespace inspector all use this module.
//!
//! Upstream's client lacks a few things this crate relies on. Each gap is filled here with public
//! `lore-aws` primitives, so `lore-aws` itself stays identical to upstream:
//!
//! - [`one_shot`]: a sender that issues at most one HTTP request per call and says whether it did.
//!   `ClientCore` resends unanswered requests and does not expose how many it sent. The governed
//!   fragment transport needs both "never resent" and the exact count, because
//!   `provider_requests_issued` is dispatch evidence and charge input. It also carries the
//!   conditional `PutObject` (`If-None-Match: *`) that `S3Client::put_object` has no header for.
//! - [`bucket`]: `GetBucketVersioning`, one page of `ListObjectsV2`, `ListObjectVersions` and
//!   `ListMultipartUploads`, which upstream does not have at all. Request queries and XML parsers.
//! - [`classify`]: this crate's retry allow-list over `AwsCallError<S3ErrorCode>`. Upstream calls
//!   any 5xx "overloaded"; this crate keeps 501 and other permanent 5xx as failures.
//! - [`config`]: builds the client from [`ObjectStoreSettings`] and keeps the region, which
//!   `ClientCore` does not expose.
//! - [`metadata`]: fragment object metadata over `lore-aws`'s `ObjectMetadata`.
//! - [`ladder`]: the store retry ladder the SDK's standard retry gave the byte client.
//!
//! The byte client is the concrete [`lore_aws::s3::S3Impl`], never the `lore_aws::s3::S3` alias:
//! under `lore-aws/test-util` that alias is a mock, and workspace feature unification can switch it
//! on in a test build.
//!
//! The conditional `PutObject` sends `If-None-Match` unsigned, because `lore-aws`'s signer covers
//! only `host`, `content-type`, `range` and `x-amz-*`. This is accepted because production is
//! TLS-only (KV, 2026-12-06): over TLS nothing on the way can remove the header.
//!
//! Postgres mode's write path is unchanged by any of this. Writes land on the shared NFS spool
//! first, and the drain worker moves them to the object store. This module changes only which S3
//! client a drain or a put uses.
//!
//! [`ObjectStoreSettings`]: crate::store::immutable_store::ObjectStoreSettings

pub mod bucket;
pub mod classify;
pub mod config;
pub mod ladder;
pub mod metadata;
pub mod one_shot;

pub use config::NativeS3;
pub use config::NativeS3BuildError;
pub use config::build_native_s3;
pub use config::build_native_s3_with_credentials;
pub use config::build_one_shot;
pub use one_shot::OneShot;
pub use one_shot::OneShotS3;
