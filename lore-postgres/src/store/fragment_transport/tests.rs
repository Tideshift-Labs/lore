// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! The governed S3 transport against a local stub server.
//!
//! Two tiers. The constructor tests need nothing: the transport binds its sender to a target and
//! attests the bucket as never versioned with exactly one request, and every refusal must happen
//! before a request, or after exactly one. The live test is `#[ignore]` because a
//! `FragmentTransportRequest` can only be minted by a real `FragmentProviderEntry`, which needs the
//! charge-authority Postgres fixture of `tests/run-fragment-retry-conformance-live.ps1`.

use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use lore_aws::aws::creds::CachedCredentials;
use lore_aws::aws::creds::Credentials;
use lore_aws::aws::creds::StaticProvider;
use lore_aws::aws::http::HttpClient;
use lore_aws::clients::HttpClientSettings;
use lore_fragment_provider::BudgetPin;
use lore_fragment_provider::CellProviderBoundary;
use lore_fragment_provider::FragmentAttemptLedger;
use lore_fragment_provider::FragmentDatabaseIdentity;
use lore_fragment_provider::FragmentDirectPutOperation;
use lore_fragment_provider::FragmentDispatchRuntimeConfig;
use lore_fragment_provider::FragmentDispatchTls;
use lore_fragment_provider::FragmentGetAttempt;
use lore_fragment_provider::FragmentGetOperation;
use lore_fragment_provider::FragmentProcessPoolInventory;
use lore_fragment_provider::FragmentProviderAttempt;
use lore_fragment_provider::FragmentProviderEntry;
use lore_fragment_provider::InFlightChargeBound;
use lore_fragment_provider::InFlightPutBound;
use lore_fragment_provider::ProviderAttemptClass;
use lore_fragment_provider::ProviderCapabilities;
use lore_fragment_provider::ProviderTrafficClass;
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

use super::*;

#[path = "../../../tests/support/s3_stub.rs"]
mod s3_stub;

use s3_stub::Reply;
use s3_stub::Stub;

const BOUNDARY: &str = "retry-conformance-boundary";
const BUCKET: &str = "retry-conformance-fragments";
const REGION: &str = "us-east-1";
const HOST: &str = "127.0.0.1";
const BODY: &[u8] = b"governed transport conformance payload";
const TIMEOUT: Duration = Duration::from_secs(20);
const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

fn never_enabled() -> Reply {
    Reply::ok(&format!("<VersioningConfiguration xmlns=\"{NS}\"/>"))
}

fn versioning_status(status: &str) -> Reply {
    Reply::ok(&format!(
        "<VersioningConfiguration xmlns=\"{NS}\"><Status>{status}</Status></VersioningConfiguration>"
    ))
}

fn one_shot_to(stub: &Stub, bucket: &str, region: &str) -> OneShotS3 {
    OneShotS3::new(
        HttpClient::new(&HttpClientSettings::default()).unwrap(),
        Arc::new(CachedCredentials::new(Arc::new(StaticProvider::new(
            Credentials::new("AKID", "SECRET", None, None),
        )))),
        Arc::from(region),
        stub.url(),
        TIMEOUT,
        bucket.to_owned(),
        true,
    )
}

fn one_shot(stub: &Stub) -> OneShotS3 {
    one_shot_to(stub, BUCKET, REGION)
}

async fn bind(
    stub: &Stub,
    bucket: &str,
    region: &str,
    host: &str,
) -> Result<PostgresFragmentS3Transport, PostgresFragmentTransportConfigError> {
    PostgresFragmentS3Transport::new(one_shot(stub), bucket, region, host).await
}

#[tokio::test]
async fn a_never_versioned_bucket_attests_with_exactly_one_request() {
    let stub = Stub::start(vec![never_enabled()]);

    let transport = bind(&stub, BUCKET, REGION, HOST).await;

    assert!(transport.is_ok());
    let seen = stub.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert_eq!(seen[0].path(), format!("/{BUCKET}"));
    assert_eq!(seen[0].query_params(), ["versioning"]);
}

#[tokio::test]
async fn an_enabled_suspended_or_unknown_versioning_status_is_refused() {
    let cases = [
        (
            "Enabled",
            PostgresFragmentTransportConfigError::BucketVersioningEnabled,
        ),
        (
            "Suspended",
            PostgresFragmentTransportConfigError::BucketVersioningSuspended,
        ),
        (
            "Paused",
            PostgresFragmentTransportConfigError::BucketVersioningUnknown,
        ),
    ];
    for (status, expected) in cases {
        let stub = Stub::start(vec![versioning_status(status)]);

        let result = bind(&stub, BUCKET, REGION, HOST).await;

        assert_eq!(result.err(), Some(expected), "status {status}");
        assert_eq!(stub.settled_count().await, 1, "status {status}");
    }
}

#[tokio::test]
async fn a_failed_versioning_probe_is_refused_after_exactly_one_request() {
    for reply in [
        Reply::status(503, "<Error><Code>SlowDown</Code></Error>"),
        Reply::status(500, ""),
        // An empty body must not attest a bucket as never versioned.
        Reply::ok(""),
    ] {
        let stub = Stub::start(vec![reply]);

        let result = bind(&stub, BUCKET, REGION, HOST).await;

        assert_eq!(
            result.err(),
            Some(PostgresFragmentTransportConfigError::BucketVersioningProbeFailed)
        );
        assert_eq!(stub.settled_count().await, 1, "the probe must not resend");
    }
}

#[tokio::test]
async fn an_unreachable_endpoint_refuses_the_probe() {
    let stub = Stub::start(vec![never_enabled()]);
    let client = one_shot(&stub);
    drop(stub);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let result = PostgresFragmentS3Transport::new(client, BUCKET, REGION, HOST).await;

    assert_eq!(
        result.err(),
        Some(PostgresFragmentTransportConfigError::BucketVersioningProbeFailed)
    );
}

#[tokio::test]
async fn a_target_that_disagrees_with_the_client_is_refused_before_any_request() {
    let cases = [
        (
            "other-bucket",
            REGION,
            HOST,
            PostgresFragmentTransportConfigError::BucketMismatch,
        ),
        (
            BUCKET,
            "eu-west-1",
            HOST,
            PostgresFragmentTransportConfigError::RegionMismatch,
        ),
        (
            BUCKET,
            "-bad-",
            HOST,
            PostgresFragmentTransportConfigError::InvalidTargetRegion,
        ),
        (
            BUCKET,
            REGION,
            "storage.example.com",
            PostgresFragmentTransportConfigError::EndpointMismatch,
        ),
        (
            BUCKET,
            REGION,
            "bad host!",
            PostgresFragmentTransportConfigError::InvalidTargetEndpoint,
        ),
    ];
    for (bucket, region, host, expected) in cases {
        let stub = Stub::start(vec![never_enabled()]);

        let result = bind(&stub, bucket, region, host).await;

        assert_eq!(result.err(), Some(expected), "{expected:?}");
        assert_eq!(
            stub.settled_count().await,
            0,
            "{expected:?}: nothing on the wire"
        );
    }
}

#[tokio::test]
async fn a_client_signing_for_an_invalid_region_is_refused_before_any_request() {
    let stub = Stub::start(vec![never_enabled()]);

    let result = PostgresFragmentS3Transport::new(
        one_shot_to(&stub, BUCKET, "us east"),
        BUCKET,
        REGION,
        HOST,
    )
    .await;

    assert_eq!(
        result.err(),
        Some(PostgresFragmentTransportConfigError::InvalidResolvedRegion)
    );
    assert_eq!(stub.settled_count().await, 0);
}

// ---------------------------------------------------------------------------------------------
// Live tier: the real provider entry, charge authority and ledger, over the stub S3.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "run with tests/run-fragment-retry-conformance-live.ps1"]
async fn governed_transport_never_resends_and_maps_every_operation() {
    timeout(Duration::from_secs(120), governed_matrix())
        .await
        .expect("bounded transport conformance");
}

fn now_millis() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

async fn governed_matrix() {
    let admin_url = std::env::var("LORE_TEST_RETRY_PG_URL").expect("owned runner admin URL");
    let runtime_url =
        std::env::var("LORE_TEST_RETRY_RUNTIME_URL").expect("owned runner runtime URL");
    let ca = std::fs::read_to_string(
        std::env::var("LORE_TEST_RETRY_CA_PATH").expect("owned runner CA path"),
    )
    .unwrap();
    let (admin, connection) = tokio_postgres::connect(&admin_url, tokio_postgres::NoTls)
        .await
        .expect("connect owned assertion database");
    let connection = AbortOnDropHandle::new(lore_base::lore_spawn!(async move {
        connection.await.expect("assertion connection");
    }));
    let row = admin.query_one("SELECT (SELECT system_identifier::text FROM pg_control_system()), (SELECT oid FROM pg_database WHERE datname=current_database())", &[]).await.unwrap();
    let identity = FragmentDatabaseIdentity::new(&row.get::<_, String>(0), row.get(1)).unwrap();

    // Replies are consumed in request order. Request 0 is the startup attestation.
    let stub = Stub::start(vec![
        never_enabled(),
        // 1: put -> 503
        Reply::status(
            503,
            "<Error><Code>SlowDown</Code><Message>shed</Message></Error>",
        ),
        // 2: put -> 412
        Reply::status(
            412,
            "<Error><Code>PreconditionFailed</Code><Message>there</Message></Error>",
        ),
        // 3: head -> bare 404
        Reply::status(404, ""),
        // 4: list versions -> 503
        Reply::status(503, "<Error><Code>SlowDown</Code></Error>"),
        // 5: delete exact -> 503
        Reply::status(503, "<Error><Code>SlowDown</Code></Error>"),
        // 6: get -> NoSuchKey
        Reply::status(
            404,
            "<Error><Code>NoSuchKey</Code><Message>none</Message></Error>",
        ),
        // 7: get -> bare 404
        Reply::status(404, ""),
        // 8: get -> a body that ends before its declared length
        Reply::ok("short").with_header("content-length", "100"),
        // 9: get -> 503
        Reply::status(503, "<Error><Code>SlowDown</Code></Error>"),
        // 10: put -> created
        Reply::ok(""),
    ]);
    let transport = PostgresFragmentS3Transport::new(one_shot(&stub), BUCKET, REGION, HOST)
        .await
        .expect("attest the stub bucket");
    assert_eq!(stub.requests().len(), 1);

    let entry = FragmentProviderEntry::connect(
        FragmentDispatchRuntimeConfig {
            postgres_url: runtime_url,
            expected_database_identity: identity,
            process_pool_inventory: FragmentProcessPoolInventory {
                immutable_pool_max: 1,
                mutable_pool_max: 1,
                lock_pool_max: 1,
                domain_pool_max: 1,
                dispatch_pool_max: 1,
                relay_pool_max: 0,
            }
            .validate()
            .unwrap(),
            connect_timeout: TIMEOUT,
            acquire_timeout: TIMEOUT,
            statement_timeout: TIMEOUT,
            lock_timeout: Duration::from_secs(2),
            tls: FragmentDispatchTls::PinnedRootCa(ca),
        },
        CellProviderBoundary::new(BOUNDARY, BUCKET, REGION, HOST).unwrap(),
        ProviderCapabilities::none().with_listing(),
        InFlightPutBound::new(1, TIMEOUT).unwrap(),
        InFlightChargeBound::new(1, TIMEOUT).unwrap(),
        transport,
    )
    .await
    .expect("activate real attested provider entry");

    let deadline = now_millis() + 60_000;
    let new_ledger = || {
        let logical = uuid::Uuid::now_v7().to_string();
        (
            FragmentAttemptLedger::new(BOUNDARY, &logical).unwrap(),
            logical,
        )
    };
    let attempt = |class: ProviderAttemptClass, logical: &str| FragmentProviderAttempt {
        traffic_class: ProviderTrafficClass::Repair,
        attempt_class: class,
        logical_request_id: logical.to_owned(),
        attempt_id: uuid::Uuid::now_v7().to_string(),
        attempt_ordinal: 1,
        deadline_unix_ms: deadline,
        budget_pin: BudgetPin {
            revision: "retry-conformance-r1".to_owned(),
            fence: 1,
        },
        put_body: None,
    };
    let put_operation = |key: &str| FragmentDirectPutOperation {
        object_key: key.to_owned(),
        metadata: vec![("lore-fragment".to_owned(), "8:38:38".to_owned())],
        declared_size: BODY.len() as u64,
        declared_blake3: *blake3::hash(BODY).as_bytes(),
    };
    let mut charged = 0_i64;

    // 1: a shed PUT is one request, a definite failure, and charges once.
    let (mut ledger, logical) = new_ledger();
    let put = entry
        .admit_put(
            attempt(ProviderAttemptClass::PutObject, &logical),
            put_operation("k-503"),
        )
        .await
        .unwrap()
        .execute_direct_put(&mut ledger, BODY)
        .await
        .expect("a 503 is an answer, not a ledger failure");
    charged += 1;
    assert_eq!(put.outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(put.response, FragmentTransportResponse::DefiniteFailure);
    assert!(ledger.poisoned().is_none(), "the count matched the grant");
    assert_eq!(stub.requests().len(), 2, "a 503 is never resent");

    // 2: a 412 reads as precondition failed, and the request carried `If-None-Match: *`.
    let (mut ledger, logical) = new_ledger();
    let put = entry
        .admit_put(
            attempt(ProviderAttemptClass::PutObject, &logical),
            put_operation("k-412"),
        )
        .await
        .unwrap()
        .execute_direct_put(&mut ledger, BODY)
        .await
        .unwrap();
    charged += 1;
    assert_eq!(put.outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(
        put.response,
        FragmentTransportResponse::PutPreconditionFailed
    );
    let seen = stub.requests();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[2].method, "PUT");
    assert_eq!(seen[2].path(), format!("/{BUCKET}/k-412"));
    assert_eq!(
        seen[2].headers.get("if-none-match").map(String::as_str),
        Some("*")
    );
    assert_eq!(seen[2].body, BODY);

    // 3: a HEAD 404 is NotFound.
    let (mut ledger, logical) = new_ledger();
    let head = entry
        .admit_operation(
            attempt(ProviderAttemptClass::HeadObject, &logical),
            FragmentTransportOperation::Head {
                object_key: "k-head".to_owned(),
            },
        )
        .await
        .unwrap()
        .execute(&mut ledger)
        .await
        .unwrap();
    charged += 1;
    assert_eq!(head.response, FragmentTransportResponse::NotFound);
    assert_eq!(head.outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(stub.requests().len(), 4);

    // 4: a shed list is one request.
    let (mut ledger, logical) = new_ledger();
    let list = entry
        .admit_operation(
            attempt(ProviderAttemptClass::ListObjectVersions, &logical),
            FragmentTransportOperation::ListVersions {
                object_key: "k-list".to_owned(),
            },
        )
        .await
        .unwrap()
        .execute(&mut ledger)
        .await
        .unwrap();
    charged += 1;
    assert_eq!(list.response, FragmentTransportResponse::DefiniteFailure);
    assert_eq!(stub.requests().len(), 5, "a shed list is never resent");

    // 5: a shed delete is one request and does not claim to have deleted.
    let (mut ledger, logical) = new_ledger();
    let delete = entry
        .admit_operation(
            attempt(ProviderAttemptClass::DeleteObject, &logical),
            FragmentTransportOperation::DeleteExact {
                object_key: "k-del".to_owned(),
            },
        )
        .await
        .unwrap()
        .execute(&mut ledger)
        .await
        .unwrap();
    charged += 1;
    assert_eq!(delete.response, FragmentTransportResponse::DefiniteFailure);
    let seen = stub.requests();
    assert_eq!(seen.len(), 6, "a shed delete is never resent");
    assert_eq!(seen[5].method, "DELETE");

    // GET is unmetered: no grant is charged.
    let get = |ordinal: u32| FragmentGetAttempt {
        logical_request_id: uuid::Uuid::now_v7().to_string(),
        attempt_id: uuid::Uuid::now_v7().to_string(),
        attempt_ordinal: ordinal,
    };
    let operation = FragmentGetOperation {
        object_key: "k-get".to_owned(),
    };

    // 6: NoSuchKey is NotFound.
    let got = entry.get(&get(1), &operation).await.unwrap();
    assert_eq!(got.response, FragmentGetResponse::NotFound);
    assert_eq!(got.outcome, ProviderAttemptOutcome::Decisive);
    assert_eq!(stub.requests().len(), 7);

    // 7: a bare 404 on GET is NOT "not found": it names no code.
    let got = entry.get(&get(1), &operation).await.unwrap();
    assert_eq!(got.response, FragmentGetResponse::DefiniteFailure);
    assert_eq!(stub.requests().len(), 8);

    // 8: a body that stops short is ambiguous.
    let got = entry.get(&get(1), &operation).await.unwrap();
    assert_eq!(got.response, FragmentGetResponse::AmbiguousFailure);
    assert_eq!(got.outcome, ProviderAttemptOutcome::Ambiguous);
    assert_eq!(stub.requests().len(), 9);

    // 9: a shed GET is Throttled and is not resent.
    let got = entry.get(&get(1), &operation).await.unwrap();
    assert_eq!(got.response, FragmentGetResponse::Throttled);
    assert_eq!(stub.requests().len(), 10);

    // 10: a created PUT.
    let (mut ledger, logical) = new_ledger();
    let put = entry
        .admit_put(
            attempt(ProviderAttemptClass::PutObject, &logical),
            put_operation("k-ok"),
        )
        .await
        .unwrap()
        .execute_direct_put(&mut ledger, BODY)
        .await
        .unwrap();
    charged += 1;
    assert_eq!(put.response, FragmentTransportResponse::PutCreated);
    assert_eq!(stub.requests().len(), 11);

    // 11: the endpoint goes away. The request may have left, so the outcome is ambiguous.
    drop(stub);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (mut ledger, logical) = new_ledger();
    let put = entry
        .admit_put(
            attempt(ProviderAttemptClass::PutObject, &logical),
            put_operation("k-gone"),
        )
        .await
        .unwrap()
        .execute_direct_put(&mut ledger, BODY)
        .await
        .unwrap();
    charged += 1;
    assert_eq!(put.outcome, ProviderAttemptOutcome::Ambiguous);
    assert!(ledger.poisoned().is_none(), "one request, one grant");

    let grants: i64 = admin
        .query_one(
            "SELECT count(*) FROM object_store_retention.object_dispatch_provider_charge_grants",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        grants, charged,
        "every metered attempt charged exactly once"
    );

    drop(entry);
    drop(admin);
    timeout(TIMEOUT, connection).await.unwrap().unwrap();
}
