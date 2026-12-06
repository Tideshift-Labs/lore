// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
//! `delete_payload` against a local stub S3 server, with no Postgres.
//!
//! The store is built by hand: its pool is lazy and nothing here dials it, and its byte client
//! points at the stub.

use std::sync::Arc;
use std::time::Duration;

use lore_aws::aws::creds::Credentials;
use lore_aws::aws::creds::ProvideCredentials;
use lore_aws::aws::creds::StaticProvider;
use lore_storage::Hash;

use super::CANCEL_WITHDRAW_PERMITS;
use super::CancelWithdrawals;
use super::FragmentLifecycleRoute;
use super::ObjectStoreSettings;
use super::PostgresImmutableStore;
use crate::pool::TlsConfig;

#[allow(
    clippy::duplicate_mod,
    reason = "the stub is one shared file; `fragment_transport/tests.rs` includes it the same way"
)]
#[path = "../../tests/support/s3_stub.rs"]
mod s3_stub;

use s3_stub::Recorded;
use s3_stub::Reply;
use s3_stub::Stub;

const BUCKET: &str = "bucket";

async fn store_at(stub: &Stub) -> PostgresImmutableStore {
    let credentials: Arc<dyn ProvideCredentials> = Arc::new(StaticProvider::new(Credentials::new(
        "AKID", "SECRET", None, None,
    )));
    let object = ObjectStoreSettings {
        bucket: BUCKET.to_owned(),
        endpoint_url: Some(stub.url().to_string()),
        region: Some("us-east-1".to_owned()),
        force_path_style: true,
        slow_operation_threshold_millis: 30_000,
        timeout_millis: 5_000,
        validate_bucket_on_startup: false,
    };
    let s3 = crate::s3_native::build_native_s3_with_credentials(&object, Some(credentials))
        .await
        .expect("the native client builds without I/O")
        .s3;
    PostgresImmutableStore {
        // The pool connects only on checkout, and `delete_payload` never checks one out.
        pool: crate::pool::build_pool(
            "postgres://nobody@127.0.0.1:9/none",
            1,
            &TlsConfig::default(),
        )
        .expect("a lazy pool builds without dialing"),
        s3,
        bucket: object.bucket.clone(),
        object,
        instruments: crate::metrics::Instruments::new("delete-payload-test"),
        fragment_route: FragmentLifecycleRoute::Legacy,
        staged_epoch_cleanup: None,
        write_behind: None,
        io_timeout: Duration::from_secs(2),
        cancel_withdrawals: CancelWithdrawals::new(CANCEL_WITHDRAW_PERMITS),
    }
}

/// One listed entry. `None` leaves `<VersionId>` out; `Some("")` sends it empty. Both read as no id.
fn listing(key: &str, version_id: Option<&str>) -> Reply {
    let id = version_id.map_or_else(String::new, |id| format!("<VersionId>{id}</VersionId>"));
    Reply::ok(&format!(
        "<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>{key}</Key>{id}\
         <IsLatest>true</IsLatest></Version></ListVersionsResult>"
    ))
}

fn empty_listing() -> Reply {
    Reply::ok("<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>")
}
fn deletes(stub: &Stub) -> Vec<Recorded> {
    stub.requests()
        .into_iter()
        .filter(|request| request.method == "DELETE")
        .collect()
}

/// The two ways a store can leave the id out of a listing.
const NO_ID_FORMS: [Option<&str>; 2] = [Some(""), None];

/// An unversioned store that omits the id: one plain delete removes the object, the next listing
/// is empty, and the purge ends.
#[tokio::test]
async fn an_unversioned_store_that_omits_the_id_gets_one_plain_delete_and_the_purge_ends() {
    for form in NO_ID_FORMS {
        let hash: Hash = rand::random();
        let key = PostgresImmutableStore::hash_key(hash);
        let stub = Stub::start(vec![
            listing(&key, form),
            Reply::status(204, ""),
            empty_listing(),
            Reply::status(404, ""),
        ]);
        let store = store_at(&stub).await;

        tokio::time::timeout(Duration::from_secs(5), store.delete_payload(hash))
            .await
            .expect("the purge ends once the listing is empty")
            .unwrap_or_else(|error| panic!("{form:?}: {error:?}"));

        let sent = deletes(&stub);
        assert_eq!(sent.len(), 1, "{form:?}: {sent:?}");
        assert!(
            sent[0].query_params().is_empty(),
            "{form:?}: the delete carries no versionId: {:?}",
            sent[0].target
        );
    }
}

/// A versioned store that omits the id: the plain delete only adds a marker, so the entry is
/// listed again. The purge refuses after exactly one plain delete, never two.
#[tokio::test]
async fn a_versioned_store_that_omits_the_id_is_refused_after_one_plain_delete() {
    for form in NO_ID_FORMS {
        let hash: Hash = rand::random();
        let key = PostgresImmutableStore::hash_key(hash);
        // The last reply repeats, so every later listing still shows the entry.
        let stub = Stub::start(vec![
            listing(&key, form),
            Reply::status(204, ""),
            listing(&key, form),
        ]);
        let store = store_at(&stub).await;

        let outcome = tokio::time::timeout(Duration::from_secs(5), store.delete_payload(hash))
            .await
            .expect("the purge must stop, not loop");

        let error = outcome.expect_err("the entry is still listed after the plain delete");
        let text = format!("{error} {error:?}");
        assert!(text.contains("no version id"), "{form:?}: {text}");
        let sent = deletes(&stub);
        assert_eq!(
            sent.len(),
            1,
            "{form:?}: one plain delete, never two: {sent:?}"
        );
        assert!(
            sent[0].query_params().is_empty(),
            "{form:?}: {:?}",
            sent[0].target
        );
    }
}
#[tokio::test]
async fn a_null_version_is_deleted_by_its_id_and_the_purge_ends() {
    let hash: Hash = rand::random();
    let key = PostgresImmutableStore::hash_key(hash);
    let stub = Stub::start(vec![
        listing(&key, Some("null")),
        Reply::status(204, ""),
        empty_listing(),
        Reply::status(404, ""),
    ]);
    let store = store_at(&stub).await;

    tokio::time::timeout(Duration::from_secs(5), store.delete_payload(hash))
        .await
        .expect("the purge ends once the listing is empty")
        .expect("deleting a null version succeeds");

    let sent = deletes(&stub);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].query_params(), vec!["versionId=null".to_owned()]);
    assert_eq!(stub.requests().len(), 4, "list, delete, list, head");
}
