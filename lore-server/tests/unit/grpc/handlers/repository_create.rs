// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::str::FromStr;

use lore_base::runtime::LORE_CONTEXT;
use lore_base::types::Context;
use lore_proto::rebac::CreateResourceRequest;
use lore_revision::lore::RepositoryId;
use lore_server::authnz::rebac::RebacApiClient;
use lore_server::grpc::handlers::repository_create::*;
use tonic::Code;
use tonic::Request;
use tonic::Status;

mod input_length_validation {
    use lore_revision::repository;

    use super::*;

    #[test]
    fn accepts_valid_input() {
        validate_create_input("my-repo", "a description", "main", "alice")
            .expect("valid input should pass");
    }

    #[test]
    fn accepts_name_at_max_length() {
        let name = "a".repeat(repository::MAX_NAME_LEN);
        validate_create_input(&name, "desc", "main", "alice")
            .expect("name at exactly MAX_NAME_LEN should pass");
    }

    #[test]
    fn rejects_oversized_repository_name() {
        let long_name = "a".repeat(repository::MAX_NAME_LEN + 1);
        let err = validate_create_input(&long_name, "desc", "main", "alice")
            .expect_err("should reject oversized name");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(
            err.message()
                .contains("Repository name exceeds maximum length")
        );
    }

    #[test]
    fn rejects_oversized_description() {
        let long_desc = "a".repeat(repository::MAX_DESCRIPTION_LEN + 1);
        let err = validate_create_input("my-repo", &long_desc, "main", "alice")
            .expect_err("should reject oversized description");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(err.message().contains("description exceeds maximum length"));
    }

    #[test]
    fn rejects_oversized_branch_name() {
        let long_branch = "a".repeat(repository::MAX_NAME_LEN + 1);
        let err = validate_create_input("my-repo", "desc", &long_branch, "alice")
            .expect_err("should reject oversized branch name");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(err.message().contains("Branch name exceeds maximum length"));
    }

    #[test]
    fn rejects_oversized_creator() {
        let long_creator = "a".repeat(repository::MAX_NAME_LEN + 1);
        let err = validate_create_input("my-repo", "desc", "main", &long_creator)
            .expect_err("should reject oversized creator");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert!(err.message().contains("Creator exceeds maximum length"));
    }
}

mod repository_create_auth_resource_tests {
    use lore_proto::rebac::CreateResourceResponse;
    use lore_proto::rebac::DeleteResourceRequest;
    use lore_proto::rebac::DeleteResourceResponse;
    use lore_server::authnz::rebac::RebacApiResult;

    use super::*;

    mockall::mock! {

        pub MockRebacApiClient {}

        #[async_trait::async_trait]
        impl RebacApiClient for MockRebacApiClient {
            async fn create_resource(
                &mut self,
                request: Request<CreateResourceRequest>,
            ) -> RebacApiResult<CreateResourceResponse>;

            async fn delete_resource(
                &mut self,
                request: Request<DeleteResourceRequest>,
            ) -> RebacApiResult<DeleteResourceResponse>;
        }
    }

    #[tokio::test]
    async fn permission_denied_propagated_to_client() {
        let repo_name = "2fc8bf934117e250152eba9a1fc78e71";
        let repository: RepositoryId = Context::from_str(repo_name)
            .expect("Failed to create repository")
            .into();

        let mut client = MockMockRebacApiClient::new();
        client
            .expect_create_resource()
            .return_once(|_| Err(Status::permission_denied("")));

        let error =
            repository_create_auth_resource(Box::new(client), None, repository, repo_name, None)
                .await
                .expect_err("Should have errored");
        assert_eq!(error.code(), Code::PermissionDenied);
        assert_eq!(
            error.message(),
            "Failed to create repository, permission denied"
        );
    }

    #[tokio::test]
    async fn missing_auth_dependencies_returns_failed_precondition() {
        let repo_name = "2fc8bf934117e250152eba9a1fc78e71";
        let repository: RepositoryId = Context::from_str(repo_name)
            .expect("Failed to create repository")
            .into();

        let mut client = MockMockRebacApiClient::new();
        client
            .expect_create_resource()
            .return_once(|_| Err(Status::not_found("")));

        let error =
            repository_create_auth_resource(Box::new(client), None, repository, repo_name, None)
                .await
                .expect_err("Should have errored");
        assert_eq!(error.code(), Code::FailedPrecondition);
        assert_eq!(error.message(), "A required Auth entity was not found");
    }

    #[tokio::test]
    async fn invalid_repository_name_returns_invalid_argument() {
        let repo_name = "2fc8bf934117e250152eba9a1fc78e71";
        let repository: RepositoryId = Context::from_str(repo_name)
            .expect("Failed to create repository")
            .into();

        let mut client = MockMockRebacApiClient::new();
        client.expect_create_resource().return_once(|_| {
            Err(Status::invalid_argument(
                "Missing resource context in resourceName",
            ))
        });

        let error =
            repository_create_auth_resource(Box::new(client), None, repository, repo_name, None)
                .await
                .expect_err("Should have errored");
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(
            error.message(),
            "Invalid repository name - missing Organization context"
        );
    }

    #[tokio::test]
    async fn already_exists_treated_as_success() {
        let repo_name = "2fc8bf934117e250152eba9a1fc78e71";
        let repository: RepositoryId = Context::from_str(repo_name)
            .expect("Failed to create repository")
            .into();

        let mut client = MockMockRebacApiClient::new();
        client
            .expect_create_resource()
            .return_once(|_| Err(Status::already_exists("")));

        repository_create_auth_resource(Box::new(client), None, repository, repo_name, None)
            .await
            .expect("AlreadyExists should be treated as success");
    }

    // the default case for errors that aren't specially handled
    #[tokio::test]
    async fn other_errors_return_internal_error() {
        let repo_name = "2fc8bf934117e250152eba9a1fc78e71";
        let repository: RepositoryId = Context::from_str(repo_name)
            .expect("Failed to create repository")
            .into();

        let mut client = MockMockRebacApiClient::new();
        client
            .expect_create_resource()
            .return_once(|_| Err(Status::invalid_argument("You used my api wrong!")));

        let error =
            repository_create_auth_resource(Box::new(client), None, repository, repo_name, None)
                .await
                .expect_err("Should have errored");
        assert_eq!(error.code(), Code::Internal);
        assert!(
            error
                .message()
                .contains("Failed to call auth create_resource"),
        );
        assert!(error.message().contains("You used my api wrong!"),);
    }
}

// TEST 3 (WP-116 guarded stop): confirms the ungoverned/legacy path at
// this fenced governed-mutation call site is unchanged. Every other test
// in this file exercises a sub-helper directly; none call the top-level
// `handler` at all, so nothing here previously proved that a cell with no
// domain coordinator (the ordinary pre-CR-029 configuration) still runs
// the full create handler to completion rather than tripping over the
// `admit_at_entry` gate this module's `if let Some(admitted) = ...`
// inserted. `admit_at_entry`'s own `Ok(None)` behavior is already pinned
// generically in `domain.rs`; this is the handler-specific companion.
mod legacy_path_regression {
    use lore_proto::RepositoryCreateRequest;
    use lore_server::hooks::HookDispatcher;
    use rand::random;

    use super::*;
    use crate::store::test_support::test_store_create;

    struct TestInstrumentProvider;

    impl lore_telemetry::InstrumentProvider for TestInstrumentProvider {
        fn namespace(&self) -> &'static str {
            "test"
        }
    }

    fn make_request(repository_id: RepositoryId, name: &str) -> Request<RepositoryCreateRequest> {
        let id_bytes: lore_base::types::Context = repository_id.into();
        Request::new(RepositoryCreateRequest {
            id: bytes::Bytes::from(id_bytes),
            name: name.into(),
            description: String::new(),
            default_branch_id: bytes::Bytes::from(lore_base::types::Context::from(
                uuid::Uuid::now_v7(),
            )),
            default_branch_name: "main".into(),
            creator: "alice".into(),
            created: 0,
        })
    }

    #[tokio::test]
    async fn no_domain_coordinator_runs_the_full_legacy_create_path() {
        let repository_id = random::<RepositoryId>();
        let (immutable_store, mutable_store, execution) =
            test_store_create().await.expect("test stores");
        let hook_dispatcher = HookDispatcher::empty();

        let response = LORE_CONTEXT
            .scope(execution, async move {
                handler(
                    make_request(repository_id, "wp116-legacy-path"),
                    &lore_server::authnz::repository_registry::RepositoryRegistry::Unregistered,
                    immutable_store,
                    mutable_store,
                    &hook_dispatcher,
                    &TestInstrumentProvider,
                    None, /* no domain coordinator */
                )
                .await
            })
            .await
            .expect("legacy path (no domain coordinator) must still succeed");

        let repo = response
            .into_inner()
            .repository
            .expect("response must include the created repository");
        assert_eq!(repo.name, "wp116-legacy-path");
    }
}

mod zero_repository_id {
    use std::sync::Arc;

    use lore_base::runtime::LORE_CONTEXT;
    use lore_proto::RepositoryCreateRequest;
    use lore_revision::lore::RepositoryId;
    use lore_revision::repository;
    use lore_revision::repository::RepositoryContext;
    use lore_revision::state::allow_all_repositories;
    use lore_server::authnz::repository_registry::RepositoryRegistry;
    use lore_server::grpc::handlers::repository_create::*;
    use lore_server::hooks::HookDispatcher;
    use tonic::Request;

    use crate::store::test_support::test_store_create;

    struct TestInstrumentProvider;

    impl lore_telemetry::InstrumentProvider for TestInstrumentProvider {
        fn namespace(&self) -> &'static str {
            "test"
        }
    }

    /// The all-zero id names the namespace-root partition: the create is
    /// refused and no repository metadata is stored there.
    #[tokio::test]
    async fn is_refused_and_stores_nothing() {
        let (immutable_store, mutable_store, execution) =
            test_store_create().await.expect("Failed to create stores");

        Box::pin(LORE_CONTEXT.scope(execution, async move {
            let request = Request::new(RepositoryCreateRequest {
                id: bytes::Bytes::from_static(&[0u8; 16]),
                name: "claimed-name".into(),
                default_branch_id: bytes::Bytes::from(lore_base::types::Context::from(
                    uuid::Uuid::now_v7(),
                )),
                default_branch_name: "main".into(),
                ..Default::default()
            });
            let status = handler(
                request,
                &RepositoryRegistry::Unregistered,
                immutable_store.clone(),
                mutable_store.clone(),
                &HookDispatcher::empty(),
                &TestInstrumentProvider,
                None, /* no domain coordinator */
            )
            .await
            .expect_err("the zero id must be refused");
            assert_eq!(status.code(), tonic::Code::InvalidArgument);

            let namespace_root = Arc::new(RepositoryContext::new_server_context(
                immutable_store,
                mutable_store,
                RepositoryId::default(),
                allow_all_repositories(),
            ));
            let err = repository::metadata_hash(namespace_root)
                .await
                .expect_err("no repository metadata may be stored");
            assert!(err.is_address_not_found(), "unexpected error: {err:?}");
        }))
        .await;
    }
}

mod cancelled_request {
    use std::sync::Arc;

    use lore_base::runtime::LORE_CONTEXT;
    use lore_proto::RepositoryCreateRequest;
    use lore_revision::lore::RepositoryId;
    use lore_revision::repository;
    use lore_revision::repository::RepositoryContext;
    use lore_revision::runtime::Cancellation;
    use lore_revision::state::allow_all_repositories;
    use lore_server::authnz::repository_registry::RepositoryRegistry;
    use lore_server::grpc::handlers::repository_create::*;
    use lore_server::hooks::HookDispatcher;
    use lore_server::util::core_hop::with_request_cancellation;
    use rand::random;
    use tonic::Request;

    use crate::store::test_support::test_store_create;

    struct TestInstrumentProvider;

    impl lore_telemetry::InstrumentProvider for TestInstrumentProvider {
        fn namespace(&self) -> &'static str {
            "test"
        }
    }

    /// A cancelled create answers CANCELLED before it registers the name or stores the
    /// repository's metadata.
    #[tokio::test]
    async fn answers_cancelled_and_stores_nothing() {
        let (immutable_store, mutable_store, execution) =
            test_store_create().await.expect("Failed to create stores");
        let id = random::<RepositoryId>();

        Box::pin(LORE_CONTEXT.scope(execution, async move {
            let request = Request::new(RepositoryCreateRequest {
                id: bytes::Bytes::copy_from_slice(id.data()),
                name: "cancelled-create".into(),
                default_branch_id: bytes::Bytes::from(lore_base::types::Context::from(
                    uuid::Uuid::now_v7(),
                )),
                default_branch_name: "main".into(),
                ..Default::default()
            });
            let cancellation = Cancellation::new();
            cancellation.cancel();
            let status = with_request_cancellation(
                cancellation,
                handler(
                    request,
                    &RepositoryRegistry::Unregistered,
                    immutable_store.clone(),
                    mutable_store.clone(),
                    &HookDispatcher::empty(),
                    &TestInstrumentProvider,
                    None,
                ),
            )
            .await
            .expect_err("a cancelled create stops before it stores anything");
            assert_eq!(status.code(), tonic::Code::Cancelled, "{status:?}");

            let context = Arc::new(RepositoryContext::new_server_context(
                immutable_store,
                mutable_store,
                id,
                allow_all_repositories(),
            ));
            let err = repository::metadata_hash(context)
                .await
                .expect_err("no repository metadata is stored");
            assert!(err.is_address_not_found(), "unexpected error: {err:?}");
        }))
        .await;
    }
}

mod name_race {
    use lore_base::runtime::LORE_CONTEXT;
    use lore_proto::RepositoryCreateRequest;
    use lore_revision::lore::RepositoryId;
    use lore_server::authnz::repository_registry::RepositoryRegistry;
    use lore_server::grpc::handlers::repository_create::*;
    use lore_server::hooks::HookDispatcher;
    use rand::random;
    use tonic::Request;

    use crate::store::test_support::RacedNameWriteStore;
    use crate::store::test_support::TestInstrumentProvider;
    use crate::store::test_support::bind_without_metadata;
    use crate::store::test_support::bound_id;
    use crate::store::test_support::test_store_create;

    /// Another repository binds the name after the create checked it. The create answers
    /// `ALREADY_EXISTS` and keeps that binding.
    #[tokio::test]
    async fn a_create_keeps_a_name_another_repository_bound_since_its_check() {
        let (immutable_store, mutable_store, execution) =
            test_store_create().await.expect("Failed to create stores");
        let id = random::<RepositoryId>();
        let other = random::<RepositoryId>();

        Box::pin(LORE_CONTEXT.scope(execution, async move {
            let request = Request::new(RepositoryCreateRequest {
                id: bytes::Bytes::copy_from_slice(id.data()),
                name: "the-repository".into(),
                default_branch_id: bytes::Bytes::from(lore_base::types::Context::from(
                    uuid::Uuid::now_v7(),
                )),
                default_branch_name: "main".into(),
                ..Default::default()
            });
            let status = handler(
                request,
                &RepositoryRegistry::Unregistered,
                immutable_store.clone(),
                RacedNameWriteStore::binding(mutable_store.clone(), other),
                &HookDispatcher::empty(),
                &TestInstrumentProvider,
                None,
            )
            .await
            .expect_err("another repository holds the name");
            assert_eq!(status.code(), tonic::Code::AlreadyExists, "{status:?}");

            assert_eq!(
                bound_id(immutable_store, mutable_store, "the-repository").await,
                other
            );
        }))
        .await;
    }

    /// The name maps to a repository that has no metadata, as a delete that raced a lookup by ID
    /// can leave it. A create of the name takes it.
    #[tokio::test]
    async fn a_create_takes_a_name_bound_to_a_repository_without_metadata() {
        let (immutable_store, mutable_store, execution) =
            test_store_create().await.expect("Failed to create stores");
        let id = random::<RepositoryId>();
        let deleted = random::<RepositoryId>();

        Box::pin(LORE_CONTEXT.scope(execution, async move {
            bind_without_metadata(
                immutable_store.clone(),
                mutable_store.clone(),
                "the-repository",
                deleted,
            )
            .await;
            let request = Request::new(RepositoryCreateRequest {
                id: bytes::Bytes::copy_from_slice(id.data()),
                name: "the-repository".into(),
                default_branch_id: bytes::Bytes::from(lore_base::types::Context::from(
                    uuid::Uuid::now_v7(),
                )),
                default_branch_name: "main".into(),
                ..Default::default()
            });
            handler(
                request,
                &RepositoryRegistry::Unregistered,
                immutable_store.clone(),
                mutable_store.clone(),
                &HookDispatcher::empty(),
                &TestInstrumentProvider,
                None,
            )
            .await
            .expect("the create takes the name");
            assert_eq!(
                bound_id(immutable_store, mutable_store, "the-repository").await,
                id
            );
        }))
        .await;
    }
}
