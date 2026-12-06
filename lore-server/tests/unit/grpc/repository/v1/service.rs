// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use lore_proto::lore::repository::v1::repository_service_server::RepositoryServiceServer;
use lore_server::grpc::repository::v1::service::*;

/// Compile-time check that `LoreRepositoryV1Service` fully implements
/// the generated `RepositoryService` trait — wrapping it in
/// `RepositoryServiceServer` requires the trait bound to hold.
#[allow(dead_code)]
fn assert_implements_trait(
    service: LoreRepositoryV1Service,
) -> RepositoryServiceServer<LoreRepositoryV1Service> {
    RepositoryServiceServer::new(service)
}

// FORK-LOCAL (Tideshift, CR-029, 2026-12 sync): upstream v0.15.0 scope writes reach the mutable
// store outside the governed admission, so an armed cell refuses them. Upstream-main RepositoryRename
// is refused on any cell with a coordinator.
mod armed_cell_scope_refusal {
    use std::sync::Arc;
    use std::time::Duration;

    use lore_base::runtime::LORE_CONTEXT;
    use lore_base::types::Context;
    use lore_proto::lore::repository::v1::RepositoryRenameRequest;
    use lore_proto::lore::repository::v1::ScopeArchiveRequest;
    use lore_proto::lore::repository::v1::ScopeCreateRequest;
    use lore_proto::lore::repository::v1::ScopeRenameRequest;
    use lore_proto::lore::repository::v1::repository_service_server::RepositoryService;
    use lore_revision::lore::RepositoryId;
    use lore_revision::repository;
    use lore_server::auth::jwt::AuthorizationToken;
    use lore_server::authnz::repository_authorizer::AllowAllRepositoryAuthorizer;
    use lore_server::authnz::repository_catalog::repository_catalog;
    use lore_server::authnz::repository_registry::RepositoryRegistry;
    use lore_server::domain::DomainContext;
    use lore_server::grpc::repository::v1::service::LoreRepositoryV1Service;
    use lore_server::hooks::HookDispatcher;
    use rand::random;
    use tonic::Code;
    use tonic::Request;

    use crate::store::test_support::bound_id;
    use crate::store::test_support::seed_metadata;
    use crate::store::test_support::test_store_create;
    use crate::store::test_support::unbound;

    async fn service(
        domain: Option<Arc<DomainContext>>,
    ) -> (
        LoreRepositoryV1Service,
        Arc<lore_revision::interface::ExecutionContext>,
    ) {
        let (service, _, execution) = service_with_stores(domain).await;
        (service, execution)
    }

    fn build(
        immutable: Arc<dyn lore_storage::ImmutableStore>,
        mutable: Arc<dyn lore_storage::MutableStore>,
        domain: Option<Arc<DomainContext>>,
    ) -> LoreRepositoryV1Service {
        let catalog = repository_catalog(
            None,
            None,
            None,
            &lore_server::settings::AuthServiceClientSettings::DEFAULT,
            immutable.clone(),
            mutable.clone(),
        )
        .expect("baseline catalog");
        LoreRepositoryV1Service::new(
            RepositoryRegistry::Unregistered,
            Arc::new(AllowAllRepositoryAuthorizer),
            catalog,
            Arc::new(lore_server::notification::local::NotificationSender::default()),
            immutable,
            mutable,
            Arc::new(HookDispatcher::empty()),
            None,
            Duration::from_secs(60),
            domain,
        )
    }

    /// Every scope write answers the code of its own refusal, not whatever the handler would
    /// have said about an empty request.
    #[tokio::test]
    async fn an_armed_cell_refuses_scope_create_rename_and_archive_unimplemented() {
        let domain = Arc::new(lore_server::domain::test_support::context(true));
        let (service, execution) = service(Some(domain)).await;

        LORE_CONTEXT
            .scope(execution, async move {
                let create = service
                    .scope_create(Request::new(ScopeCreateRequest::default()))
                    .await
                    .expect_err("ScopeCreate must be refused");
                let rename = service
                    .scope_rename(Request::new(ScopeRenameRequest::default()))
                    .await
                    .expect_err("ScopeRename must be refused");
                let archive = service
                    .scope_archive(Request::new(ScopeArchiveRequest::default()))
                    .await
                    .expect_err("ScopeArchive must be refused");
                // Upstream-main 83835958 implements the rename outside governed admission.
                let repository_rename = service
                    .repository_rename(Request::new(RepositoryRenameRequest::default()))
                    .await
                    .expect_err("RepositoryRename must be refused");

                for (method, status) in [
                    ("ScopeCreate", create),
                    ("ScopeRename", rename),
                    ("ScopeArchive", archive),
                    ("RepositoryRename", repository_rename),
                ] {
                    assert_eq!(status.code(), Code::Unimplemented, "{method}: {status:?}");
                    assert!(
                        status.message().contains(method),
                        "{method} refusal names the method: {status:?}"
                    );
                }
            })
            .await;
    }

    /// Controls: a cell with no coordinator, and a coordinator that is not armed, keep upstream's
    /// handlers, which refuse an empty request for a different reason.
    #[tokio::test]
    async fn an_unarmed_cell_keeps_the_upstream_scope_handlers() {
        let unarmed = Arc::new(lore_server::domain::test_support::context(false));
        for domain in [None, Some(unarmed)] {
            let armed = domain.is_some();
            let (service, execution) = service(domain).await;
            LORE_CONTEXT
                .scope(execution, async move {
                    let create = service
                        .scope_create(Request::new(ScopeCreateRequest::default()))
                        .await
                        .expect_err("an empty ScopeCreate is invalid");
                    assert_ne!(
                        create.code(),
                        Code::Unimplemented,
                        "coordinator present={armed}: the armed-cell refusal must not fire: {create:?}"
                    );
                })
                .await;
        }
    }

    /// `RepositoryRename` (upstream-main 83835958) is refused on a cell with an unarmed coordinator
    /// too, so the domain tables never keep an old name; the armed case is in
    /// [`an_armed_cell_refuses_scope_create_rename_and_archive_unimplemented`]. Nothing changes.
    #[tokio::test]
    async fn an_unarmed_coordinator_refuses_repository_rename() {
        let unarmed = Arc::new(lore_server::domain::test_support::context(false));
        let (service, stores, execution) = service_with_stores(Some(unarmed)).await;
        LORE_CONTEXT
            .scope(execution, async move {
                let id = seed_repository(&stores).await;
                let refused = service
                    .repository_rename(rename_request(id))
                    .await
                    .expect_err("RepositoryRename must be refused");
                assert_eq!(refused.code(), Code::Unimplemented, "{refused:?}");
                assert!(
                    refused.message().contains("RepositoryRename"),
                    "{refused:?}"
                );
                assert_eq!(
                    bound_id(stores.0.clone(), stores.1.clone(), OLD_NAME).await,
                    id
                );
                assert!(unbound(stores.0.clone(), stores.1.clone(), NEW_NAME).await);
            })
            .await;
    }

    /// Control: a cell with no coordinator keeps upstream's rename, which renames.
    #[tokio::test]
    async fn a_cell_without_a_coordinator_renames() {
        let (service, stores, execution) = service_with_stores(None).await;
        LORE_CONTEXT
            .scope(execution, async move {
                let id = seed_repository(&stores).await;
                service
                    .repository_rename(rename_request(id))
                    .await
                    .expect("a cell without a coordinator renames");
                assert_eq!(
                    bound_id(stores.0.clone(), stores.1.clone(), NEW_NAME).await,
                    id
                );
                assert!(unbound(stores.0.clone(), stores.1.clone(), OLD_NAME).await);
            })
            .await;
    }

    const OLD_NAME: &str = "the-repository";
    const NEW_NAME: &str = "org/renamed";

    type Stores = (
        Arc<dyn lore_storage::ImmutableStore>,
        Arc<dyn lore_storage::MutableStore>,
    );

    async fn service_with_stores(
        domain: Option<Arc<DomainContext>>,
    ) -> (
        LoreRepositoryV1Service,
        Stores,
        Arc<lore_revision::interface::ExecutionContext>,
    ) {
        let (immutable, mutable, execution) = test_store_create().await.expect("test stores");
        let service = build(immutable.clone(), mutable.clone(), domain);
        (service, (immutable, mutable), execution)
    }

    /// A repository named [`OLD_NAME`], with its name bound to its id.
    async fn seed_repository(stores: &Stores) -> RepositoryId {
        let id = random::<RepositoryId>();
        let repository = seed_metadata(stores.0.clone(), stores.1.clone(), id, OLD_NAME).await;
        repository::store_name_to_id(repository, OLD_NAME, id)
            .await
            .expect("the name binds");
        id
    }

    fn rename_request(id: RepositoryId) -> Request<RepositoryRenameRequest> {
        let id: Context = id.into();
        let mut request = Request::new(RepositoryRenameRequest {
            id: id.into(),
            name: NEW_NAME.to_string(),
        });
        request
            .extensions_mut()
            .insert(AuthorizationToken::default());
        request
    }
}
