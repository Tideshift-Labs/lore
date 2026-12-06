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
// store outside the governed admission, so an armed cell refuses them.
mod armed_cell_scope_refusal {
    use std::sync::Arc;
    use std::time::Duration;

    use lore_base::runtime::LORE_CONTEXT;
    use lore_proto::lore::repository::v1::ScopeArchiveRequest;
    use lore_proto::lore::repository::v1::ScopeCreateRequest;
    use lore_proto::lore::repository::v1::ScopeRenameRequest;
    use lore_proto::lore::repository::v1::repository_service_server::RepositoryService;
    use lore_server::authnz::repository_authorizer::AllowAllRepositoryAuthorizer;
    use lore_server::authnz::repository_catalog::repository_catalog;
    use lore_server::authnz::repository_registry::RepositoryRegistry;
    use lore_server::domain::DomainContext;
    use lore_server::grpc::repository::v1::service::LoreRepositoryV1Service;
    use lore_server::hooks::HookDispatcher;
    use tonic::Code;
    use tonic::Request;

    use crate::store::test_support::test_store_create;

    async fn service(
        domain: Option<Arc<DomainContext>>,
    ) -> (
        LoreRepositoryV1Service,
        Arc<lore_revision::interface::ExecutionContext>,
    ) {
        let (immutable, mutable, execution) = test_store_create().await.expect("test stores");
        let catalog = repository_catalog(
            None,
            None,
            None,
            &lore_server::settings::AuthServiceClientSettings::DEFAULT,
            immutable.clone(),
            mutable.clone(),
        )
        .expect("baseline catalog");
        let service = LoreRepositoryV1Service::new(
            RepositoryRegistry::Unregistered,
            Arc::new(AllowAllRepositoryAuthorizer),
            catalog,
            immutable,
            mutable,
            Arc::new(HookDispatcher::empty()),
            None,
            Duration::from_secs(60),
            domain,
        );
        (service, execution)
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

                for (method, status) in [
                    ("ScopeCreate", create),
                    ("ScopeRename", rename),
                    ("ScopeArchive", archive),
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
}
