// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use lore_proto::lore::repository::v1::RepositoryCreateRequest;
use lore_proto::lore::repository::v1::RepositoryCreateResponse;
use lore_proto::lore::repository::v1::RepositoryDeleteRequest;
use lore_proto::lore::repository::v1::RepositoryDeleteResponse;
use lore_proto::lore::repository::v1::RepositoryGetRequest;
use lore_proto::lore::repository::v1::RepositoryGetResponse;
use lore_proto::lore::repository::v1::RepositoryListRequest;
use lore_proto::lore::repository::v1::RepositoryListResponse;
use lore_proto::lore::repository::v1::RepositoryMetadataGetRequest;
use lore_proto::lore::repository::v1::RepositoryMetadataGetResponse;
use lore_proto::lore::repository::v1::RepositoryMetadataSetRequest;
use lore_proto::lore::repository::v1::RepositoryMetadataSetResponse;
use lore_proto::lore::repository::v1::RepositoryRenameRequest;
use lore_proto::lore::repository::v1::RepositoryRenameResponse;
use lore_proto::lore::repository::v1::RepositoryStorageStatsRequest;
use lore_proto::lore::repository::v1::RepositoryStorageStatsResponse;
use lore_proto::lore::repository::v1::ScopeArchiveRequest;
use lore_proto::lore::repository::v1::ScopeArchiveResponse;
use lore_proto::lore::repository::v1::ScopeCreateRequest;
use lore_proto::lore::repository::v1::ScopeCreateResponse;
use lore_proto::lore::repository::v1::ScopeGetRequest;
use lore_proto::lore::repository::v1::ScopeGetResponse;
use lore_proto::lore::repository::v1::ScopeRenameRequest;
use lore_proto::lore::repository::v1::ScopeRenameResponse;
use lore_proto::lore::repository::v1::repository_service_server::RepositoryService;
use lore_revision::notification::NotificationSender;
use lore_telemetry::InstrumentProvider;
use tonic::Request;
use tonic::Response;
use tonic::Status;
use tonic::codegen::tokio_stream::Stream;

use super::repository_create;
use super::repository_delete;
use super::repository_get;
use super::repository_list;
use super::repository_metadata_get;
use super::repository_metadata_set;
use super::repository_rename;
use super::repository_storage_stats;
use super::scope_archive;
use super::scope_create;
use super::scope_get;
use super::scope_rename;
use crate::authnz::repository_authorizer::RepositoryAuthorizer;
use crate::authnz::repository_catalog::RepositoryCatalog;
use crate::authnz::repository_registry::RepositoryRegistry;
use crate::domain::DomainContext;
use crate::grpc::forwarded_requests::ForwardedRequests;
use crate::grpc::timeout_grpc;
use crate::hooks::HookDispatcher;

type RepositoryListStream =
    Pin<Box<dyn Stream<Item = Result<RepositoryListResponse, Status>> + Send + 'static>>;

/// Zero-sized `InstrumentProvider` carrying the v1 service's metric
/// namespace. Standalone so the constructor can mint instruments before
/// `LoreRepositoryV1Service` exists.
#[derive(Clone)]
struct RepositoryServiceInstrumentProvider;

impl InstrumentProvider for RepositoryServiceInstrumentProvider {
    fn namespace(&self) -> &'static str {
        "lore.repository.v1.repository_service"
    }
}

/// Dispatch struct for `lore.repository.v1.RepositoryService`. Methods
/// delegate to the per-RPC handlers in sibling files; the struct itself
/// only holds the dependencies the handlers need.
#[derive(Clone)]
pub struct LoreRepositoryV1Service {
    registry: RepositoryRegistry,
    authorizer: Arc<dyn RepositoryAuthorizer>,
    repository_catalog: Arc<dyn RepositoryCatalog>,
    notification_sender: Arc<dyn NotificationSender>,
    immutable_store: Arc<dyn lore_storage::ImmutableStore>,
    mutable_store: Arc<dyn lore_storage::MutableStore>,
    hook_dispatcher: Arc<HookDispatcher>,
    forwarded_requests: Option<Arc<dyn ForwardedRequests>>,
    rpc_timeout: Duration,
    instrument_provider: RepositoryServiceInstrumentProvider,
    /// CR-029 domain coordinator, when this cell has one. `None` is the legacy
    /// path, not an error.
    domain_context: Option<Arc<DomainContext>>,
}

impl LoreRepositoryV1Service {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: RepositoryRegistry,
        authorizer: Arc<dyn RepositoryAuthorizer>,
        repository_catalog: Arc<dyn RepositoryCatalog>,
        notification_sender: Arc<dyn NotificationSender>,
        immutable_store: Arc<dyn lore_storage::ImmutableStore>,
        mutable_store: Arc<dyn lore_storage::MutableStore>,
        hook_dispatcher: Arc<HookDispatcher>,
        forwarded_requests: Option<Arc<dyn ForwardedRequests>>,
        rpc_timeout: Duration,
        domain_context: Option<Arc<DomainContext>>,
    ) -> Self {
        Self {
            registry,
            authorizer,
            repository_catalog,
            notification_sender,
            immutable_store,
            mutable_store,
            hook_dispatcher,
            forwarded_requests,
            rpc_timeout,
            instrument_provider: RepositoryServiceInstrumentProvider,
            domain_context,
        }
    }

    /// FORK-LOCAL (Tideshift, CR-029, 2026-12 sync): refuses an upstream write the domain
    /// coordinator does not govern on a cell whose enforcement is armed. Upstream v0.15.0 scope
    /// writes reach the mutable store directly, outside the governed admission, receipts and
    /// tables, so an armed cell fails them closed. Unarmed cells keep upstream's behavior.
    fn refuse_ungoverned_write_on_armed_cell(&self, method: &str) -> Result<(), Status> {
        if self
            .domain_context
            .as_ref()
            .is_some_and(|domain| domain.enforcement_enabled())
        {
            tracing::warn!(
                method,
                "Refused an ungoverned write on a cell whose domain enforcement is armed"
            );
            return Err(Status::unimplemented(format!(
                "{method} is not yet available on a cell whose domain enforcement is armed"
            )));
        }
        Ok(())
    }

    /// FORK-LOCAL (Tideshift, CR-029, 2026-12 sync step 2): refuses an upstream write the domain
    /// coordinator does not govern on any cell that has a coordinator, armed or not, where the
    /// write would leave the domain tables stale (upstream-main `RepositoryRename`, 83835958).
    /// Cells without a coordinator keep upstream's behavior.
    fn refuse_ungoverned_write_with_coordinator(&self, method: &str) -> Result<(), Status> {
        if self.domain_context.is_some() {
            tracing::warn!(
                method,
                "Refused an ungoverned write on a cell with a domain coordinator"
            );
            return Err(Status::unimplemented(format!(
                "{method} is not yet available on a cell with a domain coordinator"
            )));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl RepositoryService for LoreRepositoryV1Service {
    async fn repository_create(
        &self,
        request: Request<RepositoryCreateRequest>,
    ) -> Result<Response<RepositoryCreateResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            repository_create::handler(
                request,
                &self.registry,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.forwarded_requests,
                &self.hook_dispatcher,
                &self.instrument_provider,
                self.domain_context.as_ref(),
            ),
        )
        .await
    }

    async fn repository_delete(
        &self,
        request: Request<RepositoryDeleteRequest>,
    ) -> Result<Response<RepositoryDeleteResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            repository_delete::handler(
                request,
                &self.registry,
                &self.authorizer,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.instrument_provider,
                self.domain_context.as_ref(),
            ),
        )
        .await
    }

    async fn repository_rename(
        &self,
        request: Request<RepositoryRenameRequest>,
    ) -> Result<Response<RepositoryRenameResponse>, Status> {
        // FORK-LOCAL (Tideshift, CR-029, 2026-12 sync step 2): upstream 83835958 rename binds
        // the new name, CASes the metadata and unbinds the old name outside governed admission.
        // Refused on any cell with a domain coordinator, armed or not, so the domain tables never
        // keep an old name. Governing rename is a follow-up before Lorehub exposes it.
        self.refuse_ungoverned_write_with_coordinator("RepositoryRename")?;
        timeout_grpc(
            self.rpc_timeout,
            repository_rename::handler(
                request,
                &self.registry,
                &self.authorizer,
                &self.notification_sender,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.instrument_provider,
            ),
        )
        .await
    }

    async fn repository_get(
        &self,
        request: Request<RepositoryGetRequest>,
    ) -> Result<Response<RepositoryGetResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            repository_get::handler(
                request,
                self.authorizer.clone(),
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.forwarded_requests,
                self.domain_context.as_ref(),
            ),
        )
        .await
    }

    type RepositoryListStream = RepositoryListStream;

    async fn repository_list(
        &self,
        request: Request<RepositoryListRequest>,
    ) -> Result<Response<Self::RepositoryListStream>, Status> {
        repository_list::handler(
            request,
            self.repository_catalog.clone(),
            self.rpc_timeout,
            self.immutable_store.clone(),
            self.mutable_store.clone(),
        )
        .await
    }

    async fn repository_metadata_get(
        &self,
        request: Request<RepositoryMetadataGetRequest>,
    ) -> Result<Response<RepositoryMetadataGetResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            repository_metadata_get::handler(
                request,
                self.authorizer.clone(),
                self.immutable_store.clone(),
                self.mutable_store.clone(),
            ),
        )
        .await
    }

    async fn repository_metadata_set(
        &self,
        request: Request<RepositoryMetadataSetRequest>,
    ) -> Result<Response<RepositoryMetadataSetResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            repository_metadata_set::handler(
                request,
                self.authorizer.clone(),
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                self.domain_context.as_ref(),
            ),
        )
        .await
    }

    async fn repository_storage_stats(
        &self,
        request: Request<RepositoryStorageStatsRequest>,
    ) -> Result<Response<RepositoryStorageStatsResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            repository_storage_stats::handler(
                request,
                self.authorizer.clone(),
                self.immutable_store.clone(),
            ),
        )
        .await
    }

    async fn scope_create(
        &self,
        request: Request<ScopeCreateRequest>,
    ) -> Result<Response<ScopeCreateResponse>, Status> {
        self.refuse_ungoverned_write_on_armed_cell("ScopeCreate")?;
        timeout_grpc(
            self.rpc_timeout,
            scope_create::handler(
                request,
                &self.authorizer,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.instrument_provider,
            ),
        )
        .await
    }

    async fn scope_get(
        &self,
        request: Request<ScopeGetRequest>,
    ) -> Result<Response<ScopeGetResponse>, Status> {
        timeout_grpc(
            self.rpc_timeout,
            scope_get::handler(
                request,
                &self.authorizer,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
            ),
        )
        .await
    }

    async fn scope_rename(
        &self,
        request: Request<ScopeRenameRequest>,
    ) -> Result<Response<ScopeRenameResponse>, Status> {
        self.refuse_ungoverned_write_on_armed_cell("ScopeRename")?;
        timeout_grpc(
            self.rpc_timeout,
            scope_rename::handler(
                request,
                &self.authorizer,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.instrument_provider,
            ),
        )
        .await
    }

    async fn scope_archive(
        &self,
        request: Request<ScopeArchiveRequest>,
    ) -> Result<Response<ScopeArchiveResponse>, Status> {
        self.refuse_ungoverned_write_on_armed_cell("ScopeArchive")?;
        timeout_grpc(
            self.rpc_timeout,
            scope_archive::handler(
                request,
                &self.authorizer,
                self.immutable_store.clone(),
                self.mutable_store.clone(),
                &self.instrument_provider,
            ),
        )
        .await
    }
}
