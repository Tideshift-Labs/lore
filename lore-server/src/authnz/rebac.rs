// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use lore_proto::RebacApiClient as RebacApiGrpcClient;
use lore_proto::rebac::AuthorizeDirectRepositoryOperationRequest;
use lore_proto::rebac::AuthorizeDirectRepositoryOperationResponse;
use lore_proto::rebac::CreateResourceRequest;
use lore_proto::rebac::CreateResourceResponse;
use lore_proto::rebac::DeleteResourceRequest;
use lore_proto::rebac::DeleteResourceResponse;
use lore_proto::rebac::DomainOperationMaintenanceVerificationRequest;
use lore_proto::rebac::DomainOperationMaintenanceVerificationResponse;
use lore_proto::rebac::VerifyRepositoryOperationAuthorizationRequest;
use lore_proto::rebac::VerifyRepositoryOperationAuthorizationResponse;
use lore_telemetry::InstrumentProvider;
use lore_telemetry::LabelArray;
use lore_telemetry::METRICS_OPERATION_LATENCY_METRIC_NAME;
use lore_telemetry::timed;
use lore_telemetry::timer::TimedResult;
use lore_transport::grpc::CorrelationInterceptor;
use opentelemetry::KeyValue;
use smallvec::SmallVec;
use tonic::Request;
use tonic::Response;
use tonic::Status;
use tonic::codegen::InterceptedService;
use tonic::transport::Channel;

pub type RebacApiResult<T> = Result<Response<T>, Status>;

#[async_trait::async_trait]
pub trait RebacApiClient {
    async fn create_resource(
        &mut self,
        request: Request<CreateResourceRequest>,
    ) -> RebacApiResult<CreateResourceResponse>;

    async fn delete_resource(
        &mut self,
        request: Request<DeleteResourceRequest>,
    ) -> RebacApiResult<DeleteResourceResponse>;
}

/// Private CR-029 verifier used by the domain prepare/receipt service.
///
/// Kept separate from [`RebacApiClient`] so repository-handler test doubles do
/// not gain an unrelated method and the private rail can inject a focused fake
/// without opening a network connection.
#[async_trait::async_trait]
pub trait RepositoryOperationAuthorizationVerifier: Send + Sync {
    /// Consume an ISSUED preclaim ticket or exact-load an already verified
    /// authorization, returning its immutable witness and exact binding echo.
    async fn verify_repository_operation_authorization(
        &self,
        request: Request<VerifyRepositoryOperationAuthorizationRequest>,
    ) -> Result<VerifyRepositoryOperationAuthorizationResponse, Status>;

    /// Atomically claim the current stale-finalize permit for this exact
    /// strict-codec-approved request. A stale, revoked, or mismatched permit is
    /// a gRPC error and no Lore transaction may start.
    async fn claim_repository_operation_stale_finalize_permit(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status>;

    /// Verify the exact terminal-attachment phase/action and its platform
    /// claim, charge, and release-intent state before Lore mutation.
    async fn verify_repository_operation_terminal_status_attach(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status>;

    /// Verify the signed platform namespace claim and capacity binding before
    /// materializing a Lore-local epoch.
    async fn verify_repository_operation_proof_namespace_materialize(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status>;

    /// Verify and claim the current namespace-retirement permit before Lore
    /// takes the namespace lock.
    async fn verify_repository_operation_proof_namespace_retire(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status>;

    /// WP-120: issue and verify an authorization for a **human** principal
    /// acting as itself, with no control-plane claim and no preclaim ticket.
    ///
    /// This is the callback the loreserver-internal prepare makes on behalf of
    /// a released client that presented a valid Lore JWT and no carriage. It is
    /// deliberately a separate port from
    /// [`Self::verify_repository_operation_authorization`]: that one models a
    /// control-plane-mediated operation and takes an org, an initiating
    /// principal namespace, a platform authorization row and a ticket proof,
    /// none of which a direct human operation has. Folding the two together
    /// would leave auth-grpc unable to tell a direct request from a mediated one
    /// by its type alone, which is exactly the distinction the whole rail exists
    /// to keep.
    ///
    /// A refusal is a gRPC error, never an `authorized = false` field. The
    /// caller fails closed on any non-`Ok` status and on any echo divergence,
    /// before a receipt row exists.
    async fn authorize_direct_repository_operation(
        &self,
        request: Request<AuthorizeDirectRepositoryOperationRequest>,
    ) -> Result<AuthorizeDirectRepositoryOperationResponse, Status>;
}

/// Network implementation of the private CR-029 verifier.
pub struct GrpcRepositoryOperationAuthorizationVerifier {
    auth_url: String,
}

impl GrpcRepositoryOperationAuthorizationVerifier {
    /// Bind this verifier to the configured private auth-grpc endpoint.
    pub fn new(auth_url: String) -> Self {
        Self { auth_url }
    }
}

#[async_trait::async_trait]
impl RepositoryOperationAuthorizationVerifier for GrpcRepositoryOperationAuthorizationVerifier {
    async fn verify_repository_operation_authorization(
        &self,
        request: Request<VerifyRepositoryOperationAuthorizationRequest>,
    ) -> Result<VerifyRepositoryOperationAuthorizationResponse, Status> {
        let mut client = grpc_get_rebac_client(&self.auth_url)
            .map_err(|_err| Status::unavailable("Repository operation verifier unavailable"))?;
        timed!(
            self.latency_histogram_ms(METRICS_OPERATION_LATENCY_METRIC_NAME),
            &self.get_labels_for_operation_context("verify_repository_operation_authorization"),
            client
                .client
                .verify_repository_operation_authorization(request)
                .await
        )
        .result
        .map(Response::into_inner)
    }

    async fn claim_repository_operation_stale_finalize_permit(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status> {
        let mut client = grpc_get_rebac_client(&self.auth_url)
            .map_err(|_err| Status::unavailable("Repository operation verifier unavailable"))?;
        client
            .client
            .claim_repository_operation_stale_finalize_permit(request)
            .await
            .map(Response::into_inner)
    }

    async fn verify_repository_operation_terminal_status_attach(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status> {
        let mut client = grpc_get_rebac_client(&self.auth_url)
            .map_err(|_err| Status::unavailable("Repository operation verifier unavailable"))?;
        client
            .client
            .verify_repository_operation_terminal_status_attach(request)
            .await
            .map(Response::into_inner)
    }

    async fn verify_repository_operation_proof_namespace_materialize(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status> {
        let mut client = grpc_get_rebac_client(&self.auth_url)
            .map_err(|_err| Status::unavailable("Repository operation verifier unavailable"))?;
        client
            .client
            .verify_repository_operation_proof_namespace_materialize(request)
            .await
            .map(Response::into_inner)
    }

    async fn verify_repository_operation_proof_namespace_retire(
        &self,
        request: Request<DomainOperationMaintenanceVerificationRequest>,
    ) -> Result<DomainOperationMaintenanceVerificationResponse, Status> {
        let mut client = grpc_get_rebac_client(&self.auth_url)
            .map_err(|_err| Status::unavailable("Repository operation verifier unavailable"))?;
        client
            .client
            .verify_repository_operation_proof_namespace_retire(request)
            .await
            .map(Response::into_inner)
    }

    async fn authorize_direct_repository_operation(
        &self,
        request: Request<AuthorizeDirectRepositoryOperationRequest>,
    ) -> Result<AuthorizeDirectRepositoryOperationResponse, Status> {
        let mut client = grpc_get_rebac_client(&self.auth_url)
            .map_err(|_err| Status::unavailable("Repository operation verifier unavailable"))?;
        timed!(
            self.latency_histogram_ms(METRICS_OPERATION_LATENCY_METRIC_NAME),
            &self.get_labels_for_operation_context("authorize_direct_repository_operation"),
            client
                .client
                .authorize_direct_repository_operation(request)
                .await
        )
        .result
        .map(Response::into_inner)
    }
}

pub struct RebacClientHelper {
    client: RebacApiGrpcClient<InterceptedService<Channel, CorrelationInterceptor>>,
}

impl RebacClientHelper {
    pub fn new(channel: Channel) -> Self {
        let client = RebacApiGrpcClient::with_interceptor(channel, CorrelationInterceptor);
        Self { client }
    }
}

#[async_trait::async_trait]
impl RebacApiClient for RebacClientHelper {
    async fn create_resource(
        &mut self,
        request: Request<CreateResourceRequest>,
    ) -> RebacApiResult<CreateResourceResponse> {
        timed!(
            self.latency_histogram_ms(METRICS_OPERATION_LATENCY_METRIC_NAME),
            &self.get_labels_for_operation_context("create_resource"),
            self.client.create_resource(request).await
        )
        .result
    }

    async fn delete_resource(
        &mut self,
        request: Request<DeleteResourceRequest>,
    ) -> RebacApiResult<DeleteResourceResponse> {
        timed!(
            self.latency_histogram_ms(METRICS_OPERATION_LATENCY_METRIC_NAME),
            &self.get_labels_for_operation_context("delete_resource"),
            self.client.delete_resource(request).await
        )
        .result
    }
}

/// FORK-LOCAL (Tideshift, CR-029): a rebac client on a channel of its own, for
/// the private domain verifier above.
///
/// Upstream b2ec22c0 replaced the per-call dial with one shared channel per
/// auth service and removed this function. The verifier keeps one channel per
/// call, as before the merge. The channel dials on its first RPC, so a service
/// that cannot be reached now fails that RPC rather than this call; the
/// verifier fails closed on either.
pub fn grpc_get_rebac_client(auth_url: &str) -> Result<RebacClientHelper, Status> {
    let channel = super::auth::auth_service_channel(
        auth_url,
        "rebac service",
        &crate::settings::AuthServiceClientSettings::DEFAULT,
    )?;
    Ok(RebacClientHelper::new(channel))
}
impl InstrumentProvider for RebacClientHelper {
    fn namespace(&self) -> &'static str {
        "urc.authnz.rebac"
    }
}

impl InstrumentProvider for GrpcRepositoryOperationAuthorizationVerifier {
    fn namespace(&self) -> &'static str {
        "urc.authnz.repository_operation"
    }
}
