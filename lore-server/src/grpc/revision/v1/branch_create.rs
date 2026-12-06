// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT
use std::sync::Arc;

use lore_base::runtime::LORE_CONTEXT;
use lore_base::types::BranchPoint;
use lore_proto::lore::revision::v1::BranchCreateRequest;
use lore_proto::lore::revision::v1::BranchCreateResponse;
use lore_revision::branch;
use lore_revision::lore::BranchId;
use lore_revision::notification::NotificationSender;
use lore_revision::repository;
use lore_revision::repository::RepositoryContext;
use lore_revision::state::no_link_traversal;
use lore_revision::util;
use lore_telemetry::InstrumentProvider;
use lore_telemetry::tracing::fields::BRANCH_ID;
use prost::Message;
use tonic::Request;
use tonic::Response;
use tonic::Status;
use tracing::debug;

use super::branch_record::build_branch;
use crate::authnz::repository_authorizer::Action;
use crate::authnz::repository_authorizer::RepositoryAuthorizer;
use crate::grpc::BranchWriteFollowUp;
use crate::grpc::FilterSlowDownExt;
use crate::grpc::ServerResultExt;
use crate::grpc::check_request_cancelled;
use crate::grpc::create_branch_detached;
use crate::grpc::forwarded_requests::CallerContext;
use crate::grpc::forwarded_requests::ForwardedRequests;
use crate::grpc::hook_error_to_status;
use crate::grpc::repository::v1::scope::requested_scope_id;
use crate::grpc::require_action;
use crate::hooks::HookContext;
use crate::hooks::HookDispatcher;
use crate::hooks::HookPoint;
use crate::hooks::context::METADATA_BRANCH_NAME;
use crate::hooks::context::METADATA_IS_SERVICE_ACCOUNT;
use crate::util::setup_execution;

/// Decode only the durable response; no later branch state may replace receipt evidence.
#[lore_macro::test_pub]
pub(crate) fn decode_governed_result(
    result: lore_postgres::domain::coordinator::BranchCreateResult,
) -> Result<BranchCreateResponse, Status> {
    use lore_postgres::domain::coordinator::*;
    use lore_postgres::domain::errors::DomainOutcome;
    if let DomainOutcome::NotApplied { reason, .. } = result.outcome {
        return Err(match reason.as_str() {
            "branch_create_response_too_large_v1" => Status::invalid_argument(reason),
            NAME_TAKEN_V1 | TOMBSTONED_V1 | "branch_create_id_exists_v1" => {
                Status::already_exists(reason)
            }
            NOT_FOUND_V1 => Status::not_found(reason),
            _ => Status::failed_precondition(reason),
        });
    }
    let bytes = result.public_result.ok_or_else(|| {
        crate::domain::branch_create_outcome_unknown("Branch create receipt has no response")
    })?;
    if bytes.len() > 4096 || bytes.first() != Some(&1) {
        return Err(crate::domain::branch_create_outcome_unknown(
            "Unsupported branch create receipt response",
        ));
    }
    let response = BranchCreateResponse::decode(&bytes[1..]).map_err(|_err| {
        crate::domain::branch_create_outcome_unknown("Malformed branch create receipt response")
    })?;
    let branch = response.branch.as_ref().ok_or_else(|| {
        crate::domain::branch_create_outcome_unknown("Branch create receipt has no branch")
    })?;
    if branch.id.len() != 16
        || branch.metadata.len() != 32
        || branch.latest.len() != 32
        || branch
            .stack
            .iter()
            .any(|p| p.branch_id.len() != 16 || p.revision_signature.len() != 32)
    {
        return Err(crate::domain::branch_create_outcome_unknown(
            "Malformed branch create receipt branch",
        ));
    }
    Ok(response)
}

#[derive(Debug)]
#[lore_macro::test_pub]
pub(crate) struct GovernedBranchCreateResponse {
    pub response: BranchCreateResponse,
    pub newly_applied: bool,
}

#[lore_macro::test_pub]
fn completed_creation(
    result: lore_postgres::domain::coordinator::BranchCreateResult,
) -> Result<GovernedBranchCreateResponse, Status> {
    let newly_applied = !result.replayed;
    Ok(GovernedBranchCreateResponse {
        response: decode_governed_result(result)?,
        newly_applied,
    })
}

/// Counts a newly applied create at the call, then answers a future that sends its notification
/// and spawns its post hooks. Not an `async fn`: the future does not hold `instruments`, so it is
/// `Send` for a provider that is not `Sync`, and can run in a spawned task.
#[lore_macro::test_pub]
pub(crate) fn emit_governed_branch_created(
    result: &GovernedBranchCreateResponse,
    notification: &dyn NotificationSender,
    hooks: &HookDispatcher,
    instruments: &impl InstrumentProvider,
    hook: HookContext,
    repository_id: lore_revision::lore::RepositoryId,
    branch_id: BranchId,
) -> impl Future<Output = ()> {
    let newly_applied = result.newly_applied;
    if newly_applied {
        instruments.counter("num_branches_created").add(1, &[]);
    }
    async move {
        if newly_applied {
            notification.branch_created(repository_id, branch_id).await;
            hooks.spawn_post(HookPoint::BranchCreate, hook);
        }
    }
}

/// Preparation for the governed entry point. Receipted replay is first,
/// followed by read-only validation and immutable upload, then one publication.
#[lore_macro::test_pub]
pub(crate) async fn governed_branch_create(
    governed: &crate::domain::GovernedBranchCreate,
    request: &BranchCreateRequest,
    repository: Arc<RepositoryContext>,
    verified_identity: &str,
    can_set_creator: bool,
) -> Result<GovernedBranchCreateResponse, Status> {
    use lore_base::types::Context;
    use lore_base::types::Hash;
    use lore_base::types::KeyType;
    use lore_postgres::domain::coordinator::BranchCreateInput;
    use lore_postgres::domain::coordinator::BranchCreateParentMetadata;
    use lore_postgres::domain::coordinator::ProjectionWrite;
    use lore_revision::metadata::Metadata;
    use lore_storage::hash;
    if let Some(result) = governed.replay().await? {
        return Ok(GovernedBranchCreateResponse {
            response: decode_governed_result(result)?,
            newly_applied: false,
        });
    }
    let creator = effective_creator(
        request.creator.as_deref(),
        verified_identity,
        can_set_creator,
    );
    validate_create_input(&request.name, &request.category, creator)?;
    if !branch::is_valid_name(&request.name) || request.id.len() != 16 || request.stack.len() > 1024
    {
        return Err(Status::invalid_argument("Invalid branch creation input"));
    }
    if request
        .stack
        .iter()
        .any(|p| p.branch_id.len() != 16 || p.revision_signature.len() != 32)
    {
        return Err(Status::invalid_argument("Invalid branch point width"));
    }
    let snapshot = governed
        .domain()
        .store()
        .repository_snapshot(repository.id.data())
        .await
        .map_err(|e| crate::grpc::map_domain_error_to_status(&e))?
        .filter(|s| s.live)
        .ok_or_else(|| Status::not_found("Repository is not live"))?;
    // Load the exact captured repository pointer, never a second mutable lookup.
    let repo_metadata = repository::metadata(
        repository.clone(),
        Hash::from(snapshot.metadata_hash.as_slice()),
    )
    .await
    .map_err(|e| Status::internal(format!("Cannot read repository metadata: {e}")))?;
    if repo_metadata.default_branch.data().as_slice() != snapshot.default_branch_id {
        return Err(Status::failed_precondition(
            "Repository default branch metadata disagrees",
        ));
    }
    let parent_metadata = if let Some(parent) = request.stack.first() {
        if parent.branch_id.iter().all(|b| *b == 0) || parent.branch_id == request.id {
            return Err(Status::invalid_argument("Invalid parent branch"));
        }
        if parent.revision_signature.iter().all(|b| *b == 0)
            && parent.branch_id != snapshot.default_branch_id
        {
            return Err(Status::invalid_argument(
                "Zero parent revision requires the default branch",
            ));
        }
        let parent_snapshot = governed
            .domain()
            .store()
            .branch_snapshot(repository.id.data(), &parent.branch_id)
            .await
            .map_err(|e| crate::grpc::map_domain_error_to_status(&e))?
            .filter(|s| s.live);
        let metadata_hash = parent_snapshot.map(|s| s.metadata_hash);
        if let Some(pointer) = &metadata_hash {
            let metadata =
                branch::load_metadata(repository.clone(), Hash::from(pointer.as_slice()))
                    .await
                    .map_err(|e| Status::internal(format!("Cannot read parent metadata: {e}")))?;
            if branch::category(&metadata).unwrap_or(branch::default_category())
                == branch::personal_category()
            {
                return Err(Status::invalid_argument(
                    "A personal branch cannot be a parent",
                ));
            }
        }
        Some(BranchCreateParentMetadata {
            branch_id: parent.branch_id.to_vec(),
            metadata_hash,
        })
    } else {
        None
    };
    let branch_id = BranchId::from(request.id.as_ref());
    let stack: Vec<BranchPoint> = request
        .stack
        .iter()
        .cloned()
        .map(BranchPoint::from)
        .collect();
    let latest = stack.first().map_or_default(|p| p.revision);
    let created = util::time::timestamp();
    let mut metadata = Metadata::new();
    branch::metadata_populate(
        &mut metadata,
        branch_id,
        &request.name,
        &request.category,
        creator,
        created,
        stack.clone(),
    )
    .map_err(|e| Status::invalid_argument(format!("Invalid branch metadata: {e}")))?;
    let mut response = BranchCreateResponse {
        branch: Some(lore_proto::lore::model::v1::Branch {
            id: request.id.clone(),
            name: request.name.clone(),
            creator: creator.to_owned(),
            category: request.category.clone(),
            created,
            latest: latest.into(),
            deleted: false,
            metadata: vec![0; 32].into(),
            stack: request.stack.clone(),
            // A governed create that names a scope is refused before this point, so the branch is
            // in the default scope, which the metadata doesn't record.
            scope: None,
            protected: branch::protected(&metadata),
        }),
    };
    let encode = |response: &BranchCreateResponse| {
        let mut bytes = vec![1];
        response.encode(&mut bytes).map(|()| bytes)
    };
    let mut input = BranchCreateInput {
        repository_id: repository.id.data().to_vec(),
        branch_id: request.id.to_vec(),
        expected_repository_generation: snapshot.generation,
        expected_repository_metadata_hash: snapshot.metadata_hash,
        expected_default_branch_id: snapshot.default_branch_id,
        parent_metadata,
        name: request.name.clone(),
        metadata_hash: vec![0; 32],
        latest_hash: latest.data().to_vec(),
        metadata_witness: None,
        projection: Vec::new(),
        events: Vec::new(),
        public_result: encode(&response).map_err(|e| Status::internal(e.to_string()))?,
    };
    if input.public_result.len() > 4096 {
        return completed_creation(governed.commit(&input).await?);
    }
    let upload = governed.metadata_upload_context(&repository)?;
    let target = upload
        .as_ref()
        .map_or_else(|| repository.clone(), |u| u.repository.clone());
    let metadata_hash = metadata.serialize(target).await.map_err(|e| {
        if e.is_slow_down() {
            Status::resource_exhausted("Branch metadata upload requires retry")
        } else {
            Status::internal(format!("Branch metadata upload failed: {e}"))
        }
    })?;
    input.metadata_hash = metadata_hash.data().to_vec();
    if let Some(upload) = upload {
        let witnesses = upload.uploads.witnesses().await;
        if witnesses.len() != 1 || witnesses[0].hash != input.metadata_hash {
            return Err(Status::failed_precondition(
                "Branch metadata upload has no exact epoch witness",
            ));
        }
        input.metadata_witness = witnesses.into_iter().next();
    }
    if let Some(branch) = response.branch.as_mut() {
        branch.metadata = input.metadata_hash.clone().into();
    }
    input.public_result = encode(&response).map_err(|e| Status::internal(e.to_string()))?;
    let repo_hex = hex::encode(repository.id.data());
    let branch_hex = hex::encode(&request.id);
    let projection = |key: Hash, key_type: KeyType, value: Vec<u8>| ProjectionWrite {
        partition: repository.id.data().to_vec(),
        key_type: key_type as i16,
        key: key.data().to_vec(),
        value: Some(value),
    };
    input.projection = vec![
        projection(
            hash::hash_function_args(repository.salt(), branch::METADATA, &repo_hex, &branch_hex),
            KeyType::BranchMetadata,
            input.metadata_hash.clone(),
        ),
        projection(
            hash::hash_function_arg(repository.salt(), branch::ID, &request.name.to_lowercase()),
            KeyType::BranchId,
            Hash::from_context(Context::from(request.id.as_ref()))
                .data()
                .to_vec(),
        ),
        projection(
            hash::hash_function_args(repository.salt(), branch::LATEST, &repo_hex, &branch_hex),
            KeyType::BranchLatestPointer,
            input.latest_hash.clone(),
        ),
    ];
    if let Some(cell) = governed.domain().outbox_cell_id() {
        input.events.push(
            lore_postgres::domain::outbox::builders::branch_created(
                cell,
                &input.repository_id,
                &input.branch_id,
                &input.name,
                &input.latest_hash,
            )
            .map_err(|e| crate::grpc::map_domain_error_to_status(&e))?,
        );
    }
    completed_creation(governed.commit(&input).await?)
}

/// Foreign attribution requires verified repository owner/admin permission.
#[lore_macro::test_pub]
pub(crate) fn effective_creator<'a>(
    requested: Option<&'a str>,
    verified_identity: &'a str,
    can_set_creator: bool,
) -> &'a str {
    if can_set_creator {
        requested.unwrap_or(verified_identity)
    } else {
        verified_identity
    }
}

/// Reject oversized string fields early to prevent resource exhaustion.
#[lore_macro::test_pub]
fn validate_create_input(name: &str, category: &str, creator: &str) -> Result<(), Status> {
    if name.len() > branch::MAX_NAME_LEN {
        return Err(Status::invalid_argument(format!(
            "Branch name exceeds maximum length of {} bytes",
            branch::MAX_NAME_LEN,
        )));
    }
    if category.len() > branch::MAX_NAME_LEN {
        return Err(Status::invalid_argument(format!(
            "Branch category exceeds maximum length of {} bytes",
            branch::MAX_NAME_LEN,
        )));
    }
    if creator.len() > repository::MAX_NAME_LEN {
        return Err(Status::invalid_argument(format!(
            "Creator exceeds maximum length of {} bytes",
            repository::MAX_NAME_LEN,
        )));
    }
    Ok(())
}

/// `lore.revision.v1.RevisionService.BranchCreate` handler.
///
/// The caller pre-generates `Branch.id` (retry idempotency). The
/// server assigns `created` and the response's full `Branch` record.
/// `creator` is hybrid: caller-set if permitted, otherwise the
/// authenticated JWT identity.
///
/// Depending on server configuration, this request may get completely delegated to another server
/// via `ForwardedRevisionService`
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(name = "BranchCreate::v1::handle", skip_all)]
pub async fn handler(
    request: Request<BranchCreateRequest>,
    authorizer: &Arc<dyn RepositoryAuthorizer>,
    immutable_store: Arc<dyn lore_storage::ImmutableStore>,
    mutable_store: Arc<dyn lore_storage::MutableStore>,
    notification_sender: Arc<dyn NotificationSender>,
    forwarded_requests: &Option<Arc<dyn ForwardedRequests>>,
    hook_dispatcher: &Arc<HookDispatcher>,
    instrument_provider: &(impl InstrumentProvider + Clone + Send + 'static),
) -> Result<Response<BranchCreateResponse>, Status> {
    handler_with_domain(
        request,
        authorizer,
        immutable_store,
        mutable_store,
        notification_sender,
        forwarded_requests,
        hook_dispatcher,
        instrument_provider,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn handler_with_domain(
    request: Request<BranchCreateRequest>,
    authorizer: &Arc<dyn RepositoryAuthorizer>,
    immutable_store: Arc<dyn lore_storage::ImmutableStore>,
    mutable_store: Arc<dyn lore_storage::MutableStore>,
    notification_sender: Arc<dyn NotificationSender>,
    forwarded_requests: &Option<Arc<dyn ForwardedRequests>>,
    hook_dispatcher: &Arc<HookDispatcher>,
    instrument_provider: &(impl InstrumentProvider + Clone + Send + 'static),
    domain_context: Option<&Arc<crate::domain::DomainContext>>,
) -> Result<Response<BranchCreateResponse>, Status> {
    // Reuse the public gate before admission even when the service is invoked directly.
    if domain_context.is_some_and(|domain| domain.enforcement_enabled()) {
        crate::grpc::caller_capabilities::admit(
            crate::grpc::caller_capabilities::CallerCapabilityPolicy::RequireOutcomeUnknownV1,
            "/lore.revision.v1.RevisionService/BranchCreate",
            &request.metadata().clone().into_headers(),
        )?;
    }
    let caller_context = CallerContext::from_original_request(&request)?;
    let authorization = crate::grpc::get_authorization_optional(request.extensions());
    let can_set_creator =
        crate::grpc::can_set_branch_creator(request.extensions(), caller_context.repository_id);
    let admitted = crate::domain::admit_at_entry(
        domain_context,
        request.metadata(),
        authorization.as_ref(),
        crate::domain::GovernedScope::TargetRepository {
            repository_id: caller_context.repository_id.data(),
        },
    )?;
    // Upstream v0.13's explicit action check, after admission (R-BLOCK-2) and
    // before any governed prepare write.
    require_action(authorizer, &request, Action::Write).await?;
    let mut req = request.into_inner();
    if let Some(admitted) = admitted {
        if forwarded_requests
            .as_ref()
            .is_some_and(|f| f.rpc_flags().revision_branch_create)
        {
            return Err(crate::domain::reject_unwired_governed_operation(
                &admitted,
                "branch_create (forwarded)",
            ));
        }
        // FORK-LOCAL (Tideshift, 2026-12 sync): upstream scopes are not governed. The canonical
        // intent and the coordinator's projection carry no scope, so a governed create that names
        // one is refused before any prepare rather than created in the default scope.
        if req.scope.is_some() {
            return Err(crate::domain::reject_unwired_governed_operation(
                &admitted,
                "branch_create (scope)",
            ));
        }
        let domain = domain_context
            .ok_or_else(|| Status::failed_precondition("Domain coordinator unavailable"))?;
        let stack: Vec<(&[u8], &[u8])> = req
            .stack
            .iter()
            .map(|p| (p.branch_id.as_ref(), p.revision_signature.as_ref()))
            .collect();
        let digest = crate::domain_intent::canonical_intent_digest(
            &crate::domain_intent::CanonicalIntent::BranchCreate {
                repository_id: caller_context.repository_id.data(),
                branch_id: &req.id,
                name: &req.name,
                category: &req.category,
                creator: req.creator.as_deref(),
                stack: &stack,
            },
        )
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let governed =
            crate::domain::GovernedBranchCreate::prepare(domain, admitted, digest).await?;
        let repository = Arc::new(RepositoryContext::new_server_context(
            immutable_store,
            mutable_store,
            caller_context.repository_id,
            no_link_traversal(),
        ));
        let execution = setup_execution(
            module_path!(),
            caller_context.correlation_id.clone(),
            caller_context.user_id.clone(),
        );
        return LORE_CONTEXT
            .scope(execution, async {
                if let Some(result) = governed.replay().await? {
                    return decode_governed_result(result).map(Response::new);
                }
                let branch_id = BranchId::from(req.id.as_ref());
                let hook = HookContext::builder()
                    .correlation_id(&caller_context.correlation_id)
                    .hook_point(HookPoint::BranchCreate)
                    .repository(caller_context.repository_id)
                    .user(&caller_context.user_id)
                    .branch(branch_id)
                    .build();
                hook_dispatcher
                    .dispatch_pre(HookPoint::BranchCreate, &hook)
                    .await
                    .map_err(hook_error_to_status)?;
                let response = governed_branch_create(
                    &governed,
                    &req,
                    repository,
                    &caller_context.user_id,
                    can_set_creator,
                )
                .await?;
                // FORK (CR-029, SYNC4 Q2): the governed commit stays in the
                // request; its follow-ups run in a spawned task, started in the
                // same poll the commit returns, so a request dropped after the
                // commit cannot cancel them (as upstream's `run_detached` does).
                let reply = response.response.clone();
                let repository_id = caller_context.repository_id;
                let follow_up = lore_base::lore_spawn!(tracing::Instrument::in_current_span({
                    let notification_sender = notification_sender.clone();
                    let hook_dispatcher = hook_dispatcher.clone();
                    let instrument_provider = instrument_provider.clone();
                    async move {
                        emit_governed_branch_created(
                            &response,
                            notification_sender.as_ref(),
                            &hook_dispatcher,
                            &instrument_provider,
                            hook,
                            repository_id,
                            branch_id,
                        )
                        .await;
                    }
                }));
                // The create is committed: a failed follow-up task must not fail it.
                if let Err(err) = follow_up.await {
                    tracing::warn!({BRANCH_ID} = %branch_id, error = ?err, "Branch create follow-up task failed");
                }
                Ok(Response::new(reply))
            })
            .await;
    }
    // Auth-off legacy fixtures have no verified token. Authenticated legacy calls
    // use the same attribution rule before either local execution or forwarding.
    if authorization.is_some() {
        req.creator = Some(
            effective_creator(
                req.creator.as_deref(),
                &caller_context.user_id,
                can_set_creator,
            )
            .to_owned(),
        );
    }
    if let Some(forwarded_requests) = forwarded_requests
        && forwarded_requests.rpc_flags().revision_branch_create
    {
        forward_branch_create(req, caller_context, forwarded_requests).await
    } else {
        branch_create_implementation(
            req,
            caller_context,
            immutable_store,
            mutable_store,
            notification_sender,
            hook_dispatcher,
            instrument_provider,
        )
        .await
    }
}

/// This `BranchCreateRequest` should be handled by another server
/// and the response forwarded on to the client
async fn forward_branch_create(
    req: BranchCreateRequest,
    context: CallerContext,
    forwarded_requests: &Arc<dyn ForwardedRequests>,
) -> Result<Response<BranchCreateResponse>, Status> {
    let mut client = forwarded_requests.forwarded_revision_service();
    let request = context.to_forwarded_request(req)?;

    let branch_create_result = client
        .branch_create(request)
        .await
        .warn_map_err(|_err| Status::internal("Error making forwarded request"))?;

    // the Error arm of this result is for the client
    let response = branch_create_result?;
    Ok(response)
}

/// This `BranchCreateRequest` should be fulfilled by this server.
pub async fn branch_create_implementation(
    req: BranchCreateRequest,
    context: CallerContext,
    immutable_store: Arc<dyn lore_storage::ImmutableStore>,
    mutable_store: Arc<dyn lore_storage::MutableStore>,
    notification_sender: Arc<dyn NotificationSender>,
    hook_dispatcher: &Arc<HookDispatcher>,
    instrument_provider: &(impl InstrumentProvider + Clone + Send + 'static),
) -> Result<Response<BranchCreateResponse>, Status> {
    let name = req.name;
    let category = req.category;
    let creator = req.creator.unwrap_or_else(|| context.user_id.clone());
    let stack: Vec<BranchPoint> = req.stack.into_iter().map(BranchPoint::from).collect();
    let scope = req
        .scope
        .map(|scope| requested_scope_id(&scope))
        .transpose()?;

    let branch = BranchId::from(req.id);

    let created = util::time::timestamp();

    let execution = setup_execution(
        module_path!(),
        context.correlation_id.clone(),
        context.user_id.clone(),
    );
    let repository = Arc::new(RepositoryContext::new_server_context(
        immutable_store,
        mutable_store,
        context.repository_id,
        no_link_traversal(),
    ));

    LORE_CONTEXT
        .scope(execution, async move {
            validate_create_input(&name, &category, &creator)?;

            let hook_ctx = HookContext::builder()
                .correlation_id(&context.correlation_id)
                .hook_point(HookPoint::BranchCreate)
                .repository(context.repository_id)
                .user(&context.user_id)
                .branch(branch)
                .metadata(METADATA_BRANCH_NAME, &name)
                .metadata(
                    METADATA_IS_SERVICE_ACCOUNT,
                    context.is_service_account.to_string(),
                )
                .build();

            hook_dispatcher
                .dispatch_pre(HookPoint::BranchCreate, &hook_ctx)
                .await
                .map_err(hook_error_to_status)?;

            debug!({BRANCH_ID} = %branch, branch_name = %name, stack = ?stack, "Creating branch");

            check_request_cancelled()?;
            let branch_id = create_branch_detached(
                repository.clone(),
                branch,
                name,
                category,
                creator,
                created,
                stack,
                scope,
                BranchWriteFollowUp {
                    notification_sender,
                    hook_dispatcher: hook_dispatcher.clone(),
                    hook_context: hook_ctx,
                    instrument_provider: instrument_provider.clone(),
                },
            )
            .await?
            .filter_slow_down()?
            .warn_map_err(|err| {
                if err.is_branch_already_exists() {
                    Status::already_exists(err.to_string())
                } else if err.is_invalid_arguments() {
                    Status::invalid_argument(err.to_string())
                } else {
                    Status::internal(err.to_string())
                }
            })?;

            // no filter_slow_down()? usage here: the branch is already created,
            // so these response reads must not return a retryable status — the
            // retry can only fail with BranchAlreadyExists.
            let metadata_hash = branch::metadata_hash(repository.clone(), branch_id)
                .await
                .warn_map_err(|err| Status::internal(err.to_string()))?;
            let metadata = branch::load_metadata(repository.clone(), metadata_hash)
                .await
                .warn_map_err(|err| Status::internal(err.to_string()))?;

            debug!({BRANCH_ID} = %branch_id, "Created branch");

            // no filter_slow_down()? usage here: the branch exists, so an
            // unreadable latest must not fail a create that has already
            // committed.
            let latest = branch::load_latest(repository, branch_id)
                .await
                .unwrap_or_default();
            let response_branch = build_branch(branch_id, &metadata, metadata_hash, false, latest);

            Ok(Response::new(BranchCreateResponse {
                branch: Some(response_branch),
            }))
        })
        .await
}
