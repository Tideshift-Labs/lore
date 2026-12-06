// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
//! The public outcome boundary (WP-120).
//!
//! [`crate::replay`] is WP-108's internal contract: it decides whether a command may be sent
//! again and hands back a typed [`MutableOutcome`] when the answer to a mutable command was
//! lost. This module is the one place that turns that internal fact into the public error the
//! rest of Lore, the C API, and every embedding client see, and the one place that classifies
//! a gRPC call against the same replay contract rather than inventing a second one.
//!
//! Three rules hold everything here together:
//!
//! 1. **The mapping happens once.** [`resolve`] is the only conversion from
//!    [`MutableOutcome::Unknown`] to [`ProtocolError::OutcomeUnknown`]. Nothing infers the
//!    unknown from message text, from a generic disconnect, or from a `tonic` code on its own.
//! 2. **An unknown outcome is never retryable.** It is not in the connectivity block and no
//!    reconnect wrapper may reissue on it. A caller that sees it must read authoritative state
//!    before it does anything else.
//! 3. **The attempt is named before it is dispatched.** [`AttemptId`] is minted on the way in,
//!    not at the point the loss is noticed, so the identity in the error is the identity the
//!    server would have recorded.

use std::fmt;

use lore_base::error::OutcomeUnknown as PublicOutcomeUnknown;
use uuid::Uuid;

use crate::error::ProtocolError;
use crate::replay::MutableOutcome;
use crate::replay::ReplayClass;

/// The capability an upgraded caller declares to say it understands
/// [`ProtocolError::OutcomeUnknown`] and will not replay one.
///
/// Linking this library is not the declaration. A caller that has not adopted the contract
/// still collapses an unknown outcome the way it always did, so a cell that gates mutations on
/// the capability must read what the caller declares rather than what it links.
pub const OUTCOME_UNKNOWN_CAPABILITY_V1: &str = "outcome_unknown_v1";

/// The capabilities this transport implements, for a caller assembling its own declaration.
///
/// A slice rather than a set: it is read, never searched, and the order is the order a
/// declaration lists them in.
pub const TRANSPORT_CAPABILITIES: &[&str] = &[OUTCOME_UNKNOWN_CAPABILITY_V1];

/// Whether this build implements [`OUTCOME_UNKNOWN_CAPABILITY_V1`].
///
/// The query a client makes of the transport before declaring the capability upstream. It is a
/// function rather than a bare `const true` so an embedding caller has one call site to point
/// at, and so the answer can become conditional without changing every caller.
pub fn supports_outcome_unknown_v1() -> bool {
    TRANSPORT_CAPABILITIES.contains(&OUTCOME_UNKNOWN_CAPABILITY_V1)
}

/// The gRPC metadata key a server sets to say its own result was indeterminate.
///
/// Additive and stable. An unmarked status is an ordinary protocol error and stays one:
/// `tonic::Code::Unknown` means "the server did not classify this", not "the server knows it
/// lost the outcome". The client's own dispatch tracking is what upgrades a lost *mutable*
/// response, independently of anything the server says — see [`resolve`] and
/// [`grpc_replay_class`].
pub const OUTCOME_UNKNOWN_METADATA_KEY: &str = "lore-outcome-unknown";

/// The only value [`OUTCOME_UNKNOWN_METADATA_KEY`] is honoured with, so the marker can gain
/// versions without an old client reading a new one as the version it knows.
pub const OUTCOME_UNKNOWN_METADATA_VALUE: &str = "v1";

/// Companion header naming the operation whose outcome the server lost.
pub const OUTCOME_UNKNOWN_OPERATION_KEY: &str = "lore-outcome-unknown-operation";

/// Companion header naming the attempt the server lost the outcome of.
pub const OUTCOME_UNKNOWN_ATTEMPT_KEY: &str = "lore-outcome-unknown-attempt";

/// Request header carrying this client's attempt identity *to* the server. PIN(WP-120,
/// 2026-09-05).
///
/// The three keys above are response metadata: they are how a server tells a client it lost an
/// outcome. This one runs the other way, and it exists because the other three could not do the
/// job alone. The server mints its own operation id at internal prepare and files the receipt
/// under it, and the client only ever learns that id from the response — which, in the case that
/// matters, is the response that went missing. Nothing the server already holds can join the two.
/// So the client sends an identity it minted itself, before dispatch, and the server persists it
/// alongside the receipt.
///
/// Plain ASCII, so no `-bin` suffix: the value is the hyphenated lowercase UUID that
/// [`AttemptId`]'s `Display` renders, and a `-bin` key would make tonic expect base64.
pub const ATTEMPT_ID_METADATA_KEY: &str = "lore-attempt-id";

/// Response header a loreserver sets when it refused a mutation before preparing any receipt
/// for it. The value is the attempt id the request carried in [`ATTEMPT_ID_METADATA_KEY`].
///
/// This is the proof a released client needs to settle an attempt as not applied after a
/// refusal whose code would otherwise read as a lost answer. Without it, a verifier outage that
/// the cell reported as `UNAVAILABLE` left the attempt unknown, and since no receipt was ever
/// filed, no reconciliation could settle it (Gate 0 campaign c13, 2026-10-13).
///
/// Bound to the attempt rather than a bare flag, so a header that reached the client on some
/// other call cannot settle this one. A load balancer, proxy or transport never sets it, so an
/// unmarked `UNAVAILABLE` stays an unknown outcome. The client still honours it only for an
/// attempt it sent exactly once (see [`dispatch_send_count`]): the proof speaks for the copy
/// that was refused, not for a second copy another replica may have prepared.
pub const NOT_PREPARED_ATTEMPT_METADATA_KEY: &str = "lore-not-prepared-attempt-v1";

/// The identity one attempt at a mutable operation was dispatched under.
///
/// `UUIDv7` so it sorts by mint time, which is what makes a journal of unresolved attempts
/// readable in the order they were tried. It is minted *before* dispatch; an id created when
/// the failure was observed would name the observation, not the attempt, and could not be
/// matched against a server-side receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttemptId(Uuid);

impl AttemptId {
    /// Mint an id for an attempt about to be dispatched.
    #[allow(clippy::new_without_default)] // Minting is an event, not a default value.
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// The underlying UUID, for a caller storing it in something other than text.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Rebuild an id that was already minted, from a durable record of it.
    ///
    /// Deliberately named apart from [`Self::new`] so the two cannot be confused at a call site:
    /// minting is an event that happens once, before a dispatch, and this is the read-back that
    /// must never be mistaken for one. Nothing here validates the UUID version — a record written
    /// by an older client is still that attempt's identity, and refusing to read it back would
    /// lose the only handle on an unresolved mutation.
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }
}

impl fmt::Display for AttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

tokio::task_local! {
    /// The attempt the dispatch on this task was minted for.
    static DISPATCH_ATTEMPT: AttemptId;
}

/// Run one dispatch with its attempt id visible to the interceptor that stamps the request.
///
/// A task-local rather than a parameter because the request is built deep inside a per-service
/// client and the header is added by a `tonic` interceptor, and there is no seam between the two
/// to thread a value through. The scope covers exactly the awaited dispatch, so an id cannot
/// leak onto an unrelated call on the same task.
pub async fn with_dispatch_attempt<F>(attempt: AttemptId, dispatch: F) -> F::Output
where
    F: std::future::Future,
{
    DISPATCH_ATTEMPT.scope(attempt, dispatch).await
}

/// The attempt this dispatch was minted for, if it is one that has an identity.
///
/// `None` for a read. Only a mutation gets an attempt id, because only a mutation has an outcome
/// worth reconciling, and stamping reads would put an identity on the wire for calls the server
/// files no receipt for.
pub fn current_dispatch_attempt() -> Option<AttemptId> {
    DISPATCH_ATTEMPT.try_with(|attempt| *attempt).ok()
}

/// How many requests this process has stamped with each attempt id.
///
/// Process-wide rather than scoped to one dispatch, because the same id can be in scope across
/// several dispatches (a desktop repository call scopes one id around the whole call). The count
/// is what lets a not-prepared refusal settle an attempt: that proof covers one copy, so it only
/// settles an attempt this process sent once. An entry is never removed, because a later copy of
/// the same id must still count as a second send; that costs a few dozen bytes per mutating
/// dispatch for the life of the process.
///
/// The count is read once, when the refusal arrives. A copy of the same id sent after that
/// attempt has already settled is not caught. Only an id reused across dispatches can do that
/// (`lore::call`'s caller-supplied id around a whole call), and reusing one already breaks the
/// receipt lookup, which answers `NotFound` for an id with two receipts.
static DISPATCH_SENDS: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<AttemptId, u32>>,
> = std::sync::LazyLock::new(Default::default);

/// Count one request stamped with `attempt`. Called where the header is stamped, so every copy
/// that could reach a server is counted, including one a retry loop reissues.
pub(crate) fn note_dispatch_send(attempt: AttemptId) {
    let mut sends = DISPATCH_SENDS.lock();
    let count = sends.entry(attempt).or_insert(0);
    *count = count.saturating_add(1);
}

/// How many requests this process has stamped with `attempt`.
#[lore_macro::test_pub]
pub(crate) fn dispatch_send_count(attempt: &AttemptId) -> u32 {
    DISPATCH_SENDS.lock().get(attempt).copied().unwrap_or(0)
}

/// Build the public unknown-outcome error for one named operation and attempt.
pub fn outcome_unknown(operation: &str, attempt: &AttemptId) -> ProtocolError {
    ProtocolError::from(PublicOutcomeUnknown {
        operation: operation.to_string(),
        attempt_id: attempt.to_string(),
    })
}

/// Collapse WP-108's typed outcome into the public result. **The** mapping, and the only one.
///
/// Note what this is not: it is not a place where an unknown becomes a failure. It becomes a
/// distinct error whose whole purpose is that no retry policy recognises it, so the caller is
/// forced to reconcile rather than to guess.
pub fn resolve<T>(
    outcome: MutableOutcome<T>,
    operation: &str,
    attempt: &AttemptId,
) -> Result<T, ProtocolError> {
    match outcome {
        MutableOutcome::Applied(value) => Ok(value),
        MutableOutcome::Unknown(_) => Err(outcome_unknown(operation, attempt)),
    }
}

/// Every gRPC call this transport makes on a caller's behalf.
///
/// Exhaustive by construction, exactly as [`crate::replay::storage_replay_class`] is over the
/// QUIC opcodes: [`grpc_replay_class`] has no wildcard arm, so adding an RPC without deciding
/// whether repeating it is harmless does not compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GrpcRpc {
    AdminObliterate,
    StorageGet,
    StorageGetMetadata,
    StorageGetResolved,
    StorageQuery,
    StorageMutableLoad,
    StoragePut,
    StoragePutResolved,
    StorageCopy,
    StorageVerify,
    StorageMutableStore,
    StorageMutableCompareAndSwap,
    RevisionBranchCreate,
    RevisionBranchDelete,
    RevisionBranchQuery,
    RevisionBranchList,
    RevisionBranchPush,
    RevisionBranchMetadataGet,
    RevisionBranchMetadataSet,
    RevisionRevisionList,
    RepositoryCreate,
    RepositoryDelete,
    RepositoryQuery,
    RepositoryList,
    RepositoryMetadataGet,
    RepositoryMetadataSet,
    RepositoryRename,
    RepositoryScopeCreate,
    RepositoryScopeGet,
    RepositoryScopeRename,
    RepositoryScopeArchive,
    LockLock,
    LockAdminLock,
    LockUnlock,
    LockForceUnlock,
    LockQuery,
    LockStatus,
    EnvironmentGet,
    DomainOperationReceiptGet,
    DomainOperationAttemptReceiptGet,
}

impl GrpcRpc {
    /// The name that reaches a caller's journal and an operator's logs.
    ///
    /// `Service.Method`, matching how the RPC is named in the protobuf, so an unresolved
    /// attempt can be read against the service definition without a translation table.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::AdminObliterate => "AdminService.Obliterate",
            Self::StorageGet => "StorageService.Get",
            Self::StorageGetMetadata => "StorageService.GetMetadata",
            Self::StorageGetResolved => "StorageService.GetResolved",
            Self::StorageQuery => "StorageService.Query",
            Self::StorageMutableLoad => "StorageService.MutableLoad",
            Self::StoragePut => "StorageService.Put",
            Self::StoragePutResolved => "StorageService.PutResolved",
            Self::StorageCopy => "StorageService.Copy",
            Self::StorageVerify => "StorageService.Verify",
            Self::StorageMutableStore => "StorageService.MutableStore",
            Self::StorageMutableCompareAndSwap => "StorageService.MutableCompareAndSwap",
            Self::RevisionBranchCreate => "RevisionService.BranchCreate",
            Self::RevisionBranchDelete => "RevisionService.BranchDelete",
            Self::RevisionBranchQuery => "RevisionService.BranchQuery",
            Self::RevisionBranchList => "RevisionService.BranchList",
            Self::RevisionBranchPush => "RevisionService.BranchPush",
            Self::RevisionBranchMetadataGet => "RevisionService.BranchMetadataGet",
            Self::RevisionBranchMetadataSet => "RevisionService.BranchMetadataSet",
            Self::RevisionRevisionList => "RevisionService.RevisionList",
            Self::RepositoryCreate => "RepositoryService.Create",
            Self::RepositoryDelete => "RepositoryService.Delete",
            Self::RepositoryQuery => "RepositoryService.Query",
            Self::RepositoryList => "RepositoryService.List",
            Self::RepositoryMetadataGet => "RepositoryService.MetadataGet",
            Self::RepositoryMetadataSet => "RepositoryService.MetadataSet",
            Self::RepositoryRename => "RepositoryService.Rename",
            Self::RepositoryScopeCreate => "RepositoryService.ScopeCreate",
            Self::RepositoryScopeGet => "RepositoryService.ScopeGet",
            Self::RepositoryScopeRename => "RepositoryService.ScopeRename",
            Self::RepositoryScopeArchive => "RepositoryService.ScopeArchive",
            Self::LockLock => "LockService.Lock",
            Self::LockAdminLock => "LockService.AdminLock",
            Self::LockUnlock => "LockService.Unlock",
            Self::LockForceUnlock => "LockService.ForceUnlock",
            Self::LockQuery => "LockService.Query",
            Self::LockStatus => "LockService.Status",
            Self::EnvironmentGet => "EnvironmentService.Get",
            Self::DomainOperationReceiptGet => "DomainOperationService.DomainOperationReceiptGet",
            Self::DomainOperationAttemptReceiptGet => {
                "DomainOperationService.DomainOperationAttemptReceiptGet"
            }
        }
    }
}

/// The replay class of a gRPC call.
///
/// Reuses WP-108's [`ReplayClass`] rather than defining a parallel one, so the QUIC and gRPC
/// halves of the same operation cannot drift into different answers. The classification is the
/// operation's effect, not the transport's: `Put` over gRPC is `MutableNoReplay` for exactly
/// the reason `Put` over QUIC is, and `Verify` carries the heal flag on both.
// Rows that share a class keep separate arms so each carries its own reason.
#[allow(clippy::match_same_arms)]
pub fn grpc_replay_class(rpc: GrpcRpc) -> ReplayClass {
    match rpc {
        // Side-effect-free reads. A second identical request returns the same answer.
        GrpcRpc::StorageGet
        | GrpcRpc::StorageGetMetadata
        | GrpcRpc::StorageGetResolved
        | GrpcRpc::StorageQuery
        | GrpcRpc::StorageMutableLoad
        | GrpcRpc::RevisionBranchQuery
        | GrpcRpc::RevisionBranchList
        | GrpcRpc::RevisionBranchMetadataGet
        | GrpcRpc::RevisionRevisionList
        | GrpcRpc::RepositoryQuery
        | GrpcRpc::RepositoryList
        | GrpcRpc::RepositoryMetadataGet
        | GrpcRpc::RepositoryScopeGet
        | GrpcRpc::LockQuery
        | GrpcRpc::LockStatus
        | GrpcRpc::EnvironmentGet
        // The receipt lookup is the read a caller makes *because* a mutation's outcome is
        // unknown.
        //
        // It is not side-effect-free, and the classification does not rest on pretending it is:
        // a lookup that finds a PREPARED row past its hard TTL terminalizes that row and commits
        // the transition (`lore-postgres/src/domain/receipts.rs`'s `receipt_get`, via
        // `expire_prepared`). What makes it retryable is that the transition is convergent
        // rather than absent — the second lookup finds the row already committed and returns the
        // same answer as the first, so reissuing after a lost channel cannot produce a different
        // verdict. That is the property `ReadRetryable` actually needs, and it is why this sits
        // here while the mutation it asks about cannot.
        | GrpcRpc::DomainOperationReceiptGet
        | GrpcRpc::DomainOperationAttemptReceiptGet => ReplayClass::ReadRetryable,

        // Publishes or revives a repository/context lifecycle association, even where the
        // payload's address is content-derived.
        GrpcRpc::StoragePut | GrpcRpc::StoragePutResolved | GrpcRpc::StorageCopy => {
            ReplayClass::MutableNoReplay
        }

        // Advances a mutable key.
        GrpcRpc::StorageMutableStore | GrpcRpc::StorageMutableCompareAndSwap => {
            ReplayClass::MutableNoReplay
        }

        // Carries the heal flag, and the healing variant writes.
        GrpcRpc::StorageVerify => ReplayClass::MutableNoReplay,

        // Domain mutations. Every one of these has an authoritative receipt path a caller
        // reconciles through; none has a replay that is safe without one.
        GrpcRpc::AdminObliterate
        | GrpcRpc::RevisionBranchCreate
        | GrpcRpc::RevisionBranchDelete
        | GrpcRpc::RevisionBranchPush
        | GrpcRpc::RevisionBranchMetadataSet
        | GrpcRpc::RepositoryCreate
        | GrpcRpc::RepositoryDelete
        | GrpcRpc::RepositoryMetadataSet
        // Upstream v0.15.0 sends a repository rename again after a lost answer and documents a
        // repeat as completing it. The fork keeps its rule: no replay of a dispatched mutation
        // without positive proof, so a lost rename or scope write is an unknown outcome.
        | GrpcRpc::RepositoryRename
        | GrpcRpc::RepositoryScopeCreate
        | GrpcRpc::RepositoryScopeRename
        | GrpcRpc::RepositoryScopeArchive
        | GrpcRpc::LockLock
        | GrpcRpc::LockAdminLock
        | GrpcRpc::LockUnlock
        // Takes a row away from its owner and records `lock.force_released`. A replay after a
        // lost answer could release a lock the owner re-acquired in between, which is precisely
        // the transition an administrator would want to have made once.
        | GrpcRpc::LockForceUnlock => ReplayClass::MutableNoReplay,
    }
}
