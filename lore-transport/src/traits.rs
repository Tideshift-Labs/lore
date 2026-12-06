// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
use std::sync::Arc;
use std::sync::Weak;

use async_trait::async_trait;
use bytes::Bytes;
use lore_base::types::*;

use crate::attempt_store::AcquiredLock;
use crate::attempt_store::FencedLockResource;
use crate::auth::AuthEndpoint;
use crate::connection::Connection;
use crate::connection::SuppliedCredentials;
use crate::domain_receipt::DomainAttemptReceipt;
use crate::domain_receipt::DomainReceipt;
use crate::domain_receipt::DomainReceiptQuery;
use crate::error::BranchPushError;
use crate::error::ProtocolError;
use crate::error::RepositoryRenameError;
use crate::error::ScopeRequestError;
use crate::outcome::AttemptId;
use crate::quic::client::CongestionAlgorithm;
use crate::replay::MutableOutcome;
use crate::types::*;

/// Protocol interface
#[async_trait]
pub trait Protocol: Send + Sync {
    /// Connect to remote storage service, pacing what it sends with `congestion_algorithm` where
    /// the transport has a congestion controller.
    #[allow(clippy::too_many_arguments)]
    async fn storage(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
        auth_endpoint: &AuthEndpoint,
        identity: &str,
        partition: Partition,
        index: usize,
        credentials: &Arc<SuppliedCredentials>,
        congestion_algorithm: CongestionAlgorithm,
    ) -> Result<Arc<dyn Storage>, ProtocolError>;

    /// Connect to remote revision service, over gRPC as every protocol reaches it.
    #[allow(clippy::too_many_arguments)]
    async fn revision(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
        auth_endpoint: &AuthEndpoint,
        identity: &str,
        repository: RepositoryId,
        credentials: &Arc<SuppliedCredentials>,
    ) -> Result<Arc<dyn Revision>, ProtocolError> {
        crate::grpc::revision(
            connection,
            remote_url,
            auth_endpoint,
            identity,
            repository,
            credentials,
        )
        .await
    }

    /// Connect to remote repository service, over gRPC as every protocol reaches it.
    async fn repository(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
        auth_endpoint: &AuthEndpoint,
        identity: &str,
        credentials: &Arc<SuppliedCredentials>,
    ) -> Result<Arc<dyn Repository>, ProtocolError> {
        crate::grpc::repository(connection, remote_url, auth_endpoint, identity, credentials).await
    }

    /// Connect to remote admin service, over gRPC as every protocol reaches it.
    #[allow(clippy::too_many_arguments)]
    async fn admin(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
        auth_endpoint: &AuthEndpoint,
        identity: &str,
        repository: RepositoryId,
        credentials: &Arc<SuppliedCredentials>,
    ) -> Result<Arc<dyn Admin>, ProtocolError> {
        crate::grpc::admin(
            connection,
            remote_url,
            auth_endpoint,
            identity,
            repository,
            credentials,
        )
        .await
    }

    /// Connect to remote lock service, over gRPC as every protocol reaches it.
    #[allow(clippy::too_many_arguments)]
    async fn lock(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
        auth_endpoint: &AuthEndpoint,
        identity: &str,
        repository: RepositoryId,
        credentials: &Arc<SuppliedCredentials>,
    ) -> Result<Arc<dyn Lock>, ProtocolError> {
        crate::grpc::lock(
            connection,
            remote_url,
            auth_endpoint,
            identity,
            repository,
            credentials,
        )
        .await
    }

    /// Connect to remote environment service, over gRPC as every protocol reaches it.
    async fn environment(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
    ) -> Result<Arc<dyn Environment>, ProtocolError> {
        crate::grpc::environment(connection, remote_url).await
    }

    /// Connect to the domain-operation receipt rail (CR-029, WP-120).
    ///
    /// Defaulted to the gRPC binding because the rail has no other transport: the receipt
    /// service is a gRPC service, and both protocols in this crate already reach the other
    /// authenticated unary services the same way. A protocol that ever serves it differently
    /// overrides this; none does today, and defaulting keeps the ones that do not from
    /// restating the same call.
    #[allow(clippy::too_many_arguments)]
    async fn domain_operations(
        &self,
        connection: Weak<Connection>,
        remote_url: &str,
        auth_endpoint: &AuthEndpoint,
        identity: &str,
        repository: RepositoryId,
        credentials: &Arc<SuppliedCredentials>,
    ) -> Result<Arc<dyn DomainOperations>, ProtocolError> {
        crate::grpc::domain_operations(
            connection,
            remote_url,
            auth_endpoint,
            identity,
            repository,
            credentials,
        )
        .await
    }
}

/// Storage protocol
#[async_trait]
pub trait Storage: Send + Sync {
    #[cfg(feature = "test_seams")]
    fn take_authorize_retry_observations_for_test(
        &self,
    ) -> Result<crate::quic::client::AuthorizeRetryObservations, ProtocolError> {
        Err(ProtocolError::internal(
            "authorization retry observations unsupported",
        ))
    }

    /// Start a session for the given partition and correlation ID.
    /// Returns a raw session ID. The caller is responsible for calling
    /// `session_stop` when done. Prefer `StorageConnector::session()` for
    /// automatic lifecycle management.
    async fn session_start(
        &self,
        partition: Partition,
        correlation_id: &str,
    ) -> Result<u32, ProtocolError>;

    /// FORK-LOCAL (Tideshift, WP-124): [`Storage::session_start`], also returning the connection
    /// generation the id belongs to.
    ///
    /// A caller binding the id to a generation must use this, not a generation it read itself.
    /// A sample taken before the call names the dead connection whenever the start reconnects,
    /// so the first command refuses the id and a second session is started while the first is
    /// never stopped.
    ///
    /// The default keeps the pre-sampled generation, which is exact for a transport whose
    /// generation never moves. QUIC overrides it with the generation the request was framed on.
    async fn session_start_bound(
        &self,
        partition: Partition,
        correlation_id: &str,
    ) -> Result<(u32, u32), ProtocolError> {
        let generation = self.connection_generation();
        let session_id = self.session_start(partition, correlation_id).await?;
        Ok((session_id, generation))
    }

    /// FORK-LOCAL (Tideshift, WP-124): start a session that declares `capabilities` for its
    /// whole lifetime, so a strict server admits its writes. Returns the id and the connection
    /// generation it belongs to, as [`Storage::session_start_bound`] does.
    ///
    /// The default refuses: a transport that cannot carry a declaration must not silently open
    /// an undeclared session in its place. A refusal is final; a caller never retries it as
    /// [`Storage::session_start`].
    async fn session_start_declared(
        &self,
        partition: Partition,
        correlation_id: &str,
        capabilities: &'static str,
    ) -> Result<(u32, u32), ProtocolError> {
        let _ = (partition, correlation_id, capabilities);
        Err(ProtocolError::internal(
            "this transport cannot declare a session",
        ))
    }

    /// FORK-LOCAL (Tideshift, WP-124): whether a managed caller needs its own declared session
    /// on this transport.
    ///
    /// `false` for a transport that declares per request (gRPC), whose managed path then stays
    /// exactly as it was: no second session, no second stream set. `true` for QUIC, where the
    /// declaration is fixed when the session opens.
    fn declares_per_session(&self) -> bool {
        false
    }

    /// FORK-LOCAL (Tideshift, WP-124): whether `session_id` should be replaced before its next
    /// command because the token it was started with has reached its `exp`.
    ///
    /// `false` for a transport that presents a token per request (gRPC) and for a session whose
    /// token has no readable `exp`. QUIC overrides it: a QUIC session keeps the token it started
    /// with, and the server refuses its commands once that token's `exp` plus leeway has passed.
    fn session_refresh_due(&self, session_id: u32) -> bool {
        self.session_token_expiry(session_id)
            .is_some_and(crate::auth::exchange::is_expired)
    }

    /// FORK-LOCAL (Tideshift, WP-124): the `exp` (Unix ms) of the token `session_id` was started
    /// with, when this transport keeps one per session and the token is a JWT. `None` otherwise,
    /// which is never due.
    fn session_token_expiry(&self, session_id: u32) -> Option<u64> {
        let _ = session_id;
        None
    }

    /// Stop an active session, releasing server-side capacity.
    async fn session_stop(&self, session_id: u32) -> Result<(), ProtocolError>;

    /// The congestion controller the transport connection runs, as the transport reports it, where
    /// it has one.
    #[cfg(feature = "test-util")]
    async fn running_congestion_algorithm(&self) -> Option<CongestionAlgorithm> {
        None
    }

    /// Get the immutable fragment and payload for address
    async fn get(
        &self,
        session_id: u32,
        address: &Address,
    ) -> Result<(Fragment, Bytes), ProtocolError>;

    /// Get with priority scheduling hint for metadata/tree block reads.
    async fn get_priority(
        &self,
        session_id: u32,
        address: &Address,
    ) -> Result<(Fragment, Bytes), ProtocolError> {
        self.get(session_id, address).await
    }

    /// Get only the fragment metadata for an address — no payload bytes.
    ///
    /// Use this when the caller needs `Fragment` (`flags`, `size_payload`, `size_content`) but
    /// not the payload bytes, for example to learn whether an address exists and its size. It
    /// saves one payload transfer per address over `get`. The default implementation falls back
    /// to `get` and discards the payload; the gRPC, QUIC and socket clients override it with a
    /// metadata-only request.
    async fn get_metadata(
        &self,
        session_id: u32,
        address: &Address,
    ) -> Result<Fragment, ProtocolError> {
        let (fragment, _payload) = self.get(session_id, address).await?;
        Ok(fragment)
    }

    /// Put the immutable fragment and optional payload for address
    async fn put(
        &self,
        session_id: u32,
        address: Address,
        fragment: Fragment,
        payload: Option<Bytes>,
    ) -> Result<(), ProtocolError>;

    /// Query if the given addresses exist
    async fn query(&self, session_id: u32, address: &[Address]) -> Result<Bytes, ProtocolError>;

    /// Verify the fragment at the given address
    async fn verify(
        &self,
        session_id: u32,
        address: &Address,
        heal: bool,
    ) -> Result<VerifyResult, ProtocolError>;

    /// Copy a fragment from `(source_partition, source_address)` to
    /// `(session.partition, source_address.hash, target_context)`.
    ///
    /// The hash is preserved by the transport (content-addressed); the target context lets the
    /// caller pivot the destination's dedup tag without ever transferring the payload — including
    /// the same-partition different-context case used for in-partition duplication.
    async fn copy(
        &self,
        session_id: u32,
        source_partition: Partition,
        source_address: Address,
        target_context: Context,
    ) -> Result<(), ProtocolError>;

    /// Load a mutable key's value.
    async fn mutable_load(
        &self,
        session_id: u32,
        key: &Hash,
        key_type: KeyType,
    ) -> Result<Hash, ProtocolError> {
        let _ = (session_id, key, key_type);
        Err(ProtocolError::internal("unsupported: mutable_load"))
    }

    /// `mutable_load(key)` followed by `get(Address { hash: resolved, context })`, performed
    /// server-side in one round trip.
    ///
    /// The key is always read as [`KeyType::Resolve`], so no key type is sent. `context` is
    /// required because the mutable store yields only a hash. `flags` is a `get_resolved_flags`
    /// bitmask; 0 for default behaviour.
    ///
    /// Returns `(resolved_hash, fragment, payload)`; the hash permits caching the key->hash
    /// mapping and verifying the payload.
    async fn get_resolved(
        &self,
        session_id: u32,
        key: &Hash,
        context: &Context,
        flags: u32,
    ) -> Result<(Hash, Fragment, Bytes), ProtocolError> {
        let _ = (session_id, key, context, flags);
        Err(ProtocolError::internal("unsupported: get_resolved"))
    }

    /// `put(address, fragment, payload)` followed by a `KeyType::Resolve` mapping of `key` to
    /// `address.hash`, performed server-side in one round trip. The write side of
    /// [`Storage::get_resolved`].
    ///
    /// The mapping lands only once the fragment is durably stored, so a key never resolves to
    /// content the server does not hold. Only a root fragment is published this way; a fragment
    /// list's leaves are written with ordinary [`Storage::put`] calls beforehand.
    ///
    /// A zero `address.hash` removes the mapping instead; `fragment` and `payload` are ignored.
    async fn put_resolved(
        &self,
        session_id: u32,
        key: &Hash,
        address: Address,
        fragment: Fragment,
        payload: Option<Bytes>,
    ) -> Result<(), ProtocolError> {
        let _ = (session_id, key, address, fragment, payload);
        Err(ProtocolError::internal("unsupported: put_resolved"))
    }

    /// Store a mutable key-value pair.
    async fn mutable_store(
        &self,
        session_id: u32,
        key: Hash,
        value: Hash,
        key_type: KeyType,
    ) -> Result<(), ProtocolError> {
        let _ = (session_id, key, value, key_type);
        Err(ProtocolError::internal("unsupported: mutable_store"))
    }

    /// Compare-and-swap a mutable key. Returns the current value of the key.
    async fn mutable_compare_and_swap(
        &self,
        session_id: u32,
        key: Hash,
        expected: Hash,
        value: Hash,
        key_type: KeyType,
    ) -> Result<Hash, ProtocolError> {
        let _ = (session_id, key, expected, value, key_type);
        Err(ProtocolError::internal("unsupported: mutable_cas"))
    }

    /// The connection generation a session id issued now would belong to.
    ///
    /// A storage session is scoped to one connection, so an id is only meaningful while this
    /// value is unchanged. The session layer records the epoch it resolved on and re-resolves
    /// when it moves, which is what stops an id from crossing a replacement connection.
    ///
    /// There is deliberately no default body. A transport whose sessions do not expire with a
    /// connection has to say so explicitly by returning a constant, rather than silently
    /// inheriting a default that describes a different transport's lifecycle.
    fn connection_epoch(&self) -> u32;

    /// The connection generation a session id issued now would belong to.
    ///
    /// Distinct from [`Storage::connection_epoch`], which counts completed reconnects and is
    /// therefore published only once a replacement connection is usable. This moves the instant
    /// the underlying connection is replaced, which is the instant every session id issued on the
    /// previous one stops being sendable. The session layer binds to this value, and the QUIC
    /// send path refuses an id whose generation no longer matches.
    ///
    /// No default, for the same reason [`Storage::connection_epoch`] has none: a transport whose
    /// sessions outlive its connections has to say so by returning a constant.
    fn connection_generation(&self) -> u32;

    /// Advance a live transport into the generation-before-epoch reconnect interval.
    ///
    /// This seam exists only for the cross-crate wire regression tests. Production callers cannot
    /// name it, and non-QUIC test transports fail instead of silently simulating the wrong layer.
    #[cfg(feature = "test_seams")]
    async fn advance_generation_before_epoch_for_test(&self) -> Result<(), ProtocolError> {
        Err(ProtocolError::internal(
            "storage transport does not expose the generation test seam",
        ))
    }

    #[cfg(feature = "test_seams")]
    fn arm_session_send_pause_for_test(&self) -> Result<(), ProtocolError> {
        Err(ProtocolError::internal(
            "storage transport does not expose the session send pause seam",
        ))
    }

    #[cfg(feature = "test_seams")]
    async fn wait_for_session_send_pause_for_test(&self) -> Result<(), ProtocolError> {
        Err(ProtocolError::internal(
            "storage transport does not expose the session send pause seam",
        ))
    }

    #[cfg(feature = "test_seams")]
    fn resume_session_send_for_test(&self) {}

    /// [`Storage::put`], reporting a dispatched request whose response was lost as
    /// [`MutableOutcome::Unknown`] instead of an error.
    ///
    /// The default delegates to [`Storage::put`] and reports success as
    /// [`MutableOutcome::Applied`], which is the correct answer for a transport that does not
    /// scope sessions to a connection generation: it never produces the ambiguity this
    /// distinguishes. The QUIC client overrides it.
    async fn put_outcome(
        &self,
        session_id: u32,
        address: Address,
        fragment: Fragment,
        payload: Option<Bytes>,
    ) -> Result<MutableOutcome<()>, ProtocolError> {
        self.put(session_id, address, fragment, payload)
            .await
            .map(MutableOutcome::Applied)
    }

    /// [`Storage::put_resolved`] on the typed outcome path. See [`Storage::put_outcome`].
    async fn put_resolved_outcome(
        &self,
        session_id: u32,
        key: &Hash,
        address: Address,
        fragment: Fragment,
        payload: Option<Bytes>,
    ) -> Result<MutableOutcome<()>, ProtocolError> {
        self.put_resolved(session_id, key, address, fragment, payload)
            .await
            .map(MutableOutcome::Applied)
    }

    /// [`Storage::mutable_store`] on the typed outcome path. See [`Storage::put_outcome`].
    async fn mutable_store_outcome(
        &self,
        session_id: u32,
        key: Hash,
        value: Hash,
        key_type: KeyType,
    ) -> Result<MutableOutcome<()>, ProtocolError> {
        self.mutable_store(session_id, key, value, key_type)
            .await
            .map(MutableOutcome::Applied)
    }

    /// [`Storage::mutable_compare_and_swap`] on the typed outcome path. See
    /// [`Storage::put_outcome`].
    async fn mutable_compare_and_swap_outcome(
        &self,
        session_id: u32,
        key: Hash,
        expected: Hash,
        value: Hash,
        key_type: KeyType,
    ) -> Result<MutableOutcome<Hash>, ProtocolError> {
        self.mutable_compare_and_swap(session_id, key, expected, value, key_type)
            .await
            .map(MutableOutcome::Applied)
    }

    /// [`Storage::copy`] on the typed outcome path. See [`Storage::put_outcome`].
    async fn copy_outcome(
        &self,
        session_id: u32,
        source_partition: Partition,
        source_address: Address,
        target_context: Context,
    ) -> Result<MutableOutcome<()>, ProtocolError> {
        self.copy(session_id, source_partition, source_address, target_context)
            .await
            .map(MutableOutcome::Applied)
    }

    /// [`Storage::verify`] on the typed outcome path. See [`Storage::put_outcome`]. Verify is
    /// on this path because it carries the heal flag, and healing writes.
    async fn verify_outcome(
        &self,
        session_id: u32,
        address: &Address,
        heal: bool,
    ) -> Result<MutableOutcome<VerifyResult>, ProtocolError> {
        self.verify(session_id, address, heal)
            .await
            .map(MutableOutcome::Applied)
    }

    /// Gracefully close the underlying transport, draining any in-flight streams
    /// before sending the connection close frame. Default implementation is a no-op.
    async fn close(&self) {}
}

/// Revision protocol
#[async_trait]
pub trait Revision: Send + Sync {
    /// Create a branch with the given identifier and name and parent branch stack, in `scope`
    /// where it names one and otherwise in the scope the remote has it inherit.
    /// Returns the branch's record, whose latest revision tells a created branch from one that
    /// already existed.
    async fn branch_create(
        &self,
        branch: BranchId,
        name: &str,
        category: &str,
        creator: &str,
        stack: &[BranchPoint],
        scope: Option<ScopeId>,
    ) -> Result<BranchRecord, ProtocolError>;

    /// Destroy the given branch
    async fn branch_delete(&self, branch: BranchId) -> Result<(), ProtocolError>;

    /// Query the branch information
    async fn branch_query(
        &self,
        id: Option<BranchId>,
        name: Option<&str>,
    ) -> Result<BranchQueryResponse, ProtocolError>;

    /// Offer `latest` as the latest revision of `branch`, and return the latest the remote holds
    /// after it. A remote that refuses the offer because its latest has moved on, or because a
    /// fast-forward merge onto it conflicts, and marks that refusal, fails it with
    /// `BranchAdvanced`, and one that lacks a fragment the revision names with `AddressNotFound`.
    async fn branch_push(
        &self,
        branch: BranchId,
        latest: Hash,
        force: bool,
        fast_forward_merge: bool,
    ) -> Result<BranchPushResponse, BranchPushError>;

    /// List the live branches, and the archived ones too with `include_deleted`; with `creator`,
    /// only those it created.
    async fn branch_list(
        &self,
        creator: Option<&str>,
        include_deleted: bool,
    ) -> Result<BranchListResponse, ProtocolError>;

    /// List at most `limit` branches. `None` means enumeration exceeded the limit.
    /// Implementations must stop consuming the stream when the limit is exceeded.
    async fn branch_list_bounded(
        &self,
        _limit: usize,
    ) -> Result<Option<BranchListResponse>, ProtocolError> {
        Err(ProtocolError::from(lore_base::error::NotSupported {
            operation: "bounded branch listing".to_string(),
        }))
    }

    async fn revision_list(
        &self,
        signature: RevisionListStart,
    ) -> Result<RevisionListResponse, ProtocolError>;

    /// Get the current branch metadata hash pointer
    async fn branch_metadata_get(&self, branch: BranchId) -> Result<Hash, ProtocolError>;

    /// Compare-and-swap the branch metadata hash pointer
    async fn branch_metadata_set(
        &self,
        branch: BranchId,
        expected: Hash,
        new: Hash,
    ) -> Result<MetadataSetResult, ProtocolError>;
}

/// Repository protocol
#[async_trait]
pub trait Repository: Send + Sync {
    /// Create a new repository
    #[allow(clippy::too_many_arguments)]
    async fn create(
        &self,
        id: RepositoryId,
        name: &str,
        description: &str,
        default_branch_id: Context,
        default_branch_name: &str,
        creator: &str,
        created: u64,
    ) -> Result<RepositoryData, ProtocolError>;

    /// Delete a repository
    async fn delete(&self, id: RepositoryId) -> Result<(), ProtocolError>;

    /// Rename the repository `id` to `name`. Its ID does not change.
    async fn rename(&self, id: RepositoryId, name: &str) -> Result<(), RepositoryRenameError>;

    /// Get repository metadata from id or name
    async fn query(
        &self,
        id: Option<RepositoryId>,
        name: Option<&str>,
    ) -> Result<RepositoryData, ProtocolError>;

    /// Get the record of a repository the caller already holds (its working
    /// copy's own id), presenting that repository's scoped authorization token
    /// rather than the identity token, so the server authorizes it in place.
    ///
    /// Use this only for that repository. A lookup by name, a clone, a list,
    /// a create, or an id learned from anywhere else goes through
    /// [`Self::query`] and the identity token.
    ///
    /// A denied exchange reads once with the identity token instead, so a
    /// repository the caller lost or that was deleted is still `NotFound`. Any
    /// other exchange failure is returned as an error.
    ///
    /// That holds only once this service exists. On a new connection the
    /// connect-time exchange runs first, and a denial there fails the
    /// connection with `NotAuthorized` before this is reached. The pooled
    /// connection is shared across repositories, so that error may concern a
    /// different repository; a caller that reads it as "gone" must confirm
    /// with its own exchange for `id`.
    ///
    /// A caller-supplied access token is presented as given, as the lock and
    /// revision clients do. It is not checked against `id`, so one scoped to a
    /// different repository reads as `NotFound`.
    ///
    /// Required rather than defaulted, for the reason [`Admin::server_info`]
    /// gives: a default would silently send the identity token.
    async fn query_scoped(&self, id: RepositoryId) -> Result<RepositoryData, ProtocolError>;

    /// List all repositories
    async fn list(&self) -> Result<Vec<RepositoryData>, ProtocolError>;

    /// Get the current repository metadata hash pointer
    async fn metadata_get(&self, id: RepositoryId) -> Result<Hash, ProtocolError>;

    /// Compare-and-swap the repository metadata hash pointer
    async fn metadata_set(
        &self,
        id: RepositoryId,
        expected: Hash,
        new: Hash,
    ) -> Result<MetadataSetResult, ProtocolError>;

    /// Create scope `id` named `name` in `repository`, or restore the archived scope `id` under
    /// `name`, and return it. A server that predates scopes fails every scope request with
    /// `NotSupported`.
    async fn scope_create(
        &self,
        repository: RepositoryId,
        id: ScopeId,
        name: &str,
    ) -> Result<Scope, ScopeRequestError>;

    /// The scope of `repository` that `query` names.
    async fn scope_get(
        &self,
        repository: RepositoryId,
        query: ScopeQuery<'_>,
    ) -> Result<Scope, ScopeRequestError>;

    /// Rename the live scope `id` of `repository` to `name`, and return it.
    async fn scope_rename(
        &self,
        repository: RepositoryId,
        id: ScopeId,
        name: &str,
    ) -> Result<Scope, ScopeRequestError>;

    /// Archive scope `id` of `repository`, and return it archived.
    async fn scope_archive(
        &self,
        repository: RepositoryId,
        id: ScopeId,
    ) -> Result<Scope, ScopeRequestError>;
}

/// Admin protocol
#[async_trait]
pub trait Admin: Send + Sync {
    /// Obliterate the payloads and fragments for an address
    async fn obliterate(&self, address: Address) -> Result<(), ProtocolError>;

    /// Read the server's advertised version and capability list.
    ///
    /// A read, not a mutation: no attempt id, no receipt, nothing to reconcile
    /// if the answer is lost. The server mounts `AdminService` without an
    /// interceptor, so this answers on a connection that has no repository
    /// authorization yet.
    ///
    /// Required rather than defaulted, deliberately. A default body would have
    /// to answer something, and an implementor that silently inherits it reports
    /// a capability list the server never sent — the same silent-inheritance
    /// shape that let a wrapping store report `Unimplemented` for a capability
    /// its backend provided. There is one implementor in this workspace, so the
    /// cost of requiring it is a compile error at exactly the right place.
    async fn server_info(&self) -> Result<ServerInfo, ProtocolError>;
}

/// Domain-operation receipt protocol (CR-029, WP-120).
///
/// One lookup, deliberately. This trait is what a caller reaches for after a domain mutation's
/// answer was lost, and all it can do is ask what the server recorded about that one attempt.
/// There is no method here that touches the mutation itself and there should not be: the whole
/// point of the receipt is that it is the alternative to trying the mutation again.
///
/// "Read-only" would overstate it. A lookup that finds the attempt still `PREPARED` past its
/// hard expiry commits that row to a terminal `NOT_APPLIED` on the way to answering, so a
/// reconciler's first call can be what finally settles the attempt. That is the rail working as
/// designed — an operation whose caller only ever polls must still reach a terminal answer —
/// and it is why this trait is a lookup rather than a mutation, not why it is harmless.
#[async_trait]
pub trait DomainOperations: Send + Sync {
    /// Read the receipt for one exact attempt.
    ///
    /// A returned [`DomainReceipt`] whose state is not `Committed` is an answer, not a failure:
    /// the server is saying it cannot attribute an outcome to this attempt. The caller keeps its
    /// durable record and asks again later. An `Err` means the lookup itself did not happen.
    async fn receipt_get(&self, query: &DomainReceiptQuery)
    -> Result<DomainReceipt, ProtocolError>;

    /// Read the receipt for one attempt by the identity this client minted before dispatch.
    ///
    /// The lookup a released client can actually make. [`Self::receipt_get`] wants the whole
    /// intent restated, which only a caller that saw the prepare response can do; this wants an
    /// identity the caller chose itself, which is what survives a lost response.
    ///
    /// A `NotFound` here is an answer, not a failure, and specifically it is NOT proof the
    /// mutation did not happen. It means no receipt is filed under this principal and this
    /// attempt, which an older server, an unrecorded id, or a genuinely absent attempt all
    /// produce alike.
    async fn attempt_receipt_get(
        &self,
        attempt: &AttemptId,
    ) -> Result<DomainAttemptReceipt, ProtocolError>;
}

/// Lock protocol
#[async_trait]
pub trait Lock: Send + Sync {
    /// Acquire (or renew) the lock over the resource(s).
    ///
    /// Takes [`FencedLockResource`] rather than a bare [`LockResource`] so a renewal of a row the
    /// caller already holds can present the token it was issued. Returns [`AcquiredLock`] for the
    /// mirror reason: a fenced cell mints a token per granted row and it reaches the caller only
    /// here, so a return type that could not carry one would drop it (CR-030, WP-120).
    async fn lock(
        &self,
        resources: &[FencedLockResource],
        owner: Option<&str>,
    ) -> Result<Vec<AcquiredLock>, ProtocolError>;

    /// Query the lock(s) on a branch, by an owner or by a description
    async fn query(
        &self,
        branch: Option<Context>,
        owner: Option<&str>,
        description: Option<&str>,
    ) -> Result<Vec<LockData>, ProtocolError>;

    /// [`Self::query`] plus the namespace generation a fenced cell reports for a
    /// query scoped to one branch (WP-120). The default reports no generation,
    /// which a caller reads as "refresh unconditionally".
    async fn query_with_generation(
        &self,
        branch: Option<Context>,
        owner: Option<&str>,
        description: Option<&str>,
    ) -> Result<LockQueryResult, ProtocolError> {
        Ok(LockQueryResult {
            locks: self.query(branch, owner, description).await?,
            namespace_generation: None,
        })
    }

    /// Get the locking status of the resource(s)
    async fn status(&self, resources: &[LockResource]) -> Result<Vec<LockData>, ProtocolError>;

    /// Remove the lock over the resource(s), presenting the caller's own ownership.
    ///
    /// A tokenless resource is still sent. An unfenced cell issues no tokens at all, so a client
    /// that withheld tokenless resources here would be unable to release anything on one.
    async fn unlock(
        &self,
        resources: &[FencedLockResource],
    ) -> Result<Vec<LockResource>, ProtocolError>;

    /// Administratively release locks held by `owner` (CR-030, WP-120).
    ///
    /// A separate verb rather than a flag, matching the RPC: [`Self::unlock`] releases what the
    /// caller itself holds under its own tokens, this takes a row away from someone else and is
    /// recorded as a different transition. It needs no ownership token, because no read path ever
    /// issues one to an administrator. A cell that is not routing through the fenced authority
    /// refuses it with `FAILED_PRECONDITION`, which is a caller's cue to fall back rather than a
    /// fault.
    async fn force_unlock(
        &self,
        resources: &[LockResource],
        owner: &str,
    ) -> Result<Vec<LockResource>, ProtocolError>;
}

/// Environment protocol
#[async_trait]
pub trait Environment: Send + Sync {
    /// Get server environment config
    async fn get(&self) -> Result<EnvironmentConfig, ProtocolError>;
}

/// Client-side authentication and authorization protocol trait.
///
/// Covers the full auth lifecycle: obtaining authentication tokens (via
/// interactive browser login, external token exchange, or refresh), exchanging
/// authentication tokens for repository-scoped authorization tokens, and
/// resolving user identities.
#[async_trait]
pub trait Authentication: Send + Sync {
    /// Starts an interactive authentication session.
    async fn start_auth_session(
        &self,
        auth_url: &str,
        client_state: &str,
        correlation_id: &str,
    ) -> Result<AuthSession, ProtocolError>;

    /// Polls an interactive auth session once.
    ///
    /// Answers [`AuthSessionPoll::Pending`] while the user has yet to
    /// approve, [`AuthSessionPoll::SlowDown`] when the backend wants the
    /// caller to poll less often, and [`AuthSessionPoll::Complete`] with the
    /// token once approved.
    ///
    /// The caller takes care of the cadence: it waits the session's `interval`
    /// between polls, widens it on `SlowDown`, and gives up at `expires_in`.
    async fn poll_auth_session(
        &self,
        auth_url: &str,
        client_state: &str,
        session_code: &str,
        correlation_id: &str,
    ) -> Result<AuthSessionPoll, ProtocolError>;

    /// Exchanges an external token for a URC authentication token.
    async fn exchange_external_token(
        &self,
        auth_url: &str,
        token: &str,
        token_type: &str,
        correlation_id: &str,
    ) -> Result<AuthenticationToken, ProtocolError>;

    /// Obtains an authentication token for a confidential client registered with
    /// the auth backend, which authenticates with its own ID and secret.
    async fn authenticate_client(
        &self,
        auth_url: &str,
        client_id: &str,
        client_secret: &str,
        correlation_id: &str,
    ) -> Result<AuthenticationToken, ProtocolError>;

    /// Refreshes the authentication token using a refresh credential.
    ///
    /// The credential is opaque and backend-defined. An OIDC backend treats it as a one-time-use
    /// refresh token. The returned token may carry a replacement credential.
    ///
    /// Fails with [`Disconnected`](lore_base::error::Disconnected) only when the refresh token
    /// cannot have reached the backend, so the caller may present it again. After any other
    /// failure the backend may have consumed it.
    async fn refresh_authentication(
        &self,
        auth_url: &str,
        refresh_token: &str,
        correlation_id: &str,
    ) -> Result<AuthenticationToken, ProtocolError>;

    /// Revokes the refresh token of a login at the auth backend.
    ///
    /// Fails with [`NotSupported`](lore_base::error::NotSupported) when the backend offers no
    /// revocation.
    async fn revoke_refresh_token(
        &self,
        auth_url: &str,
        refresh_token: &str,
        correlation_id: &str,
    ) -> Result<(), ProtocolError>;

    /// Exchanges an authentication token for an authorization token scoped
    /// to the given repository.
    async fn exchange_for_repository(
        &self,
        auth_url: &str,
        authn_token: &str,
        repository: RepositoryId,
        correlation_id: &str,
    ) -> Result<AuthorizationToken, ProtocolError>;

    /// Exchanges an authentication token for one authorization token scoped
    /// to every one of `resource_ids`, arbitrary non-repository resource
    /// identifiers. Each is passed through verbatim to the auth backend; the
    /// caller is responsible for any prefix convention.
    async fn exchange_for_custom_resources(
        &self,
        auth_url: &str,
        authn_token: &str,
        resource_ids: &[&str],
        correlation_id: &str,
    ) -> Result<AuthorizationToken, ProtocolError>;
}

/// Client-side directory lookup between user IDs and display names.
#[async_trait]
pub trait UserService: Send + Sync {
    /// Resolves user IDs to display names.
    async fn get_user_info(
        &self,
        user_url: &str,
        authz_token: &str,
        repository: RepositoryId,
        user_ids: &[String],
        correlation_id: &str,
    ) -> Result<Vec<ResolvedUser>, ProtocolError>;

    /// Resolves a display name back to a user ID. `None` when the service
    /// does not recognize the user.
    async fn get_user_id(
        &self,
        user_url: &str,
        authz_token: &str,
        repository: RepositoryId,
        display_name: &str,
        correlation_id: &str,
    ) -> Result<Option<ResolvedUser>, ProtocolError>;
}
