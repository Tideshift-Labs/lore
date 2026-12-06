// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT

//! Structural pins for the coordinated immutable-store PUT route.
//!
//! The legacy route intentionally retains its historical raw S3 transaction.
//! These assertions therefore isolate the coordinated early return and its
//! helpers rather than claiming the whole source file is SDK-free.

use std::path::PathBuf;

fn source(relative: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative))
        .unwrap_or_else(|error| panic!("{relative} must be readable: {error}"))
}

fn function<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source
        .find(marker)
        .unwrap_or_else(|| panic!("missing function marker {marker:?}"));
    let tail = &source[start..];
    let opening = tail.find('{').expect("function opening brace");
    let mut depth = 0usize;
    for (offset, byte) in tail.as_bytes()[opening..].iter().copied().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &tail[..opening + offset + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function {marker:?}")
}

fn assert_verification_uncertainty_fails_closed(verify: &str) {
    assert!(verify.contains(
        "(ProviderAttemptOutcome::Decisive, FragmentGetResponse::Throttled)\n            | (ProviderAttemptOutcome::Ambiguous, _) => Err(StoreError::from(SlowDown))"
    ));
    assert!(
        !verify.contains(".commit_remote(") && !verify.contains(".mark_missing("),
        "verification cannot publish a lifecycle verdict itself"
    );
}

fn assert_resolved_client_attestation(constructor: &str) {
    assert!(constructor.contains("normalize_region(client.region())"));
    assert!(constructor.contains("let target_region = normalize_region(region)"));
    assert!(constructor.contains("if resolved_region != target_region"));
    assert!(constructor.contains("normalize_endpoint_host(client.endpoint().as_str())"));
    assert!(constructor.contains("let target_endpoint_host = normalize_dns_name(endpoint_host)"));
    assert!(constructor.contains("if resolved_endpoint_host != target_endpoint_host"));
    assert!(constructor.contains("region: target_region"));
    assert!(constructor.contains("endpoint_host: target_endpoint_host"));
}

#[test]
fn coordinated_put_returns_before_the_legacy_connection_transaction_and_raw_sdk_branch() {
    let immutable = source("src/store/immutable_store.rs");
    let put = function(&immutable, "async fn put(\n");
    let route = put
        .find("FragmentLifecycleRoute::Coordinated")
        .expect("coordinated route branch");
    let delegated = put[route..]
        .find("return self")
        .map(|offset| route + offset)
        .expect("coordinated route must return its delegated future");
    let legacy_checkout = put
        .find("self.pool.get()")
        .expect("legacy route remains explicitly present");
    let legacy_put = put
        .find(
            "with_backoff(self.io_timeout, || {\n            self.s3\n                .put_object(",
        )
        .expect("legacy native PUT under the retry ladder remains explicitly present");

    assert!(put[delegated..legacy_checkout].contains(".put_coordinated("));
    assert!(route < delegated && delegated < legacy_checkout && legacy_checkout < legacy_put);
}

#[test]
fn coordinated_put_and_direct_provider_io_hold_no_store_connection_transaction_or_lock() {
    let immutable = source("src/store/immutable_store.rs");
    for (name, body) in [
        (
            "put_coordinated",
            function(&immutable, "async fn put_coordinated("),
        ),
        (
            "upload_coordinated_representation",
            function(&immutable, "async fn upload_coordinated_representation("),
        ),
        (
            "issue_direct_put",
            function(&immutable, "async fn issue_direct_put("),
        ),
    ] {
        for forbidden in [
            "self.pool.get()",
            ".transaction()",
            "lock_hash",
            "self.s3",
            ".put_object(",
        ] {
            assert!(
                !body.contains(forbidden),
                "{name} names {forbidden:?}; provider I/O must not span a store DB resource"
            );
        }
    }
}

#[test]
fn ordinary_direct_write_supplies_the_legacy_hash_key_but_missing_uses_a_repair_epoch_key() {
    let immutable = source("src/store/immutable_store.rs");
    let ordinary = function(&immutable, "async fn put_coordinated(");
    // Whitespace-insensitive (no separator, matching this file's own
    // `entry.split_whitespace().collect()` pattern below for the same
    // reason): rustfmt wraps this call one-argument-per-line, with a
    // trailing comma, once it is nested inside a match arm, and has already
    // done so once (write-behind's admission-mode branch). Pin the call
    // shape and argument order, not the line wrapping or trailing comma.
    let ordinary_compact: String = ordinary.split_whitespace().collect();
    assert!(ordinary_compact.contains(
        ".upload_coordinated_representation(coordinator,provider,address,fragment,payload"
    ));
    assert!(ordinary_compact.contains(
        ".create_association_if_current(&witness,repository.data(),address.context.data())"
    ));
    let coordinated = function(&immutable, "async fn upload_coordinated_representation(");
    assert!(coordinated.contains("let legacy_key = Self::hash_key(address.hash);"));
    assert!(
        coordinated.contains(".begin_direct_write(address.hash.data(), &legacy_key, write_claim)")
    );
    assert!(
        function(&immutable, "async fn issue_direct_put(")
            .contains("object_key: request.intent.object_key.clone()")
    );

    let coordinator = source("src/domain/fragments/coordinator.rs");
    let entry = function(&coordinator, "async fn begin_publication(");
    let delegated: String = entry.split_whitespace().collect();
    assert!(delegated.contains(
        ".begin_publication_once(hash,authority,legacy_object_key,claim_input,require_missing,stage_reservation,).await?"
    ));
    let publication = function(&coordinator, "async fn begin_publication_once(");
    assert!(publication.contains("(Some(_), Some(FragmentLifecycleState::Missing)) =>"));
    assert!(publication.contains("(repair_epoch_key(hash, epoch), Some(DirectWriteKind::Repair))"));
    assert!(publication.contains("(key.to_owned(), Some(DirectWriteKind::Normal))"));
}

#[test]
fn persisted_direct_write_lineage_drives_retry_traffic_class_and_uncertainty_commits_nothing() {
    let immutable = source("src/store/immutable_store.rs");
    let issue = function(&immutable, "async fn issue_direct_put(");
    assert!(
        issue.contains("Some(DirectWriteKind::Normal) => ProviderTrafficClass::DirectFallback")
    );
    assert!(issue.contains("Some(DirectWriteKind::Repair) => ProviderTrafficClass::Repair"));
    assert!(issue.contains("None =>"));

    let coordinated = function(&immutable, "async fn upload_coordinated_representation(");
    let begin = coordinated
        .find(".begin_direct_write(address.hash.data(), &legacy_key, write_claim)")
        .expect("durable begin/resume");
    let provider = coordinated
        .find("CoordinatedDirectPut {")
        .expect("provider I/O uses returned intent");
    let uncertainty = coordinated[provider..]
        .find(".await?;")
        .map(|offset| provider + offset)
        .expect("provider uncertainty returns before commit");
    let commit = coordinated
        .find(".commit_remote(&intent, observation, settlement)")
        .expect("commit the observation and exact claim settlement");
    assert!(begin < provider && provider < uncertainty && uncertainty < commit);
}

#[test]
fn coordinated_put_without_payload_is_db_only_and_requires_an_exact_readable_association() {
    let immutable = source("src/store/immutable_store.rs");
    let coordinated = function(&immutable, "async fn put_coordinated(");
    let none = coordinated
        .find("let Some(payload) = payload else")
        .expect("None branch");
    // Anchor on the binding itself, not what follows it on the same line --
    // this now reads `let witness = match self` (write-behind's route match),
    // and the exact RHS shape is not this test's property to pin.
    let preflight = coordinated.find("let witness =").expect("payload path");
    let none_branch = &coordinated[none..preflight];

    assert!(none_branch.contains("Self::resolve_one(coordinator, repository, address)"));
    assert!(none_branch.contains("FragmentVerdict::Readable { .. } => Ok(())"));
    assert!(none_branch.contains("FragmentVerdict::Absent => Err(StoreError::internal("));
    assert!(none_branch.contains("fragment direct PUT requires payload bytes"));
    for forbidden in [
        "begin_direct_write",
        "admit_put",
        "issue_direct_put",
        "commit_remote",
    ] {
        assert!(
            !none_branch.contains(forbidden),
            "payload-free branch must perform no provider lifecycle operation {forbidden:?}"
        );
    }
}

#[test]
fn coordinated_remote_get_only_a_decisive_not_found_can_mark_missing() {
    let immutable = source("src/store/immutable_store.rs");
    let load = function(&immutable, "async fn load_coordinated(");
    let compact = load.split_whitespace().collect::<Vec<_>>().join(" ");
    let tuple_match = compact
        .find("match (execution.outcome, execution.response)")
        .expect("remote GET must classify the governed outcome and response together");
    let found = compact[tuple_match..]
        .find("ProviderAttemptOutcome::Decisive, FragmentGetResponse::Found")
        .map(|offset| tuple_match + offset)
        .expect("only a decisive Found response enters validation");
    let not_found = compact[found..]
        .find("(ProviderAttemptOutcome::Decisive, FragmentGetResponse::NotFound)")
        .map(|offset| found + offset)
        .expect("only a decisive NotFound response may mark Missing");
    let throttled = compact[not_found..]
        .find("(ProviderAttemptOutcome::Decisive, FragmentGetResponse::Throttled)")
        .map(|offset| not_found + offset)
        .expect("decisive throttling remains transient");
    let staged = compact[throttled..]
        .find("EpochAuthority::Staged")
        .map(|offset| throttled + offset)
        .expect("staged-read branch follows remote classification");

    assert!(
        tuple_match < found && found < not_found && not_found < throttled && throttled < staged
    );
    assert!(compact[found..not_found].contains("Self::validate_candidate("));
    assert!(compact[not_found..throttled].contains("Self::mark_coordinated_missing("));
    assert!(compact[not_found..throttled].contains("MissingDiagnostic::Absent"));

    let uncertainty = &compact[throttled..staged];
    assert!(uncertainty.contains("| (ProviderAttemptOutcome::Ambiguous, _)"));
    assert!(uncertainty.contains("Err(StoreError::from(SlowDown))"));
    assert!(
        !uncertainty.contains("mark_coordinated_missing"),
        "an ambiguous or throttled GET cannot publish Missing"
    );
    assert_eq!(
        compact.matches("FragmentGetResponse::NotFound").count(),
        1,
        "NotFound must have one closed tuple-classification arm"
    );
}

#[test]
fn coordinated_obliterate_uses_exact_unversioned_operations_outside_database_resources() {
    let immutable = source("src/store/immutable_store.rs");
    let coordinated = function(&immutable, "async fn obliterate_coordinated(");
    for forbidden in [
        "self.pool.get()",
        ".transaction()",
        ".list_object",
        "ListVersions",
        "DeleteVersion",
        "version_id",
        "self.s3",
    ] {
        assert!(
            !coordinated.contains(forbidden),
            "coordinated obliterate must not use {forbidden:?} or retain a DB resource"
        );
    }
    let begin = coordinated
        .find(".begin_obliterate(")
        .expect("durable exact-association begin");
    let children_io = coordinated
        .find(".load_obliterate_representation(")
        .expect("exact current-key child discovery");
    let children_commit = coordinated
        .find(".commit_obliterate_children(&intent)")
        .expect("children phase commit");
    let payload_io = coordinated
        .find(".purge_obliterate_target(")
        .expect("exact payload purge");
    let payload_commit = coordinated
        .find(".commit_obliterate_payload(&intent, &proofs)")
        .expect("proof-bound payload commit");
    assert!(begin < children_io && children_io < children_commit);
    assert!(children_commit < payload_io && payload_io < payload_commit);

    let purge = function(&immutable, "async fn purge_obliterate_target(");
    assert!(purge.contains("FragmentTransportOperation::DeleteExact"));
    assert!(purge.contains("object_key: target.object_key().to_owned()"));
    assert!(!purge.contains("ListVersions"));
    assert!(!purge.contains("DeleteVersion"));
    assert!(!purge.contains("version_id"));
    assert!(purge.contains("ProviderAttemptOutcome::Ambiguous"));
    assert!(purge.contains("return Err(StoreError::from(SlowDown))"));
    assert!(purge.contains("FragmentPurgeProof::new(target.clone())"));
}

#[test]
fn coordinator_revalidates_exact_phase_ownership_and_retry_fence_before_each_commit() {
    let coordinator = source("src/domain/fragments/coordinator.rs");
    let begin = function(&coordinator, "pub async fn begin_obliterate(");
    assert!(begin.contains("row.get::<_, i16>(\"state\") == schema::ASSOCIATION_TOMBSTONED"));
    assert!(begin.contains("row.get::<_, i64>(\"association_epoch\") == head.last_fence"));

    let children = function(&coordinator, "pub async fn commit_obliterate_children(");
    assert!(children.contains("intent.phase != FragmentObliteratePhase::Children"));
    assert!(children.contains("head.state != FragmentLifecycleState::DeletingChildren"));
    assert!(children.contains("owned_obliterate_association_locked(&tx, &intent.ownership)"));
    assert!(children.contains("if current != *intent"));
    assert!(children.contains("AND active_operation = $5"));

    let payload = function(&coordinator, "pub async fn commit_obliterate_payload(");
    assert!(payload.contains("intent.phase != FragmentObliteratePhase::Payload"));
    assert!(payload.contains("head.state != FragmentLifecycleState::DeletingPayload"));
    assert!(payload.contains("owned_obliterate_association_locked(&tx, &intent.ownership)"));
    assert!(payload.contains("if current != *intent"));
    assert!(payload.contains("AND last_fence = $6 AND active_operation = $7"));
}

#[test]
fn child_discovery_absence_fails_closed_before_children_phase_commit() {
    let immutable = source("src/store/immutable_store.rs");
    let load = function(&immutable, "async fn load_obliterate_representation(");
    let compact = load.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        compact
            .contains("(ProviderAttemptOutcome::Decisive, FragmentGetResponse::NotFound) => None")
    );
    assert!(compact.contains("cleanup .read_exact(representation.target()) .await?"));
    assert!(compact.contains("PayloadFragmented"));
    assert!(
        compact.contains("Self::validate_obliterate_child_candidate(address, manifest, candidate)")
    );

    let validator = function(&immutable, "fn validate_obliterate_child_candidate(");
    let absence_guard = validator
        .find("let Some((fragment, bytes)) = candidate else")
        .expect("remote or staged absence must enter the common fail-closed guard");
    assert!(validator[absence_guard..].contains("return Err(StoreError::internal("));
    assert!(
        validator[absence_guard..]
            .contains("exact fragmented representation is absent during child discovery")
    );

    let coordinated = function(&immutable, "async fn obliterate_coordinated(");
    let load_call = coordinated
        .find(".load_obliterate_representation(")
        .expect("child discovery call");
    let commit = coordinated
        .find(".commit_obliterate_children(&intent)")
        .expect("children commit");
    assert!(load_call < commit);
    assert!(coordinated[load_call..commit].contains(".await?"));
}

#[test]
fn owning_obliterate_completion_preserves_fragment_and_payload_stats() {
    let immutable = source("src/store/immutable_store.rs");
    let coordinated = function(&immutable, "async fn obliterate_coordinated(");
    let association_only = coordinated
        .find("FragmentObliterateBegin::AssociationOnly")
        .expect("association-only stats branch");
    let payload = coordinated
        .find("CommitVerdict::Published => {")
        .expect("owning payload completion branch");
    assert!(coordinated[association_only..payload].contains("num_fragments"));
    let completion = &coordinated[payload..];
    assert!(completion.contains("Self::record_owned_obliterate_completion(&stats)"));

    let recorder = function(&immutable, "fn record_owned_obliterate_completion(");
    assert!(recorder.contains(".num_fragments"));
    assert!(recorder.contains(".num_payloads"));
    assert_eq!(recorder.matches(".fetch_add(1").count(), 2);
}

#[test]
fn direct_put_bytes_reach_only_the_admitted_provider_token() {
    let immutable = source("src/store/immutable_store.rs");
    let issue = function(&immutable, "async fn issue_direct_put(");
    assert!(issue.contains("put_body: None"));
    assert!(issue.contains(".admit_put("));
    assert!(!issue.contains(".admit_operation("));
    assert!(issue.contains(".execute_direct_put(&mut ledger, request.payload)"));
    assert!(!issue.contains("payload.to_vec()"));
    assert!(!issue.contains("FragmentTransportOperation::Head"));
}

#[test]
fn direct_put_authorization_failure_settles_no_send_then_maps_through_the_deadline_aware_error() {
    let immutable = source("src/store/immutable_store.rs");
    let issue = function(&immutable, "async fn issue_direct_put(");
    let compact: String = issue.split_whitespace().collect();
    let authorize = compact
        .find("coordinator.authorize_write_claim(claim).await")
        .expect("the direct PUT authorizes its claim");
    let tail = &compact[authorize..];
    let err_arm = &tail[tail.find("Err(error)=>").expect("authorization error arm")..];
    let settle = err_arm
        .find("Self::settle_direct_put(coordinator,claim,FragmentWriteSettlement::NoSend).await?;")
        .expect("authorization failure settles NoSend");
    let mapped = err_arm
        .find("returnErr(authorize_direct_put_err(error));")
        .expect("authorization failure maps through authorize_direct_put_err");
    assert!(
        settle < mapped,
        "the claim settles NoSend before the mapped error returns"
    );
    assert!(
        !tail[..tail
            .find("send_budget().is_zero()")
            .expect("zero-budget check")]
            .contains("domain_store_err"),
        "the authorization arm must not use the generic mapping"
    );
}

#[test]
fn ambiguous_conditional_put_verifies_once_by_unmetered_get_before_any_remote_or_missing_verdict() {
    let immutable = source("src/store/immutable_store.rs");
    let issue = function(&immutable, "async fn issue_direct_put(");
    assert_eq!(
        issue.matches(".verify_conditional_put(").count(),
        1,
        "the ambiguous/precondition branch must perform exactly one verification GET"
    );
    assert!(issue.contains("(ProviderAttemptOutcome::Ambiguous, _)"));
    assert!(issue.contains(
        "ProviderAttemptOutcome::Decisive,\n                FragmentTransportResponse::PutPreconditionFailed"
    ));

    let verify = function(&immutable, "async fn verify_conditional_put(");
    assert_eq!(verify.matches(".get(").count(), 1);
    assert!(verify.contains("object_key: manifest.object_key.clone()"));
    assert!(verify.contains("FragmentGetResponse::Found { bytes, metadata }"));
    assert!(verify.contains("from_object_metadata(Some(&metadata))"));
    assert!(verify.contains(
        "Self::validate_candidate(address.hash, manifest, fragment, Bytes::from(bytes))"
    ));
    assert!(verify.contains("Ok(IoObservation::Valid(manifest.clone()))"));
    assert!(verify.contains("Ok(IoObservation::Unusable(diagnostic))"));
    assert!(verify.contains("Ok(IoObservation::Unusable(MissingDiagnostic::Absent))"));
    assert_verification_uncertainty_fails_closed(verify);
    for forbidden in [
        "FragmentAttemptLedger",
        "ProviderChargeAuthority",
        "budget_pin",
        "deadline_unix_ms",
    ] {
        assert!(
            !verify.contains(forbidden),
            "verification GET must remain unmetered and must not name {forbidden:?}"
        );
    }

    let coordinated = function(&immutable, "async fn upload_coordinated_representation(");
    let provider_io = coordinated
        .find(".issue_direct_put(")
        .expect("conditional provider PUT");
    let remote_or_missing = coordinated[provider_io..]
        .find(".commit_remote(")
        .map(|offset| provider_io + offset)
        .expect("Remote/Missing lifecycle verdict");
    assert!(provider_io < remote_or_missing);
    assert!(coordinated.contains(".issue_direct_put(") && coordinated.contains(".await?;"));
    assert!(
        !coordinated.contains("IoObservation::Unusable(MissingDiagnostic::Absent)"),
        "only a decisive verification result may construct Absent"
    );

    let throttled_as_absent = verify.replacen(
        "| (ProviderAttemptOutcome::Ambiguous, _) => Err(StoreError::from(SlowDown))",
        "| (ProviderAttemptOutcome::Ambiguous, _) => Ok(IoObservation::Unusable(MissingDiagnostic::Absent))",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| {
            assert_verification_uncertainty_fails_closed(&throttled_as_absent);
        })
        .is_err(),
        "negative control rewriting uncertainty as modeled absence must fail"
    );
}

#[test]
fn governed_provider_builds_a_single_attempt_sender_and_never_clones_an_sdk_client() {
    let immutable = source("src/store/immutable_store.rs");
    let connect = function(&immutable, "pub async fn connect(");
    assert!(connect.contains("crate::s3_native::build_native_s3(&object)"));
    assert!(connect.contains(".await") && connect.contains(".map_err("));
    assert!(
        !connect.contains("build_object_client")
            && !connect.contains("aws_sdk_s3")
            && !connect.contains("s3_sdk"),
        "connect builds the native byte client and no SDK client"
    );
    assert!(
        !connect.contains("RetryMode::Disabled") && !connect.contains("RetryConfig::disabled()"),
        "the store's own client keeps the ladder's retry policy"
    );
    let governed = function(&immutable, "pub async fn with_fragment_provider(");
    assert!(governed.contains("if target.bucket != self.bucket"));
    assert!(governed.contains("crate::s3_native::build_one_shot(&self.object, None)"));
    for forbidden in [
        "aws_sdk_s3",
        "RetryConfig",
        "sdk_client",
        "s3_sdk",
        "self.s3.",
        "count_connector_attempts",
    ] {
        assert!(
            !governed.contains(forbidden),
            "the governed route names {forbidden}; it must build its own single-attempt sender"
        );
    }
}

/// HR2: write-behind still stages first, and the drain still moves bytes through the governed
/// port. Staging is pinned in `write_behind_source_pins.rs`
/// (`d11_fallback_and_staging_are_mutually_exclusive_...`); the seam's drain capability is pinned in
/// `lore-fragment-provider/tests/seam_source_pins.rs`. This pins the join this change touches: the
/// one sender reaches the provider entry as its transport, and the entry is the store's only
/// lifecycle provider, so the drain has no other way to reach the bucket.
#[test]
fn the_one_sender_reaches_the_bucket_only_as_the_provider_entry_transport() {
    let immutable = source("src/store/immutable_store.rs");
    let governed = function(&immutable, "pub async fn with_fragment_provider(");
    let connect = governed
        .find("FragmentProviderEntry::connect(")
        .expect("entry connect");
    let tail = &governed[connect..];
    assert!(
        tail.contains("runtime.in_flight_charges,\n            transport,\n        )"),
        "the attested transport must be the entry's transport argument"
    );
    assert!(governed.contains(
        "self.with_fragment_lifecycle(\n            coordinator,\n            Arc::new(provider),"
    ));
    assert!(
        !governed.contains("self.s3"),
        "the governed route must not reach the legacy client"
    );

    // The staged write still goes through one put_staged arm that precedes the direct fallback.
    let put_coordinated = function(&immutable, "async fn put_coordinated(");
    let staged = put_coordinated.find("put_staged(").expect("staged arm");
    let direct = put_coordinated
        .find(".upload_coordinated_representation(")
        .expect("direct fallback");
    assert!(staged < direct);
}

#[test]
fn governed_transport_attests_region_and_endpoint_from_the_built_sender() {
    let immutable = source("src/store/immutable_store.rs");
    let governed = function(&immutable, "pub async fn with_fragment_provider(");
    // The sender is built from the store's own settings, then bound to the boundary's target.
    let build = governed
        .find("build_one_shot(&self.object, None)")
        .expect("sender build");
    let bind = governed
        .find("PostgresFragmentS3Transport::new(")
        .expect("transport bind");
    assert!(build < bind);
    assert!(governed.contains("&target.bucket"));
    assert!(governed.contains("&target.region"));
    assert!(governed.contains("&target.endpoint_host"));
    let transport = source("src/store/fragment_transport.rs");
    let constructor = function(&transport, "pub(crate) async fn new(");
    assert_resolved_client_attestation(constructor);

    let label_self_attestation = constructor
        .replace(
            "if resolved_region != target_region",
            "if target_region != target_region",
        )
        .replace(
            "if resolved_endpoint_host != target_endpoint_host",
            "if target_endpoint_host != target_endpoint_host",
        );
    assert!(
        std::panic::catch_unwind(|| assert_resolved_client_attestation(&label_self_attestation))
            .is_err(),
        "negative control replacing resolved values with labels must fail"
    );
}

/// The `AlreadyReadable` arm of `begin` answers the put from a published epoch, so before the
/// representation comparison it returned the witness with no check that the stored bytes were
/// the ones offered. The comparison must come first, in both coordinated entry points.
fn assert_already_readable_compares_before_returning(function_source: &str, name: &str) {
    let compact: String = function_source
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let arm = compact
        .find("BeginOutcome::AlreadyReadable(witness)=>")
        .unwrap_or_else(|| panic!("{name} must have an AlreadyReadable arm"));
    let tail = &compact[arm..];
    let compare = tail
        .find("Self::refuse_readable_mismatch(")
        .unwrap_or_else(|| panic!("{name}: the AlreadyReadable arm must compare representations"));
    let returned = tail
        .find("returnOk(*witness)")
        .unwrap_or_else(|| panic!("{name}: the AlreadyReadable arm must return the witness"));
    assert!(
        compare < returned,
        "{name}: the representation comparison must precede `return Ok(*witness)`"
    );
}

#[test]
fn the_direct_coordinated_route_compares_a_readable_epoch_before_answering() {
    let immutable = source("src/store/immutable_store.rs");
    assert_already_readable_compares_before_returning(
        function(&immutable, "async fn upload_coordinated_representation("),
        "upload_coordinated_representation",
    );
}

#[test]
fn the_staged_route_compares_a_readable_epoch_before_answering() {
    let immutable = source("src/store/immutable_store.rs");
    assert_already_readable_compares_before_returning(
        function(&immutable, "async fn put_staged("),
        "put_staged",
    );
}

#[test]
fn the_readable_mismatch_refusal_reads_the_witness_and_applies_the_representation_rule() {
    let immutable = source("src/store/immutable_store.rs");
    let refusal = function(&immutable, "async fn refuse_readable_mismatch(");
    let compact: String = refusal
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let read = compact
        .find(".witness_representation(")
        .expect("the refusal must read the witnessed representation");
    let apply = compact
        .find("refuse_representation_mismatch(")
        .expect("the refusal must apply the representation rule");
    assert!(
        read < apply,
        "the witnessed representation must be read before the rule is applied"
    );
}

/// `build_object_client` is the SDK client builder kept for the clean-namespace tool. The store's
/// own routes must not reach it.
#[test]
fn build_object_client_is_called_only_from_clean_namespace() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut pending = vec![src.clone()];
    let mut callers = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("read source");
                // A use of the name outside its own definition.
                let uses = text
                    .lines()
                    .filter(|line| line.contains("build_object_client"))
                    .filter(|line| !line.contains("async fn build_object_client("))
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .count();
                if uses > 0 {
                    callers.push(path.strip_prefix(&src).expect("under src").to_path_buf());
                }
            }
        }
    }
    assert_eq!(
        callers,
        vec![
            PathBuf::from("store")
                .join("immutable_store")
                .join("clean_namespace.rs")
        ],
        "only clean_namespace.rs may use build_object_client"
    );
}
