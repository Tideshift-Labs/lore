# Fork-delta inventory: `tideshift/main` vs upstream

This is the per-module map from our fork's deltas to their most useful automated gates.
For detailed historical context, gotchas, and design invariants, see the [Appendix](testing-fork-delta-inventory-appendix.md).

- **CR-004 write-permission enforcement [SERVER]**: mutating revision RPCs require write permission.
  Gate: `cargo test -p lore-server --test unit grpc::revision::v1::service`.
- **CR-006 protected branch surfacing [SERVER]**: v1 branch reads expose the protected flag.
  Gate: `cargo test -p lore-server --test unit grpc::revision::v1::branch_get`.
- **CR-007 Postgres stores [SERVER]**: Postgres lock/mutable/immutable stores with S3 payloads.
  Offline gates: `cargo test -p lore-postgres --lib`. Live gates are
  `tests/{lock_store,mutable_store,immutable_store,concurrency}.rs` with
  `LORE_TEST_PG_URL`, `LORE_TEST_S3_ENDPOINT`, and `LORE_TEST_S3_BUCKET`, run using `-- --ignored`.
  `ImmutableStore::get_metadata` must return the same stored fragment metadata and `MatchFull`
  result as a full query.
- **S3-authoritative `lore-aws` store [SERVER]**: one statically configured shared bucket, object
  metadata describing fragment representation, and global DynamoDB lifecycle state. Permanent S3
  errors are `Internal`, modeled absence is `AddressNotFound`, and retryable failures are `SlowDown`.
  Gates: `cargo test -p lore-aws --lib aws_error:: -j 4` and
  `cargo test -p lore-aws --lib permanent_service_error -j 4`.
- **CR-005 and CR-015 Lorehub hooks [SERVER]**: branch transitions plus resource lock/unlock emit
  `lorehub_notify`; lock hashes disambiguate event ids without changing payload shape.
  Gate: `cargo test -p lore-server --test unit hooks` and
  `cargo test -p lore-server --test unit grpc::lock_service`.
- **Fragment list/plain address swap [SERVER]**: a list's address is the hash of its reference
  bytes R, so plain R shares it. Put validates structure, stores compare size + `PayloadFragmented`
  on an existing hash, and push verification compares file-node size to the stored `size_content`.
  Gates: `cargo test -p lore-server --test unit put_structure`,
  `cargo test -p lore-storage --test unit local::immutable_store::representation`, and live
  `cargo test -p lore-postgres --test immutable_store_representation -- --ignored` (disposable
  Postgres + MinIO; the coordinated/staged routes need the Linux adapter fixture and are not
  covered there). A test can build reference bytes by hand (hash 32 bytes + u64 LE offset) where
  the crate has no `zerocopy` dev-dependency.
- **No-op push side-effect suppression [SERVER]**: a successful re-push of the current head emits no
  notification, hook, `branch_pushed`, or pushed-counter increment. Gates:
  `grpc::handlers::branch_push` and `grpc::revision::v1::branch_push::test`.
- **WP-066 hook observability and bounded retry [SERVER]**: delivery counters label terminal
  outcomes; retry handles transport failures, timeouts, 429, and 5xx with bounded backoff while other
  4xx responses fail fast. Gate: `cargo test -p lore-server --test unit hooks::lorehub_notify`.
- **CR-009 graceful drain [SERVER]**: QUIC, public gRPC, and HTTP participate in bounded drain;
  `/health_check` returns 503 while draining and `/drain_status` exposes state. Gates:
  `drain::`, `server::wait_for_shutdown_tests`, `settings::`, `health_check::`, and
  `drain_status::`. Cross-process signal behavior remains a live/e2e responsibility.
  HTTP content PUT is counted before its admission check. Gate: `content_upload_drain`.
- **Domain-key refusal on generic mutable RPCs [SERVER], upstream divergence**: gRPC and QUIC
  `MutableStore`/`MutableCas` refuse CR-029 domain-owned key types (QUIC status `NotAuthorized`).
  So `mutable_store.mode = "remote"` cannot carry a server's own pushes or branch and repository
  writes. Upstream ships that topology (Helm handler pod, `contrib/aws`); the fork refuses to boot it
  while revision gRPC, repository gRPC or internal gRPC is on. A read-only thin front still boots.
  Gates: `domain_key_refusal`,
  `domain::remote_mutable_store`, `storage_remote_test`, and `test_server_services.py`.
- **CR-010 notification subscription authorization [SERVER]**: the repository in the subscribe body
  must match token authorization. Gate: `grpc::notification_service::tests`.
- **CR-011 repository metadata authorization [SERVER]**: v0/v1 metadata get/set and storage stats
  share `RepositoryAuthorizer`; auth-off remains allow-all. Gate:
  `cargo test -p lore-server --test unit repository_metadata` and
  `cargo test -p lore-server --test unit repository_storage_stats`.
- **CR-016 repository storage stats [SERVER]**: exact per-repository counts use associations plus the
  rebuildable Postgres metering projection. Cross-repository reuse counts independently for each
  repository. Gates: the Postgres immutable-store live tests and repository-storage-stats handler
  tests. `ReplicatedStore` and `GrpcReplica` intentionally inherit `NotSupported` until their wire
  protocols gain an equivalent operation.
- **CR-018 QUIC write enforcement and CR-019 push-lock enforcement [SERVER]**: both default off;
  enabled cells reject data-plane writes without write permission and pushes conflicting with a
  foreign lock. Gates: the storage-service permission tests and `collect_push_lock_conflicts` tests.
  The refusal is `PERMISSION_DENIED` plus `lore-push-refusal-v1: lock-not-owned`, read by
  `branch_push_error` as `LockNotOwned` (CLI exit 45). On a fenced cell the check runs on EVERY push,
  whatever `enforce_locks_on_push` says. Gates: `lore-transport` `grpc.rs`/`branch_push_wire_tests.rs`,
  `lore-server` `push_lock_guard.rs` + `governed_tests.rs` (`#[ignore]`, live PG), `lore-revision`
  `dispatch.rs`, and the two-process cases S (one replica) and T (lock via A, push via B) in
  `active_active_two_process_test.rs`. Run a case alone: `pwsh -Command "& <runner>.ps1 -Case s,t"`
  (`-File ... -Case s,t` passes one string and the runner rejects it as an unknown key). Force it
  red by running with `-ServerBin` built from `git archive HEAD` into a scratch dir (no git state
  touched); the pre-delta server answers the same code with no marker. A check-then-lock race has
  no pause seam in the handler, so `a_lock_taken_after_the_fenced_check_makes_the_publish_refuse`
  runs the handler's own `test_pub` steps in order (witness, check, lock, `publish`); it needs
  `PostgresMutableStore::connect` first to create `lore_mutable`.
- **CR-008 thin-client sizes [SERVER wire]**: `TreeNode.size` is optional tag 4, `mode` is tag 5,
  and `Revision.total_size_bytes` remains optional tag 11. Protobuf field names are not on the wire;
  presence is required so an empty file's zero is encoded. Gates: `lore-proto/tests/v1_thin_client.rs`
  and thin-client revision-tree handler tests.
- **CR-033 private object dispatch wire [SERVER]**: `lore-proto/tests/v1_object_dispatch.rs`
  fingerprints the whitespace/comment-free declaration stream copied from WP-121 (three constants at
  lines 16-18: token length, FNV-1a64, DJB2-XOR64) and checks the fork-collision annotation. Re-freeze
  the three constants in the *same commit* as any proto edit. Regenerate with `protoc` before
  accepting a fingerprint change. Gate: `cargo test -p lore-proto --test v1_object_dispatch -j 4`.
- **CR-033 cell dispatch authority: continuity family and separate-process service shell removed   [SERVER]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-033-cell-dispatch-authority-continuity-family-and-separate-process-service-shell-removed-server). Gates: `cargo test -p lore-object-dispatch
  --test no_dispatch --test reserve_put --test upload -j 4` `cargo test -p lore-object-dispatch --test terminal_result -j 4` `cargo test -p lore-object-dispatch --test result_ack -j 4` `cargo test -p lore-object-dispatch --test result_discard -j 4` `cargo test -p lore-object-dispatch --test result_disposition -j 4` `cargo test -p lore-object-dispatch --test fetch_lease --test result_disposition --test
  payload_purge -j 4` `cargo test -p lore-object-dispatch --test cell_schema_install` `cargo test -p lore-object-dispatch --test provider_client -j 4` `pwsh -File lore-object-dispatch/tests/run-local-authority-live.ps1` `lore-object-dispatch/tests/run-provider-charge-live.ps1` `lore-object-dispatch/tests/run-budget-pin-refresh-live.ps1`
- **WP-120/A6 `BranchPush` unknown outcome (`BranchPushError::OutcomeUnknown`) and `ManagedPushRunner::run_unlatched` [CLIENT]**:
  a lost answer under a caller operation is `OutcomeUnknown` (FFI 248, attempt left unresolved, never resent); the
  marked `BranchAdvanced` refusal stays `BranchAdvanced` and settles not applied; the marker outranks the 32-byte
  details in `branch_push_error`. Gates: `lore-transport/tests/unit/grpc/branch_push_wire_tests.rs` (real tonic server,
  managed + `with_reconnect_classified`), `unit/grpc.rs` (`branch_push_error` precedence), `lore-revision/tests/unit/branch/push.rs`
  (`over_branch_push_error`, `a_not_sent_expiry_is_never_read_as_a_divergence`), `lore-revision/tests/managed_push.rs`
  (`run_unlatched_*`), `lore/tests/lock_refusal.rs` (CLI entry runs managed), `lore-client/tests/unit/commands/branch.rs`
  (source pin of the CLI route). A lost unjournaled QUIC `Put` is NOT 248 (ordinary `Internal`; `lore-revision/tests/put_fence_quic.rs`).
  Mutation-probe a mid-merge tree in a COPY (`robocopy` without `.git`/`target`, own `CARGO_TARGET_DIR`): the
  worktree's rustup directory override does not follow it, so set `RUSTUP_TOOLCHAIN` to the override's toolchain.
- **WP-120 strict caller admission on QUIC (`admit_quic`, storage status 200) [SERVER]**: unit
  table (every command x both policies x v4/urc0.2, counting stores, admission-before-authz) in
  `lore-server/tests/unit/grpc/caller_capabilities/quic_admission.rs`; urc/0.2 answers
  `GetResolved`/`PutResolved` `NotImplemented` with no store call, so "reached the store" holds
  for v4 only. Live: in-process auth-ON cell in
  `lore-integration-tests/tests/quic_strict_admission_test.rs` (strict gRPC needs a `JwtVerifier`,
  or `with_jwt_verifier` errors at build). The settings-to-policy read in `async_main` is untested:
  a strict real boot needs a fragment provider + domain enforcement. Gates: `cargo test -p
  lore-server --test unit -j 4 -- grpc::caller_capabilities` `cargo test -p lore-integration-tests
  --features integration_tests --test integration -j 4 -- quic_strict_admission`
- **WP-124 slice 2a declared QUIC sessions (`session_start_declared`, per-call binding in
  `StorageSession::binding`) [CLIENT]**: payload bytes + `QuicDeclarationRefused` chain walk in
  `lore-transport/tests/unit/quic/storage_service/client.rs` and `unit/error.rs`. Live, one file
  `lore-integration-tests/tests/quic_declared_session_test.rs`: a `ProbeService` wraps the real strict
  `StorageServiceV4` (recording wire + `Mode::{Stock, RefuseDeclared200, RejectUndeclared}` stand-ins)
  and reads liveness from the server's own `SessionMap` (needs `lore-server` `test-util` as a dev-dep).
  Reads are the managed traffic until slice 2b removes `reject_managed_quic`. Gate: `cargo test -p
  lore-integration-tests --features integration_tests --test integration -j 4 -- quic_declared_session`
- **WP-124 follow-up (d) QUIC fault seam (`lore-server/src/quic/faults.rs`, `failure_generator` only) [SERVER]**:
  unit `lore-server/tests/unit/quic/faults.rs` (each test builds its own `Registry`; the hooks use the
  global `registry()`). Gate: `cargo test -p lore-server --features failure_generator --test unit
  quic::faults` (22) and, DEFAULT build, `... --test unit quic::faults` (1: the Dockerfile must never
  name `failure_generator`). Live (~60 s, the client's managed idle bound): `cargo test -p
  lore-integration-tests --features integration_tests,quic_faults --test integration quic_fault`
  (`quic_fault_injection_test.rs`, reuses `quic_managed_write_support::cell`; always disarm). Clippy:
  `-p lore-integration-tests --all-targets --features integration_tests,quic_faults`. Compile-out proof:
  a scratch `tests/*.rs` naming `lore_server::quic::faults` in a default build fails E0432.
- **WP-124 slice 5b QUIC token-expiry re-check (storage status 201, `session_refresh_due`) [SERVER + CLIENT]**:
  server `lore-server/tests/unit/grpc/caller_capabilities/quic_admission/session_expiry.rs` (child module
  of the admission harness, reuses `Cmd`/`Stores`/`Service`; reads derive from `TOKEN_EXPIRY_GATES_READS`);
  client `lore-transport/tests/unit/quic/session_expiry.rs` (typed 201, `session_refresh_due`) and
  `lore-transport/tests/session_expiry_attempt.rs` (rebind/resend through `StorageSession`); live
  `lore-integration-tests/tests/quic_token_expiry_test.rs`. Gate: `cargo test -p lore-transport --test
  session_expiry_attempt` and `... -- quic_token_expiry` (live, ~16 s).
- **WP-124 K10 managed commit uploads (`ManagedUploads`, `commit_with_managed_uploads`) [CLIENT]**:
  unit `lore-storage/tests/unit/write/managed_uploads.rs` (scripted declaring `Storage` through
  `store_fragment`: latch rules, `ready`, copy legs, tracker path; `run`/`note_failure`/the
  refusing journal are `pub(crate)` and reached only through the legs); live
  `lore-integration-tests/tests/quic_managed_push_hang_test.rs` `hang::k10::*` (strict cell accept +
  push-uploads-nothing, dead path both orders, lost answer via `Probe::put_keys`). Gate: `cargo
  test -p lore-storage --test unit write::managed_uploads` and `cargo test -p lore-integration-tests
  --features integration_tests --test quic_managed_push_hang -- --test-threads 1`. Mutants proven
  red: ignore `ready`/latch in `may_start`; resend after `is_unjournaled_answer_lost` in
  `remote_put_retry`.
- **Managed fragment Put, Copy and PutResolved are unjournaled [CLIENT]**: `StorageService::put`,
  `copy` and `put_resolved` inside a caller operation mint and send an attempt id + capability
  header but write no journal child (Copy/PutResolved since 2026-10-23); `unjournaled_result` maps
  request-not-sent to `Disconnected` and any lost answer to an `Internal` carrying
  `UnjournaledAnswerLost` ("lost its answer. Pushing again is safe"), never `OutcomeUnknown`.
  Push's Copy-then-Put fallback refuses to upload after such a lost Copy answer
  (`copy_failure_allows_upload`). Tests:
  `lore-transport/tests/unit/grpc/storage_client/adoption_tests.rs` (tonic fixture; `Reply::Loss`
  etc.; generic journal properties ride `Fixture::journaled_mutation` = MutableStore, since the
  fixture loses every non-Put answer); `lore-revision/tests/put_fence.rs` (real
  `RepositoryAttemptStore` + fence vs a lost Put answer; needs lore-transport `test-util` for
  `GRPCConnection::for_test`); old-journal compat in `lore-revision/tests/repository_fence.rs` and
  `lore-client/tests/unit/commands/operation.rs` (`reconcile_stores` settles a legacy `StorageService.Put`
  child `NotApplied` with no lookup; other storage children stay blocked). A test that needs the
  wire attempt id of an unjournaled Put reads it from the error text. Gates: `cargo test -j 4 -p
  lore-transport --test unit -- storage_client` `cargo test -j 4 -p lore-revision --test put_fence
  --test repository_fence` `cargo test -j 4 -p lore-client --test unit -- operation`
- **Local-commit evidence settling [CLIENT]** (`lore-revision/src/local_commit_evidence.rs`, journal
  `local` child field, `lore/src/recovery.rs::settle_local_commits`, `call.rs` write admission).
  Tests: `lore-revision/tests/unit/local_commit_evidence.rs` (real commits on `with_instance`; a
  commit's key rides `commit_with_metadata_boxed`; cut-short = store `ANCHOR_COMMITTING`; fields a
  commit cannot reach are built by hand for `decide_from`), `.../attempt_store/local_commit_tests.rs`
  (journal; the root file is `store.path()`, children are `<id>.json` under the generation),
  `lore/tests/unit/local_commit_recovery.rs` (facade `file::stage` admits/refuses). Gotcha: an
  Applied fixture must commit through the facade (`commit_exact_selection` with `revision_metadata`
  and `source_hash` of the written bytes): a raw `commit_with_metadata_boxed` on a reopened
  repository leaves the commit intent non-zero, which reads as cut short (unknown). Gates:
  `cargo test -j 4 -p lore-revision --test unit -- local_commit` `cargo test -j 4 -p lore --test
  unit -- local_commit_recovery`
- **CR-033 charge-admission deadline horizon guard [SERVER]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-033-charge-admission-deadline-horizon-guard-server). Gates: `cargo test -p lore-server --test unit -- charge_bound`
- **CR-038 cell schema forward upgrade and spool metadata true-up [SERVER]**: migration 0028 trues
  up a released spool row's metadata charge to its actual retained size (was a flat 16,384-byte
  charge, never given back — the slot-31 wedge); `upgrade_cell_schema` moves an attested R27 cell to
  R28 offline, under the session advisory lock, refusing if any other session is connected (D4) or
  the live catalog is at an unknown/future state. `CellSchemaError::UpgradeRequired`/`FutureSchema`/
  `SchemaOperationBusy`/`ReplicasActive` are new; `DrainClient::verify_schema_revision` is D5's
  write-behind refusal on an unmarked cell. Offline: `cargo test -p lore-object-dispatch --test
  cell_schema_install` (the `forward_steps_carry_no_transaction_control_or_concurrent_index_build`
  case is test-plan item 8: no forward step may contain `BEGIN;`/`COMMIT;`/`CONCURRENTLY`, since the
  installer supplies the one wrapping transaction). Live: `pwsh -File
  lore-object-dispatch/tests/run-cell-schema-forward-upgrade-live.ps1` — its own container (not
  `run-cell-schema-install-live.ps1`'s), because two of its seven cases drive real reservation
  traffic through `drain_reserve_v1`/`drain_cleanup_release_v1`, which need a genuine BLAKE3
  provider at `public.blake3(bytea)` (`local_blake3_v1` refuses without one); the runner builds
  `lorehub/docker/dev-cell/Dockerfile.postgres-blake3` (plpython3u + the `blake3` PyPI package) on
  first use. Eleven live cases: the wedge/upgrade flagship (with its colocated negative control),
  D5's write-behind refusal, catalog-drift/future-marker/replica-active refusals, the advisory
  lock, fresh-install/upgrade manifest parity, three crash points (mid-attest and before-COMMIT via
  a generalized needle-kill proxy that forwards the untagged startup packet before switching to
  tagged-frame parsing; lost-COMMIT via the existing plaintext proxy shape), a backfill/compaction
  race discrimination proof (states 1/2/4 byte-for-byte untouched; a deterministic
  compact-then-reapply-a-stale-snapshot replay of the APPLY step's own guard, real vs the pre-fix
  spool_id-only shape), the release true-up formula plus its underflow-guard discrimination proof,
  and one real-scale case bulk-seeded (SQL) to the exact 8,192-row/134,217,728-byte dev cap. See
  [testing-gotchas.md](testing-gotchas.md#cr-038-forward-upgrade-fixture-gotchas) for the fixture
  traps this tier's synthetic reservation/seeding needed.
  D5's own call path — `FragmentProviderEntry::drain_handles` (`lore-fragment-provider/src/drain.rs`)
  — is pinned separately from `DrainClient::verify_schema_revision` above: two live (`#[ignore]`)
  cases in `lore-fragment-provider/src/tests.rs`
  (`drain_handles_refuses_a_cell_that_predates_the_spool_metadata_true_up`,
  `drain_handles_refuses_a_cell_schema_revision_this_build_does_not_know`) drive `drain_handles`
  itself against a real R27 cell and a planted future marker; a call-site-direct test on
  `verify_schema_revision` does not catch its own call being deleted from `drain_handles`, since
  every offline fixture in that crate already installs the current schema. The disposition arm that
  maps the two schema `DrainError`s to `Internal` (not the generic `DrainAuthority(_) => Transient`)
  is pinned offline in the same file:
  `drain_authority_schema_refusals_classify_as_internal_and_keep_their_operator_message`. A crate
  that needs `cell_schema_install::install_cell_schema_at` (a real R27 fixture) for its own tests
  needs `lore-object-dispatch = { workspace = true, features = ["test_seams"] }` in
  `[dev-dependencies]` — it's `#[cfg(feature = "test_seams")]`-gated upstream in that crate, the
  same shape `lore-transport`/`lore-revision` use their own `test_seams` for.
- **WP-115 blocker 6: BLAKE3 leaves PostgreSQL, cell schema R31 / migration 0031 [SERVER]**: database
  records are digest-free `*-v2` preimages; participant commitment is SHA-256; `drain_check_ready_v2`
  takes `(spool_revision, ready_at_unix_ms)`. Offline: `cargo test -p lore-object-dispatch --test
  cell_schema_install --test dispatch_client` (R31 pins, `the_r31_step_calls_no_database_blake3_and_emits_only_v2_record_tags`)
  and `cargo test -p lore-fragment-provider`. Live, all on plain images with no `plpython3u`:
  `run-cell-schema-install-live.ps1` (PG16 and PG18, `-PostgresImage postgres:16`),
  `run-local-authority-live.ps1` (`dispatch_client_live` installs the full chain and pins hand-built
  v2 records), and `run-cell-schema-forward-upgrade-live.ps1`, whose R25-R30 cases keep the
  `Dockerfile.postgres-blake3` image and which adds the R30 to R31 backfill, enrolled-participant
  refusal, and v2 release-receipt cases. Fixture traps:
  [testing-gotchas.md](testing-gotchas.md#r31-migration-0031-blake3-leaves-postgresql-fixture-gotchas).
- **CR-039 clean-cell fragment schema forward upgrade [SERVER, `lore-postgres/src/domain/fragments/upgrade.rs`]**:
  `PostgresFragmentCoordinator::upgrade_clean_schema` moves an exact revision-4 clean cell to
  revision 7 (WP-122's stage custody schema plus WP-115 row 78's stage charge counters), or an
  exact revision-6 cell to 7 (the counters only), in one transaction; `AlreadyCurrent` on an exact
  revision-7 cell; every other catalog state refused by name; `bootstrap()` refuses a behind clean
  cell before any DDL, naming the `loreserver domain upgrade-fragments --confirm-replicas-stopped`
  remedy. Postgres-only, no MinIO/S3 (the upgrade is offline and database-only). Offline: unit tests
  in `upgrade.rs` itself pin the relation-list partition and that the stage DDL creates every object
  the classifier checks. Live: `pwsh -File lore-postgres/tests/run-fragment-schema-upgrade-live.ps1`
  — 15 cases in `lore-postgres --test domain_fragment_schema_upgrade` (seam catalog match, happy
  path with pre-existing revision-4 data surviving plus a real post-upgrade stage/drain/promotion,
  `AlreadyCurrent` rerun, an aborted-transaction rerun, each named refusal, a fresh-vs-upgraded
  catalog diff covering columns/constraints/indexes/`prosrc`/triggers/grants) plus 1 case in
  `lore-server --test fragment_schema_upgrade_operator` that drives the actual `loreserver domain
  upgrade-fragments` binary end to end, refusal without `--confirm-replicas-stopped` included. See
  [testing-gotchas.md](testing-gotchas.md#cr-039-fragment-schema-upgrade-fixture-gotchas) for the
  fixture traps this tier's revision-4 downgrade and readiness fixtures needed.
- **Row 80 idea 3, per-connection prepared-statement cache [SERVER, `lore-postgres/src/statement_cache.rs`]**:
  hot fragment-coordinator statements run through `*_cached` methods; every pooled connection is
  set to `plan_cache_mode = force_custom_plan` by a `post_create` hook and read back with `SHOW`,
  and `PostgresDomainStore::connect` verifies it before schema work. Offline:
  `cargo test -p lore-postgres --test statement_cache_source_pins` (statement inventory read from
  the `*_cached(` literals; one pin per statement in `tests/common/cached_sql.rs`; no
  `DISCARD`/`RESET`/`Clean` recycle; the stage observer pool, which lacks the hook, never runs a
  cached statement). Live: five cases in `--test statement_cache_live`, run by
  `run-fragment-lifecycle-live.ps1` (setting across recycle and pool growth, verification failure,
  prepared once with `custom_plans=9, generic_plans=0` against an `auto` control, registry equals
  call-site literals, generic-plan EXPLAIN on a skewed fixture). A new `*_cached` statement fails
  the one-to-one pin check until it is pinned.
- **CR-021 AWS error honesty and retry [SERVER]**: the shared classifier preserves modeled absence,
  maps only retryable failures to `SlowDown`, and keeps permanent failures source-preserving
  `Internal`. SDK retry defaults to Standard, with Adaptive opt-in and Disabled as one attempt.
  Gates: `lore-aws` `aws_error::`, `clients::`, and permanent-service-error tests.
- **CR-021 fragment/read overload propagation [CLIENT-relevant]**: `SlowDown` survives fragment
  walks and the local-with-remote fallback boundary; genuine absence remains `AddressNotFound`.
  Gates: `cargo test -p lore-revision --test state -j 4` and
  `cargo test -p lore-storage --test unit read:: -j 4`.
- **CR-017/CR-020 authentication refresh [CLIENT]**: token pairs persist atomically, refresh is
  provider-neutral, failed refresh cannot publish partial credentials, and a full reset clears QUIC,
  gRPC, and exchanged-auth caches even when one cache is already empty. Gates:
  `cargo test -p lore-transport --test unit`, `cargo test -p lore-credential --test unit`, and
  `cargo test -p lore-revision --test auth --test auth_exchange`.
- **Native TLS roots [CLIENT]**: UCS auth trusts native OS roots while using the upstream network
  runtime. `cargo test -p lore-transport --test unit` is a smoke gate; retain live TLS coverage.
- **Remote-proven explicit sync [CLIENT]**: the in-process Rust facade can mark an exact target as
  already verified remote. Only a same-branch, non-merge, first-parent advance repairs `LATEST` and
  last-sync, including a working-tree no-op. Generic explicit sync, CLI behavior, service
  serialization, and the C ABI are unchanged. Gate:
  `cargo test -p lore-revision --test sync -j 4` (backward, no-op, older-target, cross-branch, and
  forward-advance controls).
- **Exact-selection commit transaction [CLIENT]**: See [Appendix](testing-fork-delta-inventory-appendix.md#exact-selection-commit-transaction-client). Gates: `cargo test -p lore-revision --test exact_selection_transaction -j 4 -- --test-threads=1` `cargo test -p lore-revision --test unit exact_selection -j 4` `cargo test -p lore-revision --test unit commit -j 4` `cargo test -p lore --test exact_selection_transaction -j 4 -- --test-threads=1`
- **Upstream revision-tree integration suite [mixed]**: the in-memory suite exercises batch fan-out,
  event ordering, multi-level/mixed-parent batches, concurrency, atomic rejection, and entry fields.
  Gate: `cargo test -p lore-integration-tests revision_tree_test -j 4`.
- **State-block local retention on remote fetch [CLIENT]**: See [Appendix](testing-fork-delta-inventory-appendix.md#state-block-local-retention-on-remote-fetch-client). Gates: `cargo test -p lore-integration-tests --features integration_tests storage_remote_tests -j 4`
- **Tree-block local retention [CLIENT], companion to the entry above**: See [Appendix](testing-fork-delta-inventory-appendix.md#tree-block-local-retention-client-companion-to-the-entry-above). Gates: See Appendix.
- **`revision info --delta`'s delta-read-failure surfacing [CLIENT]**: See [Appendix](testing-fork-delta-inventory-appendix.md#revision-info-delta-s-delta-read-failure-surfacing-client). Gates: `cargo test -p lore-revision --test info -j 4` `cargo test -p lore-storage --test unit read::zero_hash_address_short_circuits_to_empty_without_touching_store -j 4`
- **CR-029 domain schema, receipts, outbox-base, backfill, bypass guard [SERVER, WP-116 Phase 2/3]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-029-domain-schema-receipts-outbox-base-backfill-bypass-guard-server-wp-116-phase-2-3). Gates: `cargo test -p lore-postgres --test domain_schema --test domain_receipts --test domain_outbox \
  --test domain_backfill --test domain_migration_parity --test domain_mediated \
  --test domain_bypass --test domain_receipts_lifecycle --test domain_obliterate_fence \
  -- --ignored`
- **CR-029 D2 amendment: platform-ordered completion sequencing [SERVER]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-029-d2-amendment-platform-ordered-completion-sequencing-server). Gates: `cargo test -p lore-postgres -j 1 --test domain_maintenance -- --ignored --test-threads=1`
- **CR-030 lock fencing [SERVER, WP-117]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-030-lock-fencing-server-wp-117). Gates: `cargo test` `cargo test -p lore-server --test unit -- is_self_force_unlock_tests`
- **CR-029 WP-116 Phase 4, gRPC metadata carriage, status mapping, and the admission gate   [SERVER]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-029-wp-116-phase-4-grpc-metadata-carriage-status-mapping-and-the-admission-gate-server). Gates: `cargo test -p lore-server --test unit grpc::domain_operation_metadata
  grpc::domain_error_mapping_tests domain grpc::handlers::repository_metadata_set
  grpc::repository::v1::repository_metadata_set grpc::handlers::repository_query
  grpc::handlers::branch_list grpc::repository::v1::repository_get`
- **CR-032 superseded-epoch outbox pruning [SERVER, WP-119 Step C/Phase 8]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-032-superseded-epoch-outbox-pruning-server-wp-119-step-c-phase-8). Gates: `cargo test -p lore-postgres --test domain_outbox_prune -- --ignored --test-threads=1` `cargo test -p lore-postgres --lib domain::outbox::prune::tests`
- **CR-032 receiver-side fault-injection seam and live gap/refetch [SERVER, WP-119 Task 3]**:
  `lore-server/src/plugins/remote_notification/faults.rs`, a `DurableStreamSource` decorator behind
  `#[cfg(feature = "failure_generator")]` wrapping the real `GrpcDurableStream`
  (`event_relay/wiring.rs`). Five one-shot anchors read from `LORE_RECEIVER_FAULTS`
  (`receiver.stream.drop`, `receiver.stream.duplicate`, `receiver.stream.poison`,
  `receiver.stream.transient`, `receiver.ack.transient`), triggered by a 1-based ordinal or the
  literal `next`, armed at runtime through `<anchor>.arm` files under `LORE_RECEIVER_FAULT_DIR` and
  answered with `<anchor>.fired`; `LORE_RECEIVER_FAULT_TRACE=1` swaps in a tracing invalidation
  target so an apply/refetch is an artifact rather than an inference. Identity function in a
  default build. This is the receiver-side failpoint the two-process runner's case l (2026-09-15)
  said the crate exposed none of. Exercised by five new live cases (m..q, catalog now a..q) in
  `lore-integration-tests/tests/active_active_two_process_test.rs` via
  `run-active-active-two-process-live.ps1`, against two real `loreserver` processes sharing one
  cell Postgres/MinIO over the real gateway/mTLS/JetStream. Gates:
  `cargo clippy -p lore-server --lib --test unit --features failure_generator --no-deps -- -D warnings` (and
  the same without the feature); live: `pwsh -File
  lore-integration-tests/tests/run-active-active-two-process-live.ps1` with `LORE_RECEIVER_FAULTS`
  armed for cases n/o/p/q, `PASS=5 FAIL=0 NOT RUN=0 EXPECTED=5` at last run.
- **A-32 `live_only`/`durable` event plane and its offline switch [SERVER]**: `[notification]
  event_plane`, `DomainContext::outbox_cell_id()` (the predicate all 13 producer sites plus
  `lock_service.rs` and the fragment coordinator read instead of `cell_id()` — confirmed by a
  source-wide grep, zero remaining `.cell_id()` reads for an event decision), the cell marker/
  evidence tables in `migrations/0005_outbox_event_plane.sql`, and `loreserver outbox set-plane`
  (`lore-postgres/src/domain/outbox/event_plane.rs`, `lore-server/src/event_relay/plane.rs`). The
  resolution matrix and `check_marker` are pure and unit-tested in both modules'
  `#[cfg(test)]`. The offline switch's transactional mechanics (pending-row refusal, verbatim
  `broker_accepted`/`consumer_safe` move to `lore_outbox_retired_events` with audit,
  `AlreadyCurrent` rerun, durable-with-rows refusal, the `numbackends` and `ACCESS EXCLUSIVE
  NOWAIT` contention gates) are live-proven in `lore-postgres/tests/domain_outbox_event_plane.rs`
  (7/7 PASS, `run-event-plane-live.ps1`). Gates: `cargo test -p lore-postgres --lib
  domain::outbox::event_plane::tests` `cargo test -p lore-server --test unit event_relay::plane`;
  live: `pwsh -File lore-postgres/tests/run-event-plane-live.ps1`,
  `PASS=7 FAIL=0 NOT RUN=0 EXPECTED=7` at last run. Durable-mode regression reconfirmed unaffected:
  `run-outbox-initialization-live.ps1` 13/13, `run-outbox-producers-live.ps1` 29/29,
  `run-domain-enforcement-live.ps1` 11/11. **Known gap**: no live test drives a real governed
  mutation through `DomainContext`/`Governed*` end to end under `live_only` to prove zero outbox
  rows append across all producer kinds (it would need `p12_live.rs`'s receipt/digest/admission
  scaffolding); covered instead by the unit predicate plus the call-site sweep above. See
  [`testing-gotchas.md`](testing-gotchas.md#postgres--database-testing) ("measuring `numbackends`
  on a connection you then drop") for the harness lesson this test file's own iteration surfaced.
- **WP-114/WP-115 durable promotion send claim [SERVER, `lore-postgres/src/domain/fragments/`]**: See [Appendix](testing-fork-delta-inventory-appendix.md#wp-114-wp-115-durable-promotion-send-claim-server-lore-postgres-src-domain-fragments). Gates: `pwsh -File lore-postgres/tests/run-fragment-lifecycle-live.ps1`
- **Row 80 drain reserve permit and backoff [SERVER, `lore-postgres/src/store/write_behind/drain_reserve.rs`]**:
  per-replica `DrainReserveGate` around `reserve_spool` only; TOML keys `drain_reserve_*` under
  `[write_behind]`. Gates: `cargo test -p lore-postgres --test write_behind_drain_reserve --test
  write_behind_source_pins` (paused-time gate cases through the public API; pins for permit scope,
  the gated-only call site, and the retry set being exactly Unavailable and Contended against the
  seven `DrainError` variants) and `cargo test -p lore-server --test unit drain_reserve`. The abandon
  counter has no test readback, so `permit_timeout` is pinned by label constant and call-site scan.
- **WP-114 CD-6/CD-7 write-behind store adapter [SERVER, `lore-postgres/src/store/write_behind/`]**: See [Appendix](testing-fork-delta-inventory-appendix.md#wp-114-cd-6-cd-7-write-behind-store-adapter-server-lore-postgres-src-store-write-behind). Gates: `cargo test -p lore-postgres --test write_behind_stage --test
    write_behind_source_pins`
- **CR-035 write-behind backpressure is not unreadiness [SERVER,   `lore-server/src/fragment_write_behind.rs`]**: See [Appendix](testing-fork-delta-inventory-appendix.md#cr-035-write-behind-backpressure-is-not-unreadiness-server-lore-server-src-fragment-write-behind-rs). Gates: `cargo test -p lore-server --test unit fragment_write_behind`
- **WP-122 L5 [SERVER]**: See [Appendix](testing-fork-delta-inventory-appendix.md#wp-122-l5-server). Gates: See Appendix.
- **Pool-acquisition latency instrument [SERVER, `lore-telemetry/src/pool_acquire.rs`]**: checkout-wait
  histogram/tally, distinct from `operation_duration` and the `pool_waiting`/`pool_available` gauges;
  `100.0` and `250.0` are placement-gate thresholds and must stay boundary-inclusive. A cancelled
  `measure()` (deadline elapsed, losing `select!` branch) must still record — via an RAII
  `AcquireGuard` defaulting to `AcquireOutcome::Abandoned` until `settle()`d, recording on `Drop` so a
  `?`-early-return or a dropped future is still measured — because those are the longest waits and
  dropping them silently biases the quantile low exactly when the pool is under pressure. `Abandoned`
  is excluded from the bucket tally/quantile like `Failed`, with its own `abandoned()`/
  `abandoned_max_ms()` on the snapshot. Gate: `cargo test -p lore-telemetry --test unit pool_acquire`.
  `lore-telemetry` has no runtime dependency on `lore-base`; the crate's `[dev-dependencies]` carries
  it solely so tests can use `lore_base::lore_spawn!` (the workspace `clippy.toml`, resolved from the
  nearest ancestor since the crate has no `clippy.toml` of its own, forbids raw
  `tokio::spawn`/`JoinSet::spawn` even in tests).

- **Native S3 adapter [SERVER, `lore-postgres/src/s3_native/`]**: unit tests sit in each file
  (`--lib s3_native`: classifier table, XML fixtures, config, metadata pins). The single-attempt
  sender is tested against a local `TcpListener` stub in `lore-postgres/tests/s3_native_one_shot.rs`
  (`--test s3_native_one_shot`), asserting `issued` AND the request count the stub saw. The stub
  must be a `std` listener converted with `TcpListener::from_std` inside a `lore_spawn!` task. A
  HEAD answer has no body, so use GET to test error codes. `Build`-class errors return before
  `send_once`'s `never_sent` check, so only a `max_connections=1` +
  `connection_acquire_timeout_millis=0` shed reaches it through the stub. Upstream's signer signs
  only `host`, `content-type`, `range` and `x-amz-*`: `if-none-match` is sent but not in
  `SignedHeaders`. The live MinIO test is `#[ignore]` (`LORE_TEST_S3_ENDPOINT/BUCKET/ACCESS_KEY/
  SECRET_KEY`).  The governed transport (`store/fragment_transport.rs`) wraps that sender. Its constructor tests use
  the same stub through `#[path]` (`tests/support/s3_stub.rs`, the one copy). Its `issue*` paths
  cannot be unit-tested: a `FragmentTransportRequest` is minted only by a real
  `FragmentProviderEntry`, so the per-operation matrix is the `#[ignore]` test
  `governed_transport_never_resends_and_maps_every_operation`, run by
  `tests/run-fragment-retry-conformance-live.ps1` (owned PG container, stub S3, no MinIO; set
  `LORE_TEST_CARGO_JOBS=2` to cap cargo). The budget fixture in that script fixes the boundary and
  bucket names (`retry-conformance-*`) and the test needs `ProviderCapabilities::with_listing()`
  for list calls. A mutant that only the live matrix catches (Get body cut mapped to Throttled) is
  invisible to the non-live gates.
