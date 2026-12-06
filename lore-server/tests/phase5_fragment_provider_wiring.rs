// SPDX-FileCopyrightText: 2026 Tideshift Labs
// SPDX-License-Identifier: MIT

//! Source-shape controls for WP-118's deployment-only composition seams.
//!
//! The relevant constructors are intentionally private and require live Postgres,
//! S3, and lifecycle state. These controls pin the ordering and capability shape
//! that cannot be injected through the public plugin factory.

use lore_postgres::domain::fragments::FragmentProcessPoolInventory;

const POSTGRES_PLUGIN: &str = include_str!("../src/plugins/postgres.rs");
const SERVER: &str = include_str!("../src/server.rs");
const FRAGMENT_SEAM: &str = include_str!("../../lore-fragment-provider/src/lib.rs");
const DRAIN_SEAM: &str = include_str!("../../lore-fragment-provider/src/drain.rs");
const DISPATCH_POOL: &str = include_str!("../../lore-object-dispatch/src/dispatch_pool.rs");
const IMMUTABLE_STORE: &str = include_str!("../../lore-postgres/src/store/immutable_store.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("fixture start must exist");
    let remainder = &source[start..];
    let end = remainder.find(end).expect("fixture end must exist");
    &remainder[..end]
}

/// Removes `//`-to-end-of-line comments, conservatively.
///
/// Copied verbatim from `lore-fragment-provider/tests/seam_source_pins.rs`
/// rather than re-derived: its known limit is recorded there, and two
/// independently written walkers would drift.
fn strip_line_comments(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                return "";
            }
            if line.contains('"') {
                return line;
            }
            match line.find("//") {
                Some(index) => &line[..index],
                None => line,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Comments stripped, and every `#[cfg(test)]`-attributed item removed by
/// structure so that code after the test module stays visible.
///
/// **A whole-file scan that does not do this counts test fixtures as shipped
/// code, and its premise expires the first time someone adds one.** That is
/// exactly what happened to the pool-construction count below: WP-114 CD-6's
/// drain unit cases needed a `FragmentProviderEntry`, their fixture built a
/// pool, and a pin reading "one construction site in the file" started reading
/// two — while shipped code still had exactly one.
fn shipped_code(text: &str) -> String {
    let stripped = strip_line_comments(text);
    let mut out = String::with_capacity(stripped.len());
    let mut rest = stripped.as_str();
    while let Some(index) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..index]);
        rest = skip_attributed_item(&rest[index..]).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

fn skip_attributed_item(text: &str) -> Option<&str> {
    let mut depth = 0usize;
    for (index, character) in text.char_indices() {
        match character {
            ';' if depth == 0 => return Some(&text[index + 1..]),
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&text[index + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

fn assert_precedes(source: &str, first: &str, second: &str) {
    let first = source.find(first).expect("first marker must exist");
    let second = source.find(second).expect("second marker must exist");
    assert!(first < second, "first marker must precede second marker");
}

#[test]
fn disabled_or_absent_config_returns_before_dispatch_composition() {
    let enabled_conversion = between(
        POSTGRES_PLUGIN,
        "fn enabled_fragment_provider_config(",
        "fn parse_config(",
    );
    assert!(enabled_conversion.contains(".filter(|fragment_provider| fragment_provider.enabled)"));
    assert!(enabled_conversion.contains("return Ok(None);"));

    let connect = between(
        POSTGRES_PLUGIN,
        "pub(crate) async fn connect_immutable_store(",
        "/// Build the CR-029 domain coordinator",
    );
    assert_precedes(
        connect,
        "let fragment_activation = match fragment_provider",
        "let tls = build_tls",
    );
    assert_precedes(
        connect,
        "let Some((fragment_provider, activation, expected_database_identity)) = fragment_activation",
        "std::fs::read_to_string",
    );
    assert_precedes(
        connect,
        "return Ok(store);",
        "FragmentDispatchRuntimeConfig",
    );
    assert_precedes(connect, "return Ok(store);", ".with_fragment_provider(");
}

#[test]
fn write_claim_capability_cutover_is_attested_on_both_legacy_and_enabled_routes() {
    let connect = between(
        POSTGRES_PLUGIN,
        "pub(crate) async fn connect_immutable_store(",
        "/// Build the CR-029 domain coordinator",
    );
    assert_precedes(
        connect,
        "PostgresImmutableStore::connect(",
        ".fragment_write_capability_readiness()",
    );
    assert_precedes(
        connect,
        ".fragment_write_capability_readiness()",
        "fragment write capability is claims-required; an absent or disabled fragment_provider cannot start",
    );
    assert!(connect.contains(
        "if capability.write_capability.claims_required() {\n            return Err(config_error(\n                plugin_name,\n                \"fragment write capability is claims-required; an absent or disabled fragment_provider cannot start\""
    ));
    assert!(connect.contains("readiness.schema_version != FRAGMENT_SCHEMA_VERSION"));
    assert!(connect.contains(".provider_write_authority_revision()"));
    assert!(connect.contains(
        "provider_write_authority_revision does not match the claims-required database capability"
    ));
    assert!(connect.contains(
        "!= Some(required_revision)\n    {\n        return Err(config_error(\n            plugin_name,\n            \"fragment_provider provider_write_authority_revision does not match the claims-required database capability\""
    ));
    assert_precedes(
        connect,
        "provider_write_authority_revision does not match the claims-required database capability",
        "std::fs::read_to_string",
    );

    assert!(POSTGRES_PLUGIN.contains("provider_write_authority_revision: Option<String>"));
    for retired in ["credential_rotation_complete", "allow_optional_claims"] {
        assert!(!POSTGRES_PLUGIN.contains(retired));
    }
}

#[test]
fn lifecycle_is_composed_and_proven_ready_before_provider_activation() {
    let startup = between(
        SERVER,
        "let fragment_process_pool_inventory = postgres_fragment_process_pool_inventory",
        "let mutable_context = MutableStorePluginContext",
    );
    let enabled = between(startup, "if let Some(process_pool_inventory)", "} else {");
    assert_precedes(
        enabled,
        "configure_domain_context(&settings).await?",
        "configure_immutable_store_via_plugin(",
    );
    assert!(enabled.contains("FragmentProviderActivation::new("));
    for field in [
        "coordinator",
        "process_pool_inventory",
        "expected_database_identity",
    ] {
        assert!(enabled.contains(field), "activation omitted {field}");
    }
    assert!(enabled.contains(
        "FragmentProviderActivation::new(\n            coordinator,\n            process_pool_inventory,\n            expected_database_identity,\n        )"
    ));

    let legacy = between(
        startup,
        "} else {",
        // The tuple gained WP-114 CD-7's staging handle, so it is now formatted
        // across lines. The pin follows the shape rather than relaxing to a
        // substring that would also match the enabled arm above it.
        "            configured_domain,\n        )\n    };",
    );
    assert_precedes(
        legacy,
        "configure_immutable_store_via_plugin(",
        "configure_domain_context(&settings).await?",
    );
    assert!(
        startup
            .contains("configured_domain\n            .fragment_coordinator\n            .clone()")
    );

    let connect = between(
        POSTGRES_PLUGIN,
        "pub(crate) async fn connect_immutable_store(",
        "/// Build the CR-029 domain coordinator",
    );
    assert_precedes(
        connect,
        "let FragmentProviderActivation",
        "coordinator.readiness().await",
    );
    assert_precedes(
        connect,
        "if !readiness.lifecycle_enabled",
        "std::fs::read_to_string",
    );
    assert_precedes(
        connect,
        "if !readiness.ready_for_lifecycle()",
        ".with_fragment_provider(",
    );
    assert_eq!(connect.matches(".with_fragment_provider(").count(), 1);
}

#[test]
fn whole_server_validates_the_exact_six_pool_inventory_before_any_boot_io() {
    let startup = between(
        SERVER,
        "let fragment_process_pool_inventory = postgres_fragment_process_pool_inventory",
        "let mutable_context = MutableStorePluginContext",
    );
    for marker in [
        ".map(lore_postgres::domain::fragments::FragmentProcessPoolInventory::validate)",
        ".transpose()",
        "Invalid Postgres process pool inventory",
    ] {
        assert!(
            startup.contains(marker),
            "missing preflight marker {marker}"
        );
        assert_precedes(
            startup,
            marker,
            "configure_domain_context(&settings).await?",
        );
        assert_precedes(startup, marker, "configure_immutable_store_via_plugin(");
    }
    assert_precedes(
        startup,
        "Invalid Postgres process pool inventory",
        "if let Some(process_pool_inventory)",
    );
    assert_eq!(
        startup
            .matches("FragmentProcessPoolInventory::validate")
            .count(),
        1,
        "server must use the seam-owned canonical validation exactly once"
    );

    let valid = |values: [u32; 6]| {
        let [immutable, mutable, lock, domain, dispatch, relay] = values;
        FragmentProcessPoolInventory {
            immutable_pool_max: immutable,
            mutable_pool_max: mutable,
            lock_pool_max: lock,
            domain_pool_max: domain,
            dispatch_pool_max: dispatch,
            relay_pool_max: relay,
        }
        .validate()
    };
    assert!(valid([1, 2, 3, 4, 5, 0]).is_ok(), "total 15 must pass");
    assert!(
        valid([2, 3, 4, 5, 5, 1]).is_ok(),
        "exact total 20 must pass"
    );
    // A zero relay pool is a disabled relay, which every cell is today.
    assert!(
        valid([1, 1, 1, 1, 1, 0]).is_ok(),
        "a disabled relay must not read as an undeclared pool"
    );
    // ...and counting an enabled one can legitimately push a cell over.
    assert!(
        valid([5, 5, 5, 4, 1, 5]).is_err(),
        "24 connections must fail before boot I/O once the relay is counted"
    );
    for invalid in [
        [0, 1, 1, 1, 1, 0],
        [1, 0, 1, 1, 1, 0],
        [1, 1, 1, 0, 1, 0],
        [u32::MAX, 1, 1, 1, 1, 0],
        [4, 4, 4, 4, 5, 0],
    ] {
        assert!(
            valid(invalid).is_err(),
            "whole-server inventory {invalid:?} must fail before boot I/O"
        );
    }

    // A Postgres-mode cell with neither a fragment provider nor the relay is a
    // legal inventory, not an under-declared one — and it is now built and
    // checked, where it used to escape the ceiling entirely.
    assert!(
        valid([1, 1, 1, 1, 0, 0]).is_ok(),
        "a provider-disabled, relay-disabled cell must still declare a valid inventory"
    );
    assert!(
        valid([1, 1, 0, 1, 1, 0]).is_ok(),
        "a lock store outside Postgres mode declares a zero lock pool, not an invalid one"
    );
    assert!(
        valid([5, 5, 5, 4, 0, 5]).is_err(),
        "24 connections must fail before boot I/O on a provider-disabled cell too"
    );
}

#[test]
fn enabled_none_refuses_before_tls_s3_or_store_connection() {
    let connect = between(
        POSTGRES_PLUGIN,
        "pub(crate) async fn connect_immutable_store(",
        "/// Build the CR-029 domain coordinator",
    );
    let refusal = "enabled fragment_provider requires the lifecycle coordinator and exact process pool inventory";
    assert!(!connect.contains("fragment_activation.is_none()"));
    assert_precedes(connect, refusal, "let tls = build_tls");
    assert_precedes(connect, refusal, "let object = cfg.object_store");
    assert_precedes(connect, refusal, "PostgresImmutableStore::connect(");
}

#[test]
fn actual_five_pool_maxima_flow_from_their_own_resolved_configs() {
    let inventory = between(
        POSTGRES_PLUGIN,
        "pub(crate) fn fragment_process_pool_inventory(",
        "/// Build the Postgres TLS settings",
    );
    for required in [
        "let immutable = parse_config(PLUGIN_NAME, immutable_config)?",
        "let mutable = parse_config(PLUGIN_NAME, mutable_config)?",
        "Some(config) => parse_config(PLUGIN_NAME, config)?.pool_max",
        "immutable_pool_max: immutable.pool_max",
        "mutable_pool_max: mutable.pool_max",
        "lock_pool_max,",
        "domain_pool_max: mutable.domain_pool_max",
        // Zero when no provider is configured, so a provider-disabled cell is
        // still held to the ceiling. The mapping is still exact and still
        // never inferred from another pool.
        ".map_or(0, |fragment_provider| fragment_provider.dispatch_pool_max)",
    ] {
        assert!(
            inventory.contains(required),
            "missing exact inventory mapping {required}"
        );
    }

    let server_inventory = between(
        SERVER,
        "fn postgres_fragment_process_pool_inventory(",
        "async fn configure_mutable_store_via_plugin(",
    );
    assert!(server_inventory.contains("settings.mutable_store.mode == \"postgres\""));
    assert!(server_inventory.contains("Some(\"postgres\")"));
    for store_type in ["immutable_store", "mutable_store", "lock_store"] {
        assert!(server_inventory.contains(store_type));
    }
    assert!(server_inventory.contains("fragment_process_pool_inventory("));
}

#[test]
fn one_arc_dispatch_pool_serves_attestation_and_charge_authority() {
    let connect = between(
        FRAGMENT_SEAM,
        "    pub async fn connect<P>(",
        "    pub fn boundary(&self)",
    );
    assert_eq!(connect.matches("DispatchRuntimePool::new(").count(), 1);
    assert_eq!(connect.matches("Arc::new(").count(), 1);
    assert!(connect.contains("DispatchRuntimeClient::new(pool.clone())"));
    assert!(connect.contains("attest_cell_schema(&dispatch, boundary)"));
    assert!(connect.contains("PostgresProviderChargeAuthority::new(pool.clone())"));
    assert_precedes(
        connect,
        "let ValidatedFragmentProcessPoolInventory { inventory, budget }",
        "DispatchRuntimePool::new(",
    );
    for field in ["pool_max: inventory.dispatch_pool_max", "budget,"] {
        assert!(connect.contains(field), "budget omitted {field}");
    }
    assert_precedes(connect, "DispatchRuntimeClient::new", "attest_cell_schema(");
    assert_precedes(
        connect,
        "attest_cell_schema(",
        "PostgresProviderChargeAuthority::new",
    );
    assert_precedes(
        connect,
        "PostgresProviderChargeAuthority::new",
        "with_transport_port(",
    );
    // WP-114 CD-8's retention pass and CD-6's drain capability both run on this
    // same Arc rather than opening a second pool, so
    // `DISPATCH_PROCESS_CONNECTION_LIMIT`'s process inventory is unchanged.
    // Checked over the whole seam because the retained field and its accessors
    // sit outside `connect`'s window.
    //
    // **Shipped code only.** An earlier revision scanned the raw file and so
    // counted the drain cases' own `drain_entry` fixture as a second
    // construction site. Shipped code had exactly one throughout; the pin was
    // reading test code. See `shipped_code` for why that is the general trap.
    let shipped_seam = format!(
        "{}\n{}",
        shipped_code(FRAGMENT_SEAM),
        shipped_code(DRAIN_SEAM)
    );
    assert_eq!(
        shipped_seam.matches("DispatchRuntimePool::new(").count(),
        1,
        "the seam must construct exactly one dispatch pool in shipped code"
    );

    // The count alone is not the property, and on its own it stops biting the
    // moment a third accessor is added: a new accessor that opened its own pool
    // would be caught, but one that took a pool handed to it would not, and
    // neither would a count that quietly moved. So each accessor is also
    // asserted to MINT from the retained field. One pool, N accessors, each
    // proven to reuse it — that is the invariant the process inventory rests on.
    let retention = between(
        FRAGMENT_SEAM,
        "    pub fn cell_retention(",
        "    fn drain_capability(",
    );
    assert!(
        retention.contains("CellRetentionClient::new(self.pool.clone())"),
        "the retention client must be minted from the entry's own retained pool"
    );
    let drain = between(
        FRAGMENT_SEAM,
        "    fn drain_capability(",
        "    pub async fn admit_operation(",
    );
    assert!(
        drain.contains("DispatchRuntimeClient::new(self.pool.clone())"),
        "the drain capability must be minted from the entry's own retained pool"
    );
    assert!(!shipped_seam.contains("pub fn drain_capability("));
    let handles = between(
        DRAIN_SEAM,
        "    pub async fn drain_handles(",
        "impl FragmentDrainCapability {",
    );
    assert!(handles.contains("DrainClient::new(self.pool.clone())"));
    assert!(handles.contains(".drain_capability("));
    assert!(handles.contains("FragmentDrainMaintenanceHandle {"));
}

#[test]
fn server_exposes_only_pinned_ca_tls_and_the_pool_owns_the_operation_envelope() {
    let connect = between(
        POSTGRES_PLUGIN,
        "pub(crate) async fn connect_immutable_store(",
        "/// Build the CR-029 domain coordinator",
    );
    assert!(connect.contains("FragmentDispatchTls::PinnedRootCa(dispatch_ca)"));
    assert!(!connect.contains("FragmentDispatchTls::Disabled"));
    assert_precedes(
        connect,
        "std::fs::read_to_string",
        "FragmentDispatchRuntimeConfig",
    );
    assert_precedes(
        connect,
        "dispatch_ca.trim().is_empty()",
        "FragmentDispatchRuntimeConfig",
    );

    let pool_new = between(
        DISPATCH_POOL,
        "    pub fn new(config: DispatchPoolConfig)",
        "    /// The identity this pool connects as.",
    );
    assert!(pool_new.contains(".statement_timeout"));
    assert!(pool_new.contains(".checked_add(config.lock_timeout)"));
    assert!(DISPATCH_POOL.contains("pinned root CA requires sslmode=require"));
}

#[test]
fn boundary_and_physical_sdk_target_are_attested_before_gateway_construction() {
    let enabled_conversion = between(
        POSTGRES_PLUGIN,
        "fn enabled_fragment_provider_config(",
        "fn parse_config(",
    );
    assert!(enabled_conversion.contains("&object_store.bucket"));
    assert!(enabled_conversion.contains("&region"));
    assert!(enabled_conversion.contains("&endpoint_host"));

    let attach = between(
        IMMUTABLE_STORE,
        "    pub async fn with_fragment_provider(",
        "    fn hash_key(hash: Hash)",
    );
    assert_precedes(
        attach,
        "target.bucket != self.bucket",
        "FragmentProviderEntry::connect(",
    );
    // The physical sender is built from the store's own settings, then bound to the target
    // before the entry is connected. No SDK client is cloned or read for its config.
    assert_precedes(
        attach,
        "crate::s3_native::build_one_shot(&self.object",
        "FragmentProviderEntry::connect(",
    );
    assert!(!attach.contains("sdk_client"));
    assert!(attach.contains("PostgresFragmentS3Transport::new("));
    assert_precedes(
        attach,
        "PostgresFragmentS3Transport::new(",
        "FragmentProviderEntry::connect(",
    );
}

#[test]
fn physical_database_identity_is_bound_before_schema_charge_or_gateway_construction() {
    let connect = between(
        FRAGMENT_SEAM,
        "    pub async fn connect<P>(",
        "    pub fn boundary(&self)",
    );
    assert_precedes(
        connect,
        "attest_database_identity(config.expected_database_identity.0)",
        "attest_cell_schema(&dispatch, boundary)",
    );
    assert_precedes(
        connect,
        "attest_database_identity(config.expected_database_identity.0)",
        "PostgresProviderChargeAuthority::new(pool.clone())",
    );
    assert_precedes(
        connect,
        "attest_database_identity(config.expected_database_identity.0)",
        "FragmentProviderGateway::with_transport_port(",
    );

    let activation = between(
        POSTGRES_PLUGIN,
        "pub(crate) struct FragmentProviderActivation",
        "const MAX_DISPATCH_POOL_MAX",
    );
    assert!(activation.contains("expected_database_identity: DatabaseIdentity"));
    let plugin_connect = between(
        POSTGRES_PLUGIN,
        "pub(crate) async fn connect_immutable_store(",
        "/// Build the CR-029 domain coordinator",
    );
    assert!(plugin_connect.contains("activation.expected_database_identity.system_identifier"));
    assert!(plugin_connect.contains("activation.expected_database_identity.database_oid"));
    assert!(!plugin_connect.contains("activation.expected_database_identity.database_name"));
}

#[test]
fn get_remains_unmetered_and_phase5_config_has_no_spool_route() {
    let gateway = between(
        FRAGMENT_SEAM,
        "impl FragmentProviderGateway {",
        "impl std::fmt::Debug for FragmentProviderGateway",
    );
    let get = between(
        gateway,
        "    pub async fn get(\n",
        "    /// Runs every local Phase 4 check",
    );
    assert!(get.contains("ProviderGetAttemptRequest"));
    assert!(get.contains(".issue_get(&request, operation)"));
    for forbidden in [
        "ProviderAttemptLedger",
        "BudgetPin",
        "charge_authority",
        "deadline",
        "admit_operation",
    ] {
        assert!(!get.contains(forbidden), "GET widened through {forbidden}");
    }

    let raw_config = between(
        POSTGRES_PLUGIN,
        "pub struct FragmentProviderConfig",
        "impl fmt::Debug for FragmentProviderConfig",
    );
    for forbidden in ["spool", "write_behind", "ReservePut", "PutSpoolReady"] {
        assert!(
            !raw_config.contains(forbidden),
            "Phase 5 config exposed retired vocabulary {forbidden}"
        );
    }
    assert!(raw_config.contains("dispatch_postgres_url"));
    assert!(raw_config.contains("provider_boundary_id"));
}

/// WP-114 CD-8 gave `lore-server` a direct `lore-object-dispatch` dependency,
/// so `DispatchRuntimePool::new` became nameable at the composition root for
/// the first time.
///
/// Nothing else pins that it stays unused there. CD-8's contract is that the
/// retention pass runs on the pool the provider entry already opened, so that
/// `DISPATCH_PROCESS_CONNECTION_LIMIT`'s six-pool process inventory is not
/// renegotiated; a second pool opened anywhere in this crate would break that
/// silently, since every pool validates its own budget in isolation and the
/// inventory check would still pass.
///
/// Scanned over the whole crate rather than one file, because the point is that
/// no file does it.
#[test]
fn lore_server_opens_no_dispatch_pool_of_its_own() {
    fn walk(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("lore-server/src must be readable");
        for entry in entries {
            let path = entry.expect("a readable directory entry").path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources = Vec::new();
    walk(&root, &mut sources);
    assert!(
        sources.len() > 20,
        "the crate walk found only {} files, so it is proving nothing",
        sources.len()
    );

    let mut scanned_the_wiring = false;
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("a readable source file");
        if path.ends_with("fragment_retention.rs") {
            scanned_the_wiring = true;
            assert!(
                text.contains("handle.into_client()"),
                "the retention client must come from the provider entry's own pool"
            );
        }
        // Comments stripped conservatively, so prose that legitimately names the
        // pool type does not trip a rule about constructing one. A line holding
        // a quote is kept whole rather than cut at its first `//`, the same rule
        // the seam's own scanner uses, so a string literal cannot hide code.
        let code = text
            .lines()
            .map(|line| {
                if line.trim_start().starts_with("//") {
                    return "";
                }
                if line.contains('"') {
                    return line;
                }
                match line.find("//") {
                    Some(index) => &line[..index],
                    None => line,
                }
            })
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        for token in ["DispatchRuntimePool", "DispatchPoolConfig"] {
            assert!(
                !code.contains(token),
                "{} names {token}; the retention pass must run on the provider \
                 entry's existing pool, not one this crate opens",
                path.display(),
            );
        }
    }
    assert!(
        scanned_the_wiring,
        "the CD-8 wiring module was not among the scanned files"
    );
}
