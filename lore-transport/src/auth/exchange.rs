// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use lore_base::error::AddressNotFound;
use lore_base::error::Disconnected;
use lore_base::error::Maintenance;
use lore_base::error::NoRemote;
use lore_base::error::NotAuthenticated;
use lore_base::error::NotAuthorized;
use lore_base::error::NotFound;
use lore_base::error::NotSupported;
use lore_base::error::OutcomeUnknown;
use lore_base::error::Oversized;
use lore_base::error::SlowDown;
use lore_base::lore_debug;
use lore_base::lore_spawn_guarded;
use lore_base::lore_trace;
use lore_base::lore_warn;
use lore_base::types::RepositoryId;
use lore_credential::get_domain_or_empty;
use lore_credential::insecure_decode_token;
use lore_credential::is_token_expired;
use lore_credential::is_token_expired_at;
use lore_credential::token_store;
use lore_credential::token_store::Refreshed;
use lore_credential::token_store::StoredToken;
use lore_credential::token_store::TokenReceipt;
use lore_credential::token_store::tokens_only_for_recipient_domain;
use lore_credential::unsigned_identity_token;
use lore_credential::verify_jwt_usage_for_remote;
use lore_error_set::prelude::*;
use tokio::sync::Mutex;

use crate::auth::AuthEndpoint;
use crate::connection::CredentialStore;
use crate::connection::credential_store;

#[error_set]
pub enum ExchangeError {
    NotAuthenticated,
    NotAuthorized,
    Disconnected,
    SlowDown,
    Maintenance,
    NotFound,
    AddressNotFound,
    NoRemote,
    NotSupported,
    Oversized,
    /// Declared so an unknown outcome forwarded from `ProtocolError` survives this hop
    /// rather than being collapsed (WP-120). The exchange itself never produces one.
    OutcomeUnknown,
}

type AuthEndpointUrl = String;
type Identity = String;
type CacheResourceId = String;
type RecipientDomain = String;
type CredentialFingerprint = String;
#[lore_macro::test_pub]
type AuthzKey = (
    AuthEndpointUrl,
    Identity,
    CacheResourceId,
    RecipientDomain,
    CredentialFingerprint,
    CredentialStore,
);

/// A key's flight lock and the number of callers waiting on or holding it.
type Flight = (Arc<Mutex<()>>, usize);

/// The in-memory authorization cache.
///
/// `tokens` is held only for one map read or write, never across an await.
/// A miss runs its exchange under that key's own flight lock in `flights`, so
/// concurrent misses on one key share a single exchange while misses on
/// different keys run in parallel. `flights` holds a key only while a lookup
/// for it is in progress, with the number of callers waiting on or holding it.
///
/// `epoch` is held shared for the whole of a lookup and exclusively by
/// [`clear_authz_cache`]. A clear therefore waits out every exchange already
/// running, as it did when one lock guarded everything, and none of them can
/// put an entry back after it returns.
#[lore_macro::test_pub]
struct AuthzCache {
    epoch: tokio::sync::RwLock<()>,
    /// Each token with its receipt (upstream v0.15.0 `e0a8ad76`), so its expiry is measured from
    /// when it was received rather than against a local clock that may be skewed.
    tokens: parking_lot::Mutex<HashMap<AuthzKey, StoredToken>>,
    flights: parking_lot::Mutex<HashMap<AuthzKey, Flight>>,
}

static AUTHZ_CACHE: std::sync::OnceLock<AuthzCache> = std::sync::OnceLock::new();

/// One caller's share of a key's flight lock.
///
/// Dropping it, whether its caller finished, failed, or was cancelled while
/// waiting or exchanging, releases the share. The last share removes the key
/// from `flights`, so no outcome leaves a key wedged or the map growing.
struct FlightTicket {
    key: AuthzKey,
    flight: Arc<Mutex<()>>,
}

impl FlightTicket {
    fn join(key: &AuthzKey) -> Self {
        let mut flights = cache().flights.lock();
        let entry = flights
            .entry(key.clone())
            .or_insert_with(|| (Arc::new(Mutex::new(())), 0));
        entry.1 += 1;
        Self {
            key: key.clone(),
            flight: entry.0.clone(),
        }
    }
}

impl Drop for FlightTicket {
    fn drop(&mut self) {
        let mut flights = cache().flights.lock();
        let last = match flights.get_mut(&self.key) {
            Some(entry) if Arc::ptr_eq(&entry.0, &self.flight) => {
                entry.1 = entry.1.saturating_sub(1);
                entry.1 == 0
            }
            _ => false,
        };
        if last {
            flights.remove(&self.key);
        }
    }
}

/// What an exchange authorizes against.
#[derive(Clone, Copy)]
enum AuthzResource<'a> {
    Repository(RepositoryId),
    Custom(&'a str),
}

/// Refresh authentication five minutes before expiry so the existing
/// once-per-minute auth loop has multiple retry opportunities.
pub const AUTHENTICATION_REFRESH_LEAD_MS: u64 = 5 * 60 * 1_000;
const AUTHENTICATION_REFRESH_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const AUTHENTICATION_REFRESH_PROVIDER_TIMEOUT: Duration = Duration::from_secs(15);

#[lore_macro::test_pub]
#[derive(Clone, Copy)]
struct AuthenticationRefreshTimeouts {
    lock: Duration,
    provider: Duration,
}

const AUTHENTICATION_REFRESH_TIMEOUTS: AuthenticationRefreshTimeouts =
    AuthenticationRefreshTimeouts {
        lock: AUTHENTICATION_REFRESH_LOCK_TIMEOUT,
        provider: AUTHENTICATION_REFRESH_PROVIDER_TIMEOUT,
    };

#[lore_macro::test_pub]
fn cache() -> &'static AuthzCache {
    AUTHZ_CACHE.get_or_init(|| AuthzCache {
        epoch: tokio::sync::RwLock::new(()),
        tokens: parking_lot::Mutex::new(HashMap::new()),
        flights: parking_lot::Mutex::new(HashMap::new()),
    })
}

/// Evicts every exchanged authorization token from the in-memory cache.
/// Entries are keyed per `(auth_url, identity, resource, recipient_domain)`
/// and otherwise live until process exit — a credential reset (sign-out) must
/// drop them so a later session cannot reuse the previous identity's tokens.
/// Called from `connection::drop_connections()` as part of the full transport
/// reset.
pub async fn clear_authz_cache() {
    if let Some(cache) = AUTHZ_CACHE.get() {
        let _epoch = cache.epoch.write().await;
        cache.tokens.lock().clear();
    }
}

/// The key an authorization for `resource` is cached under: the endpoint, the identity, the
/// resource, the recipient domain, the fingerprint of the identity token the caller supplied,
/// empty for credentials from the token store, and the token store the call reads.
fn authorization_cache_key(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    resource: &str,
    recipient_domain: &str,
    identity_token: &str,
) -> AuthzKey {
    (
        auth_endpoint.url.clone(),
        identity.to_string(),
        resource.to_string(),
        recipient_domain.to_string(),
        lore_credential::token_fingerprint(identity_token),
        credential_store(),
    )
}

/// The key an authorization for `resource` is stored under in the token store.
#[lore_macro::test_pub]
fn authorization_store_key(auth_endpoint: &AuthEndpoint, resource: &str) -> String {
    format!("{auth_endpoint}/{resource}")
}

/// Forgets `refused`, an authorization for `repository` that [`exchange`] handed out and the
/// server has since refused, so the next exchange does not serve `refused` until it expires.
///
/// It is forgotten from the cache and, unless the caller supplied the identity token, from the
/// token store, which the exchange reads on a cache miss. The cache stays locked until both are
/// done, so no exchange reads `refused` back from the store meanwhile. An entry holding another
/// token is left alone, as another caller has replaced it already. The store's entry is compared
/// as [`token_store::remove_user_token_if`] compares it, so one another process has stored is
/// left alone too.
#[lore_macro::test_pub]
pub(crate) async fn forget_refused_authorization(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    repository: RepositoryId,
    recipient_domain: &str,
    identity_token: &str,
    refused: &str,
) {
    let repository = repository.to_string();
    let cache_key = authorization_cache_key(
        auth_endpoint,
        identity,
        &repository,
        recipient_domain,
        identity_token,
    );
    // FORK-LOCAL (Tideshift): the fork's cache is per-key single-flight (see [AuthzCache]), so
    // holding the key's flight lock is what keeps an exchange for this key from reading `refused`
    // back from the store meanwhile. Never hold the map lock across the store removal.
    let authz = cache();
    let _epoch = authz.epoch.read().await;
    let ticket = FlightTicket::join(&cache_key);
    let _flight = ticket.flight.lock().await;
    {
        let mut tokens = authz.tokens.lock();
        if tokens
            .get(&cache_key)
            .is_some_and(|entry| entry.token == refused)
        {
            tokens.remove(&cache_key);
        }
    }
    if identity_token.is_empty() {
        let token_store_key = authorization_store_key(auth_endpoint, &repository);
        let _ = token_store::remove_user_token_if(&token_store_key, identity, refused)
            .await
            .inspect_err(|err| lore_warn!("Failed to remove a refused authorization: {err}"));
    }
}

pub fn is_expired(expires: u64) -> bool {
    let current_time = current_time_ms();
    current_time >= expires
}

#[lore_macro::test_pub]
fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Pure refresh-window decision, exposed for boundary tests.
pub fn authentication_refresh_due(expires_ms: u64, now_ms: u64) -> bool {
    expires_ms <= now_ms.saturating_add(AUTHENTICATION_REFRESH_LEAD_MS)
}

/// Whether a token whose claims are `info`, received as `receipt` says, is due for refresh at
/// `now_ms`: it expires within [`AUTHENTICATION_REFRESH_LEAD_MS`], capped by its lifetime.
///
/// Upstream v0.15.0 (`e0a8ad76`) measures expiry from the receipt, so a skewed local clock does
/// not move it. The fork keeps its lead window on top: the receipt-relative check is asked at
/// `now_ms` plus the lead. Without a receipt it is exactly [`authentication_refresh_due`].
///
/// FORK-LOCAL (Tideshift): the lead is capped by the token's lifetime, where the receipt or the
/// claims give one ([`authentication_refresh_lead_ms`]), so a token is never due before half of
/// it has passed. Uncapped, a token living less than the lead would be due the moment it was
/// received, and every call would present the refresh token again.
#[lore_macro::test_pub]
fn authentication_refresh_due_for(
    info: &lore_credential::UserInfo,
    receipt: TokenReceipt,
    now_ms: u64,
) -> bool {
    is_token_expired_at(
        info.issued_at,
        info.expires,
        receipt.received_at,
        receipt.lifetime_ms,
        now_ms.saturating_add(authentication_refresh_lead_ms(info, receipt)),
    )
}

/// The lead [`authentication_refresh_due_for`] asks the expiry check at: the fork's
/// [`AUTHENTICATION_REFRESH_LEAD_MS`], capped so that with the expiry check's own margin
/// ([`lore_credential::EARLY_REFRESH_MARGIN_MS`], at most half the lifetime) it never exceeds
/// half the token's lifetime. The lifetime is the one the expiry check measures: the issuer's
/// `expires_in` from the receipt, else `exp - iat` from the claims, capped by `exp` less the
/// receipt time where the receipt is within 10 minutes after `iat` (a backdated `iat`); without
/// either the lead is uncapped.
fn authentication_refresh_lead_ms(info: &lore_credential::UserInfo, receipt: TokenReceipt) -> u64 {
    // As `lore_credential::jwt::is_token_expired_at` reads a backdated `iat`.
    const BACKDATED_IAT_TOLERANCE_MS: u64 = 10 * 60 * 1000;
    let lifetime = receipt.lifetime_ms.or_else(|| {
        let iat = info
            .issued_at
            .filter(|&iat| iat > 0 && iat < info.expires)?;
        let claim_lifetime = info.expires - iat;
        Some(match receipt.received_at {
            Some(received_at)
                if received_at >= iat && received_at - iat <= BACKDATED_IAT_TOLERANCE_MS =>
            {
                claim_lifetime.min(info.expires.saturating_sub(received_at))
            }
            _ => claim_lifetime,
        })
    });
    match lifetime {
        Some(lifetime) => {
            let half = lifetime / 2;
            let margin = lore_credential::EARLY_REFRESH_MARGIN_MS.min(half);
            AUTHENTICATION_REFRESH_LEAD_MS.min(half - margin)
        }
        None => AUTHENTICATION_REFRESH_LEAD_MS,
    }
}

/// Whether `stored` may still be sent at `now_ms`. An opaque token is. A JWT is unless it has
/// expired, measured from its receipt where it has one (upstream v0.15.0 `e0a8ad76`), so a
/// token just refreshed is usable on a client whose clock runs ahead of the issuer's. Without a
/// receipt this is the JWT `exp` against `now_ms`.
fn token_is_unexpired(stored: &StoredToken, now_ms: u64) -> bool {
    lore_credential::user_info_from_token(stored.token.clone()).is_none_or(|info| {
        !is_token_expired_at(
            info.issued_at,
            info.expires,
            stored.receipt.received_at,
            stored.receipt.lifetime_ms,
            now_ms,
        )
    })
}

/// A token without receipt metadata, such as a supplied one, whose expiry is read from its claims.
fn unreceipted(token: String) -> StoredToken {
    StoredToken {
        token,
        receipt: TokenReceipt::default(),
    }
}

/// `identity`'s authentication token to send to `remote_domain` once a refresh has run or been
/// given up on: the one stored for that domain if it is unexpired, which is the refreshed token
/// or one another caller stored meanwhile, else `current` if it is unexpired, else `None`.
///
/// The stored token is read for `remote_domain`, so it is sent only where the issuer named in
/// it allows. `current` came through the same filter before the refresh started.
async fn usable_authentication_token(
    auth_url: &str,
    identity: &str,
    remote_domain: &str,
    current: &StoredToken,
) -> Option<StoredToken> {
    let now_ms = current_time_ms();
    let stored = token_store::load_stored_token_from_store(
        auth_url,
        identity,
        tokens_only_for_recipient_domain(remote_domain.to_string()),
    )
    .await
    .ok()
    .filter(|stored| token_is_unexpired(stored, now_ms));
    if stored.is_some() {
        return stored;
    }
    if token_is_unexpired(current, now_ms) {
        return Some(current.clone());
    }
    lore_debug!("Skipping identity {identity}, no unexpired authn token for {remote_domain}");
    None
}

/// Refresh an authentication token when its JWT expiry enters the lead window. The auth URL is
/// resolved through the scheme registry; see [`refresh_authentication_if_due`]. Empty when no
/// usable token remains.
///
/// Test-only since upstream 822fa4a3 moved every caller to [`refresh_authentication_if_due`];
/// the fork's refresh tests still drive the String form.
#[cfg(feature = "test-util")]
#[lore_macro::test_pub]
async fn refresh_authentication_if_needed(
    auth_url: &str,
    remote_domain: &str,
    identity: &str,
    current_token: String,
) -> String {
    refresh_authentication_if_needed_with_timeouts(
        auth_url,
        remote_domain,
        identity,
        current_token,
        AUTHENTICATION_REFRESH_TIMEOUTS,
    )
    .await
}

#[cfg(feature = "test-util")]
#[lore_macro::test_pub]
async fn refresh_authentication_if_needed_with_timeouts(
    auth_url: &str,
    remote_domain: &str,
    identity: &str,
    current_token: String,
    timeouts: AuthenticationRefreshTimeouts,
) -> String {
    match AuthEndpoint::resolve(auth_url) {
        Ok(auth_endpoint) => refresh_authentication_if_due(
            &auth_endpoint,
            remote_domain,
            identity,
            unreceipted(current_token),
            timeouts,
        )
        .await
        .map_or_default(|stored| stored.token),
        Err(err) => {
            lore_debug!(
                "No authentication implementation to refresh {identity} at {auth_url}: {err}"
            );
            usable_authentication_token(
                auth_url,
                identity,
                remote_domain,
                &unreceipted(current_token),
            )
            .await
            .map_or_default(|stored| stored.token)
        }
    }
}

/// `current`, `identity`'s authentication token from the store with its receipt, or the token
/// that replaces it when its expiry is within [`AUTHENTICATION_REFRESH_LEAD_MS`], capped by its
/// lifetime ([`authentication_refresh_due_for`]): one obtained with the stored refresh token, or
/// one another caller has stored meanwhile.
///
/// When no usable token remains it fails as upstream's refresh does (v0.14, 822fa4a3): with
/// `NotAuthenticated` when there is no refresh token or the issuer refused or failed the grant,
/// with `Disconnected` when the grant could not be sent, which keeps the refresh token, and with
/// `Internal` when the token store fails during the refresh. A token that is still unexpired is
/// returned whatever the refresh did.
///
/// Upstream's refresh grant (one-time-use refresh tokens, `Disconnected` only when unsent) runs
/// under the fork's CR-020 refresh lease ([`token_store::AuthenticationRefreshLease`]), so one
/// process at a time presents a refresh token, and a process that waited finds the winner's
/// token without a second grant. The fork also refreshes ahead of expiry, and bounds how long a
/// caller waits: for the lease by `timeouts.lock`, then for the grant by `timeouts.provider`. A
/// caller that stops waiting reads `Disconnected`: the refresh token was not presented by it, or
/// the grant's answer is still on its way and the guarded task stores it.
///
/// The refresh runs in a guarded task, so neither a caller that gives up, such as a connection
/// being cancelled or a timeout above, nor the process shutting down stops it part way, which
/// would lose the refresh token the issuer has consumed. A caller that stops waiting uses the
/// still valid token, or the one the task has stored by then.
async fn refresh_authentication_if_due(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    current: StoredToken,
    timeouts: AuthenticationRefreshTimeouts,
) -> Result<StoredToken, ExchangeError> {
    let Some(current_info) = lore_credential::user_info_from_token(current.token.clone()) else {
        // Preserve the historical behavior for opaque/non-JWT credentials.
        return Ok(current);
    };
    if !authentication_refresh_due_for(&current_info, current.receipt, current_time_ms()) {
        return Ok(current);
    }

    let (answer, refreshed) = tokio::sync::oneshot::channel();
    let endpoint = auth_endpoint.clone();
    let user = identity.to_owned();
    let presented = current.token.clone();
    let lock_timeout = timeouts.lock;
    lore_spawn_guarded!(async move {
        let lease = tokio::time::timeout(
            lock_timeout,
            token_store::acquire_authentication_refresh(&endpoint.url, &user),
        )
        .await;
        let refreshed = match lease {
            Ok(Ok(lease)) => {
                lease
                    .refresh(&presented, |refresh_token| {
                        let endpoint = &endpoint;
                        async move {
                            // As for the exchange, no correlation ID is available at this layer.
                            match endpoint
                                .auth
                                .refresh_authentication(&endpoint.url, &refresh_token, "")
                                .await
                            {
                                Ok(authn) => Refreshed::Token {
                                    token: authn.token,
                                    lifetime_ms: authn.lifetime_ms,
                                    refresh_token: authn.refresh_token,
                                    refresh_expires: authn.refresh_expires_ms,
                                    scope: authn.scope,
                                },
                                Err(err) if err.is_not_authenticated() => Refreshed::Refused(err),
                                Err(err) if err.is_disconnected() => Refreshed::Unsent(err),
                                Err(err) => Refreshed::Failed(err),
                            }
                        }
                    })
                    .await
            }
            Ok(Err(err)) => {
                Err(err.forward::<token_store::RefreshError>("waiting for the refresh lease"))
            }
            // Nothing was presented: another holder keeps the lease, and the refresh token.
            Err(_) => Err(token_store::RefreshError::from(Disconnected)),
        };
        let _ = answer.send(refreshed);
    });

    let failure = match tokio::time::timeout(
        timeouts.lock.saturating_add(timeouts.provider),
        refreshed,
    )
    .await
    {
        Ok(Ok(Ok(_))) => None,
        Ok(Ok(Err(err))) if err.is_token_not_found() => {
            lore_debug!("No refresh token to refresh {identity} with");
            Some(ExchangeError::NotAuthenticated(
                NotAuthenticated::new("the login token has expired and there is no refresh token")
                    .chain_err_from(err, "refreshing the login token"),
            ))
        }
        Ok(Ok(Err(err))) => {
            lore_debug!("Authentication refresh failed for {identity}: {err}");
            let forwarded: Result<(), ExchangeError> =
                Err(err).forward_any("refreshing the login token");
            forwarded.err()
        }
        Ok(Err(_)) => {
            lore_warn!("The token refresh task ended without an answer");
            Some(ExchangeError::internal(
                "The token refresh task ended without an answer",
            ))
        }
        Err(_) => {
            lore_debug!("Authentication refresh timed out for {identity}");
            Some(ExchangeError::from(Disconnected))
        }
    };
    match usable_authentication_token(&auth_endpoint.url, identity, remote_domain, &current).await
    {
        Some(stored) => Ok(stored),
        None => Err(failure.unwrap_or_else(|| {
            NotAuthenticated::new(format!(
                "no unexpired authentication token is stored for identity {identity} for {remote_domain}; sign in again"
            ))
            .into()
        })),
    }
}

/// The login token to trade at `auth_endpoint` for `identity`: `identity_token` when supplied,
/// else the stored one, refreshed if it is due. Fails with `NotAuthenticated` when there is no
/// login token, and as [`refresh_authentication_if_due`] does otherwise.
async fn login_token_for_auth_service(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    identity_token: &str,
) -> Result<StoredToken, ExchangeError> {
    if !identity_token.is_empty() {
        return lore_credential::user_info_from_token(identity_token.to_owned())
            .map(|info| unreceipted(info.token))
            .ok_or_else(|| {
                NotAuthenticated::new("the supplied identity token is not a readable token").into()
            });
    }
    let auth_domain = get_domain_or_empty(&auth_endpoint.url);
    let stored = token_store::load_stored_token_from_store(
        &auth_endpoint.url,
        identity,
        tokens_only_for_recipient_domain(auth_domain.clone()),
    )
    .await
    .map_err(|err| {
        if err.is_token_not_found() {
            ExchangeError::NotAuthenticated(
                NotAuthenticated::new(format!(
                    "no authentication token is stored for identity {identity} at {}; sign in again",
                    auth_endpoint.url
                ))
                .chain_err_from(err, "loading the login token"),
            )
        } else {
            ExchangeError::internal_with_context(err, "loading the login token")
        }
    })?;
    refresh_authentication_if_due(
        auth_endpoint,
        &auth_domain,
        identity,
        stored,
        AUTHENTICATION_REFRESH_TIMEOUTS,
    )
    .await
}

/// Exchanges an authentication token for a repository-scoped authorization
/// token via the registered `Authentication` implementation.
///
/// Checks the in-memory cache and on-disk token store first. On miss,
/// loads the authn token and delegates to the implementation's
/// `exchange_for_repository`. The returned authz token is cached in memory
/// and persisted to the token store. If the caller supplies external
/// `identity_token` or `access_token`, the exchanged token is not persisted
/// to on-disk store to keep tokens related to external identities out of
/// the store. Also the on-disk store is not read in this case to not mix the
/// external tokens with cached login tokens. The in-memory cache keeps them
/// apart too: an entry is keyed by the credential that earned it, so a supplied
/// token is never served an authorization that another credential produced, and
/// by the token store the call reads, so a call is never served an authorization
/// another caller's store produced.
///
/// Token store keys use `"{auth_endpoint.url}/{repository_id}"` (no implementation-
/// specific prefix). The `Authentication` implementation handles resource ID
/// formatting internally.
///
/// A non-empty `identity_token` replaces the authentication token.
///
/// A non-empty `access_token` the authorization token.
pub async fn exchange(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    repository: RepositoryId,
    recipient_domain: String,
    identity_token: &str,
    access_token: &str,
) -> Result<String, ExchangeError> {
    if !access_token.is_empty() {
        lore_debug!("Using the supplied access token for repository {repository}");
        return Ok(access_token.to_string());
    }
    if auth_endpoint.is_none() {
        lore_debug!("No auth url, unable to perform authz exchange");
        return Err(NotSupported {
            operation: "No authentication configured on server".to_string(),
        }
        .into());
    }
    if identity.is_empty() {
        lore_debug!("No identity, unable to perform authz exchange");
        return Err(NotAuthenticated::new(format!(
            "no identity is configured for repository {repository}; sign in first"
        ))
        .into());
    }

    cached_authorization(
        auth_endpoint,
        identity,
        AuthzResource::Repository(repository),
        recipient_domain,
        identity_token,
    )
    .await
}

/// Exchanges an authentication token for an authorization token scoped to an
/// arbitrary resource identifier (non-repository). Mirrors `exchange` but
/// delegates to the implementation's `exchange_for_custom_resources`, letting
/// callers authorize against resources the `RepositoryId` model cannot express.
///
/// The `resource_id` is used verbatim as the cache/token-store key and is
/// passed unmodified to the auth backend.
///
/// `identity_token` and `access_token` are the caller-supplied credentials.
pub async fn exchange_custom_resource(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    resource_id: &str,
    recipient_domain: String,
    identity_token: &str,
    access_token: &str,
) -> Result<String, ExchangeError> {
    if !access_token.is_empty() {
        lore_debug!("Using the supplied access token for resource {resource_id}");
        return Ok(access_token.to_string());
    }
    if auth_endpoint.is_none() {
        lore_debug!("No auth url, unable to perform authz exchange");
        return Err(NotSupported {
            operation: "No authentication configured on server".to_string(),
        }
        .into());
    }
    if identity.is_empty() {
        lore_debug!("No identity, unable to perform authz exchange");
        return Err(NotAuthenticated::new(format!(
            "no identity is configured for resource {resource_id}; sign in first"
        ))
        .into());
    }
    if resource_id.is_empty() {
        lore_debug!("No resource_id, unable to perform authz exchange");
        return Err(ExchangeError::internal(
            "Failed to exchange token: empty resource_id",
        ));
    }

    cached_authorization(
        auth_endpoint,
        identity,
        AuthzResource::Custom(resource_id),
        recipient_domain,
        identity_token,
    )
    .await
}

/// True when `entry`'s token decodes and has not expired, measured from its receipt where it has
/// one (upstream v0.15.0 `e0a8ad76`).
fn authorization_is_current(entry: &StoredToken) -> bool {
    lore_credential::user_info_from_token(entry.token.clone()).is_some_and(|user_info| {
        !is_token_expired(
            user_info.issued_at,
            user_info.expires,
            entry.receipt.received_at,
            entry.receipt.lifetime_ms,
        )
    })
}

/// Receipt metadata for an exchanged authorization token. On OIDC Tier 1 the exchange returns the
/// login token itself, so inheriting its original receipt keeps its lifetime from resetting.
fn exchanged_receipt(
    authz_token: &str,
    authz_lifetime_ms: Option<u64>,
    authn: &StoredToken,
) -> TokenReceipt {
    if authz_token == authn.token {
        authn.receipt
    } else {
        TokenReceipt::now(authz_lifetime_ms)
    }
}

/// The cache, token-store and exchange steps shared by [`exchange`] and
/// [`exchange_custom_resource`], once their argument checks have passed and a
/// supplied access token has returned.
///
/// A current in-memory entry is served without waiting on anything but the
/// map. Otherwise the caller joins the key's flight and repeats the lookup
/// under it: a caller that waited behind a successful exchange finds that
/// exchange's token, and one that waited behind a failed or cancelled one
/// finds nothing and runs its own.
async fn cached_authorization(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    resource: AuthzResource<'_>,
    recipient_domain: String,
    identity_token: &str,
) -> Result<String, ExchangeError> {
    let resource_id = match resource {
        AuthzResource::Repository(repository) => repository.to_string(),
        AuthzResource::Custom(resource_id) => resource_id.to_string(),
    };
    // A supplied access token returned before this, so the identity token is
    // the only credential that reaches the cache or the store from here.
    let supplied_credentials = !identity_token.is_empty();
    // Token store key: "{auth_endpoint.url}/{resource_id}" (no urc- prefix). A custom
    // resource ID takes the repository slot.
    let token_store_key = authorization_store_key(auth_endpoint, &resource_id);
    let cache_key = authorization_cache_key(
        auth_endpoint,
        identity,
        &resource_id,
        &recipient_domain,
        identity_token,
    );
    let authz = cache();
    let _epoch = authz.epoch.read().await;

    let cached = authz.tokens.lock().get(&cache_key).cloned();
    if let Some(entry) = cached
        && authorization_is_current(&entry)
    {
        lore_trace!("Using cached authz token for {cache_key:?}");
        return Ok(entry.token);
    }

    // Declared before the guard, so the guard is released before the ticket.
    let ticket = FlightTicket::join(&cache_key);
    let _flight = ticket.flight.lock().await;

    let mut cached = authz.tokens.lock().get(&cache_key).cloned();
    lore_trace!("Check for cached authz token for {cache_key:?}");

    if cached.is_some() {
        lore_trace!("Found cached authz token for {cache_key:?}");
    } else if !supplied_credentials {
        lore_trace!("Check for token store authz token for {token_store_key:?}");
        if let Ok(stored) = token_store::load_stored_token_from_store(
            &token_store_key,
            identity,
            tokens_only_for_recipient_domain(recipient_domain.clone()),
        )
        .await
        {
            cached = Some(stored);
        }
    }

    if let Some(entry) = cached {
        lore_trace!("Validating token expiry");
        if lore_credential::user_info_from_token(entry.token.clone()).is_some() {
            if authorization_is_current(&entry) {
                lore_trace!("Using authz token for {cache_key:?}");
                let token = entry.token.clone();
                authz.tokens.lock().insert(cache_key, entry);
                return Ok(token);
            } else {
                lore_debug!("Authz token for {cache_key:?} has expired");
            }
        } else {
            lore_warn!("Invalid authz token found for {cache_key:?}");
        }
    } else {
        lore_trace!("No stored authz token found for {cache_key:?}");
    }

    let (token, acceptable_root_domains, receipt) = exchange_fresh(
        auth_endpoint,
        identity,
        resource,
        &recipient_domain,
        identity_token,
    )
    .await?;

    lore_trace!("Cached authz token for {cache_key:?}");
    authz.tokens.lock().insert(
        cache_key,
        StoredToken {
            token: token.clone(),
            receipt,
        },
    );

    if !supplied_credentials {
        let _ = token_store::store_user_token_with_receipt(
            &token_store_key,
            identity,
            &token,
            acceptable_root_domains,
            receipt,
        )
        .await
        .map_err(|err| {
            lore_warn!("Failed to store token: {err}");
        });
    }

    Ok(token)
}

/// Loads the authentication token, runs the exchange with the registered
/// `Authentication` implementation and checks the result. Returns the
/// authorization token, the root domains it may be sent to, and its receipt.
async fn exchange_fresh(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    resource: AuthzResource<'_>,
    recipient_domain: &str,
    identity_token: &str,
) -> Result<(String, Vec<String>, TokenReceipt), ExchangeError> {
    // Load authn token for the auth service domain
    lore_trace!("Authorizing using authn identity: {identity}");
    let auth_url = auth_endpoint.url.as_str();
    let auth_service_only = login_token_for_auth_service(auth_endpoint, identity, identity_token)
        .await
        .inspect_err(|err| lore_debug!("Unable to perform authz exchange: {err}"))?;
    let auth_service_only_token = auth_service_only.token.as_str();
    lore_trace!("Authorizing using endpoint: {auth_endpoint}");

    let time_start = Instant::now();

    // Delegate to the Authentication implementation
    let auth_impl = &auth_endpoint.auth;
    // The correlation_id is no longer available from ExecutionContext in lore-transport.
    // Pass an empty string -- the gRPC interceptor may inject it from ambient state.
    let correlation_id = String::new();

    lore_trace!("Send auth exchange request");
    let authz = match resource {
        AuthzResource::Repository(repository) => {
            auth_impl
                .exchange_for_repository(
                    auth_url,
                    auth_service_only_token,
                    repository,
                    &correlation_id,
                )
                .await
        }
        AuthzResource::Custom(resource_id) => {
            auth_impl
                .exchange_for_custom_resources(
                    auth_url,
                    auth_service_only_token,
                    &[resource_id],
                    &correlation_id,
                )
                .await
        }
    }
    .map_err(|err| {
        // Kept by class so a caller can tell an unreachable or throttled auth
        // service, or a session that needs signing in again, from a fault.
        // Everything else, including a `NotFound`, stays `Internal`: an auth
        // service answer must never read as a missing repository.
        //
        // Upstream v0.14 (7d8653d3) forwards the error whole, so the remote's reason stays on
        // its trace; the kept classes are forwarded the same way, and only the rest is folded.
        if err.is_not_authorized()
            || err.is_disconnected()
            || err.is_slow_down()
            || err.is_not_authenticated()
        {
            err.forward::<ExchangeError>("exchanging the login token")
        } else {
            ExchangeError::internal_with_context(err, "Failed to exchange token")
        }
    })?;

    let token = authz.token;
    if token.is_empty() {
        return Err(ExchangeError::internal("Empty token response"));
    }
    let decoded_token = insecure_decode_token(&token)
        .internal("Could not decode token")
        .map_err(ExchangeError::from)?;
    verify_jwt_usage_for_remote(&decoded_token.claims, recipient_domain).map_err(|err| {
        lore_warn!("{err}");
        ExchangeError::internal_with_context(
            err,
            "The token is not suitable for what you intend to do",
        )
    })?;

    lore_trace!(
        "Authorization with user token successful in {} ms",
        time_start.elapsed().as_millis()
    );

    let receipt = exchanged_receipt(&token, authz.lifetime_ms, &auth_service_only);

    Ok((
        token,
        decoded_token.claims.acceptable_root_domains(),
        receipt,
    ))
}

/// The authentication and authorization tokens, and the identity, for a server that
/// advertises no authentication: one unsigned token naming `identity` in both slots. A server
/// with `server.trust_unsigned_identity` records the caller under that identity, and any
/// other server without authentication ignores it. `None` when there is an auth endpoint, no
/// identity, or a supplied credential, which then takes the usual path.
pub(crate) fn unsigned_identity_tokens(
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    identity_token: &str,
    access_token: &str,
) -> Option<(String, String, String)> {
    if !auth_endpoint.is_none()
        || identity.is_empty()
        || !identity_token.is_empty()
        || !access_token.is_empty()
    {
        return None;
    }
    let token = unsigned_identity_token(identity)
        .inspect_err(|err| lore_warn!("Could not encode an unsigned identity token: {err}"))
        .ok()?;
    Some((token.clone(), token, identity.to_string()))
}

/// Shared core of [`auth_exchange`] and [`try_auth_exchange`]: returns the resolved tokens together
/// with any failure that prevented an authorization exchange.
///
/// When `auth_endpoint.is_none()` there is no issuer to trade tokens with, so supplied credentials
/// pass through as given (and an identity without supplied credentials receives an unsigned
/// identity token). When `access_token` is supplied without an `identity`, it authorizes directly
/// without scanning the token store.
pub(crate) async fn resolve_auth_exchange(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    repository: RepositoryId,
    identity_token: &str,
    access_token: &str,
) -> ((String, String, String), Option<ExchangeError>) {
    if let Some(tokens) =
        unsigned_identity_tokens(auth_endpoint, identity, identity_token, access_token)
    {
        return (tokens, None);
    }

    if auth_endpoint.is_none() {
        return (
            (
                identity_token.to_string(),
                access_token.to_string(),
                identity.to_string(),
            ),
            None,
        );
    }

    if !identity.is_empty() || !access_token.is_empty() {
        return auth_exchange_for_identity(
            auth_endpoint,
            remote_domain,
            identity,
            repository,
            identity_token,
            access_token,
        )
        .await;
    }

    match auth_exchange_for_stored_identity(auth_endpoint, remote_domain, "", repository).await {
        Ok(tokens) => (tokens, None),
        Err(err) => ((String::new(), String::new(), String::new()), Some(err)),
    }
}

/// Resolves an identity and obtains authentication/authorization tokens, returning empty tokens for
/// any slot whose exchange failed.
///
/// Returned tuple: (`authentication_token`, `authorization_token`, `resolved_identity`).
///
/// If `identity` and `access_token` are empty, iterates over available stored identities for
/// `auth_endpoint` and uses the first one that authenticates (and, with a repository, authorizes).
pub async fn auth_exchange(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    repository: RepositoryId,
    identity_token: &str,
    access_token: &str,
) -> (String, String, String) {
    resolve_auth_exchange(
        auth_endpoint,
        remote_domain,
        identity,
        repository,
        identity_token,
        access_token,
    )
    .await
    .0
}

/// Resolves an identity and obtains authentication/authorization tokens, surfacing any exchange
/// failure instead of returning an empty token. See [`resolve_auth_exchange`] for unauthenticated
/// server and supplied-token handling.
pub async fn try_auth_exchange(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    repository: RepositoryId,
    identity_token: &str,
    access_token: &str,
) -> Result<(String, String, String), ExchangeError> {
    let (tokens, failure) = resolve_auth_exchange(
        auth_endpoint,
        remote_domain,
        identity,
        repository,
        identity_token,
        access_token,
    )
    .await;
    match failure {
        Some(err) => Err(err),
        None => Ok(tokens),
    }
}

/// The tokens and identity of the first identity stored for `auth_endpoint` that authenticates
/// for `remote_domain` and, with a repository, is authorized for it. Only `identity` is tried
/// when it is not empty. An expired token is refreshed.
///
/// Fails with the first error that is not `NotAuthenticated`, such as the exchange's
/// `NotAuthorized` or a refresh grant that could not be sent. Otherwise fails with
/// `NotAuthenticated`: no identity is stored, or none has a token for `remote_domain` that is
/// unexpired or could be refreshed, or the exchange refused every login token.
pub async fn auth_exchange_for_stored_identity(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    repository: RepositoryId,
) -> Result<(String, String, String), ExchangeError> {
    let identities = if identity.is_empty() {
        token_store::load_identities(&auth_endpoint.url)
            .await
            .unwrap_or_default()
    } else {
        vec![identity.to_string()]
    };
    if identities.is_empty() {
        lore_debug!("No identities found for {auth_endpoint}");
        return Err(NotAuthenticated::new(format!(
            "no identity is stored for {auth_endpoint}; sign in first"
        ))
        .into());
    }

    let mut failure: Option<ExchangeError> = None;
    for entry in &identities {
        match auth_exchange_for_identity(auth_endpoint, remote_domain, entry, repository, "", "")
            .await
        {
            (tokens, None) => return Ok(tokens),
            (_, Some(err)) => {
                if failure
                    .as_ref()
                    .is_none_or(|first| first.is_not_authenticated())
                {
                    failure = Some(err);
                }
            }
        }
    }

    lore_debug!("No identity could be authorized for {remote_domain} at {auth_endpoint}");
    Err(failure.unwrap_or_else(|| {
        NotAuthenticated::new(format!(
            "no identity stored for {auth_endpoint} could be authorized for {remote_domain}"
        ))
        .into()
    }))
}

#[lore_macro::test_pub]
async fn auth_exchange_for_identity(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    repository: RepositoryId,
    identity_token: &str,
    access_token: &str,
) -> ((String, String, String), Option<ExchangeError>) {
    let unresolved =
        |err: ExchangeError| ((String::new(), String::new(), String::new()), Some(err));
    let stored_authentication = match token_store::load_stored_token(
        &auth_endpoint.url,
        identity,
        tokens_only_for_recipient_domain(remote_domain.to_string()),
        identity_token,
        access_token,
    )
    .await
    {
        Ok(stored) => stored,
        // A supplied access token authorizes on its own, so carry on without an
        // authentication token: the repository service is sent the access token
        // instead, any other service that needs an authentication token fails
        // where it uses it, and the ones that only need authorization still work.
        Err(_) if !access_token.is_empty() => unreceipted(String::new()),
        Err(err) if err.is_token_not_found() => {
            lore_debug!(
                "Auth exchange failed, no authentication token stored for {identity} that may be sent to {remote_domain}"
            );
            return unresolved(ExchangeError::NotAuthenticated(
                NotAuthenticated::new(format!(
                    "no authentication token is stored for identity {identity} for {remote_domain}; sign in again"
                ))
                .chain_err_from(err, "loading the authentication token"),
            ));
        }
        Err(err) => {
            return unresolved(ExchangeError::internal_with_context(
                err,
                "loading the authentication token",
            ));
        }
    };

    // Refresh only a credential resolved from the store. A credential supplied
    // by the caller is an instruction, not a refresh candidate, even when it is
    // expired; the server must reject that exact credential so the caller sees
    // an authentication failure rather than an anonymous request.
    let authentication_token = if identity_token.is_empty() && access_token.is_empty() {
        match refresh_authentication_if_due(
            auth_endpoint,
            remote_domain,
            identity,
            stored_authentication,
            AUTHENTICATION_REFRESH_TIMEOUTS,
        )
        .await
        {
            Ok(stored) => stored.token,
            Err(err) => return unresolved(err),
        }
    } else {
        stored_authentication.token
    };
    if identity_token.is_empty() && access_token.is_empty() && authentication_token.is_empty() {
        lore_debug!("Skipping identity {identity}, authn token is expired");
        return unresolved(
            NotAuthenticated::new(format!(
                "the authentication token stored for identity {identity} is empty; sign in again"
            ))
            .into(),
        );
    }

    // This will return the cached authz token if it is still valid,
    // or perform an authz exchange if needed. A supplied access token is the
    // authorization token with or without a repository.
    let mut failure = None;
    let authorization_token = if !repository.is_zero() || !access_token.is_empty() {
        exchange(
            auth_endpoint,
            identity,
            repository,
            remote_domain.to_string(),
            identity_token,
            access_token,
        )
        .await
        .unwrap_or_else(|err| {
            lore_debug!("Auth exchange failed for repository {repository}: {err}");
            failure = Some(err);
            String::new()
        })
    } else {
        String::new()
    };

    // Dedupe these debug lines: the same identity getting reselected for the
    // same repository/domain pair on every authz refresh is the steady-state
    // and just spams the log. Re-emit only when the inputs change. The lock
    // is dropped before we log so the dispatch (file write, event channel)
    // cannot block other callers.
    if !authorization_token.is_empty() && !repository.is_zero() {
        static LAST_AUTHORIZED: parking_lot::Mutex<Option<(String, RepositoryId, String)>> =
            parking_lot::Mutex::new(None);
        let key = (identity.to_string(), repository, remote_domain.to_string());
        let changed = {
            let mut last = LAST_AUTHORIZED.lock();
            if last.as_ref() != Some(&key) {
                *last = Some(key);
                true
            } else {
                false
            }
        };
        if changed {
            lore_debug!(
                "Selected identity {identity}, authorized for repository {repository} on {remote_domain}"
            );
        }
    } else if repository.is_zero() {
        static LAST_AUTHENTICATED: parking_lot::Mutex<Option<(String, String)>> =
            parking_lot::Mutex::new(None);
        let key = (identity.to_string(), remote_domain.to_string());
        let changed = {
            let mut last = LAST_AUTHENTICATED.lock();
            if last.as_ref() != Some(&key) {
                *last = Some(key);
                true
            } else {
                false
            }
        };
        if changed {
            lore_debug!("Selected identity {identity}, authenticated for {remote_domain}");
        }
    }

    (
        (
            authentication_token,
            authorization_token,
            identity.to_string(),
        ),
        failure,
    )
}

/// Resolves an identity and obtains authentication/authorization tokens for an
/// arbitrary resource identifier.
///
/// Returned tuple: (`authentication_token`, `authorization_token`, `resolved_identity`)
///
/// Mirrors `auth_exchange`, but authorizes against a caller-supplied resource
/// identifier rather than a repository.
pub async fn auth_exchange_custom_resource(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    resource_id: &str,
    identity_token: &str,
    access_token: &str,
) -> (String, String, String) {
    if let Some(tokens) =
        unsigned_identity_tokens(auth_endpoint, identity, identity_token, access_token)
    {
        return tokens;
    }

    if !identity.is_empty() {
        return auth_exchange_custom_resource_for_identity(
            auth_endpoint,
            remote_domain,
            identity,
            resource_id,
            identity_token,
            access_token,
        )
        .await;
    }

    let Ok(identities) = token_store::load_identities(&auth_endpoint.url).await else {
        lore_debug!("No identities found for {auth_endpoint}");
        return (String::new(), String::new(), String::new());
    };

    // Store-resolved identities use store credentials, pass empty tokens.
    for entry in &identities {
        let result = auth_exchange_custom_resource_for_identity(
            auth_endpoint,
            remote_domain,
            entry,
            resource_id,
            "",
            "",
        )
        .await;
        if !result.1.is_empty() {
            return result;
        }
    }

    lore_debug!("No identity could be authorized for resource {resource_id}");
    (String::new(), String::new(), String::new())
}

#[lore_macro::test_pub]
async fn auth_exchange_custom_resource_for_identity(
    auth_endpoint: &AuthEndpoint,
    remote_domain: &str,
    identity: &str,
    resource_id: &str,
    identity_token: &str,
    access_token: &str,
) -> (String, String, String) {
    let stored_authentication = token_store::load_stored_token(
        &auth_endpoint.url,
        identity,
        tokens_only_for_recipient_domain(remote_domain.to_string()),
        identity_token,
        access_token,
    )
    .await
    .unwrap_or_else(|_| unreceipted(String::new()));

    // A supplied access token authorizes on its own, so carry on without an
    // authentication token: the services that need one fail where they use it,
    // and the ones that only need authorization still work.
    if stored_authentication.token.is_empty() && access_token.is_empty() {
        lore_debug!(
            "Auth exchange failed, no authentication token stored for {identity} that may be sent to {remote_domain}"
        );
        return (String::new(), String::new(), String::new());
    }

    // As in `auth_exchange_for_identity`, refresh only store-resolved
    // credentials and hand caller-supplied credentials over unchanged.
    let authentication_token = if identity_token.is_empty() && access_token.is_empty() {
        match refresh_authentication_if_due(
            auth_endpoint,
            remote_domain,
            identity,
            stored_authentication,
            AUTHENTICATION_REFRESH_TIMEOUTS,
        )
        .await
        {
            Ok(stored) => stored.token,
            Err(_) => return (String::new(), String::new(), String::new()),
        }
    } else {
        stored_authentication.token
    };
    if identity_token.is_empty() && access_token.is_empty() && authentication_token.is_empty() {
        lore_debug!("Skipping identity {identity}, authn token is expired");
        return (String::new(), String::new(), String::new());
    }

    let authorization_token = exchange_custom_resource(
        auth_endpoint,
        identity,
        resource_id,
        remote_domain.to_string(),
        identity_token,
        access_token,
    )
    .await
    .inspect_err(|err| {
        lore_debug!("Auth exchange failed for resource {resource_id}: {err}");
    })
    .unwrap_or_default();

    // Dedupe: same identity reselected for the same resource/domain on every
    // refresh is the steady-state — re-emit only when the inputs change.
    // Drop the lock before logging so dispatch can't block other callers.
    if !authorization_token.is_empty() {
        static LAST_RESOURCE_AUTHORIZED: parking_lot::Mutex<Option<(String, String, String)>> =
            parking_lot::Mutex::new(None);
        let key = (
            identity.to_string(),
            resource_id.to_string(),
            remote_domain.to_string(),
        );
        let changed = {
            let mut last = LAST_RESOURCE_AUTHORIZED.lock();
            if last.as_ref() != Some(&key) {
                *last = Some(key);
                true
            } else {
                false
            }
        };
        if changed {
            lore_debug!(
                "Selected identity {identity}, authorized for resource {resource_id} on {remote_domain}"
            );
        }
    }

    (
        authentication_token,
        authorization_token,
        identity.to_string(),
    )
}
