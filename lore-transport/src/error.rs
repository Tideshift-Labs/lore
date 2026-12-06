// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
use std::convert::Infallible;

use lore_base::error::*;
use lore_base::types::RepositoryId;
use lore_error_set::prelude::*;
use thiserror::Error;

/// Typed proof that a session-bearing command was refused before dispatch.
///
/// This stays inside `ProtocolError::Internal`. Making it an error-set variant would widen every
/// strict-forward target in the client API even though only the session layer may act on it.
#[derive(Debug, Clone, Error)]
#[error("Connection replaced; session must be rebound before this command is sent again")]
pub(crate) struct SessionRebindRequired;

/// FORK-LOCAL (Tideshift, CR-026 addendum): typed proof that a dispatched session-bearing READ may
/// be sent once more on a new session.
///
/// The read went out, its answer was lost when the connection died, and the connection has since
/// been replaced. The command's transport replay class is `ReadRetryable`, so a repeat returns the
/// same answer and changes no server state. The id it carried belongs to the dead connection, so
/// the session layer rebinds first, exactly as for [`SessionRebindRequired`].
///
/// Never produced for a `MutableNoReplay` command: `classify` and the guard at the top of
/// `reconnect_and_retry` end a dispatched mutation before the branch that raises this. Inside
/// `ProtocolError::Internal` for the same reason as that marker.
#[derive(Debug, Clone, Error)]
#[error("Connection replaced after a read was sent; the read may be sent again on a new session")]
pub(crate) struct ReadResendAllowed;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unsupported client capability")]
pub struct UnsupportedClientCapability;

pub fn is_unsupported_client(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source
            .downcast_ref::<UnsupportedClientCapability>()
            .is_some()
        {
            return true;
        }
        current = source.source();
    }
    false
}

/// FORK-LOCAL (Tideshift, WP-124): a QUIC storage command refused with status 200.
///
/// Renders as the message the untyped error always had, and carries
/// [`UnsupportedClientCapability`] as its source, so [`is_unsupported_client`] finds it.
#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub(crate) struct QuicUnsupportedClient {
    pub(crate) message: String,
    #[source]
    pub(crate) refusal: UnsupportedClientCapability,
}

/// FORK-LOCAL (Tideshift, WP-124): a storage server refused to open a declared session.
///
/// A slice-1 server answers status 200 for a capability list it will not accept; a stock server
/// answers status 1 (`InvalidCommand`) because it has no action byte 2. Both are final. A managed
/// caller must never answer this by opening an undeclared session instead: that session's writes
/// would carry no declaration, which is the downgrade the contract forbids.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("storage server refused the caller declaration (status {status})")]
pub struct QuicDeclarationRefused {
    pub status: u32,
}

pub fn is_quic_declaration_refused(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<QuicDeclarationRefused>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

/// FORK-LOCAL (Tideshift, WP-124): the status a storage server answered an `Authorize` with.
///
/// Carried inside `ProtocolError::Internal` so the declared session start can tell the server's
/// refusal of action 2 apart from any other failure, without parsing a message. Renders as the
/// message the untyped error always had, so an undeclared start reads exactly as before.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub(crate) struct AuthorizeAnswered {
    pub(crate) status: u32,
    pub(crate) message: String,
}

pub(crate) fn authorize_answered_status(error: &ProtocolError) -> Option<u32> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if let Some(answered) = source.downcast_ref::<AuthorizeAnswered>() {
            return Some(answered.status);
        }
        current = source.source();
    }
    None
}

pub fn is_unsupported_client_status(status: &tonic::Status) -> bool {
    let mut values = status.metadata().get_all("lore-client-admission-v1").iter();
    status.code() == tonic::Code::FailedPrecondition
        && values.next().and_then(|value| value.to_str().ok()) == Some("unsupported-client")
        && values.next().is_none()
}

/// Typed proof that a status describes the *call* failing rather than the server refusing.
///
/// The exact counterpart of [`SessionRebindRequired`], one step further along: that marker says
/// no byte left, this one says bytes may well have left and the answer did not come back. Both
/// ride inside `ProtocolError::Internal` for the same reason — only one layer of this crate acts
/// on either, and promoting them to error-set variants would widen every strict-forward target
/// in the client API.
///
/// It carries the code so the layer that acts on it can say *why* an outcome went unknown
/// without parsing a message, and the status's own rendering so collapsing into `Internal`
/// costs no diagnostic detail.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{status}")]
pub(crate) struct AnswerLostInTransit {
    code: tonic::Code,
    status: String,
}

impl AnswerLostInTransit {
    fn new(status: &tonic::Status) -> Self {
        Self {
            code: status.code(),
            status: status.to_string(),
        }
    }
}

/// The one shape a lost answer takes as a `ProtocolError`.
///
/// Extracted because four separate discriminators now reach the same conclusion — the funnelled
/// codes, a relay's marker, a status `tonic` derived from a transport failure, and a message
/// `tonic` raises on its own receive path. Four copies of the construction would be four places
/// for the context string to drift out of step with the marker it wraps.
fn answer_lost(status: &tonic::Status) -> ProtocolError {
    ProtocolError::internal_with_context(
        AnswerLostInTransit::new(status),
        "the call failed rather than being refused; its outcome is not settled",
    )
}

/// The header a peer of ours stamps when it re-emits an answer it never received.
///
/// The `Internal` arm below keys off a status's `source`, and `tonic::Status::new` — the only
/// constructor available to [`From<ProtocolError> for tonic::Status`] — builds a sourceless
/// status. So a relayed lost answer arrives stripped of the very property that would re-mark it,
/// and before this header existed the ambiguity died at the second hop even though the first hop
/// forwarded the right code. An explicit header carries the fact itself rather than a property
/// the wire happens to preserve, so it survives any number of hops for every case, not only for
/// the two codes whose arm needs no source.
///
/// Trusted the same way [`crate::outcome::OUTCOME_UNKNOWN_METADATA_KEY`] is: a peer asserting
/// that its own answer went missing is telling the truth about its own call. Believing a peer
/// that lies costs a needless reconciliation, but only within [`is_answer_lost_code`]'s set —
/// outside it the cost would be losing a richer variant, which is why the read is gated.
///
/// Measured residual, not a defect at the reach this topology has: each hop re-renders the
/// previous hop's message inside its own, so the message grows about 2.2x per relay (~120 chars
/// at hop one, ~640 by hop three). A 16 KiB header limit is roughly seven hops away, and Lore
/// relays one or two. A deployment that chains more should raise
/// `ProtocolError::OutcomeUnknown` itself, which carries a fixed-size operation and attempt id
/// rather than a nested rendering.
#[lore_macro::test_pub]
const ANSWER_LOST_METADATA_KEY: &str = "lore-answer-lost";

/// Versioned so a later hop can widen what the header carries without a silent misread.
#[lore_macro::test_pub]
const ANSWER_LOST_METADATA_VALUE: &str = "v1";

/// Whether a relaying peer marked this status as an answer it never received.
fn has_answer_lost_marker(status: &tonic::Status) -> bool {
    status
        .metadata()
        .get(ANSWER_LOST_METADATA_KEY)
        .and_then(|value| value.to_str().ok())
        == Some(ANSWER_LOST_METADATA_VALUE)
}

/// `tonic`'s own words for "this client could not read the response", raised sourcelessly.
///
/// `tonic` fails a response on the client's own receive path from seven places, and every one is
/// a lost answer that the plain code mapping reads as decisive or worse. Verified against `tonic`
/// 0.14.6, the version this workspace pins:
///
/// * `client/grpc.rs:253` — `"Missing response message."`: the body ended, the trailers said the
///   call succeeded, and no message came with it.
/// * `codec/decode.rs:273` — `"Unexpected EOF decoding stream."`: the body ended part-way through
///   a length-prefixed message.
/// * `codec/decode.rs:168` — the compressed-flag protocol error, raised with no `grpc-encoding`.
/// * `codec/decode.rs:185` — an invalid compression flag.
/// * `codec/decode.rs:242` — a decompression failure.
/// * `codec/decode.rs:194` — a response message longer than this client's receive limit. Raised
///   as `OutOfRange`, not `Internal`.
/// * `codec/decode.rs:231` — the decompressed response exceeding that limit. Raised as
///   `ResourceExhausted`, not `Internal`.
///
/// In every case the server produced a *message*, which for a mutation means it ran; only this
/// client's ability to read it was lost. That is the strongest form of the ambiguity, not a
/// marginal one.
///
/// **The last two are why this is checked before the code match rather than inside the `Internal`
/// arm, and they were the sharper bug.** `OutOfRange` mapped to `Oversized`, which is merely
/// decisive; but `ResourceExhausted` mapped to `SlowDown`, and `SlowDown` is the one code
/// [`crate::grpc::handle_error`] retries — by relooping the RPC *inside* the `op()` closure, which
/// is beneath `with_reconnect_classified` and therefore beneath the replay class entirely. So a
/// `MutableNoReplay` mutation whose *response* was too big to decompress was not just misreported,
/// it was genuinely reissued, which is the exact outcome the whole replay contract exists to
/// forbid. Found in review of this change; it predates it.
///
/// **Matching on `tonic`'s English is deliberate, and is not the bargain an earlier round of this
/// file judged it to be.** Three things carry it. The strings are `tonic`'s vocabulary about
/// `tonic`'s own decoder state, so a Lore handler cannot collide with one by writing an ordinary
/// refusal. `lore-server` already depends on exactly one of them the same way
/// (`interpret_streaming_error`, `lore-server/src/grpc/mod.rs`, matches
/// `"Unexpected EOF decoding stream."` verbatim), so the coupling is upstream's own, not something
/// introduced here. And the failure direction is the safe one: a refusal misread as a lost answer
/// costs one reconciliation and can never be reissued, because
/// `with_reconnect_classified` turns it into `ProtocolError::OutcomeUnknown`, which is a peer of
/// `Disconnected` precisely so no reconnect path replays it. A lost answer misread as a refusal is
/// what escalated a mid-flight lock release to a force-release.
///
/// If `tonic` reworded one of these, the arm stops firing and the behaviour falls back to exactly
/// today's gap — a silent regression, not a new hazard. The unit cases below drive each string, so
/// a version bump that reworded one leaves the test green while the pin's own comment names the
/// version it was verified against; the live proof is `lore/tests/live_lock_journal.rs`.
///
/// Two of the seven are direction-dependent, and are matched only in their **response**
/// rendering. `tonic` appends `"while receiving response with status: {status}"` when a decoder is
/// reading a response and `", while sending request"` when it is reading a request, and only the
/// first is this client's own receive path. The second reaches us relayed from a server that could
/// not decode what we sent, which means the handler never ran: a genuine decisive outcome that
/// must keep reading as one. The two renderings differ in their punctuation before the clause
/// (`decode.rs:178` has no comma, `decode.rs:237` does), so the clause is matched with `contains`
/// rather than by reconstructing the whole string.
fn is_tonic_lost_response(status: &tonic::Status) -> bool {
    /// `client/grpc.rs`. Note the sibling `"Missing request message."` (`server/grpc.rs`) is a
    /// *server* raising that it never decoded our request — never applied, and never matched here.
    const MISSING_RESPONSE_MESSAGE: &str = "Missing response message.";
    /// `codec/decode.rs`.
    const UNEXPECTED_EOF: &str = "Unexpected EOF decoding stream.";
    /// `codec/decode.rs`. Fixed text, and raised in both directions; a request-direction sighting
    /// is a server that could not decode our message, so believing it costs a reconciliation and
    /// nothing more.
    const COMPRESSED_FLAG_WITHOUT_ENCODING: &str =
        "protocol error: received message with compressed-flag but no grpc-encoding was specified";
    /// `codec/decode.rs`, prefix only — the flag byte is interpolated.
    const INVALID_COMPRESSION_FLAG: &str =
        "protocol error: received message with invalid compression flag: ";
    /// `codec/decode.rs`, prefix only — the io error is interpolated.
    const DECOMPRESSION_FAILED: &str = "Error decompressing: ";
    /// The clause `tonic` appends only in `Direction::Response`, which is what makes the two
    /// interpolated sites above safe to match by prefix.
    const RECEIVING_RESPONSE: &str = "while receiving response with status: ";
    /// `codec/decode.rs`, the `OutOfRange` site. Prefix only — both byte counts are interpolated.
    const MESSAGE_TOO_LARGE: &str = "Error, decoded message length too large: found ";
    /// `codec/decode.rs`, the `ResourceExhausted` site. It shares
    /// [`DECOMPRESSION_FAILED`]'s prefix but carries no direction clause, so it is matched on its
    /// own shape and must be tested BEFORE the direction-dependent rule below would reject it.
    const DECOMPRESS_LIMIT_PREFIX: &str = "Error decompressing: size limit, of ";
    /// The tail of that same message.
    const DECOMPRESS_LIMIT_SUFFIX: &str = "exceeded while decompressing message";

    let message = status.message();
    message == MISSING_RESPONSE_MESSAGE
        || message == UNEXPECTED_EOF
        || message == COMPRESSED_FLAG_WITHOUT_ENCODING
        || message.starts_with(MESSAGE_TOO_LARGE)
        || (message.starts_with(DECOMPRESS_LIMIT_PREFIX)
            && message.contains(DECOMPRESS_LIMIT_SUFFIX))
        || ((message.starts_with(INVALID_COMPRESSION_FLAG)
            || message.starts_with(DECOMPRESSION_FAILED))
            && message.contains(RECEIVING_RESPONSE))
}

/// The codes this crate can attach [`ANSWER_LOST_METADATA_KEY`] to.
///
/// The header is honoured only on one of these. Without the gate, a peer that stamped the header
/// on an `Unauthenticated` would have this client answer `ProtocolError::Internal` instead of
/// `NotAuthenticated`, throwing away the refusal reason that the `Unauthenticated` arm below
/// exists to carry — a strictly worse error, not just a needless reconciliation. Found in review.
///
/// This is input validation against a set this crate closes, not the per-branch guard the file
/// refuses to write: the marker is minted in exactly one place, from a status whose code is
/// already one of these five, so a header on any other code is a bug or a hostile peer. **A new
/// marking site whose code is not in this list must add it here**, or its marker will be dropped
/// at the first relay hop.
fn is_answer_lost_code(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::Cancelled
            | tonic::Code::DeadlineExceeded
            | tonic::Code::Internal
            | tonic::Code::OutOfRange
            | tonic::Code::ResourceExhausted
    )
}

/// The gRPC code behind a lost answer, when the error carries that proof.
///
/// A source-chain walk rather than a variant check, exactly as
/// [`is_session_rebind_required`] is: the proof is attached where the status is converted, and
/// every layer between there and the replay decision wraps rather than inspects.
///
/// Returns the code rather than a bare `bool` so a caller can report which failure produced the
/// ambiguity, and so the field cannot rot into something only a test reads.
#[lore_macro::test_pub]
pub(crate) fn answer_lost_code(error: &(dyn std::error::Error + 'static)) -> Option<tonic::Code> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if let Some(lost) = source.downcast_ref::<AnswerLostInTransit>() {
            return Some(lost.code);
        }
        current = source.source();
    }
    None
}

/// Typed proof that a loreserver refused a mutation before it prepared any receipt for it.
///
/// Built only from a status carrying [`crate::outcome::NOT_PREPARED_ATTEMPT_METADATA_KEY`] whose
/// code would otherwise read as a lost answer. It rides inside `ProtocolError::Internal` for the
/// same reason [`AnswerLostInTransit`] does, and the one layer that acts on it,
/// `with_reconnect_classified`, settles the attempt only when the proof names that attempt and the
/// attempt was sent once. Anywhere else it is an ordinary decisive refusal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{status}")]
pub(crate) struct RefusedBeforePrepare {
    attempt: uuid::Uuid,
    status: String,
}

/// The codes whose plain mapping reads as a lost answer, and so the only codes the not-prepared
/// proof changes. Every other code already maps to a decisive refusal and keeps its richer
/// variant (`NotAuthenticated`, `NotAuthorized`, ...), so the proof is ignored on it.
fn is_unsettled_code(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::Unavailable
            | tonic::Code::Unknown
            | tonic::Code::Cancelled
            | tonic::Code::DeadlineExceeded
    )
}

/// Read the server's not-prepared proof off a status, if it set a well-formed one.
fn not_prepared_marker(status: &tonic::Status) -> Option<uuid::Uuid> {
    let mut values = status
        .metadata()
        .get_all(crate::outcome::NOT_PREPARED_ATTEMPT_METADATA_KEY)
        .iter();
    let value = values.next()?;
    // Two values is not a proof about one attempt.
    if values.next().is_some() {
        return None;
    }
    uuid::Uuid::parse_str(value.to_str().ok()?).ok()
}

/// The attempt a not-prepared proof names, when the error carries one.
pub(crate) fn not_prepared_attempt(
    error: &(dyn std::error::Error + 'static),
) -> Option<uuid::Uuid> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if let Some(refused) = source.downcast_ref::<RefusedBeforePrepare>() {
            return Some(refused.attempt);
        }
        current = source.source();
    }
    None
}

use crate::grpc::address_not_found_details;
use crate::grpc::address_not_found_status;
use crate::grpc::carries_branch_advanced;

#[error_set(clone)]
pub enum ProtocolError {
    Disconnected,
    SlowDown,
    NotAuthorized,
    NotAuthenticated,
    Maintenance,
    NotFound,
    AddressNotFound,
    NoRemote,
    NotSupported,
    Oversized,
    /// A dispatched mutable request whose outcome is not known (WP-120).
    ///
    /// Deliberately a peer of `Disconnected` rather than a shade of it. Every reconnect and
    /// reissue path in this crate branches on `Disconnected`, so an unknown outcome that
    /// answered to that predicate would be replayed by all of them — which is the one thing
    /// it must never be. It is built in exactly one place,
    /// [`crate::outcome::resolve`].
    OutcomeUnknown,
}

impl ProtocolError {
    /// FORK-LOCAL (Tideshift): the endpoint where no QUIC handshake to the storage service was
    /// answered in time, when this is a `Disconnected` that knows it.
    pub fn quic_unreachable(&self) -> Option<&lore_base::error::QuicUnreachable> {
        self.as_disconnected()
            .and_then(|disconnected| disconnected.unreachable.as_deref())
    }
}

/// Typed proof that a managed single-message mutation never left: the transport did not take
/// its one request message within the idle bound. It rides inside `ProtocolError::Internal`;
/// only the managed journal settle acts on it, settling the attempt not applied and reporting
/// `Disconnected`, which the reconnect layer may resend.
#[derive(Debug, Clone, Error)]
#[error("request was not sent: the transport never took it")]
pub(crate) struct RequestNotSent;

pub(crate) fn is_request_not_sent(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<RequestNotSent>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

/// FORK-LOCAL (Tideshift, WP-124): typed proof that a managed QUIC command was not dispatched
/// because the connection could not be replaced within the managed bound, or, for a replay-safe
/// read, because its stream took none of its bytes within that bound.
///
/// Built only when the command's own send failed before dispatch. Its source is
/// [`RequestNotSent`], so a journaled caller settles the attempt not applied. It is deliberately
/// not [`SessionRebindRequired`]: the session layer must not spend a second bound on a retry.
/// The connection is not given up, so a later command reconnects as usual.
#[derive(Debug, Clone, Error)]
#[error("storage command was not sent: the connection was not replaced within the managed bound")]
pub(crate) struct ManagedReconnectExpired {
    #[source]
    pub(crate) not_sent: RequestNotSent,
}

/// The error a managed command gets when it was not sent because the reconnect did not finish
/// within the managed bound. `command` names the storage command.
pub(crate) fn managed_reconnect_expired(command: &str) -> ProtocolError {
    ProtocolError::internal_with_context(
        ManagedReconnectExpired {
            not_sent: RequestNotSent,
        },
        &format!("{command}: managed reconnect expired before the command was sent"),
    )
}

/// FORK-LOCAL (Tideshift, WP-124): the managed bound fired on a dispatched replay-safe read (a
/// session start, a Query): its answer did not come within the bound, or the reconnect after a
/// lost answer did not finish within it. The read may have reached the server, so this is no proof
/// of non-dispatch and carries no [`RequestNotSent`]; asking again is safe by its replay class. A
/// dispatched mutation never gets this.
#[derive(Debug, Clone, Error)]
#[error("storage read lost its answer within the managed bound")]
pub(crate) struct ManagedReconnectExpiredRead;

/// The error a dispatched replay-safe read gets when the managed bound fired on its answer wait or
/// its reconnect.
pub(crate) fn managed_reconnect_expired_read(command: &str) -> ProtocolError {
    ProtocolError::internal_with_context(
        ManagedReconnectExpiredRead,
        &format!("{command}: managed bound expired after the read was sent"),
    )
}

/// [`managed_reconnect_expired`] for tests in other crates, built the way the transport builds it.
#[cfg(feature = "test-util")]
pub fn managed_reconnect_expired_for_test(command: &str) -> ProtocolError {
    managed_reconnect_expired(command)
}

/// Whether the managed bound fired on `error`'s reconnect: a managed command that was not sent
/// ([`ManagedReconnectExpired`]), or a replay-safe read whose answer was lost
/// ([`ManagedReconnectExpiredRead`]). Either way the operation may be retried. A dispatched
/// mutation is never either.
///
/// Takes any error, not only a `ProtocolError`, so a layer that wraps one (a push error) can ask
/// too: the marker rides in the source chain.
pub fn is_managed_reconnect_expired(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<ManagedReconnectExpired>().is_some()
            || source
                .downcast_ref::<ManagedReconnectExpiredRead>()
                .is_some()
        {
            return true;
        }
        current = source.source();
    }
    false
}

/// Typed mark of a managed storage write that wrote no journal child and lost its answer:
/// fragment `Put`, `Copy` or `PutResolved` (WP-120 decision reversals, 2026-10-22 and
/// 2026-10-23). It rides inside `ProtocolError::Internal`, so the push fails as an ordinary,
/// retryable failure rather than an unknown outcome.
///
/// The write may have applied. A caller must never answer it with a second mutation that does
/// the same work, such as a fallback upload after a `Copy`: that is a resend under another name.
#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub(crate) struct UnjournaledAnswerLost {
    pub(crate) message: String,
}

/// Whether `error` is an unjournaled managed write's lost answer. See [`UnjournaledAnswerLost`].
pub fn is_unjournaled_answer_lost(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<UnjournaledAnswerLost>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

/// FORK-LOCAL (Tideshift, WP-124): typed proof that a QUIC storage command was refused because its
/// session's token expired (storage status 201, `session-expired`).
///
/// The server answers it before any check or handler runs, so the command was not dispatched. Unlike
/// [`SessionRebindRequired`], the connection is fine: only the session is stale, and a new
/// `session_start` re-runs the token exchange. Inside `ProtocolError::Internal` for the same reason
/// as that marker.
#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub(crate) struct SessionExpired {
    pub(crate) message: String,
}

/// Whether `error` carries [`SessionExpired`].
pub fn is_session_expired(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<SessionExpired>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

/// FORK-LOCAL (Tideshift, A6): the reason a governed `BranchPush` is refused with when a
/// repository's required-fragment membership generation moved between the push's own preflight
/// and its publication (`lore-postgres`'s `REQUIRED_FRAGMENT_CHANGED`). The server sends it as the
/// whole message of an `ABORTED` status. This crate cannot name the server constant, so the value
/// is restated here; it is a wire string and must not change on either side alone.
pub const REQUIRED_FRAGMENT_CHANGED_REASON: &str = "required_fragment_changed";

/// FORK-LOCAL (Tideshift, A6): typed mark of a governed `BranchPush` the server refused as
/// `ABORTED` [`REQUIRED_FRAGMENT_CHANGED_REASON`]. The refusal is the domain commit's own
/// `NotApplied` verdict, so the push did not apply. It rides inside `ProtocolError::Internal`, where
/// this status always landed, and displays exactly as the status did before the mark existed.
#[derive(Debug, Clone, Error)]
#[error("{status}")]
pub(crate) struct RequiredFragmentChanged {
    pub(crate) status: String,
}

/// Whether `error` is a `BranchPush` refused because a required fragment's membership moved. See
/// [`RequiredFragmentChanged`]. Takes any error so a [`BranchPushError`], which carries the mark
/// through its strict forward, is read the same way.
pub fn is_required_fragment_changed(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<RequiredFragmentChanged>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

pub(crate) fn is_session_rebind_required(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<SessionRebindRequired>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

/// FORK-LOCAL (Tideshift, CR-026 addendum): whether `error` carries [`ReadResendAllowed`].
#[lore_macro::test_pub]
pub(crate) fn is_read_resend_allowed(error: &ProtocolError) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<ReadResendAllowed>().is_some() {
            return true;
        }
        current = source.source();
    }
    false
}

/// The failures of a branch push at the remote: those of any call, and the remote's refusal of a
/// push onto a branch latest that has moved on.
#[error_set(clone)]
pub enum BranchPushError {
    Disconnected,
    SlowDown,
    NotAuthorized,
    NotAuthenticated,
    Maintenance,
    NotFound,
    AddressNotFound,
    NoRemote,
    NotSupported,
    Oversized,
    BranchAdvanced,
    /// FORK-LOCAL (Tideshift, CR-019): the remote refused the push because it changes a path
    /// another owner holds a lock on
    /// ([`push_lock_refused_status`](crate::grpc::push_lock_refused_status)). A decisive refusal:
    /// the push is not applied.
    LockNotOwned,
    /// FORK-LOCAL (Tideshift, WP-120): a dispatched branch push whose outcome is not known, as
    /// [`ProtocolError::OutcomeUnknown`]. Without it the strict forward below could not carry an
    /// unknown outcome, and a lax one would turn it into `Internal`, which a caller's journal
    /// reads as decisively not applied.
    OutcomeUnknown,
}

/// The strict forward of any call's failure: every [`ProtocolError`] variant, the fork
/// `OutcomeUnknown` included, keeps its variant. Deliberately not `forward_any`.
impl From<ProtocolError> for BranchPushError {
    #[track_caller]
    fn from(err: ProtocolError) -> Self {
        let Err(err) = Err::<Infallible, _>(err).forward::<Self>("pushing a branch");
        err
    }
}

/// The failures of a repository rename at the remote: those of any call, a name the remote
/// refuses, and a rename the remote can have stopped after its checks passed.
#[error_set(clone)]
pub enum RepositoryRenameError {
    Disconnected,
    SlowDown,
    NotAuthorized,
    NotAuthenticated,
    Maintenance,
    NotFound,
    AddressNotFound,
    NoRemote,
    NotSupported,
    Oversized,
    AlreadyExists,
    InvalidArguments,
    RepositoryRenameIncomplete,
    /// FORK-LOCAL (Tideshift, WP-120): as [`ProtocolError::OutcomeUnknown`]; the strict forward
    /// from `ProtocolError` needs it.
    OutcomeUnknown,
}

impl From<ProtocolError> for RepositoryRenameError {
    #[track_caller]
    fn from(err: ProtocolError) -> Self {
        let Err(err) = Err::<Infallible, _>(err).forward::<Self>("renaming a repository");
        err
    }
}

/// The error of the rename of `repository` that the remote answered with `status`.
///
/// `UNIMPLEMENTED` is a remote that cannot rename repositories: a server without the RPC, or one
/// whose registry has no rename. `INVALID_ARGUMENT` is a name the server or its registry refuses.
/// `ALREADY_EXISTS` is a name held by another repository or disallowed by the registry.
///
/// `ABORTED`, `INTERNAL`, `CANCELLED` and `DEADLINE_EXCEEDED` are `RepositoryRenameIncomplete`,
/// as *Order of a rename* and *Failure after the registry accepted* in the repository rename LEP
/// (`docs/proposals/2026-11-19-repository-rename.md`) describe. Once the registry has accepted, a
/// rename fails when a concurrent operation changed what the checks read, which is `ABORTED`,
/// when a store fails, which is `INTERNAL`, or when the handler is stopped, which is `CANCELLED`
/// or `DEADLINE_EXCEEDED`. Each can leave the new name in place in part, and the same rename, run
/// again, completes it, except an `ABORTED` because another repository took the name: the
/// registry holds the name, the repeat is refused, and a rename back to the old name abandons
/// the rename. They are read the same way before the registry, where a repeat is safe too. The
/// server answers `INTERNAL` when it cannot reach the registry, before any change.
///
/// `UNAVAILABLE`, `UNKNOWN` and `RESOURCE_EXHAUSTED` can also follow the registry's acceptance.
/// After `UNAVAILABLE` or `UNKNOWN` the client reconnects and sends the rename again. They surface
/// as `Disconnected` when the reconnect fails or the reconnects run out. `RESOURCE_EXHAUSTED` is
/// retried before it surfaces as `SlowDown`.
///
/// Every other status is a refusal before any change, and maps as any call's does.
#[lore_macro::test_pub]
pub(crate) fn repository_rename_error(
    status: tonic::Status,
    repository: RepositoryId,
) -> RepositoryRenameError {
    // FORK-LOCAL (Tideshift, WP-120): the fork's markers outrank the code, checked once before any
    // branch on it, so a marked unknown outcome or a refusal before prepare is never read as one
    // of the decisive answers below.
    if carries_fork_marker(&status) {
        return RepositoryRenameError::from(ProtocolError::from(status));
    }
    match status.code() {
        tonic::Code::Unimplemented => with_remote_reason(
            RepositoryRenameError::from(NotSupported {
                operation: "the remote cannot rename repositories".to_string(),
            }),
            &status,
        ),
        tonic::Code::InvalidArgument => RepositoryRenameError::from(InvalidArguments {
            reason: status.message().to_string(),
        }),
        tonic::Code::AlreadyExists => {
            with_remote_reason(RepositoryRenameError::from(AlreadyExists), &status)
        }
        tonic::Code::Aborted
        | tonic::Code::Internal
        | tonic::Code::Cancelled
        | tonic::Code::DeadlineExceeded => with_remote_reason(
            RepositoryRenameError::from(RepositoryRenameIncomplete {
                repository: repository.to_string(),
            }),
            &status,
        ),
        _ => RepositoryRenameError::from(ProtocolError::from(status)),
    }
}

/// The failures of a scope request at the remote: those of any call, a scope name or ID the remote
/// holds already, and a request the remote refuses for its arguments or the scope's state.
#[error_set(clone)]
pub enum ScopeRequestError {
    Disconnected,
    SlowDown,
    NotAuthorized,
    NotAuthenticated,
    Maintenance,
    NotFound,
    AddressNotFound,
    NoRemote,
    NotSupported,
    Oversized,
    AlreadyExists,
    InvalidArguments,
    /// FORK-LOCAL (Tideshift, WP-120): as [`ProtocolError::OutcomeUnknown`]; the strict forward
    /// from `ProtocolError` needs it.
    OutcomeUnknown,
}

impl From<ProtocolError> for ScopeRequestError {
    #[track_caller]
    fn from(err: ProtocolError) -> Self {
        let Err(err) = Err::<Infallible, _>(err).forward::<Self>("sending a scope request");
        err
    }
}

impl From<tonic::Status> for ProtocolError {
    fn from(value: tonic::Status) -> Self {
        if is_unsupported_client_status(&value) {
            return Self::internal_with_context(
                UnsupportedClientCapability,
                "client admission refused before dispatch",
            );
        }
        // Checked once, before any branch on the code, for the reason the QUIC classifier
        // checks its own orthogonal property once: a per-arm check is a promise every future
        // arm has to remember to repeat, and arms do not.
        //
        // The marker is what a server sets when *it* knows its result was indeterminate. It is
        // not inferred from `Code::Unknown`, which only means the server did not classify the
        // failure — an unmarked status stays the ordinary protocol error it always was, and a
        // lost *mutable* response is upgraded independently by the caller's own dispatch
        // classification in `crate::outcome`.
        if let Some(unknown) = outcome_unknown_marker(&value) {
            return ProtocolError::from(unknown);
        }
        // Checked second, and once, for the same reason. It is the weaker of the two markers —
        // it names no operation and no attempt — so a status carrying both is read as the
        // unknown outcome the server actually identified, not as this client's inference.
        if has_answer_lost_marker(&value) && is_answer_lost_code(value.code()) {
            return answer_lost(&value);
        }
        // Checked third, and once, before any branch on the code — which is the point.
        // [`is_tonic_lost_response`] covers two codes that are not `Internal`, and one of them
        // (`ResourceExhausted`) reaches a retry loop rather than merely a wrong verdict, so a
        // guard living inside a single arm would leave the sharper half of the bug open. The
        // property is orthogonal to the code, so it is tested once against the code axis rather
        // than repeated on the arms that happen to need it today.
        if is_tonic_lost_response(&value) {
            return answer_lost(&value);
        }
        // Checked last of the four, so either sign of a lost answer above outranks it: the proof
        // speaks for a refusal the server sent, not for one a relay or this client inferred.
        if is_unsettled_code(value.code())
            && let Some(attempt) = not_prepared_marker(&value)
        {
            return ProtocolError::internal_with_context(
                RefusedBeforePrepare {
                    attempt,
                    status: value.to_string(),
                },
                "the server refused this request before preparing it",
            );
        }
        match value.code() {
            tonic::Code::Unavailable | tonic::Code::Unknown => ProtocolError::from(Disconnected),
            tonic::Code::Unauthenticated => {
                // The server's own words are the whole diagnostic value of this
                // arm, so they are CARRIED, not merely logged. An enforcing cell
                // refuses a push for a precise, actionable cause ("bearer audience
                // ... is not the human authn audience"); before `NotAuthenticated`
                // had a reason field that cause died here and the operator saw
                // three characterless words, which cost a full diagnosis session
                // on WP-120.
                //
                // A status with no message still has to produce a readable error,
                // so an empty one falls back to the named constant rather than
                // rendering "Not authenticated: ".
                let message = value.message();
                let reason = if message.trim().is_empty() {
                    lore_base::error::UNSTATED_REFUSAL
                } else {
                    message
                };
                // Upstream (v0.14, 7d8653d3) also puts the remote's words on the trace;
                // both are kept, so trace readers and reason readers see the same cause.
                with_remote_reason(ProtocolError::from(NotAuthenticated::new(reason)), &value)
            }
            tonic::Code::PermissionDenied => {
                with_remote_reason(ProtocolError::from(NotAuthorized), &value)
            }
            tonic::Code::NotFound => ProtocolError::from(NotFound),
            tonic::Code::FailedPrecondition => match address_not_found_details(&value) {
                Some(error) => ProtocolError::from(error),
                None => ProtocolError::internal_with_context(value, "remote rejected the request"),
            },
            tonic::Code::OutOfRange => ProtocolError::from(Oversized {
                context: value.message().to_string(),
            }),
            tonic::Code::Unimplemented => ProtocolError::from(NotSupported {
                operation: value.message().to_string(),
            }),
            // A cancelled or timed-out call is never the server's verdict on the request.
            //
            // Neither code is a refusal in the sense that matters. The lock handlers refuse with
            // `NotFound`, `FailedPrecondition`, `ResourceExhausted`, `InvalidArgument` or
            // `Internal` (`lore-server/src/grpc/lock_service.rs`'s `handle_lock_error`), and
            // nothing there reaches for either of these. The two ways they do arrive both leave
            // the outcome open:
            //
            // * `tonic`'s own client machinery — an h2 `CANCEL` on a stream the peer reset
            //   mid-flight, a hyper cancellation, or a `grpc-timeout` that expired
            //   (`Status::code_from_h2`, and `find_status_in_source_chain`'s `TimeoutExpired`
            //   arm, both of which produce `Code::Cancelled`).
            // * `lore-server`'s own `timeout_grpc` (`lore-server/src/grpc/mod.rs`), which wraps
            //   every lock handler and answers `Status::cancelled("Request handler timeout
            //   exceeded")` when the handler outruns its budget. Found in review, and it is not
            //   a counter-example: `timeout` drops the handler future part-way, so a durable
            //   step already taken stands and the server itself does not know what it applied.
            //
            // gRPC says the same thing about the deadline in its own words: it "may be returned
            // even if the operation has completed successfully", because a successful response
            // can be delayed past the deadline.
            //
            // So the request may well have been applied and the answer lost, which is a
            // different fact from a refusal and has to survive as one. What the layer that reads
            // this marker does with it depends on the operation's replay class, and deciding
            // that here would be the per-branch guard this file already refuses to write.
            tonic::Code::Cancelled | tonic::Code::DeadlineExceeded => answer_lost(&value),
            // `Internal` is the one funnelled code a server does raise deliberately, so it is
            // split rather than reclassified wholesale.
            //
            // A status the server produced is built by `tonic::Status::new`, which leaves
            // `source` empty; a status `tonic` derived from a transport failure carries the
            // underlying error as its source, in every path that can reach a client — the h2
            // protocol errors that `code_from_h2` maps to `Internal` (`NO_ERROR` on a
            // `RST_STREAM`, `PROTOCOL_ERROR`, `INTERNAL_ERROR`, `FLOW_CONTROL_ERROR`,
            // `SETTINGS_TIMEOUT`, `COMPRESSION_ERROR`, `CONNECT_ERROR`) are attached by
            // `from_h2_error`, and everything routed through `try_from_error` has its source
            // stamped on before it is returned. The presence of a source is therefore the
            // discriminator, and it errs in the safe direction: a server refusal read as a lost
            // answer would cost a needless reconciliation, while a lost answer read as a refusal
            // is what let a mid-flight reset escalate to a force-release.
            //
            // The sourceless residual this arm used to leave open is handled above, by
            // [`is_tonic_lost_response`], which runs before this match reaches any code at all.
            // Read that function's doc comment before changing this guard: it records which
            // `tonic` sites are matched, which are deliberately left decisive, and why matching
            // `tonic`'s English is the sound trade here rather than the bad bargain an earlier
            // round of this file took it for.
            //
            // What remains open is narrower and is not a defect: a *handler* that builds
            // `Status::internal` for a refusal is decisive, which is correct, and the send-side
            // and request-direction decoder errors (`"Error encoding: …"`,
            // `"Missing request message."`, the `", while sending request"` renderings) are
            // decisive because the handler provably never ran on that message.
            //
            // `ResourceExhausted` is split on the same discriminator, for a sharper reason:
            // `SlowDown` is the one verdict callers retry. A server's in-band back-pressure is
            // sourceless; it is decisive (nothing was stored) and stays `SlowDown`. `code_from_h2`
            // maps an h2 `ENHANCE_YOUR_CALM` reset or GOAWAY to this code too, with the h2 or
            // hyper error as the source. That is the connection failing the call, often after
            // the request was sent. The client's own `too_many_internal_resets` GOAWAY takes this
            // shape, and read as `SlowDown` it let `store_raw_remote_retry`, `remote_put_retry`
            // and `crate::grpc::handle_error` resend a dispatched `MutableNoReplay` request.
            //
            // Known residual, in the safe direction: a peer's `GOAWAY(ENHANCE_YOUR_CALM)` gives a
            // stream above its `last_stream_id`, which the peer never processed, the same h2
            // error as one below it, so that stream is read as a lost answer too. For a managed
            // mutation that is a false unknown outcome, never a resend.
            tonic::Code::Internal | tonic::Code::ResourceExhausted
                if std::error::Error::source(&value).is_some() =>
            {
                answer_lost(&value)
            }
            // Upstream 563c5c97 carries the server's words (the throttled BranchList hint) on the
            // trace. The fork split above still runs first, so only a sourceless status, the
            // server's own back-pressure, is `SlowDown`.
            tonic::Code::ResourceExhausted => {
                with_remote_reason(ProtocolError::from(SlowDown), &value)
            }
            // Exact message only: the server's other `ABORTED` push refusals (a moved branch
            // preflight, an unavailable membership proof) are not marked, and neither is a
            // message that merely contains the reason.
            // No trace context: a context would prefix the rendering, and this keeps it.
            tonic::Code::Aborted if value.message() == REQUIRED_FRAGMENT_CHANGED_REASON => {
                ProtocolError::Internal(
                    lore_error_set::Internal::new(std::sync::Arc::new(RequiredFragmentChanged {
                        status: value.to_string(),
                    }))
                    .into(),
                )
            }
            _ => ProtocolError::internal(value.to_string()),
        }
    }
}

/// What an attempt id reads as when the server marked an outcome unknown without naming one.
///
/// Deliberately not an empty string: it reaches a human in an error message and a caller's
/// journal, and "no id was supplied" is a different fact from "the id is blank".
pub(crate) const UNNAMED_ATTEMPT: &str = "unnamed";

/// Read a server's semantic unknown-outcome marker off a status, if it set one.
///
/// Returns the discrete error already populated with the operation and attempt the server
/// named, falling back to the status's own text when it named neither — an unknown outcome
/// with a weak identity is still an unknown outcome, and dropping it because the identity is
/// thin would turn it back into the retryable error the whole contract exists to avoid.
fn outcome_unknown_marker(status: &tonic::Status) -> Option<OutcomeUnknown> {
    let metadata = status.metadata();
    let text = |key: &str| {
        metadata
            .get(key)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };

    if text(crate::outcome::OUTCOME_UNKNOWN_METADATA_KEY).as_deref()
        != Some(crate::outcome::OUTCOME_UNKNOWN_METADATA_VALUE)
    {
        return None;
    }

    Some(OutcomeUnknown {
        operation: text(crate::outcome::OUTCOME_UNKNOWN_OPERATION_KEY)
            .unwrap_or_else(|| status.message().to_string()),
        // Named rather than left empty. A server that marked the outcome unknown without
        // naming an attempt has told the caller something real, and rendering the gap as
        // `(attempt )` reads as a bug in this client rather than as a thin marker.
        attempt_id: text(crate::outcome::OUTCOME_UNKNOWN_ATTEMPT_KEY)
            .unwrap_or_else(|| UNNAMED_ATTEMPT.to_string()),
    })
}

/// The error of a branch push the remote answered with `status`: `FAILED_PRECONDITION` with the
/// details of Lore Server's refusal of a push onto a branch latest that has moved, a push that
/// isn't a fast-forward or a fast-forward merge that conflicts
/// ([`branch_advanced_status`](crate::grpc::branch_advanced_status)), is `BranchAdvanced`, with
/// the remote's reason on its trace. Every other status maps as any call's does, a hook's
/// `FAILED_PRECONDITION` and an older Lore Server's refusal, which carry no details, included.
#[lore_macro::test_pub]
pub(crate) fn branch_push_error(status: tonic::Status) -> BranchPushError {
    // FORK-LOCAL (Tideshift, WP-120): the fork's markers outrank the refusal's details. A status
    // that marks its outcome unknown, its answer lost, or its request refused before prepare maps
    // as `ProtocolError` maps it, so a marked unknown outcome is never read as a refusal.
    if status.code() == tonic::Code::FailedPrecondition
        && carries_branch_advanced(&status)
        && !carries_fork_marker(&status)
    {
        return with_remote_reason(BranchPushError::from(BranchAdvanced), &status);
    }
    // FORK-LOCAL (Tideshift, CR-019): the server's push-lock refusal. The marker is read only on
    // `PERMISSION_DENIED` and only when no fork outcome marker outranks it.
    if crate::grpc::carries_push_lock_refused(&status) && !carries_fork_marker(&status) {
        return with_remote_reason(BranchPushError::from(LockNotOwned), &status);
    }
    BranchPushError::from(ProtocolError::from(status))
}

/// FORK-LOCAL (Tideshift, WP-120): whether `status` carries a marker that `ProtocolError`'s mapping
/// reads before any branch on the code.
fn carries_fork_marker(status: &tonic::Status) -> bool {
    is_unsupported_client_status(status)
        || outcome_unknown_marker(status).is_some()
        || (has_answer_lost_marker(status) && is_answer_lost_code(status.code()))
        || is_tonic_lost_response(status)
        || (is_unsettled_code(status.code()) && not_prepared_marker(status).is_some())
}

/// The error of the scope request `verb`, such as `scope create`, that the remote answered with
/// `status`. `UNIMPLEMENTED`, a server that predates scopes, is `NotSupported` naming `verb`, and
/// `ALREADY_EXISTS` is `AlreadyExists`. `NOT_FOUND` is `NotFound`. `AlreadyExists` and `NotFound`
/// keep the remote's reason, which names the scope, on their trace. `INVALID_ARGUMENT`, a name or
/// an ID the remote refuses, and `FAILED_PRECONDITION`, a write the scope's state refuses, such as
/// a rename of an archived scope, are `InvalidArguments` with the remote's reason. Every other
/// status maps as any call's does.
#[lore_macro::test_pub]
pub(crate) fn scope_request_error(status: tonic::Status, verb: &str) -> ScopeRequestError {
    // FORK-LOCAL (Tideshift, WP-120): the fork's markers outrank the code, checked once before any
    // branch on it, so a marked unknown outcome or a refusal before prepare is never read as one
    // of the decisive answers below.
    if carries_fork_marker(&status) {
        return ScopeRequestError::from(ProtocolError::from(status));
    }
    match status.code() {
        tonic::Code::Unimplemented => ScopeRequestError::from(NotSupported {
            operation: format!("{verb}, as the server doesn't support scopes and needs updating"),
        }),
        tonic::Code::AlreadyExists => {
            with_remote_reason(ScopeRequestError::from(AlreadyExists), &status)
        }
        tonic::Code::NotFound => with_remote_reason(ScopeRequestError::from(NotFound), &status),
        tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition => {
            ScopeRequestError::from(InvalidArguments {
                reason: status.message().to_string(),
            })
        }
        _ => ScopeRequestError::from(ProtocolError::from(status)),
    }
}

/// `error` with the message of `status`, the remote's reason for the refusal or the slow down, on
/// its trace when the remote gave one.
fn with_remote_reason<E: ErrorSet>(mut error: E, status: &tonic::Status) -> E {
    if !status.message().is_empty() {
        error.push_context(status.message());
    }
    error
}

impl From<ProtocolError> for tonic::Status {
    fn from(value: ProtocolError) -> Self {
        let msg = value.to_string();
        if let ProtocolError::OutcomeUnknown(unknown) = &value {
            let mut status = tonic::Status::new(tonic::Code::Unknown, msg);
            let metadata = status.metadata_mut();
            insert_marker(
                metadata,
                crate::outcome::OUTCOME_UNKNOWN_METADATA_KEY,
                crate::outcome::OUTCOME_UNKNOWN_METADATA_VALUE,
            );
            insert_marker(
                metadata,
                crate::outcome::OUTCOME_UNKNOWN_OPERATION_KEY,
                &unknown.operation,
            );
            insert_marker(
                metadata,
                crate::outcome::OUTCOME_UNKNOWN_ATTEMPT_KEY,
                &unknown.attempt_id,
            );
            return status;
        }
        // Re-emit the code the marker recorded, before the `Internal` arm below flattens it.
        //
        // Checked here, once, for the same reason the unknown-outcome marker is checked once on
        // the way in. A relaying server that answered `Internal` for what reached it as a
        // cancelled or timed-out call would hand its own client a decisive refusal, and the
        // ambiguity this whole marker exists to carry would die at the one hop that was supposed
        // to forward it. Found in review, by round-tripping a marked `Cancelled` and watching it
        // come back as `Code::Internal` with no marker left on it.
        //
        // It restores the code *and* stamps the fact, and the second half is what makes the
        // reach uniform. Restoring the code alone was a one-hop fix for two of the three cases:
        // `Cancelled` and `DeadlineExceeded` re-mark on arrival because their arm keys off the
        // code alone, but a sourced `Internal` does not, because `tonic::Status::new` builds a
        // sourceless status and sourcelessness is the one property that arm cannot tolerate. So
        // the ambiguity used to die at the second hop for exactly the case that needed a relay
        // most. [`ANSWER_LOST_METADATA_KEY`] carries the fact itself instead of relying on a
        // property of the wire, so every case now survives every hop.
        if let Some(code) = answer_lost_code(&value) {
            let mut status = tonic::Status::new(code, msg);
            insert_marker(
                status.metadata_mut(),
                ANSWER_LOST_METADATA_KEY,
                ANSWER_LOST_METADATA_VALUE,
            );
            return status;
        }
        // A relaying peer re-emits an upstream not-prepared refusal as a plain `Unavailable`,
        // without the proof. The proof is the upstream server's word about its own copy; the
        // relay's own client never sent that copy, so for it the outcome stays unknown.
        if not_prepared_attempt(&value).is_some() {
            return tonic::Status::new(tonic::Code::Unavailable, msg);
        }
        match value {
            ProtocolError::NotAuthenticated(_) => {
                tonic::Status::new(tonic::Code::Unauthenticated, msg)
            }
            ProtocolError::NotAuthorized(_) => {
                tonic::Status::new(tonic::Code::PermissionDenied, msg)
            }
            ProtocolError::SlowDown(_) => tonic::Status::new(tonic::Code::ResourceExhausted, msg),
            ProtocolError::NotFound(_) => tonic::Status::new(tonic::Code::NotFound, msg),
            ProtocolError::AddressNotFound(error) => address_not_found_status(&error, msg),
            ProtocolError::Oversized(_) => tonic::Status::new(tonic::Code::OutOfRange, msg),
            ProtocolError::Disconnected(_) | ProtocolError::Maintenance(_) => {
                tonic::Status::new(tonic::Code::Unavailable, msg)
            }
            ProtocolError::NotSupported(_) => tonic::Status::new(tonic::Code::Unimplemented, msg),
            ProtocolError::NoRemote(_) | ProtocolError::Internal(_) => {
                tonic::Status::new(tonic::Code::Internal, msg)
            }
            // Handled above, where the marker metadata is attached.
            ProtocolError::OutcomeUnknown(_) => tonic::Status::new(tonic::Code::Unknown, msg),
        }
    }
}

/// Attach one marker header, skipping a value gRPC metadata cannot carry.
///
/// A header that will not encode is dropped rather than failing the conversion: losing the
/// operation name degrades the detail, while failing the conversion would lose the unknown
/// outcome itself.
#[lore_macro::test_pub]
fn insert_marker(metadata: &mut tonic::metadata::MetadataMap, key: &'static str, value: &str) {
    if let Ok(value) = value.parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
        && let Ok(key) = key.parse::<tonic::metadata::MetadataKey<tonic::metadata::Ascii>>()
    {
        metadata.insert(key, value);
    }
}
