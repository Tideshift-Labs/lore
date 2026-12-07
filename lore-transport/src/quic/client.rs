// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
use std::future::Future;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use futures::TryFutureExt;
use futures::stream::FuturesUnordered;
use lore_base::error::Disconnected;
use lore_base::error::NotAuthorized;
use lore_base::error::QuicUnreachable;
use lore_base::lore_debug;
use lore_base::lore_error;
use lore_base::lore_info;
use lore_base::lore_spawn_net_nocontext;
use lore_base::lore_trace;
use lore_base::lore_warn;
use lore_error_set::prelude::*;
use parking_lot::Mutex as SyncMutex;
use quinn::AckFrequencyConfig;
use quinn::IdleTimeout;
use quinn::VarInt;
use quinn::congestion;
use quinn::crypto::rustls::QuicClientConfig;
use thiserror::Error;
use tokio::sync::Mutex;
use tokio::sync::RwLock;
use tokio::sync::Semaphore;
use tokio::sync::SemaphorePermit;
use tokio::sync::oneshot;
use url::Url;

use super::MAX_RTT_MS;
use super::PACKET_THRESHOLD;
use super::QuicClientError;
use super::QuicOpCode;
use super::TIME_THRESHOLD;
use super::command_header::CommandHeader;
use super::response_observer::ResponseObserver;
use super::response_observer::ResponseObserverSlot;
use super::response_reader::PathLoss;
use super::response_reader::PendingCommands;
use super::response_reader::ResponseReader;
use crate::connection::RECONNECT_MAX_ATTEMPTS;
use crate::connection::RECONNECT_MAX_DELAY;
use crate::connection::RECONNECT_START_DELAY;
use crate::connection::authenticates_server;
use crate::error::ProtocolError;
use crate::replay::ATTEMPT_BUDGET;
use crate::replay::DispatchState;
use crate::replay::MutableOutcome;
use crate::replay::OutcomeUnknown;
use crate::replay::ReplayClass;
use crate::tls::client_root_store;
use crate::tls::load_certs;
use crate::tls::load_private_key;

pub const STREAM_COUNT: u32 = 8;
pub const PRIORITY_STREAM_COUNT: u32 = 2;

/// Configuration for establishing a QUIC connection to a remote endpoint.
#[derive(Clone, Debug)]
pub struct EndpointConfig {
    pub remote_url: String,
    pub default_port: u16,
    /// When `Some`, used as the `server_name` argument to `quinn::Endpoint::connect`
    /// instead of the URL host. This enables connections to IP-addressed peers (from
    /// topology) to present the correct server name for TLS validation.
    pub sni_override: Option<String>,
}

const IDLE_TIMEOUT_MS: u32 = 30000;
/// How long the remainder of a dropped frame may take to write before its stream is reset: as long
/// as the connection may go without hearing from its peer.
const FINISH_FRAME_TIMEOUT: Duration = Duration::from_millis(IDLE_TIMEOUT_MS as u64);
/// A test's [`FINISH_FRAME_TIMEOUT`] in milliseconds, or `0` for none.
#[cfg(feature = "test-util")]
static FINISH_FRAME_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

/// Makes the remainder of every dropped frame wait at most `timeout` before its stream is reset,
/// in place of [`FINISH_FRAME_TIMEOUT`], or the default again with `None`.
#[cfg(feature = "test-util")]
pub fn set_finish_frame_timeout(timeout: Option<Duration>) {
    FINISH_FRAME_TIMEOUT_MS.store(
        timeout.map_or(0, |timeout| timeout.as_millis() as u64),
        Ordering::Relaxed,
    );
}

fn finish_frame_timeout() -> Duration {
    #[cfg(feature = "test-util")]
    if let ms @ 1.. = FINISH_FRAME_TIMEOUT_MS.load(Ordering::Relaxed) {
        return Duration::from_millis(ms);
    }
    FINISH_FRAME_TIMEOUT
}
const KEEP_ALIVE_MS: u64 = 500;
const HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const HAPPY_EYEBALLS_DELAY_MS: u64 = 250;
#[lore_macro::test_pub]
const HAPPY_EYEBALLS_MAX_IN_FLIGHT: usize = 10;
pub const DEFAULT_EXPECTED_RTT_MS: u64 = 100;
/// The UDP receive buffer a QUIC socket asks for, client or server. Linux allocates twice the request,
/// 1 MiB, which is intended. Its default of 208 KiB holds under half a millisecond of a 5 Gbit/s
/// transfer, and every datagram that arrives while it is full is lost.
pub const RECEIVE_BUFFER_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub struct ClientCerts {
    pub cert_file: PathBuf,
    pub pkey_file: PathBuf,
}

#[derive(Clone, Debug)]
pub struct CertificateSettings {
    // if the server is using a custom CA, clients can pass the file here
    pub custom_ca: Option<PathBuf>,
    // if clients should send certs, otherwise no certs are sent
    pub client: Option<ClientCerts>,
}

/// Statistics about UDP datagrams transmitted or received on a connection
pub struct UdpStats {
    /// The number of UDP datagrams observed
    pub datagrams: u64,
    /// The total bytes transferred inside UDP datagrams
    pub bytes: u64,
    /// The number of I/O operations executed (may be less than `datagrams` with GSO/GRO)
    pub ios: u64,
}

/// Number of frames transmitted or received, by frame type
pub struct FrameStats {
    pub data_blocked: u64,
    pub stream_data_blocked: u64,
    pub streams_blocked_bidi: u64,
    pub streams_blocked_uni: u64,
    pub max_data: u64,
    pub max_stream_data: u64,
    pub max_streams_bidi: u64,
    pub stream: u64,
    pub reset_stream: u64,
}

/// Statistics related to the current transmission path
pub struct PathStats {
    /// Current best estimate of this connection's latency (round-trip-time)
    pub rtt: Duration,
    /// Current congestion window of the connection in bytes
    pub cwnd: u64,
    /// Cumulative congestion events on the connection
    pub congestion_events: u64,
    /// Cumulative packets lost on this path
    pub lost_packets: u64,
    /// Cumulative bytes lost on this path
    pub lost_bytes: u64,
    /// Cumulative packets sent on this path
    pub sent_packets: u64,
    /// Number of black holes detected on the path
    pub black_holes_detected: u64,
    /// Largest UDP payload size the path currently supports
    pub current_mtu: u16,
}

/// Connection statistics, decoupled from the underlying QUIC implementation.
pub struct ConnectionStats {
    /// Statistics about UDP datagrams transmitted
    pub udp_tx: UdpStats,
    /// Statistics about UDP datagrams received
    pub udp_rx: UdpStats,
    /// Statistics about frames transmitted
    pub frame_tx: FrameStats,
    /// Statistics about frames received
    pub frame_rx: FrameStats,
    /// Statistics related to the current transmission path
    pub path: PathStats,
}

impl From<quinn::ConnectionStats> for ConnectionStats {
    fn from(s: quinn::ConnectionStats) -> Self {
        Self {
            udp_tx: UdpStats {
                datagrams: s.udp_tx.datagrams,
                bytes: s.udp_tx.bytes,
                ios: s.udp_tx.ios,
            },
            udp_rx: UdpStats {
                datagrams: s.udp_rx.datagrams,
                bytes: s.udp_rx.bytes,
                ios: s.udp_rx.ios,
            },
            frame_tx: FrameStats {
                data_blocked: s.frame_tx.data_blocked,
                stream_data_blocked: s.frame_tx.stream_data_blocked,
                streams_blocked_bidi: s.frame_tx.streams_blocked_bidi,
                streams_blocked_uni: s.frame_tx.streams_blocked_uni,
                max_data: s.frame_tx.max_data,
                max_stream_data: s.frame_tx.max_stream_data,
                max_streams_bidi: s.frame_tx.max_streams_bidi,
                stream: s.frame_tx.stream,
                reset_stream: s.frame_tx.reset_stream,
            },
            frame_rx: FrameStats {
                data_blocked: s.frame_rx.data_blocked,
                stream_data_blocked: s.frame_rx.stream_data_blocked,
                streams_blocked_bidi: s.frame_rx.streams_blocked_bidi,
                streams_blocked_uni: s.frame_rx.streams_blocked_uni,
                max_data: s.frame_rx.max_data,
                max_stream_data: s.frame_rx.max_stream_data,
                max_streams_bidi: s.frame_rx.max_streams_bidi,
                stream: s.frame_rx.stream,
                reset_stream: s.frame_rx.reset_stream,
            },
            path: PathStats {
                rtt: s.path.rtt,
                cwnd: s.path.cwnd,
                congestion_events: s.path.congestion_events,
                lost_packets: s.path.lost_packets,
                lost_bytes: s.path.lost_bytes,
                sent_packets: s.path.sent_packets,
                black_holes_detected: s.path.black_holes_detected,
                current_mtu: s.path.current_mtu,
            },
        }
    }
}

/// The congestion controller of a QUIC connection, which paces what its own end sends.
/// Configuration names it `bbr` or `cubic`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionAlgorithm {
    #[default]
    Bbr,
    Cubic,
}

impl CongestionAlgorithm {
    /// The quinn controller factory for this algorithm, seeding its congestion window with
    /// `initial_window` when given. `send_window` is the connection's send window, which caps the
    /// BBR window.
    pub fn controller_factory(
        self,
        initial_window: Option<u64>,
        send_window: u64,
    ) -> Arc<dyn congestion::ControllerFactory + Send + Sync + 'static> {
        match self {
            CongestionAlgorithm::Bbr => {
                let mut bbr = congestion::BbrConfig::default();
                if let Some(cwnd) = initial_window {
                    bbr.initial_window(cwnd);
                }
                // quinn never has more than the send window unacknowledged, so a larger
                // congestion window would only raise the pacing rate.
                bbr.max_window(send_window);
                Arc::new(bbr)
            }
            CongestionAlgorithm::Cubic => {
                let mut cubic = congestion::CubicConfig::default();
                if let Some(cwnd) = initial_window {
                    cubic.initial_window(cwnd);
                }
                Arc::new(cubic)
            }
        }
    }
}

#[derive(Clone)]
pub struct TransportConfig {
    pub max_bytes_bandwidth_per_second: u64,
    pub expected_rtt_ms: u64,
    pub congestion_algorithm: CongestionAlgorithm,
    /// Warm-start hint for Congestion Algorithms: seed the initial congestion window
    pub initial_cwnd: Option<u64>,
}

/// When working within a QUIC connection, these are the opportunities
/// for any authentication/authorization to occur. Errors raised will be mapped to `QuicClientError`
/// by the generic client logic
#[async_trait]
pub trait AuthAdapter: Send + Sync {
    type ErrorType: std::error::Error + Send + Sync;

    /// Called when first establishing the QUIC connection. See this as an opportunity
    /// to fail early and vocally if authentication/authorization is not correct
    async fn initial_authorize(
        &self,
        connection: Arc<QuicConnection>,
    ) -> Result<(), Self::ErrorType>;

    /// After previously successfully establishing a connection, this is the
    /// authentication/authorization logic that runs if we need to reestablish a connection.
    /// Since it was proven previously that a connection is possible, and we have correct
    /// credentials, this logic and its failures  should be seen as more background/benign.
    async fn reconnect_authorize(
        &self,
        connection: Arc<QuicConnection>,
    ) -> Result<(), QuicClientError>;

    /// The certs to provide when establishing the QUIC connection
    fn client_certs(&self) -> CertificateSettings;
}

/// When interacting with a QUIC server, these are the required functionality
/// a QUIC client should provide to use the QUIC client scaffolding
pub trait ServiceClient: Send + Sync {
    const ALPN: &'static str;
    const DEFAULT_PORT: u16;

    /// Concrete type that represents what opcodes can be sent
    type RequestType: Into<QuicOpCode> + Copy + Send;
    /// The concrete error types that `QuicClientError` can be converted into, when receiving
    /// error responses from the Server
    type ErrorType: std::error::Error + Send + Sync;

    /// Rate limiting message throughput
    fn acquire_command_permit(&self) -> impl Future<Output = Option<SemaphorePermit<'_>>> + Send;

    /// The underlying QUIC connection being used by this client
    fn quic(&self) -> &Arc<QuicConnection>;

    /// The endpoint configuration for connecting to the remote server
    fn endpoint_config(&self) -> EndpointConfig;

    /// The ALPN to use when connecting to the server
    fn alpn(&self) -> &str;

    /// Given a failure to send request bytes under the given `RequestType`,
    /// convert this generic error into the `ServiceClient` error space.
    /// This logic is done within the send function rather than outside it
    /// to the keep the size of the future as small as possible
    fn map_send_error(
        &self,
        failed_request: Self::RequestType,
        error: SendWithReconnectError,
    ) -> Self::ErrorType;

    /// The implementation of how authentication/authorization is done by this client
    fn auth_adapter(&self) -> &Arc<dyn AuthAdapter<ErrorType = Self::ErrorType>>;

    /// Defines how the underlying quic connection is configured
    fn transport_config(&self) -> TransportConfig;

    /// Whether this client uses the v4 protocol (12-byte headers with `session_id`).
    /// Default is false (v2, 8-byte headers).
    fn v4_protocol(&self) -> bool {
        false
    }

    /// FORK-LOCAL (Tideshift, D-QS3): whether a reconnect outside a managed scope is bounded by
    /// [`reconnect_timeout`]. True for the clients a user's command waits on. A server-side
    /// client (the replication store client) returns false and keeps upstream's attempt-count
    /// bound.
    fn bounds_unmanaged_reconnect(&self) -> bool {
        true
    }

    /// Whether repeating `request` is safe once it has been dispatched.
    ///
    /// There is deliberately no default. A client that adds an opcode has to decide whether
    /// repeating it can publish, revive, or advance server state, and the compiler is what
    /// asks the question.
    fn replay_class(&self, request: Self::RequestType) -> ReplayClass;

    /// The wire name of `request`, carried by the typed outcome a lost mutable response
    /// reports so a consumer identifies the operation without parsing a message.
    fn request_name(&self, request: Self::RequestType) -> &'static str;
}

struct QuicQuinnConnection {
    connection: quinn::Connection,
    writer: Vec<Arc<StreamWriter>>,
    reader: Vec<ResponseReader>,
}

/// One stream's send half, with what a managed send needs to bound it.
///
/// FORK-LOCAL (Tideshift, WP-124). `connection` is the connection this stream belongs to, so a
/// managed send that has to close a stalled connection closes the one it wrote on, never a
/// replacement installed since. `progress` is when this stream last accepted bytes, in
/// milliseconds since [`QuicConnection`] was created (0: never). It is per stream, not per
/// connection: keep-alive PINGs move the connection's counters and never this one.
///
/// The progress counter is shared with the locked half, so the read path can record progress
/// through the owned guard it already holds and carry nothing more in its size-bounded future.
///
/// `pending` is the commands waiting for their answer on this stream, shared with the stream's
/// [`ResponseReader`] (upstream `PendingCommands`, 8696757b). The fork keeps the command's own
/// write (see the OPEN note on upstream's writer task in the sync notes), so the command registers
/// itself here before its first byte goes out.
struct StreamWriter {
    send: Arc<Mutex<StreamSend>>,
    progress: Arc<AtomicU64>,
    connection: quinn::Connection,
    pending: Arc<PendingCommands>,
}

/// The locked half of a [`StreamWriter`].
struct StreamSend {
    stream: quinn::SendStream,
    progress: Arc<AtomicU64>,
}

impl StreamWriter {
    fn new(
        stream: quinn::SendStream,
        connection: quinn::Connection,
        pending: Arc<PendingCommands>,
    ) -> Self {
        let progress = Arc::new(AtomicU64::new(0));
        Self {
            send: Arc::new(Mutex::new(StreamSend {
                stream,
                progress: progress.clone(),
            })),
            progress,
            connection,
            pending,
        }
    }
}

impl StreamSend {
    fn mark_progress(&self, created: Instant) {
        self.progress
            .fetch_max(elapsed_millis(created), Ordering::Relaxed);
    }
}

fn elapsed_millis(created: Instant) -> u64 {
    u64::try_from(created.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// How long a managed write may go without progress before it gives up, unless
/// `LORE_QUIC_MANAGED_IDLE_TIMEOUT` (seconds) says otherwise, then
/// `LORE_GRPC_STREAM_IDLE_TIMEOUT`, so one setting bounds both transports.
///
/// FORK-LOCAL (Tideshift, WP-124). The same 60 s as the gRPC managed bound. QUIC has no other
/// per-command bound: the connection idle timeout never fires on a live peer, because keep-alive
/// runs every [`KEEP_ALIVE_MS`].
const MANAGED_IDLE_TIMEOUT_SECS: u64 = 60;

#[lore_macro::test_pub]
fn managed_idle_timeout() -> Duration {
    let from_env = |key: &str| {
        std::env::var(key)
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|secs| *secs > 0)
    };
    let secs = from_env("LORE_QUIC_MANAGED_IDLE_TIMEOUT")
        .or_else(|| from_env("LORE_GRPC_STREAM_IDLE_TIMEOUT"))
        .unwrap_or(MANAGED_IDLE_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// FORK-LOCAL (Tideshift, D-QS3): the bound on a reconnect outside a managed scope, unless
/// `LORE_QUIC_RECONNECT_TIMEOUT` (whole seconds, above zero) says otherwise.
///
/// Upstream bounds a reconnect only by its attempt count (10 attempts, a 5 s handshake each, a
/// backoff that doubles to 30 s), which is about 3.5 min of silence when the path stays dead: a
/// process whose cached connection lost UDP mid-session hung that long, where a fresh process
/// fails after one handshake. 30 s still covers a replica restart or a lame-duck drain (8 s) and
/// the load balancer moving to the peer: about four attempts fit.
const RECONNECT_TIMEOUT_SECS: u64 = 30;

/// The unmanaged reconnect bound `value` (the `LORE_QUIC_RECONNECT_TIMEOUT` setting) names.
#[lore_macro::test_pub]
fn reconnect_timeout_from(value: Option<&str>) -> Duration {
    let secs = value
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(RECONNECT_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// FORK-LOCAL (Tideshift, D-QS3 refined): the least time a reconnect bounded by `bound` gets: one
/// handshake attempt, or the whole bound where a test sets one shorter than a handshake.
fn reconnect_floor(bound: Duration) -> Duration {
    Duration::from_secs(HANDSHAKE_TIMEOUT_SECS).min(bound)
}

/// FORK-LOCAL (Tideshift, D-QS3 refined): the pure rule of [`QuicConnection::reconnect_deadline`]
/// at `now`, for a connection whose recorded loss is `loss` (when it was found, and whether it
/// was quinn's idle timeout). See that method for the rule and why.
#[lore_macro::test_pub]
fn reconnect_deadline_from(
    now: Instant,
    loss: Option<(Instant, bool)>,
    bound: Duration,
) -> Instant {
    let floor = now + reconnect_floor(bound);
    let silent_since = loss
        // A loss found more than one bound ago is a stale death: the outage starts now.
        .filter(|(found, _)| now.saturating_duration_since(*found) <= bound)
        .map(|(found, by_idle)| {
            if by_idle {
                found
                    .checked_sub(Duration::from_millis(u64::from(IDLE_TIMEOUT_MS)))
                    .unwrap_or(found)
            } else {
                found
            }
        });
    match silent_since {
        Some(silent_since) => (silent_since + bound).max(floor),
        None => now + bound,
    }
}

fn reconnect_timeout() -> Duration {
    reconnect_timeout_from(std::env::var("LORE_QUIC_RECONNECT_TIMEOUT").ok().as_deref())
}

/// FORK-LOCAL (Tideshift, WP-124 K10): the managed bound, for a caller that bounds its own wait
/// on a connect the same way (a commit's best-effort uploads wait at most this for the
/// repository connect, whatever transport hangs it).
pub fn managed_wait_bound() -> Duration {
    managed_idle_timeout()
}

/// FORK-LOCAL (Tideshift, silence bound): whether this process bounds an unmanaged command's send
/// by silence. Off by default, so the stock CLI and the server's own clients wait for an answer as
/// upstream does. Set once by an embedder (the desktop) through [`bound_unmanaged_silence`].
static UNMANAGED_SILENCE_BOUND: AtomicBool = AtomicBool::new(false);

/// FORK-LOCAL (Tideshift, silence bound): bound every unmanaged QUIC command of this process by
/// silence, as a managed command is bounded (see [`send_bounded`]).
///
/// The rule: **a command that has seen no progress for one bound ends; a command that keeps
/// moving never does.** Progress is any byte the connection receives (an answer, a part of one,
/// or an answer to a sibling command), any byte the command's stream accepts, so a slow but
/// moving transfer is never cut, however long it takes. Keep-alive frames are not progress. The
/// bound is the managed one ([`managed_wait_bound`], 60 s unless `LORE_QUIC_MANAGED_IDLE_TIMEOUT`
/// says otherwise).
///
/// Without it, an unmanaged command whose request the server accepted but never answers waits
/// forever while the connection stays alive, since keep-alive stops quinn's idle timeout.
///
/// At the bound: a replay-safe read ends with the typed read expiry
/// ([`crate::error::is_managed_reconnect_expired`]), with no resend and no reconnect; a
/// dispatched command that must not be repeated ends as an unknown outcome, never resent; a
/// command whose bytes never left ends not dispatched. One-way and process-wide on purpose: a
/// spawned task carries no task-local scope, and an embedder that wants the bound wants it on
/// every command.
pub fn bound_unmanaged_silence() {
    UNMANAGED_SILENCE_BOUND.store(true, Ordering::Relaxed);
}

/// FORK-LOCAL (Tideshift, silence bound): whether [`bound_unmanaged_silence`] has been called.
pub fn bounds_unmanaged_silence() -> bool {
    UNMANAGED_SILENCE_BOUND.load(Ordering::Relaxed)
}

/// A connection's own setting for the silence bound: follow the process.
const SILENCE_FOLLOWS_PROCESS: u8 = 0;
/// A connection's own setting for the silence bound: always on. Tests only.
const SILENCE_ON: u8 = 1;
/// A connection's own setting for the silence bound: always off. Tests only.
const SILENCE_OFF: u8 = 2;

impl QuicQuinnConnection {
    /// Adds the stream of `quic` whose halves are `send` and `recv`, with its writer and a reader
    /// of its answers, which share the commands waiting on the stream.
    ///
    /// FORK-LOCAL (Tideshift): upstream 8696757b spawns a writer task per stream here. The fork
    /// keeps the command's own write, which the replay contract's dispatch proof and the WP-124
    /// managed bound read (OPEN in the sync notes), so only the shared pending set and the
    /// response observer are taken.
    fn push_stream(
        &mut self,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        quic: &QuicConnection,
    ) {
        let pending = Arc::new(PendingCommands::new(quic.response_observer.clone()));
        let stream_index = self.reader.len();
        self.reader.push(ResponseReader::new(
            recv,
            pending.clone(),
            quic.max_chunk_size,
            quic.last_recv.clone(),
            quic.path_loss.clone(),
            quic.created,
            quic.v4,
            self.connection.clone(),
            stream_index,
        ));
        self.writer.push(Arc::new(StreamWriter::new(
            send,
            self.connection.clone(),
            pending,
        )));
    }

    async fn close(&mut self) {
        let connection_id = self.connection.stable_id();
        lore_debug!(
            "QUIC connection {connection_id} stats: {:?}",
            self.connection.stats()
        );
        // Skip per-stream finish() + stopped() + reader.task.await. The server treats
        // CONNECTION_CLOSE(app, 0) as a graceful close (see is_graceful_close in
        // lore-server/src/quic/stream_handler.rs), so the stream-level FIN handshake
        // (1 RTT per stream) is unnecessary. Dropping the reader/writer vecs detaches
        // the reader and writer tasks; they exit promptly once the connection's close()
        // below terminates their streams.
        self.writer.clear();
        self.reader.clear();
        self.connection
            .close(quinn::VarInt::from(0u32), b"terminate");
        // Drive I/O until the close frame has been flushed to the peer. Without this,
        // the process can exit before the CONNECTION_CLOSE reaches the server, causing
        // server-side stream reads to surface as transport errors rather than normal close.
        self.connection.closed().await;
    }
}

#[cfg(feature = "test_seams")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizeRetryPhase {
    First,
    BudgetSpent,
}

#[cfg(feature = "test_seams")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizeRetryError {
    NotAuthorized,
    Terminated,
    StreamOpen,
    Read,
    WriteChunks,
    Crypto,
    SessionRebindRequired,
    Other,
}

#[cfg(feature = "test_seams")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizeRetryDecision {
    Failed,
    Unknown,
    Retry,
    BudgetExhausted,
}

#[cfg(feature = "test_seams")]
#[derive(Clone, Debug)]
pub struct AuthorizeRetryObservation {
    pub phase: AuthorizeRetryPhase,
    pub dispatch: DispatchState,
    pub error: AuthorizeRetryError,
    pub decision: AuthorizeRetryDecision,
    pub sent_epoch: u32,
    pub current_epoch: u32,
    pub current_generation: u32,
    pub current_connection_id: Option<usize>,
}

#[cfg(feature = "test_seams")]
#[derive(Default, Debug)]
pub struct AuthorizeRetryObservations {
    pub entries: Vec<AuthorizeRetryObservation>,
    pub overflowed: bool,
}

pub struct QuicConnection {
    connection: RwLock<QuicQuinnConnection>,
    created: Instant,
    last_send: AtomicU64,
    last_recv: Arc<AtomicU64>,
    /// FORK-LOCAL (Tideshift, D-QS3 refined): when the connection in hand was found lost, which a
    /// reconnect counts its bound from. See [`QuicConnection::reconnect_deadline`].
    path_loss: Arc<PathLoss>,
    pub epoch: AtomicU32,
    /// Which underlying connection the streams inside `connection` belong to.
    ///
    /// Distinct from `epoch`, and not interchangeable with it. `epoch` counts *completed*
    /// reconnects: it is bumped after the replacement connection has been installed, its first
    /// stream opened, and its authorization run, so that a command waiting on a reconnect learns
    /// there is something usable to retry on. Between the swap and that bump, the streams are
    /// already the replacement's while `epoch` still reads the old value — which is exactly the
    /// state in which a session id from the old connection would be framed onto the new one.
    ///
    /// This counter is bumped inside the same write-lock section that swaps the connection, so a
    /// reader holding the read lock sees either the old connection with the old value or the new
    /// connection with the new one, and never a mixture. That is what makes it usable as the
    /// binding token at the write boundary.
    generation: AtomicU32,
    /// The generation each live server-side session id was issued on.
    ///
    /// The send path has the id but not the generation it came from, and threading one down
    /// through every `Storage` method would put it in the read path's future, which is size
    /// bounded. Recording it here instead keeps the answer reachable from the one place that can
    /// act on it — inside the read lock, immediately before the writer is taken.
    sessions: dashmap::DashMap<u32, u32>,
    #[cfg(feature = "test_seams")]
    authorize_retry_observations: parking_lot::Mutex<AuthorizeRetryObservations>,
    #[cfg(feature = "test_seams")]
    pause_next_session_send: AtomicBool,
    #[cfg(feature = "test_seams")]
    session_send_paused: Semaphore,
    #[cfg(feature = "test_seams")]
    resume_session_send: Semaphore,
    max_reconnects: Option<u32>,
    reconnect_guard: Semaphore,
    counter: AtomicU32,
    pub stream_count: AtomicU32,
    stream_inflight: Arc<[AtomicU64; STREAM_COUNT as usize]>,
    max_chunk_size: usize,
    v4: bool,
    /// FORK-LOCAL (Tideshift, WP-124): the managed write idle bound, in milliseconds. Read once
    /// at construction from [`managed_idle_timeout`]; an atomic only so a test can shorten it.
    managed_idle_ms: AtomicU64,
    /// FORK-LOCAL (Tideshift, D-QS3): the bound on a reconnect outside a managed scope, in
    /// milliseconds. Read once at construction from [`reconnect_timeout`]; an atomic only so a
    /// test can shorten it.
    reconnect_timeout_ms: AtomicU64,
    /// FORK-LOCAL (Tideshift, silence bound): whether an unmanaged command on this connection is
    /// bounded by silence. [`SILENCE_FOLLOWS_PROCESS`] unless a test sets it, so one test binary's
    /// connections do not share a process-wide switch.
    silence_bound: AtomicU8,
    /// FORK-LOCAL (Tideshift): the endpoint no handshake answered when the connection was given
    /// up (epoch 0), so every command that finds it given up can say so, not only the one whose
    /// reconnect gave up.
    gave_up_unreachable: SyncMutex<Option<Box<QuicUnreachable>>>,
    response_observer: ResponseObserverSlot,
}

impl QuicConnection {
    /// FORK-LOCAL (Tideshift, WP-124): hold the reconnect guard, so a test can make a reconnect's
    /// managed deadline fire while it waits for the guard, with the old connection still open.
    #[cfg(feature = "test_seams")]
    pub async fn hold_reconnect_guard_for_test(&self) -> tokio::sync::SemaphorePermit<'_> {
        #[allow(clippy::expect_used)]
        self.reconnect_guard
            .acquire()
            .await
            .expect("the reconnect guard is never closed")
    }

    #[cfg(feature = "test_seams")]
    pub fn take_authorize_retry_observations_for_test(&self) -> AuthorizeRetryObservations {
        std::mem::take(&mut *self.authorize_retry_observations.lock())
    }

    pub fn new(connection: quinn::Connection, max_chunk_size: usize) -> Self {
        Self::with_v4(connection, max_chunk_size, false)
    }

    pub fn with_v4(connection: quinn::Connection, max_chunk_size: usize, v4: bool) -> Self {
        QuicConnection {
            connection: RwLock::new(QuicQuinnConnection {
                connection,
                writer: vec![],
                reader: vec![],
            }),
            created: Instant::now(),
            last_send: AtomicU64::new(0),
            last_recv: Arc::new(AtomicU64::new(0)),
            path_loss: Arc::default(),
            epoch: AtomicU32::new(1),
            generation: AtomicU32::new(1),
            sessions: dashmap::DashMap::new(),
            #[cfg(feature = "test_seams")]
            authorize_retry_observations: parking_lot::Mutex::new(
                AuthorizeRetryObservations::default(),
            ),
            #[cfg(feature = "test_seams")]
            pause_next_session_send: AtomicBool::new(false),
            #[cfg(feature = "test_seams")]
            session_send_paused: Semaphore::new(0),
            #[cfg(feature = "test_seams")]
            resume_session_send: Semaphore::new(0),
            max_reconnects: None,
            reconnect_guard: Semaphore::new(1),
            counter: AtomicU32::new(0),
            stream_count: AtomicU32::new(0),
            stream_inflight: Arc::new(std::array::from_fn(|_| AtomicU64::new(0))),
            max_chunk_size,
            v4,
            managed_idle_ms: AtomicU64::new(
                u64::try_from(managed_idle_timeout().as_millis()).unwrap_or(u64::MAX),
            ),
            reconnect_timeout_ms: AtomicU64::new(
                u64::try_from(reconnect_timeout().as_millis()).unwrap_or(u64::MAX),
            ),
            silence_bound: AtomicU8::new(SILENCE_FOLLOWS_PROCESS),
            gave_up_unreachable: SyncMutex::new(None),
            response_observer: ResponseObserverSlot::default(),
        }
    }

    /// Reports every response the connection reads from now on to `observer`, including those on
    /// streams a reconnect opens. Returns `false`, leaving the first observer in place, when one
    /// is already set.
    pub fn observe_responses(&self, observer: Arc<dyn ResponseObserver>) -> bool {
        self.response_observer.set(observer).is_ok()
    }

    fn managed_idle(&self) -> Duration {
        Duration::from_millis(self.managed_idle_ms.load(Ordering::Relaxed))
    }

    /// Shorten the managed write idle bound. Tests only.
    #[cfg(any(feature = "test-util", feature = "test_seams"))]
    pub fn set_managed_idle_for_test(&self, idle: Duration) {
        self.managed_idle_ms.store(
            u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// FORK-LOCAL (Tideshift, silence bound): whether an unmanaged command on this connection is
    /// bounded by silence (see [`bound_unmanaged_silence`]).
    fn bounds_silence(&self) -> bool {
        match self.silence_bound.load(Ordering::Relaxed) {
            SILENCE_ON => true,
            SILENCE_OFF => false,
            _ => bounds_unmanaged_silence(),
        }
    }

    /// Bound this connection's unmanaged commands by silence (`Some(true)`), never
    /// (`Some(false)`), or as the process says (`None`). Tests only.
    #[cfg(any(feature = "test-util", feature = "test_seams"))]
    pub fn set_silence_bound_for_test(&self, bound: Option<bool>) {
        let value = match bound {
            Some(true) => SILENCE_ON,
            Some(false) => SILENCE_OFF,
            None => SILENCE_FOLLOWS_PROCESS,
        };
        self.silence_bound.store(value, Ordering::Relaxed);
    }

    /// Give the connection up for every caller (epoch 0), recording disconnected's endpoint
    /// detail for the commands that find it given up. The detail is stored before the epoch, so
    /// a command that sees epoch 0 sees the detail too.
    fn give_up_for_all(&self, disconnected: &Disconnected) {
        *self.gave_up_unreachable.lock() = disconnected.unreachable.clone();
        self.epoch.store(0, Ordering::Relaxed);
    }

    /// The Disconnected a command gets from a given-up connection.
    fn given_up(&self) -> Disconnected {
        Disconnected {
            unreachable: self.gave_up_unreachable.lock().clone(),
        }
    }

    fn reconnect_bound(&self) -> Duration {
        Duration::from_millis(self.reconnect_timeout_ms.load(Ordering::Relaxed))
    }

    /// FORK-LOCAL (Tideshift, D-QS3 refined): the deadline of a reconnect bounded by `bound`,
    /// starting now.
    ///
    /// The rule: **a reconnect bound counts from when the path went silent, not from when a
    /// reconnect starts**, with a floor of one handshake attempt ([`HANDSHAKE_TIMEOUT_SECS`],
    /// 5 s) from now. (A bound shorter than a handshake, which only tests set, is its own floor.)
    ///
    /// - The path went silent when the connection was found lost ([`PathLoss`], recorded by the
    ///   stream reader), less quinn's idle timeout when that is how it was lost: keep-alives run
    ///   every [`KEEP_ALIVE_MS`], so an idle timeout means nothing at all was heard for
    ///   [`IDLE_TIMEOUT_MS`] before it.
    /// - No loss recorded (a reconnect after a command failed on a connection that still reads),
    ///   or a loss found more than one `bound` ago (a stale death nobody noticed): the outage that
    ///   matters starts now, and the reconnect gets the whole bound.
    /// - The floor: however much of the bound the silence has used, the reconnect still makes one
    ///   handshake attempt, so a server that came back in the meantime is reached.
    ///
    /// Without it each wait counted its bound afresh: a read sent on a live connection whose UDP
    /// was then dropped waited quinn's 30 s idle timeout, then a whole bound, and a command after
    /// it a whole bound more (120 s for a warm sync; RC2, 2026-11-26). And a caller that dropped
    /// its command part way (the desktop's 15 s probe budget) restarted the clock every time, so
    /// the typed `Disconnected` never came. The loss is on the connection, so every command and
    /// every retry counts from the same moment, and a successful reconnect clears it.
    fn reconnect_deadline(&self, bound: Duration) -> ReconnectDeadlineAt {
        let now = Instant::now();
        let deadline = reconnect_deadline_from(now, self.path_loss.found(self.created), bound);
        let tokio_now = tokio::time::Instant::now();
        ReconnectDeadlineAt {
            at: tokio_now + deadline.saturating_duration_since(now),
            floor: reconnect_floor(bound),
            guard_wait: tokio_now + bound,
        }
    }

    /// Shorten the unmanaged reconnect bound. Tests only.
    #[cfg(any(feature = "test-util", feature = "test_seams"))]
    pub fn set_reconnect_timeout_for_test(&self, bound: Duration) {
        self.reconnect_timeout_ms.store(
            u64::try_from(bound.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// The connection generation a session id issued right now would belong to.
    ///
    /// Never bind a session id to a sample of this taken outside the send. Sampled after the
    /// answer, it can name a connection the id was never valid on, which costs correctness.
    /// Sampled before the start, it names the dead connection whenever the start's own send
    /// reconnects, which strands a server session (WP-124). The send path reports the
    /// generation a start was framed on; `Storage::session_start_bound` returns it.
    pub fn connection_generation(&self) -> u32 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Record that the server issued `session_id` on `generation`.
    ///
    /// Crate-visible, and it has to stay that way. The registry is what the write boundary
    /// consults, so anything able to write it can mark an arbitrary id current on an arbitrary
    /// connection and put P0-1 straight back. The invariant it depends on — the generation is the
    /// one the `session_start` whose id this is was framed on — is held by the single caller in
    /// `quic/storage_service/client.rs`, and keeping the writer inside this crate is what makes
    /// that an invariant rather than a convention.
    ///
    /// The WP-108 regression suite does need to forge one from another crate, to prove the
    /// server's half of the fix holds against a client that did emit a stale id. It reaches
    /// [`QuicConnection::register_session_for_test`], behind the `test_seams` feature, rather
    /// than through this.
    #[lore_macro::test_pub]
    pub(crate) fn register_session(&self, session_id: u32, generation: u32) {
        if session_id != 0 {
            self.sessions.insert(session_id, generation);
        }
    }

    /// Forge a session-id-to-generation binding. Tests only, and gated so it cannot be reached
    /// from a production build.
    ///
    /// A test in another crate uses this to put a session id on the wire that this connection
    /// never earned — the one thing [`QuicConnection::session_is_current`] exists to prevent —
    /// so that the server's independent defence can be exercised on its own. If you are reaching
    /// for this outside a test, the answer is no: call `session_start`.
    #[cfg(feature = "test_seams")]
    pub fn register_session_for_test(&self, session_id: u32, generation: u32) {
        self.register_session(session_id, generation);
    }

    /// Move to the exact reconnect interval in which replacement streams are installed but the
    /// completed-reconnect epoch is not yet published. Tests only.
    ///
    /// This advances the generation and invalidates its session registry under the same write
    /// lock used by a real reconnect. It deliberately leaves the underlying loopback connection
    /// and epoch in place so an in-flight request can return its real server answer while the
    /// session layer observes that its generation moved.
    #[cfg(feature = "test_seams")]
    pub async fn advance_generation_before_epoch_for_test(&self) {
        let _connection = self.connection.write().await;
        self.generation.fetch_add(1, Ordering::Relaxed);
        self.sessions.clear();
    }

    /// Pause the next session-bearing send after session resolution but before the connection
    /// read lock and write-boundary check. Tests only.
    #[cfg(feature = "test_seams")]
    pub fn arm_session_send_pause_for_test(&self) -> Result<(), ProtocolError> {
        self.pause_next_session_send
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_err| ProtocolError::internal("session send pause is already armed"))
    }

    /// Wait until the armed session-bearing send reaches its pause. Tests only.
    #[cfg(feature = "test_seams")]
    pub async fn wait_for_session_send_pause_for_test(&self) -> Result<(), ProtocolError> {
        self.session_send_paused
            .acquire()
            .await
            .map_err(|_err| ProtocolError::internal("session send pause closed"))?
            .forget();
        Ok(())
    }

    /// Release a session-bearing send held by [`Self::arm_session_send_pause_for_test`].
    #[cfg(feature = "test_seams")]
    pub fn resume_session_send_for_test(&self) {
        self.resume_session_send.add_permits(1);
    }

    /// Move the connection generation on without the rest of a reconnect, for the crate's own
    /// tests: `sessions` is left as it is, so a test can check the generation comparison in
    /// [`Self::session_is_current`] apart from the registry cleanup a real reconnect also does.
    #[cfg(feature = "test-util")]
    pub fn advance_generation_for_test(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    /// Forget a session that has been stopped, or whose stop was attempted.
    #[lore_macro::test_pub]
    pub(crate) fn forget_session(&self, session_id: u32) {
        self.sessions.remove(&session_id);
    }

    /// Whether `session_id` was issued on the connection as it is now.
    ///
    /// Answers `false` for an id this connection never issued as well as for one issued on a
    /// generation that has been replaced, because the two are the same thing to a send: neither
    /// may go on the wire. Call it while holding the connection read lock, so the answer cannot
    /// be invalidated by a swap before the writer is taken.
    #[lore_macro::test_pub]
    fn session_is_current(&self, session_id: u32) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|generation| *generation == self.connection_generation())
    }

    pub async fn create_initial_stream(&self) -> Result<(), QuicClientError> {
        {
            let mut connection = self.connection.write().await;

            let (send, recv) = connection
                .connection
                .open_bi()
                .await
                .map_err(|err| refused_or(Some(&err), QuicClientError::StreamOpen))?;
            connection.push_stream(send, recv, self);
            lore_trace!("Created initial connect bidirectional stream");
        }

        Ok(())
    }

    pub async fn has_streams(&self) -> bool {
        !self.connection.read().await.reader.is_empty()
    }

    pub async fn close(&self) {
        let mut connection = self.connection.write().await;
        connection.close().await;
    }

    /// Close the QUIC connection immediately without waiting for streams to drain.
    /// Used in Drop to avoid blocking the runtime during shutdown.
    ///
    /// A read guard is enough, since `quinn::Connection::close` takes `&self`, so a
    /// concurrent reader does not cost the peer its close frame. The guard is still needed:
    /// a reconnect replaces the inner connection, so a handle cached outside the lock would
    /// close whichever connection had since been replaced.
    ///
    /// Nothing awaits the frame reaching the peer, because `Drop` cannot. It is still
    /// transmitted, because connections are closed before the runtimes are shut down and the
    /// endpoint driver is therefore live when this returns.
    pub fn close_immediate(&self) {
        if let Ok(connection) = self.connection.try_read() {
            connection
                .connection
                .close(quinn::VarInt::from(0u32), b"terminate");
        } else {
            // Unclosed, the peer keeps the session until its idle timeout expires.
            lore_warn!("QUIC connection busy on close, server not notified");
        }
    }

    pub fn set_max_reconnects(&mut self, max_reconnects: Option<u32>) {
        self.max_reconnects = max_reconnects;
    }

    pub async fn connection_stats(&self) -> ConnectionStats {
        self.connection.read().await.connection.stats().into()
    }

    /// The congestion controller the connection held now runs, as quinn reports it, or `None` for
    /// one that is neither algorithm.
    #[cfg(feature = "test-util")]
    pub async fn running_congestion_algorithm(&self) -> Option<CongestionAlgorithm> {
        let controller = self
            .connection
            .read()
            .await
            .connection
            .congestion_state()
            .into_any();
        if controller.is::<congestion::Bbr>() {
            Some(CongestionAlgorithm::Bbr)
        } else if controller.is::<congestion::Cubic>() {
            Some(CongestionAlgorithm::Cubic)
        } else {
            None
        }
    }

    /// Requests outstanding on each stream, as the stream selection sees them.
    pub fn stream_inflight(&self) -> [u64; STREAM_COUNT as usize] {
        std::array::from_fn(|stream| self.stream_inflight[stream].load(Ordering::Relaxed))
    }

    /// How many of the connection's streams have a reader that has stopped, or 0 while the
    /// connection is locked.
    #[cfg(feature = "test-util")]
    pub fn streams_ended(&self) -> usize {
        self.connection.try_read().map_or(0, |connection| {
            connection
                .reader
                .iter()
                .filter(|reader| reader.task.is_finished())
                .count()
        })
    }

    /// How many commands wait for their answer on any of the connection's streams.
    #[cfg(feature = "test-util")]
    pub async fn pending_commands(&self) -> usize {
        self.connection
            .read()
            .await
            .reader
            .iter()
            .map(ResponseReader::pending_commands)
            .sum()
    }

    /// Opens every stream the connection may have.
    #[cfg(feature = "test-util")]
    pub async fn open_streams(self: &Arc<Self>) -> Result<(), QuicClientError> {
        while self.stream_count.load(Ordering::Relaxed) < STREAM_COUNT {
            add_stream(self.clone()).await?;
        }
        Ok(())
    }

    /// Opens every stream the connection may have, then holds the writer of each, so a command
    /// sent meanwhile waits for its stream's writer until the [`HeldWriters`] are dropped.
    ///
    /// FORK-LOCAL (Tideshift): upstream holds its per-stream writer task; the fork has no writer
    /// task (OPEN in the sync notes), so this holds each stream's writer lock instead. A command
    /// still counts on its stream ([`QuicConnection::stream_inflight`]) while it waits.
    #[cfg(feature = "test-util")]
    pub async fn hold_writers(self: &Arc<Self>) -> Result<HeldWriters, QuicClientError> {
        self.open_streams().await?;
        let writers: Vec<_> = self
            .connection
            .read()
            .await
            .writer
            .iter()
            .map(|writer| writer.send.clone())
            .collect();
        let mut held = Vec::with_capacity(writers.len());
        for writer in writers {
            held.push(writer.lock_owned().await);
        }
        Ok(HeldWriters { _held: held })
    }
}

/// The writers of a connection's streams, which [`QuicConnection::hold_writers`] holds until this
/// is dropped. The guards are held only for their drop.
#[cfg(feature = "test-util")]
pub struct HeldWriters {
    _held: Vec<tokio::sync::OwnedMutexGuard<StreamSend>>,
}

#[derive(Debug, Error)]
pub enum SendWithReconnectError {
    #[error("Failed to acquire permit to run command")]
    PermitAcquire,
    #[error("QUIC Client Error: {0}")]
    ClientError(#[from] QuicClientError),
    #[error("Disconnected from server")]
    Disconnected,
    /// The reconnect gave up. FORK-LOCAL (Tideshift): carries the endpoint where no handshake was
    /// answered in time, when that is why, so the caller's `Disconnected` can say so.
    #[error("Reconnect to server failed")]
    ReconnectFailed(Option<Box<QuicUnreachable>>),
    /// A session-bearing send was refused before dispatch because its id belongs to the
    /// connection that is gone. The send is not retried here: the session-aware layer has to
    /// resolve a replacement session first. See [`crate::session::StorageSession`].
    #[error("Connection replaced; session must be rebound before this command is sent again")]
    SessionRebindRequired,
    /// FORK-LOCAL (Tideshift, CR-026 addendum): a session-bearing `ReadRetryable` command was
    /// dispatched, its answer was lost, and the connection has since been replaced. The session
    /// layer may rebind and send it once more. Never raised for a `MutableNoReplay` command.
    #[error(
        "Connection replaced after a read was sent; the read may be sent again on a new session"
    )]
    ReadResendAllowed,
    /// FORK-LOCAL (Tideshift, WP-124): in a managed scope, the connection was not replaced within
    /// the managed bound. Either the command's first send failed before dispatch
    /// (`dispatched: false`), or it is a replay-safe read whose answer was lost
    /// (`dispatched: true`); a dispatched mutation never gets this. Not retried here or by the
    /// session layer; the connection is not given up.
    #[error("Connection not replaced within the managed bound")]
    ManagedReconnectExpired { dispatched: bool },
    /// The request was dispatched on the connection that was then replaced, and its response
    /// was lost. The command's replay class forbids sending it again, so whether the server
    /// applied it is unknown.
    #[error("{0}")]
    OutcomeUnknown(OutcomeUnknown),
}

/// Where an ambiguous mutable outcome is recorded, if anywhere.
///
/// A generic taken by value rather than an `Option<&mut _>` parameter, for the same reason
/// `HIGH_PRIORITY` is a const generic: the send future is the storage read path's, is
/// heap-allocated once per request through `async_trait`, and is held to a size bound by
/// `test_futures_size`. [`IgnoreOutcome`] is zero-sized, so a read carries no bytes for a
/// distinction only a mutable write asks about.
pub trait OutcomeSink: Copy + Send {
    fn record(self, unknown: &OutcomeUnknown);

    /// FORK-LOCAL (Tideshift, WP-124): the connection generation the request is being framed
    /// on, reported at the write boundary under the connection read lock. Called once per
    /// dispatch that passes the write-boundary check, so after a reconnect and retry the last
    /// call names the connection the answer came from. Only a session start asks; every other sink ignores it.
    fn framed_on(self, _generation: u32) {}
}

/// Discards the outcome. Zero-sized, and what every read path passes.
#[derive(Clone, Copy)]
pub struct IgnoreOutcome;

impl OutcomeSink for IgnoreOutcome {
    fn record(self, _unknown: &OutcomeUnknown) {}
}

/// FORK-LOCAL (Tideshift, WP-124): records the generation a session start was framed on.
///
/// `Authorize` is replayable, so it never has an unknown outcome to record.
#[derive(Clone, Copy)]
struct RecordFramedOn<'a>(&'a SyncMutex<Option<u32>>);

impl OutcomeSink for RecordFramedOn<'_> {
    fn record(self, _unknown: &OutcomeUnknown) {}

    fn framed_on(self, generation: u32) {
        *self.0.lock() = Some(generation);
    }
}

/// Records the outcome for a caller that asked for one.
///
/// A shared reference so the sink stays `Copy`, and a mutex rather than a `Cell` so the future
/// holding it is still `Send`.
#[derive(Clone, Copy)]
pub struct RecordOutcome<'a>(pub &'a SyncMutex<Option<OutcomeUnknown>>);

impl OutcomeSink for RecordOutcome<'_> {
    fn record(self, unknown: &OutcomeUnknown) {
        *self.0.lock() = Some(unknown.clone());
    }
}

/// A failed [`send_command`], with what the transport knows about whether the request reached
/// the server.
///
/// The dispatch state is what separates "the server cannot have seen this" from "the server
/// may have applied this and the answer was lost", which is the only basis on which a mutable
/// command may or may not be sent again.
#[lore_macro::test_pub]
struct SendFailure {
    error: QuicClientError,
    dispatched: DispatchState,
}

impl SendFailure {
    /// A failure that happened before any request byte could reach the wire.
    #[lore_macro::test_pub]
    fn not_dispatched(error: QuicClientError) -> Self {
        Self {
            error,
            dispatched: DispatchState::NotDispatched,
        }
    }

    /// A failure after the request was handed to the stream, with no answer from the server.
    /// Written this way round on purpose: a partial write may already have reached the peer,
    /// so an incomplete write counts as dispatched rather than being assumed harmless.
    #[lore_macro::test_pub]
    fn response_lost(error: QuicClientError) -> Self {
        Self {
            error,
            dispatched: DispatchState::DispatchedResponseLost,
        }
    }

    /// An error the server sent back. The command reached it; the answer does not prove the
    /// handler had no effect.
    #[lore_macro::test_pub]
    fn answered(error: QuicClientError) -> Self {
        Self {
            error,
            dispatched: DispatchState::DispatchedAndAnswered,
        }
    }
}

#[error_set]
pub enum ReconnectError {
    Disconnected,
    NotAuthorized,
}

/// Send a command to the QUIC server, automatically reconnecting on transient failures.
///
/// Acquires a rate-limiting permit, sends the command via [`send_command`], and handles
/// the response. On transient errors (`Terminated`, `StreamOpen`), triggers a reconnect
/// and retries. On ambiguous errors, checks whether a concurrent reconnect already
/// occurred (via the epoch counter) and retries if so, otherwise propagates the error.
///
/// FORK-LOCAL (Tideshift, CR-026/WP-108, merge D-QS1): a session id refused at the write boundary
/// is not re-issued here, as upstream 5c88e6e7 does; the session layer
/// (`session::StorageSession::attempt`) rebinds and resends once. The retry is bounded by
/// `ATTEMPT_BUDGET` and governed by the replay class of the command (see [`classify`]).
///
/// `HIGH_PRIORITY` is a const generic rather than a runtime parameter to keep it out of
/// the async future state. Because this function contains a retry loop with multiple await
/// points, any runtime parameter would be captured in the compiler-generated future struct
/// for the lifetime of the loop. The `Storage::get` future is heap-allocated via
/// `async_trait` boxing, so every byte in the future state is a per-request allocation
/// cost. Using a const generic resolves the priority value at compile time through
/// monomorphization, adding zero bytes to the future. This is validated by the
/// `test_futures_size` test which enforces a strict upper bound on the get future size.
///
/// `unknown` is how the typed path learns that the error it is about to see is an ambiguous
/// mutable write rather than a failure. See [`OutcomeSink`] for why it is a by-value generic
/// rather than a richer return type or an out-parameter.
///
/// `MANAGED` bounds the send by progress (see [`send_bounded`]). A const generic for the reason
/// `HIGH_PRIORITY` is one: the read path instantiates it `false` and carries nothing for it.
pub async fn send_with_reconnect<
    ServiceClientType,
    Sink,
    const LEN: usize,
    const HIGH_PRIORITY: bool,
    const MANAGED: bool,
>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN],
    unknown: Sink,
) -> Result<Bytes, ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
    Sink: OutcomeSink,
{
    let epoch = service_client.quic().epoch.load(Ordering::Relaxed);
    let failure = {
        let Some(_permit) = service_client.acquire_command_permit().await else {
            return Err(
                service_client.map_send_error(request_type, SendWithReconnectError::PermitAcquire)
            );
        };
        // No session check here any more, deliberately. One used to sit at this point, comparing
        // the epoch after the permit wait, and it was unsound in both directions: it could not
        // see a connection replaced during the awaits that follow it, and the epoch it compared
        // is published after the swap rather than at it. The check now lives at the write
        // boundary inside `send_command_tracked`, under the connection read lock and in the same
        // section that takes the writer, where nothing can invalidate it before the bytes are
        // framed. Removing it here also keeps its captured epoch out of this future, which is
        // size bounded by `test_futures_size`.
        match send_command_tracked::<HIGH_PRIORITY, true, MANAGED, Sink>(
            service_client.quic().clone(),
            request_type.into(),
            session_id,
            service_client.v4_protocol(),
            &mut chunks(),
            unknown,
        )
        .await
        {
            Ok(payload) => return Ok(payload),
            Err(failure) => failure,
        }
        // The permit is released here, before anything reconnects.
    };

    // Resolved before the await below, not across it. A `Verdict` carries a mapped error, and
    // holding one over a reconnect would put that error in this function's future for the
    // length of the reconnect.
    {
        let verdict = classify(service_client, request_type, epoch, &failure);
        #[cfg(feature = "test_seams")]
        trace_authorize_verdict(
            service_client,
            request_type,
            epoch,
            &failure,
            &verdict,
            AuthorizeRetryPhase::First,
        );
        match verdict {
            Verdict::Failed(error) => return Err(error),
            Verdict::Unknown => return Err(report_unknown(service_client, request_type, unknown)),
            Verdict::Reconnect => {}
        }
    }

    // Everything past this point reconnects, and none of it belongs in this function's future:
    // that future is the read path's, is heap-allocated once per request through `async_trait`,
    // and is held to a size bound by `test_futures_size`. Boxing the recovery keeps the
    // recovery's own state off every successful read.
    Box::pin(reconnect_and_retry::<
        ServiceClientType,
        Sink,
        LEN,
        HIGH_PRIORITY,
        MANAGED,
    >(
        service_client,
        request_type,
        session_id,
        chunks,
        unknown,
        epoch,
        failure,
    ))
    .await
}

/// What to do about a failed send.
#[lore_macro::test_pub]
enum Verdict<ErrorType> {
    /// Definitely failed. Nothing to recover.
    Failed(ErrorType),
    /// Dispatched, response lost, and not repeatable.
    Unknown,
    /// Worth another attempt once the connection has been replaced.
    Reconnect,
}

// Test diagnostics contain only transport identifiers and fixed classifications, never payloads.
#[cfg(feature = "test_seams")]
fn trace_authorize_verdict<S: ServiceClient>(
    service: &S,
    request: S::RequestType,
    sent_epoch: u32,
    failure: &SendFailure,
    verdict: &Verdict<S::ErrorType>,
    phase: AuthorizeRetryPhase,
) {
    if service.request_name(request) != "authorize" {
        return;
    }
    let error = match &failure.error {
        QuicClientError::NotAuthorized => AuthorizeRetryError::NotAuthorized,
        QuicClientError::Terminated => AuthorizeRetryError::Terminated,
        QuicClientError::StreamOpen => AuthorizeRetryError::StreamOpen,
        QuicClientError::Read => AuthorizeRetryError::Read,
        QuicClientError::WriteChunks => AuthorizeRetryError::WriteChunks,
        QuicClientError::CrytpoError => AuthorizeRetryError::Crypto,
        QuicClientError::SessionRebindRequired => AuthorizeRetryError::SessionRebindRequired,
        _ => AuthorizeRetryError::Other,
    };
    let decision = match verdict {
        Verdict::Failed(_) => AuthorizeRetryDecision::Failed,
        Verdict::Unknown => AuthorizeRetryDecision::Unknown,
        Verdict::Reconnect if phase == AuthorizeRetryPhase::First => AuthorizeRetryDecision::Retry,
        Verdict::Reconnect => AuthorizeRetryDecision::BudgetExhausted,
    };
    let quic = service.quic();
    // This is current observed state, not the original request's wire connection.
    let current_connection_id = quic
        .connection
        .try_read()
        .ok()
        .map(|c| c.connection.stable_id());
    let observation = AuthorizeRetryObservation {
        phase,
        dispatch: failure.dispatched,
        error,
        decision,
        sent_epoch,
        current_epoch: quic.epoch.load(Ordering::Relaxed),
        current_generation: quic.connection_generation(),
        current_connection_id,
    };
    let mut observations = quic.authorize_retry_observations.lock();
    if observations.entries.len() < 64 {
        observations.entries.push(observation);
    } else {
        observations.overflowed = true;
    }
}

/// Decide a failed send's fate.
///
/// Synchronous on purpose: it runs between the send and the reconnect, so anything it held
/// would live in the caller's future across the reconnect await.
#[lore_macro::test_pub]
fn classify<ServiceClientType>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    epoch: u32,
    failure: &SendFailure,
) -> Verdict<ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
{
    // Ambiguity first, whatever the error kind and whatever the epoch has done. Every error
    // below is either an answer the server sent or a failure before the wire, so reaching this
    // means the request went out and its answer did not come back — and for a command that must
    // not be repeated, that is the whole verdict. Checking it per-branch instead left
    // `WriteChunks` and `Read` reporting an ambiguous write as a plain failure.
    if outcome_is_unknown(
        service_client.replay_class(request_type),
        failure.dispatched,
    ) {
        return Verdict::Unknown;
    }

    // A peer can lose the response from its own lower transport and report that fact through the
    // storage protocol. The answer reached this client, but the mutation's outcome is still
    // unknown. Preserve that result instead of flattening it into a replayable answered error.
    if matches!(failure.error, QuicClientError::OutcomeUnknown) {
        return Verdict::Unknown;
    }

    // An answered error is never evidence that redispatch is safe. Some handlers durably apply
    // one step before a later step returns the error. A sibling reconnect moving the epoch while
    // the answer is in flight does not change that fact, so return the answer before consulting
    // either reconnect counter.
    if failure.dispatched == DispatchState::DispatchedAndAnswered {
        return Verdict::Failed(service_client.map_send_error(
            request_type,
            SendWithReconnectError::ClientError(failure.error.clone()),
        ));
    }

    // FORK-LOCAL (Tideshift, WP-124): the managed bound fired on a replay-safe read's own send
    // (see [`send_bounded`]). That is the bound the caller was promised, so it ends here as a
    // managed expiry, never as a reconnect that would start a second bound. A mutation never
    // reaches this: a dispatched one returned above, and one not sent keeps its own error.
    // FORK-LOCAL (Tideshift, silence bound): the same for an unmanaged read in a process that
    // bounds silence ([`bound_unmanaged_silence`]): the server took the read and went silent on a
    // live connection, so a reconnect and a resend would only wait again.
    if service_client.replay_class(request_type) == ReplayClass::ReadRetryable
        && matches!(
            failure.error,
            QuicClientError::WriterLockTimeout
                | QuicClientError::WriteTimeout
                | QuicClientError::AnswerTimeout
        )
    {
        return Verdict::Failed(service_client.map_send_error(
            request_type,
            SendWithReconnectError::ManagedReconnectExpired {
                dispatched: failure.dispatched != DispatchState::NotDispatched,
            },
        ));
    }

    match failure.error {
        // Answers from the server that reconnecting cannot change. Bubble them up.
        QuicClientError::SlowDown
        | QuicClientError::NotAuthorized
        | QuicClientError::NotFound
        | QuicClientError::ClientMessageTooBig => Verdict::Failed(service_client.map_send_error(
            request_type,
            SendWithReconnectError::ClientError(failure.error.clone()),
        )),
        // A non-retryable connection error, so mark as disconnected immediately.
        QuicClientError::CrytpoError => Verdict::Failed(
            service_client.map_send_error(request_type, SendWithReconnectError::Disconnected),
        ),
        // Errors that call for a reconnect. The ambiguous case already returned above, so
        // reaching a reconnect means no dispatched no-replay command is waiting on it: nothing
        // establishes a replacement connection, runs a replacement `session_start`, or sends an
        // epoch-N+1 byte on behalf of a command that must not be repeated.
        QuicClientError::Terminated | QuicClientError::StreamOpen => Verdict::Reconnect,
        // The write boundary refused the id. Reconnecting is the one thing that must not happen:
        // the connection is fine, it is the id that is stale, and retrying here would spend the
        // budget re-offering the same stale id. The session layer resolves a replacement session
        // and re-enters with a valid one.
        QuicClientError::SessionRebindRequired => Verdict::Failed(
            service_client
                .map_send_error(request_type, SendWithReconnectError::SessionRebindRequired),
        ),
        // Other transport failures. Only a proven pre-dispatch failure may ask the session layer
        // to rebind. A response-lost read is replayable by policy, but this frame no longer has
        // proof that the operation itself never reached the wire.
        _ => {
            let epoch_current = service_client.quic().epoch.load(Ordering::Relaxed);
            if epoch_current == 0 {
                // FORK-LOCAL (Tideshift): the connection was given up. Reported as the give-up
                // it is, with the endpoint no handshake answered when that was why, so a
                // command that finds it given up says what the one that gave up said.
                return Verdict::Failed(service_client.map_send_error(
                    request_type,
                    SendWithReconnectError::ReconnectFailed(
                        service_client.quic().given_up().unreachable,
                    ),
                ));
            }
            if epoch >= epoch_current {
                // Nothing reconnected, so this is a real failure.
                return Verdict::Failed(service_client.map_send_error(
                    request_type,
                    SendWithReconnectError::ClientError(failure.error.clone()),
                ));
            }
            // The connection was replaced while this command was in flight, by somebody else's
            // reconnect. Only a failure before dispatch may use that replacement as retry
            // authority. Every other failure returns its original error.
            if failure.dispatched == DispatchState::NotDispatched {
                Verdict::Failed(
                    service_client.map_send_error(
                        request_type,
                        SendWithReconnectError::SessionRebindRequired,
                    ),
                )
            } else {
                Verdict::Failed(service_client.map_send_error(
                    request_type,
                    SendWithReconnectError::ClientError(failure.error.clone()),
                ))
            }
        }
    }
}

/// The cold half of [`send_with_reconnect`]: replace the connection, then spend the one
/// remaining attempt.
///
/// There is no loop. The end-to-end budget is two dispatches — the caller's first and the one
/// below — and expressing that structurally is what makes "no layer resets or nests it" a
/// property of the code rather than of a counter someone has to reason about.
#[lore_macro::test_pub]
async fn reconnect_and_retry<
    ServiceClientType,
    Sink,
    const LEN: usize,
    const HIGH_PRIORITY: bool,
    const MANAGED: bool,
>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN],
    unknown: Sink,
    epoch: u32,
    first_failure: SendFailure,
) -> Result<Bytes, ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
    Sink: OutcomeSink,
{
    // FORK-LOCAL (Tideshift, WP-124 follow-up (l)): a dispatched command that must not be repeated
    // never reconnects here, whatever its caller decided. After a successful reconnect a
    // session-less command (`session_id == 0`) is sent again below, which for a dispatched
    // `MutableNoReplay` is the second dispatch the replay contract forbids. `classify` already
    // keeps these commands out of this function; this guard makes the function safe on its own.
    // A lost answer (or a peer's unknown outcome) is an unknown outcome; an answered failure keeps
    // its own error.
    if first_failure.dispatched != DispatchState::NotDispatched
        && service_client.replay_class(request_type) == ReplayClass::MutableNoReplay
    {
        if outcome_is_unknown(ReplayClass::MutableNoReplay, first_failure.dispatched)
            || matches!(first_failure.error, QuicClientError::OutcomeUnknown)
        {
            return Err(report_unknown(service_client, request_type, unknown));
        }
        return Err(service_client.map_send_error(
            request_type,
            SendWithReconnectError::ClientError(first_failure.error),
        ));
    }

    // FORK-LOCAL (Tideshift, WP-124): in a managed scope the reconnect is bounded by the managed
    // bound, as the send phases are. Without it a dead path costs the whole backoff loop (minutes)
    // with no error. A managed workflow counts too: its waits before a stage, and spawned work
    // that carried its scope.
    //
    // FORK-LOCAL (Tideshift, D-QS3): outside a managed scope the reconnect is bounded too, by
    // [`reconnect_timeout`] (30 s). Upstream's loop alone is about 3.5 min of silence on a dead
    // path, which is what a process whose cached connection lost UDP mid-session saw. At that
    // bound the reconnect gives up as an exhausted one does, and the caller gets `Disconnected`.
    // A server-side client opts out and keeps upstream's loop (`bounds_unmanaged_reconnect`).
    //
    // FORK-LOCAL (Tideshift, D-QS3 refined): both bounds count from when the path went silent,
    // with a floor of one handshake attempt ([`QuicConnection::reconnect_deadline`]).
    let bound = {
        let quic = service_client.quic();
        if crate::caller_operation::in_managed_wait_scope() {
            Some(ReconnectBound::Managed(
                quic.reconnect_deadline(quic.managed_idle()),
            ))
        } else if service_client.bounds_unmanaged_reconnect() {
            Some(ReconnectBound::Unmanaged(
                quic.reconnect_deadline(quic.reconnect_bound()),
            ))
        } else {
            None
        }
    };
    match reconnect_until(
        service_client.endpoint_config(),
        service_client.alpn(),
        service_client.auth_adapter().clone(),
        service_client.transport_config(),
        service_client.quic().clone(),
        epoch,
        bound,
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            // The endpoint no handshake answered, when that is why it gave up.
            let unreachable = match &err {
                ReconnectError::Disconnected(disconnected) => disconnected.unreachable.clone(),
                _ => None,
            };
            return Err(service_client.map_send_error(
                request_type,
                SendWithReconnectError::ReconnectFailed(unreachable),
            ));
        }
        // Only a failure before dispatch may say the command was not sent. A dispatched
        // replay-safe read (a session start, a Query) gets the expiry too, as a dispatched one:
        // asking again is safe, and the caller must learn the bound fired. A dispatched mutation
        // is never read as not sent: a lost answer is an unknown outcome, recorded in the sink as
        // `classify` would record it, and an answered failure keeps its own error. Those two arms
        // are defence in depth behind two gates: `classify` and the guard at the top of this
        // function both end a dispatched `MutableNoReplay` command before it reaches this
        // reconnect, so nothing reaches them today.
        Err(ReconnectDeadline) => {
            if first_failure.dispatched == DispatchState::NotDispatched {
                return Err(service_client.map_send_error(
                    request_type,
                    SendWithReconnectError::ManagedReconnectExpired { dispatched: false },
                ));
            }
            let replay_class = service_client.replay_class(request_type);
            if outcome_is_unknown(replay_class, first_failure.dispatched)
                || matches!(first_failure.error, QuicClientError::OutcomeUnknown)
            {
                return Err(report_unknown(service_client, request_type, unknown));
            }
            let error = if replay_class == ReplayClass::ReadRetryable {
                SendWithReconnectError::ManagedReconnectExpired { dispatched: true }
            } else {
                SendWithReconnectError::ClientError(first_failure.error)
            };
            return Err(service_client.map_send_error(request_type, error));
        }
    }

    // The connection is now a new epoch with its own server-side session namespace. A captured
    // session id from the old one is meaningless to it and must never go on the wire, so the
    // session-aware layer resolves a replacement before anything is sent.
    //
    // FORK-LOCAL (Tideshift, CR-026 addendum): a dispatched read whose answer the dead connection
    // lost is handed back as `ReadResendAllowed`, so the session layer can rebind and ask once
    // more. Keyed on the transport replay class of the command, never on the session layer's own
    // `write` flag. A dispatched `MutableNoReplay` command cannot reach this: the guard at the top
    // of this function returned it first. `Authorize` is excluded by name: with a session id it is
    // a session stop, which changes server session state. A peer-reported unknown outcome is
    // excluded too, whatever the class.
    if session_id != 0 {
        return Err(
            if first_failure.dispatched == DispatchState::NotDispatched {
                service_client
                    .map_send_error(request_type, SendWithReconnectError::SessionRebindRequired)
            } else if read_resend_allowed(service_client, request_type, &first_failure) {
                service_client
                    .map_send_error(request_type, SendWithReconnectError::ReadResendAllowed)
            } else {
                service_client.map_send_error(
                    request_type,
                    SendWithReconnectError::ClientError(first_failure.error),
                )
            },
        );
    }

    let first_error = first_failure.error;
    let epoch = service_client.quic().epoch.load(Ordering::Relaxed);
    let failure = {
        let Some(_permit) = service_client.acquire_command_permit().await else {
            return Err(
                service_client.map_send_error(request_type, SendWithReconnectError::PermitAcquire)
            );
        };
        match send_command_tracked::<HIGH_PRIORITY, true, MANAGED, Sink>(
            service_client.quic().clone(),
            request_type.into(),
            session_id,
            service_client.v4_protocol(),
            &mut chunks(),
            unknown,
        )
        .await
        {
            Ok(payload) => return Ok(payload),
            Err(failure) => failure,
        }
    };

    {
        let verdict = classify(service_client, request_type, epoch, &failure);
        #[cfg(feature = "test_seams")]
        trace_authorize_verdict(
            service_client,
            request_type,
            epoch,
            &failure,
            &verdict,
            AuthorizeRetryPhase::BudgetSpent,
        );
        match verdict {
            Verdict::Failed(error) => Err(error),
            Verdict::Unknown => Err(report_unknown(service_client, request_type, unknown)),
            // The budget is spent. Reconnecting again here is the nested retry the contract
            // forbids, so the first attempt's error is what the caller is told.
            Verdict::Reconnect => Err(service_client.map_send_error(
                request_type,
                SendWithReconnectError::ClientError(first_error),
            )),
        }
    }
}

/// FORK-LOCAL (Tideshift, CR-026 addendum): whether a session-bearing command that failed with
/// `failure`, on a connection that has since been replaced, may be sent once more on a new
/// session. Only a `ReadRetryable` command whose answer was lost in transit qualifies.
///
/// The caller has already established that the command carries a session and that the reconnect
/// succeeded; this decides the rest. Synchronous, like [`classify`], so it holds nothing across
/// an await.
#[lore_macro::test_pub]
fn read_resend_allowed<ServiceClientType>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    failure: &SendFailure,
) -> bool
where
    ServiceClientType: ServiceClient,
{
    service_client.replay_class(request_type) == ReplayClass::ReadRetryable
        && failure.dispatched == DispatchState::DispatchedResponseLost
        && !matches!(failure.error, QuicClientError::OutcomeUnknown)
        && service_client.request_name(request_type) != "authorize"
}

/// The budget this module implements structurally rather than by counting. Both dispatches are
/// written out above; a change to the constant has to be a change to the code.
const _: () = assert!(
    ATTEMPT_BUDGET == 2,
    "send_with_reconnect performs exactly one retry after a reconnect"
);

/// Record an ambiguous mutable write for a caller that asked for one, and produce the error
/// every caller gets.
///
/// The error is produced either way, so a caller that did not ask sees exactly what it saw
/// before this distinction existed rather than a new failure mode it has no handling for.
fn report_unknown<ServiceClientType, Sink>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    sink: Sink,
) -> ServiceClientType::ErrorType
where
    ServiceClientType: ServiceClient,
    Sink: OutcomeSink,
{
    let unknown = OutcomeUnknown {
        command: service_client.request_name(request_type),
    };
    sink.record(&unknown);
    service_client.map_send_error(
        request_type,
        SendWithReconnectError::OutcomeUnknown(unknown),
    )
}

/// Whether a failed command's fate is unknown rather than failed.
///
/// Both conditions are needed. A command that never reached the wire did not happen whatever
/// its class, and a read that reached the wire can simply be asked again.
fn outcome_is_unknown(replay_class: ReplayClass, dispatched: DispatchState) -> bool {
    replay_class == ReplayClass::MutableNoReplay
        && dispatched == DispatchState::DispatchedResponseLost
}

fn strip_ipv6_brackets(host: &str) -> &str {
    if host.starts_with('[') && host.ends_with(']') {
        &host[1..host.len() - 1]
    } else {
        host
    }
}

pub mod insecure_client_auth {
    use std::sync::Arc;

    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::ServerName;
    use rustls::pki_types::UnixTime;

    #[derive(Debug)]
    pub struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

    impl SkipServerVerification {
        pub fn new() -> Arc<Self> {
            Arc::new(Self(Arc::new(rustls::crypto::ring::default_provider())))
        }
    }

    impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}

#[lore_macro::test_pub]
fn client_crypto_config(
    alpn: &str,
    certificate_settings: CertificateSettings,
    validate_server_certificate: bool,
) -> Result<rustls::ClientConfig, ProtocolError> {
    let client_builder = if !validate_server_certificate {
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous()
            .with_custom_certificate_verifier(insecure_client_auth::SkipServerVerification::new())
    } else {
        let mut cert_store = client_root_store();
        if let Some(ca_path) = &certificate_settings.custom_ca {
            let ca_certs = load_certs(ca_path).forward_with::<ProtocolError, _>(|| {
                format!("loading CA certificate from {}", ca_path.display())
            })?;
            Arc::make_mut(&mut cert_store).add_parsable_certificates(ca_certs);
        }

        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(cert_store)
    };

    let mut cfg = if let Some(client_certs) = certificate_settings.client {
        // Load client certificate(s)
        let mut certs =
            load_certs(&client_certs.cert_file).forward_with::<ProtocolError, _>(|| {
                format!(
                    "loading client certificate from {}",
                    client_certs.cert_file.display()
                )
            })?;

        // Append chain if provided
        if let Some(chain_path) = &certificate_settings.custom_ca {
            let chain_certs = load_certs(chain_path).forward_with::<ProtocolError, _>(|| {
                format!("loading certificate chain from {}", chain_path.display())
            })?;
            certs.extend(chain_certs);
        }

        // Load private key
        let key =
            load_private_key(&client_certs.pkey_file).forward_with::<ProtocolError, _>(|| {
                format!(
                    "loading private key from {}",
                    client_certs.pkey_file.display()
                )
            })?;

        client_builder
            .with_client_auth_cert(certs, key)
            .internal("building client auth certificate chain")?
    } else {
        client_builder.with_no_client_auth()
    };

    cfg.enable_early_data = true;
    cfg.alpn_protocols = vec![alpn.into()];

    Ok(cfg)
}

pub async fn connect(
    config: &EndpointConfig,
    certificate_settings: CertificateSettings,
    alpn: &str,
    transport: TransportConfig,
) -> Result<quinn::Connection, ProtocolError> {
    let remote_url = config.remote_url.as_str();
    let url = Url::parse(remote_url).internal_with(|| format!("remote {remote_url} is invalid"))?;
    let host = url.host_str().unwrap_or_default().to_string();
    let remote_addrs: Vec<_> = (
        strip_ipv6_brackets(host.as_str()),
        url.port().unwrap_or(config.default_port),
    )
        .to_socket_addrs()
        .internal_with(|| format!("remote {remote_url} is invalid"))?
        .collect();
    let remote_addrs = interleave_socket_addrs(remote_addrs);
    let server_name = config.sni_override.as_deref().unwrap_or(host.as_str());

    let validate_certificate = authenticates_server(&url);
    let crypto_config = client_crypto_config(alpn, certificate_settings, validate_certificate)?;

    let mut client_config = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto_config).internal("configuring QUIC client crypto")?,
    ));

    let mut transport_config = quinn::TransportConfig::default();
    transport_config
        .max_concurrent_uni_streams(0_u8.into())
        .max_concurrent_bidi_streams(STREAM_COUNT.into());

    transport_config
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(IDLE_TIMEOUT_MS))))
        .keep_alive_interval(Some(Duration::from_millis(KEEP_ALIVE_MS)));

    let recv_window = (transport.max_bytes_bandwidth_per_second / 1000) * transport.expected_rtt_ms;
    let send_window = recv_window;
    // Any stream can use at most 3 times the average stream recv window
    let stream_recv_window = (recv_window / STREAM_COUNT as u64) * 3;

    transport_config
        .send_window(send_window)
        .receive_window(VarInt::from_u64(recv_window).map_err(|_err| {
            lore_warn!("recv_window {recv_window} exceeds VarInt max");
            ProtocolError::internal("client initialization failure")
        })?)
        .stream_receive_window(VarInt::from_u64(stream_recv_window).map_err(|_err| {
            lore_warn!("stream_recv_window {stream_recv_window} exceeds VarInt max");
            ProtocolError::internal("client initialization failure")
        })?)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);

    let mut ack_freq_config = AckFrequencyConfig::default();
    ack_freq_config.reordering_threshold(VarInt::from_u32(PACKET_THRESHOLD - 1));

    transport_config
        .send_fairness(false)
        .packet_threshold(PACKET_THRESHOLD)
        .time_threshold(TIME_THRESHOLD)
        .max_rtt(Duration::from_millis(MAX_RTT_MS))
        .ack_frequency_config(Some(ack_freq_config));

    transport_config.congestion_controller_factory(
        transport
            .congestion_algorithm
            .controller_factory(transport.initial_cwnd, send_window),
    );

    lore_debug!("QUIC transport config: {transport_config:?}");

    client_config.transport_config(Arc::new(transport_config));

    // FORK-LOCAL (Tideshift): set by an attempt whose handshake got no answer in time, which is
    // what a front that drops or rejects UDP looks like, as opposed to a handshake the server
    // answered and that failed (a certificate it would not accept, say).
    let timed_out = AtomicBool::new(false);
    let connection = connect_happy_eyeballs(
        remote_addrs,
        Duration::from_millis(HAPPY_EYEBALLS_DELAY_MS),
        |remote_addr| {
            connect_to_addr(
                client_config.clone(),
                host.clone(),
                remote_addr,
                server_name.to_string(),
                &timed_out,
            )
        },
    )
    .await;
    if let Some(connection) = connection {
        return Ok(connection);
    }

    // Every candidate address failed; the server is unreachable. Classify as
    // `Disconnected`. Per-attempt details are logged above.
    lore_debug!("QUIC connect failed {remote_url}");
    // FORK-LOCAL (Tideshift): the trace names the host and UDP port, so the caller's error says
    // where the handshake went and why it may have failed, rather than only "Disconnected". Where
    // no handshake was answered in time the error itself carries that as data, and its message
    // says so, so every caller (the CLI, an embedder reading the error detail) sees it.
    // The trace then names only the endpoint: the hint is in the message, which the CLI prints
    // above the trace, so repeating it there would print it twice.
    if timed_out.load(Ordering::Relaxed) {
        let detail = quic_unreachable(remote_url, config.default_port);
        let message = format!(
            "no QUIC handshake answered from {} on UDP port {} within {HANDSHAKE_TIMEOUT_SECS} s",
            detail.host, detail.port
        );
        return Err(ProtocolError::from(Disconnected::unreachable(detail)))
            .forward::<ProtocolError>(&message);
    }
    let message = quic_unreachable_message(remote_url, config.default_port, false);
    Err(ProtocolError::from(Disconnected)).forward::<ProtocolError>(&message)
}

/// FORK-LOCAL (Tideshift): what a caller is told when no QUIC connection to the server at
/// `remote_url` could be opened: where no handshake was answered in time (`timed_out`), that UDP
/// may be blocked, and otherwise only that the handshake failed. Names the host and UDP port only,
/// never the URL, which may carry credentials.
///
/// A front that drops or rejects UDP while it passes TCP is the case the first names: sign-in and
/// every gRPC call still work, and only the QUIC storage path fails.
pub fn quic_unreachable_message(remote_url: &str, default_port: u16, timed_out: bool) -> String {
    let (host, port, tcp_scheme) = unreachable_endpoint(remote_url, default_port);
    if timed_out {
        // FORK-LOCAL (Tideshift): no fallback runs; the user moves to TCP by hand. Lore has no
        // command that changes an existing clone's remote, and its docs say not to edit
        // `remote_url` in `.lore/config.toml` (the shared store is keyed on it), so the way is
        // a new clone.
        format!(
            "Could not reach the storage service at {host} on UDP port {port}: no QUIC handshake \
             completed within {HANDSHAKE_TIMEOUT_SECS} s. A firewall or VPN may be blocking UDP \
             traffic to this server. To use TCP instead, clone again with \
             {tcp_scheme}://{host}:{port}/<repository>"
        )
    } else {
        format!(
            "Could not open a QUIC connection to the storage service at {host} on UDP port \
             {port}: the handshake failed"
        )
    }
}

/// FORK-LOCAL (Tideshift): the typed detail for a QUIC connection to `remote_url` that got no
/// handshake answer in time: its host, UDP port and TCP (gRPC) URL. Never the URL itself, which
/// may carry credentials.
pub fn quic_unreachable(remote_url: &str, default_port: u16) -> QuicUnreachable {
    let (host, port, tcp_scheme) = unreachable_endpoint(remote_url, default_port);
    QuicUnreachable {
        tcp_url: format!("{tcp_scheme}://{host}:{port}"),
        host,
        port,
    }
}

/// The host, port and TCP scheme a message about `remote_url` names.
fn unreachable_endpoint(remote_url: &str, default_port: u16) -> (String, u16, &'static str) {
    Url::parse(remote_url).ok().map_or_else(
        || (String::from("<host>"), default_port, "grpcs"),
        |url| {
            (
                url.host_str().unwrap_or_default().to_string(),
                url.port().unwrap_or(default_port),
                // The TCP scheme keeps the remote's TLS choice: `lores://` to `grpcs://`.
                if url.scheme().ends_with('s') {
                    "grpcs"
                } else {
                    "grpc"
                },
            )
        },
    )
}

#[lore_macro::test_pub]
fn interleave_socket_addrs(remote_addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = remote_addrs.first() else {
        return remote_addrs;
    };
    let prefer_ipv6 = first.is_ipv6();
    let (preferred, fallback): (Vec<_>, Vec<_>) = remote_addrs
        .into_iter()
        .partition(|addr| addr.is_ipv6() == prefer_ipv6);
    let mut preferred = preferred.into_iter();
    let mut fallback = fallback.into_iter();
    let mut interleaved = Vec::with_capacity(preferred.len() + fallback.len());

    loop {
        if let Some(addr) = preferred.next() {
            interleaved.push(addr);
        } else {
            interleaved.extend(fallback);
            break;
        }
        if let Some(addr) = fallback.next() {
            interleaved.push(addr);
        } else {
            interleaved.extend(preferred);
            break;
        }
    }

    interleaved
}

#[lore_macro::test_pub]
async fn connect_happy_eyeballs<T, F, Fut>(
    remote_addrs: Vec<SocketAddr>,
    attempt_delay: Duration,
    mut connect: F,
) -> Option<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let mut remote_addrs = remote_addrs.into_iter();
    let mut attempts = FuturesUnordered::new();
    attempts.push(connect(remote_addrs.next()?));

    let mut next_addr = remote_addrs.next();
    let delay = tokio::time::sleep(attempt_delay);
    tokio::pin!(delay);

    loop {
        if next_addr.is_none() {
            while let Some(result) = attempts.next().await {
                if result.is_some() {
                    return result;
                }
            }
            return None;
        }

        tokio::select! {
            result = attempts.next(), if !attempts.is_empty() => {
                if let Some(Some(connection)) = result {
                    // Dropping `attempts` cancels the losing Quinn handshakes because each
                    // production future owns its `Connecting` and `Endpoint`.
                    return Some(connection);
                }
                if attempts.is_empty() {
                    let Some(addr) = next_addr.take() else {
                        continue;
                    };
                    attempts.push(connect(addr));
                    next_addr = remote_addrs.next();
                    delay.as_mut().reset(tokio::time::Instant::now() + attempt_delay);
                }
            }
            _ = &mut delay, if attempts.len() < HAPPY_EYEBALLS_MAX_IN_FLIGHT => {
                let Some(addr) = next_addr.take() else {
                    continue;
                };
                attempts.push(connect(addr));
                next_addr = remote_addrs.next();
                delay.as_mut().reset(tokio::time::Instant::now() + attempt_delay);
            }
        }
    }
}

/// Raises `socket`'s receive buffer to `bytes` when it is smaller, and leaves a buffer of at least
/// that size alone. The OS may grant less than asked: Linux caps the request at
/// `net.core.rmem_max`, and allocates and reports twice what it grants.
pub fn raise_receive_buffer(socket: &std::net::UdpSocket, bytes: usize) {
    let socket = socket2::SockRef::from(socket);
    if socket.recv_buffer_size().is_ok_and(|size| size >= bytes) {
        return;
    }
    let result = socket.set_recv_buffer_size(bytes);
    lore_debug!(
        "QUIC socket receive buffer {:?} after asking for {bytes} bytes: {result:?}",
        socket.recv_buffer_size()
    );
}

async fn connect_to_addr(
    client_config: quinn::ClientConfig,
    host: String,
    remote_addr: SocketAddr,
    server_name: String,
    timed_out: &AtomicBool,
) -> Option<quinn::Connection> {
    lore_debug!("QUIC connecting to {host} at {remote_addr}");
    let bind = if remote_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    // The guard is what registers the UDP socket with net's reactor —
    // `tokio::net::UdpSocket::from_std` binds to whichever is current — and is scoped to the
    // synchronous construction, never held across an await. `NetRuntime` covers the drivers
    // quinn spawns later, here and on reconnect, but not this.
    //
    // This is `Endpoint::client` with the runtime supplied. Its dual-stack call is not
    // reproduced because the bind family is derived from the remote address above, so an
    // IPv6 socket is only ever used to reach an IPv6 peer.
    let endpoint = {
        let _guard = lore_base::runtime::net_runtime().enter();
        std::net::UdpSocket::bind(bind).and_then(|socket| {
            raise_receive_buffer(&socket, RECEIVE_BUFFER_BYTES);
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(crate::quic::net_runtime::NetRuntime),
            )
        })
    };
    let mut endpoint = match endpoint {
        Ok(endpoint) => endpoint,
        Err(err) => {
            lore_debug!("QUIC failed binding socket to {bind} for {remote_addr}: {err}");
            return None;
        }
    };
    endpoint.set_default_client_config(client_config);

    // `connect` resolves timers and any lazily created state against the current runtime, so
    // enter net here too rather than relying on the caller's — this is also the reconnect path.
    let connect_result = {
        let _guard = lore_base::runtime::net_runtime().enter();
        endpoint.connect(remote_addr, server_name.as_str())
    };
    let connecting = match connect_result {
        Ok(connecting) => connecting,
        Err(err) => {
            lore_debug!("Failed QUIC connect to {remote_addr}: {err}");
            return None;
        }
    };
    match tokio::time::timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), connecting).await {
        Ok(Ok(connection)) => {
            lore_debug!("Success QUIC connecting to {remote_addr}");
            Some(connection)
        }
        Ok(Err(err)) => {
            lore_debug!("Failed QUIC connecting to {remote_addr}: {err}");
            None
        }
        Err(_) => {
            lore_debug!("QUIC handshake timeout to {remote_addr}");
            timed_out.store(true, Ordering::Relaxed);
            None
        }
    }
}

pub async fn reconnect<AuthErrorType>(
    config: EndpointConfig,
    alpn: &str,
    auth_adapter: Arc<dyn AuthAdapter<ErrorType = AuthErrorType>>,
    transport_config: TransportConfig,
    connection: Arc<QuicConnection>,
    epoch: u32,
) -> Result<(), ReconnectError>
where
    AuthErrorType: std::error::Error + Send + Sync,
{
    // Without a bound nothing is raced, so the deadline error cannot occur.
    reconnect_until(
        config,
        alpn,
        auth_adapter,
        transport_config,
        connection,
        epoch,
        None,
    )
    .await
    .unwrap_or_else(|ReconnectDeadline| Err(ReconnectError::from(Disconnected)))
}

/// FORK-LOCAL (Tideshift, WP-124): the reconnect deadline passed before the connection was
/// replaced.
#[derive(Debug)]
struct ReconnectDeadline;

/// FORK-LOCAL (Tideshift): what bounds a reconnect, and what reaching the bound means.
#[derive(Clone, Copy, Debug)]
enum ReconnectBound {
    /// A managed scope's bound (WP-124). At the deadline the connection is left closed with its
    /// epoch kept, so the next command reconnects, and the caller gets the typed expiry.
    Managed(ReconnectDeadlineAt),
    /// The bound outside a managed scope (D-QS3, [`reconnect_timeout`]). At the deadline the
    /// reconnect gives up as an exhausted one does, only sooner: the epoch goes to zero, so every
    /// command waiting on this connection fails at once rather than each starting its own bound,
    /// and the caller gets `Disconnected`.
    Unmanaged(ReconnectDeadlineAt),
}

/// FORK-LOCAL (Tideshift, D-QS3 refined): a reconnect's deadline
/// ([`QuicConnection::reconnect_deadline`]) and its floor, the time it may still take once it holds
/// the reconnect guard, so a wait for another command's reconnect does not eat the one handshake
/// attempt the floor promises.
#[derive(Clone, Copy, Debug)]
struct ReconnectDeadlineAt {
    at: tokio::time::Instant,
    floor: Duration,
    /// How long the command may wait for another command's reconnect: the whole bound from now,
    /// never the anchored deadline. That reconnect bounds itself and, when it gives up, every
    /// waiter learns so at once (the epoch goes to zero); a waiter cut short at the anchored
    /// deadline would report `Disconnected` on a path whose reconnect is about to succeed.
    guard_wait: tokio::time::Instant,
}

impl ReconnectBound {
    /// The deadline of the wait for another command's reconnect (the guard).
    fn guard_deadline(self) -> tokio::time::Instant {
        match self {
            Self::Managed(deadline) | Self::Unmanaged(deadline) => deadline.guard_wait,
        }
    }

    /// The deadline once the guard is held: never sooner than the floor from now.
    fn deadline_holding_guard(self) -> tokio::time::Instant {
        match self {
            Self::Managed(deadline) | Self::Unmanaged(deadline) => deadline
                .at
                .max(tokio::time::Instant::now() + deadline.floor),
        }
    }
}

/// Race `future` against `deadline`, or just await it when there is none.
///
/// Only for awaits that are safe to drop: the guard wait, a connect attempt, and a backoff
/// sleep. None of them has changed the shared connection yet.
async fn before_deadline<T>(
    deadline: Option<tokio::time::Instant>,
    future: impl Future<Output = T>,
) -> Result<T, ReconnectDeadline> {
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, future)
            .await
            .map_err(|_elapsed| ReconnectDeadline),
        None => Ok(future.await),
    }
}

/// [`reconnect`], giving up at `bound` when there is one.
///
/// FORK-LOCAL (Tideshift, WP-124). At a managed deadline the connection is left as it is between
/// two attempts: closed, with the epoch unchanged, so the next command reconnects. The epoch is
/// not set to zero, because that would give the connection up for every caller. An unmanaged
/// deadline (D-QS3) does give it up, as an exhausted reconnect does; see [`ReconnectBound`]. The
/// section from the swap to the published epoch is never dropped: dropped inside it, the streams,
/// the stream count and the epoch would disagree. Its restart is bounded instead by closing the
/// replacement at the deadline and awaiting the restart to its end (D-QS3 lane M).
///
/// Where the reconnect gives up and no attempt got a handshake answer, the `Disconnected` it
/// returns carries the endpoint ([`quic_unreachable`]).
async fn reconnect_until<AuthErrorType>(
    config: EndpointConfig,
    alpn: &str,
    auth_adapter: Arc<dyn AuthAdapter<ErrorType = AuthErrorType>>,
    transport_config: TransportConfig,
    connection: Arc<QuicConnection>,
    epoch: u32,
    bound: Option<ReconnectBound>,
) -> Result<Result<(), ReconnectError>, ReconnectDeadline>
where
    AuthErrorType: std::error::Error + Send + Sync,
{
    let remote_url = &config.remote_url;
    // Waiting for another command's reconnect. At an unmanaged deadline this command gives up
    // without touching the connection, which that reconnect owns and bounds itself.
    //
    // FORK-LOCAL (Tideshift, D-QS3 refined): the wait races the whole bound from now, not the
    // deadline anchored to the path's silence (see `ReconnectDeadlineAt::guard_wait`).
    let guard_wait = bound.map(ReconnectBound::guard_deadline);
    let permit = match before_deadline(guard_wait, connection.reconnect_guard.acquire()).await {
        Ok(permit) => permit,
        Err(ReconnectDeadline) if matches!(bound, Some(ReconnectBound::Unmanaged(_))) => {
            return Ok(Err(ReconnectError::from(Disconnected)));
        }
        Err(ReconnectDeadline) => return Err(ReconnectDeadline),
    };
    let Ok(_permit) = permit else {
        return Ok(Err(ReconnectError::from(Disconnected)));
    };
    // FORK-LOCAL (Tideshift, D-QS3 refined): holding the guard, the reconnect still gets its
    // floor (one handshake attempt) however long it waited for another command's reconnect.
    let deadline = bound.map(ReconnectBound::deadline_holding_guard);
    // Whether the last attempt that ended reached a server that answered its handshake. Until
    // one does, the path is what a front dropping UDP looks like, and the give-up says so.
    let mut answered = false;
    let give_up = |answered: bool| {
        if answered {
            Disconnected
        } else {
            Disconnected::unreachable(quic_unreachable(&config.remote_url, config.default_port))
        }
    };

    let epoch_current = connection.epoch.load(Ordering::Relaxed);
    if epoch_current == 0 {
        // Reconnection failed, give up
        return Ok(Err(ReconnectError::from(connection.given_up())));
    }
    if epoch < epoch_current {
        // Something else reconnected
        return Ok(Ok(()));
    }

    let elapsed = connection.created.elapsed().as_millis() as u64;
    {
        let quinn = connection.connection.read().await;
        let connection_id = quinn.connection.stable_id();
        lore_warn!(
            "QUIC lost connection {connection_id} to {remote_url} after {:.2}s: {:?} (last send: {:.2}s, last recv: {:.2}s)",
            elapsed as f64 / 1000.0,
            quinn.connection.close_reason(),
            elapsed.saturating_sub(connection.last_send.load(Ordering::Relaxed)) as f64 / 1000.0,
            elapsed.saturating_sub(connection.last_recv.load(Ordering::Relaxed)) as f64 / 1000.0
        );

        lore_debug!(
            "QUIC connection {connection_id} stats: {:?}",
            quinn.connection.stats()
        );

        // FORK-LOCAL (Tideshift, D-QS3 refined): the loss is recorded here too, before this
        // reconnect closes the connection itself (a close of our own is not recorded by the
        // stream readers). A reconnect a caller drops part way then leaves its start behind, so
        // the next one counts from it rather than from scratch. A loss the readers found first
        // wins.
        connection.path_loss.record(connection.created, false);
        quinn.connection.close(0u32.into(), b"lost connection");
    }

    if let Some(max_reconnects) = connection.max_reconnects
        // will be 1 for the initial successful initial connect, therefore if greater
        // than the max is when we have reached the limit
        && epoch_current > max_reconnects
    {
        lore_info!("Total reconnects to {remote_url} exhausted - not reconnecting");
        // Indicate that any pending commands entering their retry flow should give up
        connection.give_up_for_all(&Disconnected);
        return Ok(Err(ReconnectError::from(Disconnected)));
    }

    let mut retry_count = 1;
    let mut retry = crate::util::retry(
        RECONNECT_START_DELAY,
        RECONNECT_MAX_DELAY,
        RECONNECT_MAX_ATTEMPTS,
    );

    loop {
        lore_info!(
            "Reconnecting to {} attempt {retry_count} / {RECONNECT_MAX_ATTEMPTS}",
            remote_url
        );

        let start = Instant::now();

        let attempt = before_deadline(
            deadline,
            connect(
                &config,
                auth_adapter.client_certs(),
                alpn,
                transport_config.clone(),
            ),
        )
        .await;
        let Ok(attempt) = attempt else {
            return at_deadline(bound, &connection, give_up(answered)).await;
        };
        // A handshake the server answered, whether it then failed or not, is not a dead path.
        answered = match &attempt {
            Ok(_) => true,
            Err(err) => err.quic_unreachable().is_none(),
        };
        match attempt {
            Ok(quic_connection) => {
                lore_debug!(
                    "QUIC reconnected to {remote_url} in {}ms",
                    start.elapsed().as_millis()
                );

                let connection_id = quic_connection.stable_id();
                // FORK-LOCAL (Tideshift, D-QS3 lane M): a handle on the replacement, so the
                // deadline below can close it while `create_initial_stream` holds the lock.
                let replacement = quic_connection.clone();

                {
                    let mut connection_lock = connection.connection.write().await;
                    // FORK-LOCAL (Tideshift, D-QS3 lane M): close the outgoing connection before
                    // waiting for its readers. A reader ends only when its stream does. On the
                    // first pass the lost connection is already closed above. On a later pass it
                    // is the replacement whose restart failed, which nothing closed, and a live
                    // peer holding one of its streams open would hang this wait under the write
                    // lock forever.
                    connection_lock
                        .connection
                        .close(0u32.into(), b"replaced connection");
                    for reader in connection_lock.reader.drain(..) {
                        let _ = reader.task.await;
                    }

                    connection_lock.reader = vec![];
                    connection_lock.writer = vec![];
                    connection_lock.connection = quic_connection;
                    // Under the same write guard as the swap, so no send can observe the
                    // replacement streams while still reading the generation the sessions on the
                    // old connection were issued on. `epoch` cannot serve here: it is bumped
                    // below, after the first stream and the authorization, and a send landing in
                    // between would pass an epoch check and then write onto the new connection.
                    //
                    // The ids are dropped rather than left to age out. Every one of them belongs
                    // to the connection that is gone, and dropping them bounds the map to the
                    // sessions actually live on the connection in hand. A `register_session`
                    // still in flight records the generation its `session_start` was framed on,
                    // so an insert landing after this clear is refused by the generation
                    // comparison rather than resurrected by it.
                    connection.generation.fetch_add(1, Ordering::Relaxed);
                    connection.sessions.clear();
                }

                let restart_flow = connection
                    .create_initial_stream()
                    .and_then(|_| auth_adapter.reconnect_authorize(connection.clone()));
                // FORK-LOCAL (Tideshift, D-QS3 lane M): the restart is bounded by the deadline
                // too. A live peer that grants no stream, or no credit for the identify write,
                // otherwise holds it forever: keep-alive stops quinn's idle timeout. It runs
                // between the swap and the published epoch, so it is never dropped. At the
                // deadline the replacement is closed, which ends the open and the write at once,
                // and the restart is awaited to its end before the deadline's exit.
                let restarted = match deadline {
                    None => restart_flow.await,
                    Some(deadline) => {
                        let mut restart_flow = std::pin::pin!(restart_flow);
                        match tokio::time::timeout_at(deadline, restart_flow.as_mut()).await {
                            Ok(restarted) => restarted,
                            Err(_elapsed) => {
                                replacement.close(0u32.into(), b"reconnect deadline");
                                // Required, not tidiness: the restart may hold the connection
                                // write lock, which `at_deadline` takes. No test tells dropping it
                                // here from awaiting it; the rule is kept by review.
                                let _ = restart_flow.await;
                                return at_deadline(bound, &connection, give_up(answered)).await;
                            }
                        }
                    }
                };
                match restarted {
                    Ok(_) => {
                        // FORK-LOCAL (Tideshift, D-QS3 refined): the path answers again. A later
                        // loss is a new outage and gets a bound of its own. The old connection's
                        // readers were drained before the swap above, so none of them can record
                        // its loss after this.
                        connection.path_loss.clear();
                        connection.stream_count.store(1, Ordering::Relaxed);
                        // Indicate that the reconnect attempt was successful and let any
                        // pending commands see that they can just early out and resend
                        let epoch_current = 1 + connection.epoch.fetch_add(1, Ordering::Relaxed);

                        lore_debug!(
                            "QUIC reconnection {connection_id} to {remote_url} complete in {}ms ({epoch} -> {epoch_current})",
                            start.elapsed().as_millis()
                        );

                        break;
                    }
                    Err(
                        QuicClientError::StreamOpen
                        | QuicClientError::Terminated
                        | QuicClientError::SlowDown,
                    ) => {
                        lore_debug!("Reconnect authorization failed, retry");
                        // FORK-LOCAL (Tideshift, D-QS3 lane M): the failed replacement is closed
                        // before the backoff. Left open, a sender could hold the write lock across
                        // `add_stream`'s `open_bi` on it, and the next pass would wait for that
                        // lock, unbounded, before it could close the connection itself.
                        replacement.close(0u32.into(), b"failed reconnect");
                        let Ok(more) = before_deadline(deadline, retry.wait()).await else {
                            return at_deadline(bound, &connection, give_up(answered)).await;
                        };
                        if !more {
                            lore_debug!("Reconnect attempts exhausted, giving up");
                            {
                                let connection = connection.connection.write().await;
                                connection.connection.close(0u32.into(), b"failed connect");
                            }
                            // Indicate that any pending commands entering this flow should give up
                            let disconnected = give_up(answered);
                            connection.give_up_for_all(&disconnected);
                            return Ok(Err(ReconnectError::from(disconnected)));
                        }
                    }
                    Err(err) => {
                        {
                            let connection = connection.connection.read().await;
                            connection
                                .connection
                                .close(0u32.into(), b"failed authorization");
                        }
                        // Indicate that any pending commands entering this flow should give up
                        connection.give_up_for_all(&Disconnected);

                        lore_error!("Failed to reconnect, authorization failed: {err}");
                        return Ok(Err(ReconnectError::from(NotAuthorized)));
                    }
                }
            }
            Err(err) => {
                lore_debug!("Reconnect attempt failed: {err}");
                let Ok(more) = before_deadline(deadline, retry.wait()).await else {
                    return at_deadline(bound, &connection, give_up(answered)).await;
                };
                if !more {
                    lore_debug!("Reconnect attempts exhausted, giving up");
                    {
                        let connection = connection.connection.write().await;
                        connection.connection.close(0u32.into(), b"failed connect");
                    }
                    // Indicate that any pending commands entering this flow should give up
                    let disconnected = give_up(answered);
                    connection.give_up_for_all(&disconnected);
                    return Ok(Err(ReconnectError::from(disconnected)));
                }
            }
        }

        retry_count += 1;
    }

    lore_info!("Reconnected to {}", remote_url);

    Ok(Ok(()))
}

/// FORK-LOCAL (Tideshift): what a reconnect that held the guard returns at `bound`'s deadline.
///
/// Managed: [`give_up_at_deadline`], the typed expiry, with the epoch kept. Unmanaged (D-QS3):
/// give the connection up as an exhausted reconnect does, so every command waiting on it fails at
/// once, and return `disconnected`.
async fn at_deadline(
    bound: Option<ReconnectBound>,
    connection: &QuicConnection,
    disconnected: Disconnected,
) -> Result<Result<(), ReconnectError>, ReconnectDeadline> {
    if !matches!(bound, Some(ReconnectBound::Unmanaged(_))) {
        return Err(give_up_at_deadline(connection).await);
    }
    lore_info!(
        "Reconnect did not finish within {:.0}s, giving up",
        connection.reconnect_bound().as_secs_f64()
    );
    {
        let quinn = connection.connection.write().await;
        quinn.connection.close(0u32.into(), b"reconnect timeout");
    }
    // Indicate that any pending commands entering their retry flow should give up.
    connection.give_up_for_all(&disconnected);
    Ok(Err(ReconnectError::from(disconnected)))
}

/// FORK-LOCAL (Tideshift, WP-124): leave a reconnect at its deadline.
///
/// The connection in hand is closed, so the next command fails before dispatch and reconnects.
/// It is either the lost one or a replacement whose authorization failed. The epoch is kept: a
/// zero epoch would give the connection up for every caller, not just this one.
async fn give_up_at_deadline(connection: &QuicConnection) -> ReconnectDeadline {
    lore_info!("Reconnect did not finish within the managed bound, leaving it to the next command");
    let connection = connection.connection.read().await;
    connection
        .connection
        .close(0u32.into(), b"reconnect deadline");
    ReconnectDeadline
}

/// Open an additional stream on the connection and return the index to send on.
///
/// `stream_count` is published as the number of open streams, so that `send_command`,
/// which compares its round-robin index against it, stops asking for more streams once
/// all `STREAM_COUNT` of them exist.
async fn add_stream(connection: Arc<QuicConnection>) -> Result<u32, QuicClientError> {
    let mut connection_lock = connection.connection.write().await;

    let stream_index = connection_lock.writer.len() as u32;

    if stream_index < STREAM_COUNT {
        let (send, recv) = connection_lock
            .connection
            .open_bi()
            .await
            .inspect_err(|err| {
                if stream_index == 0 {
                    lore_debug!("Unable to open base stream: {err}");
                }
            })
            .map_err(|err| refused_or(Some(&err), QuicClientError::StreamOpen))?;
        connection_lock.push_stream(send, recv, &connection);

        connection
            .stream_count
            .store(stream_index + 1, Ordering::Relaxed);

        Ok(stream_index)
    } else {
        Ok(stream_index - 1)
    }
}

/// Counts a request as outstanding on a stream for as long as the guard is alive.
///
/// The count is what [`select_stream`] balances on, so it has
/// to come back down on every way out of a send - error returns and a dropped send future
/// included, not just the successful path.
#[lore_macro::test_pub]
struct StreamInflightGuard<'a> {
    inflight: &'a AtomicU64,
}

impl<'a> StreamInflightGuard<'a> {
    #[lore_macro::test_pub]
    fn new(inflight: &'a AtomicU64) -> Self {
        inflight.fetch_add(1, Ordering::Relaxed);
        Self { inflight }
    }
}

impl Drop for StreamInflightGuard<'_> {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Select the stream to send a command on: of the streams that command may use, the one with
/// the fewest requests outstanding.
///
/// A high priority command may use any stream. Everything else is confined to
/// `PRIORITY_STREAM_COUNT..reader_count`, so bulk traffic can never crowd the metadata path off
/// the streams kept for it. Until that many streams exist there is nothing to reserve yet, and
/// every command shares whatever is open.
///
/// Balancing on outstanding requests rather than round-robining matters because a QUIC stream is
/// an in-order byte FIFO: a stream still draining a large response would keep receiving its turn
/// under round-robin, queueing new requests behind bytes already in flight. It also keeps the
/// client honest about the server's per-stream processing limit, which it would otherwise walk
/// into on one stream while others sat idle.
///
/// Ties resolve to the lowest eligible index, which deliberately keeps a caller that issues one
/// request at a time on a single stream rather than scattering requests that were never
/// concurrent.
#[lore_macro::test_pub]
fn select_stream(stream_inflight: &[AtomicU64], reader_count: u32, high_priority: bool) -> u32 {
    let first = if high_priority || reader_count <= PRIORITY_STREAM_COUNT {
        0
    } else {
        PRIORITY_STREAM_COUNT
    };

    let mut min_inflight = u64::MAX;
    let mut min_stream = first;
    for i in first..reader_count {
        let inflight = stream_inflight[i as usize].load(Ordering::Relaxed);
        if inflight < min_inflight {
            min_inflight = inflight;
            min_stream = i;
        }
    }
    min_stream
}

pub async fn send_normal(
    connection: Arc<QuicConnection>,
    command: QuicOpCode,
    session_id: u32,
    v4: bool,
    chunks: &mut [Bytes],
) -> Result<Bytes, QuicClientError> {
    send_command::<false, true>(connection, command, session_id, v4, chunks).await
}

/// Announces the client's user agent for a connection, sent once on connect and again on each
/// reconnect. Both QUIC protocols carry this same message under their own opcode, and both handle
/// it at the connection layer rather than in a service.
///
/// Request:  user agent, ASCII, at most 256 bytes
/// Response: empty
///
/// Advisory only: the server discards an empty, oversized or non-ASCII value rather than rejecting
/// it, so a client that cannot identify itself still gets a working connection.
///
/// Returns once the bytes are written rather than once the server has acknowledged them, so
/// establishing a connection costs no round trip for it. Being written first on the initial stream
/// still puts it ahead of every command later written to that stream; a command that opens a
/// second stream can be handled first, and is then recorded with no user agent.
pub async fn send_client_identify(
    connection: Arc<QuicConnection>,
    command: QuicOpCode,
    v4: bool,
    user_agent: &str,
) -> Result<(), QuicClientError> {
    send_without_response(
        connection,
        command,
        0,
        v4,
        &mut [
            Bytes::default(),
            Bytes::copy_from_slice(user_agent.as_bytes()),
        ],
    )
    .await
}

pub async fn send_high_priority(
    connection: Arc<QuicConnection>,
    command: QuicOpCode,
    session_id: u32,
    v4: bool,
    chunks: &mut [Bytes],
) -> Result<Bytes, QuicClientError> {
    send_command::<true, true>(connection, command, session_id, v4, chunks).await
}

pub fn send_normal_with_reconnect<'a, ServiceClientType, const LEN: usize>(
    service_client: &'a ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN] + Send + 'a,
) -> impl Future<Output = Result<Bytes, ServiceClientType::ErrorType>> + Send + 'a
where
    ServiceClientType: ServiceClient,
{
    send_with_reconnect::<ServiceClientType, IgnoreOutcome, LEN, false, false>(
        service_client,
        request_type,
        session_id,
        chunks,
        IgnoreOutcome,
    )
}

pub fn send_high_priority_with_reconnect<'a, ServiceClientType, const LEN: usize>(
    service_client: &'a ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN] + Send + 'a,
) -> impl Future<Output = Result<Bytes, ServiceClientType::ErrorType>> + Send + 'a
where
    ServiceClientType: ServiceClient,
{
    send_with_reconnect::<ServiceClientType, IgnoreOutcome, LEN, true, false>(
        service_client,
        request_type,
        session_id,
        chunks,
        IgnoreOutcome,
    )
}

/// FORK-LOCAL (Tideshift, WP-124): [`send_normal_with_reconnect`], also returning the connection
/// generation the answered request was framed on.
///
/// For a session start, whose id belongs to the connection that answered it. The generation is
/// `None` only if no dispatch reached the write boundary, which an answer rules out; the caller
/// treats it as a failure rather than guess.
pub(crate) async fn send_normal_with_reconnect_framed<ServiceClientType, const LEN: usize>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN] + Send,
) -> Result<(Bytes, Option<u32>), ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
{
    let framed = SyncMutex::new(None);
    let payload = send_with_reconnect::<ServiceClientType, RecordFramedOn<'_>, LEN, false, false>(
        service_client,
        request_type,
        session_id,
        chunks,
        RecordFramedOn(&framed),
    )
    .await?;
    Ok((payload, framed.into_inner()))
}

/// [`send_normal_with_reconnect`], reporting a lost dispatched response as
/// [`MutableOutcome::Unknown`] rather than as an error.
///
/// Only a caller that knows how to reconcile an ambiguous mutable write should use this. It
/// costs a frame the plain variant does not, which is affordable because this is the mutable
/// path rather than the read path the future-size bound protects.
pub async fn send_normal_with_reconnect_outcome<ServiceClientType, const LEN: usize>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN] + Send,
) -> Result<MutableOutcome<Bytes>, ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
{
    send_outcome::<ServiceClientType, LEN, false>(service_client, request_type, session_id, chunks)
        .await
}

/// [`send_normal_with_reconnect_outcome`] for a managed mutable write: the send is bounded by
/// progress in each of its three phases (see [`send_bounded`]).
///
/// FORK-LOCAL (Tideshift, WP-124). Only a managed `Put`, `Copy`, `PutResolved` or healing
/// `Verify` uses this. Every other command is bounded the same way only inside a managed wait
/// scope (see [`send_command_tracked`]), and keeps the unbounded send outside one.
pub async fn send_managed_with_reconnect_outcome<ServiceClientType, const LEN: usize>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN] + Send,
) -> Result<MutableOutcome<Bytes>, ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
{
    send_outcome::<ServiceClientType, LEN, true>(service_client, request_type, session_id, chunks)
        .await
}

async fn send_outcome<ServiceClientType, const LEN: usize, const MANAGED: bool>(
    service_client: &ServiceClientType,
    request_type: ServiceClientType::RequestType,
    session_id: u32,
    chunks: impl Fn() -> [Bytes; LEN] + Send,
) -> Result<MutableOutcome<Bytes>, ServiceClientType::ErrorType>
where
    ServiceClientType: ServiceClient,
{
    let unknown = SyncMutex::new(None);
    match send_with_reconnect::<ServiceClientType, RecordOutcome<'_>, LEN, false, MANAGED>(
        service_client,
        request_type,
        session_id,
        chunks,
        RecordOutcome(&unknown),
    )
    .await
    {
        Ok(payload) => Ok(MutableOutcome::Applied(payload)),
        // The error is the same one an unadopted caller is given. Having asked for the
        // distinction, this caller reads the outcome instead of the error.
        Err(error) => match unknown.into_inner() {
            Some(unknown) => Ok(MutableOutcome::Unknown(unknown)),
            None => Err(error),
        },
    }
}

/// Send a command, waiting for its response only when `AWAIT_RESPONSE`.
///
/// `AWAIT_RESPONSE` is a const parameter rather than a split into a write half and a wait half so
/// that each instantiation is a single future: a wait half awaited by a write half would nest one
/// future inside the other and grow the send path. A `false` instantiation resolves as soon as the
/// frame is written, yielding `Bytes::default()`.
///
/// Either way the command is registered with the stream's [`ResponseReader`] before the bytes go
/// out. Dropping the receiver unread is expected and handled; leaving the command unregistered is
/// not, and would make the reader treat the response as unexpected and tear the stream down.
pub async fn send_command<const HIGH_PRIORITY: bool, const AWAIT_RESPONSE: bool>(
    connection: Arc<QuicConnection>,
    command: QuicOpCode,
    session_id: u32,
    v4: bool,
    chunks: &mut [Bytes],
) -> Result<Bytes, QuicClientError> {
    send_command_tracked::<HIGH_PRIORITY, AWAIT_RESPONSE, false, IgnoreOutcome>(
        connection,
        command,
        session_id,
        v4,
        chunks,
        IgnoreOutcome,
    )
    .await
    .map_err(|failure| failure.error)
}

/// [`send_command`], additionally reporting whether the request reached the wire.
///
/// Every early return below is a failure that happened before any byte of the request was
/// written, so only the write and the response wait are dispatched. That split is what the
/// replay contract branches on, so it is recorded here at the one place that can actually
/// observe it rather than inferred from an error kind further up.
///
/// `MANAGED` sends the command through [`send_bounded`] once it is framed. It implies
/// `AWAIT_RESPONSE`: a bounded send is bounded up to its answer. An `AWAIT_RESPONSE` command sent
/// inside a managed wait scope takes the same bounded send.
///
/// `sink` is told the generation the command is framed on ([`OutcomeSink::framed_on`]). Zero
/// bytes for [`IgnoreOutcome`], which every read passes.
async fn send_command_tracked<
    const HIGH_PRIORITY: bool,
    const AWAIT_RESPONSE: bool,
    const MANAGED: bool,
    Sink: OutcomeSink,
>(
    connection: Arc<QuicConnection>,
    command: QuicOpCode,
    session_id: u32,
    v4: bool,
    chunks: &mut [Bytes],
    sink: Sink,
) -> Result<Bytes, SendFailure> {
    const { assert!(!MANAGED || AWAIT_RESPONSE) };
    {
        let stream_index = connection.counter.fetch_add(1, Ordering::Relaxed) % STREAM_COUNT;
        let stream_count = connection.stream_count.load(Ordering::Relaxed);

        if stream_count != 0 && stream_index >= stream_count {
            // Box the rare path to avoid increasing send_command future size
            Box::pin(add_stream(connection.clone()))
                .await
                .map_err(SendFailure::not_dispatched)?;
        }
    }

    connection.last_send.store(
        connection.created.elapsed().as_millis() as u64,
        Ordering::Relaxed,
    );

    #[cfg(feature = "test_seams")]
    if session_id != 0
        && connection
            .pause_next_session_send
            .swap(false, Ordering::AcqRel)
    {
        connection.session_send_paused.add_permits(1);
        if let Ok(permit) = connection.resume_session_send.acquire().await {
            permit.forget();
        }
    }

    let (writer, rx, stream_index, _inflight) = {
        let (writer, rx, stream_index, inflight) = {
            let connection_lock = connection.connection.read().await;
            if connection_lock.reader.is_empty() {
                lore_debug!("No quic stream available when sending command");
                return Err(SendFailure::not_dispatched(refused_or(
                    connection_lock.connection.close_reason().as_ref(),
                    QuicClientError::StreamOpen,
                )));
            }

            // The write boundary. Everything above is a caller's intent; from here the id is framed
            // and handed to a stream, so this is the last moment at which "is this id valid on the
            // connection I am about to write to" is still answerable — and the first at which the
            // answer cannot go stale, because a reconnect has to take this lock in write mode to
            // replace the connection, and cannot until the writer below has been taken.
            //
            // Refusing is the whole point. A session id the server issued on a connection that has
            // since been replaced is not merely unknown to the replacement: the replacement is free
            // to have issued the same number to a live session of its own, in which case the command
            // would be applied under that session's repository, user and permissions (INV-EO P0-1).
            // Nothing downstream can detect that, because the server answers it normally, so it is
            // refused here or not at all.
            //
            // The guard is released at the end of this block, before the write below, and the check
            // still holds afterwards for a reason worth stating because a refactor can destroy it:
            // the writer taken here is an `Arc` over one of *this* generation's `SendStream`s. A
            // reconnect replaces the vector, but this clone keeps pointing at a stream of the
            // connection that was closed, so a write after a swap fails rather than landing on the
            // replacement. Resolving the writer again after the guard drops — or reaching for
            // `connection.connection` below — would reopen P0-1.
            if session_id != 0 && !connection.session_is_current(session_id) {
                return Err(SendFailure::not_dispatched(
                    QuicClientError::SessionRebindRequired,
                ));
            }

            // FORK-LOCAL (Tideshift, WP-124): the generation this command is framed on. Exact
            // here and nowhere else: the generation moves only under this lock in write mode, and
            // the writer taken below is a stream of this generation, so an answer to this send can
            // only come from it. A session start registers its id against this value; a value
            // sampled before the send would name the dead connection a reconnect replaced.
            sink.framed_on(connection.connection_generation());

            // Select stream based on priority, computed inside lock to avoid living across await points
            let reader_count = connection_lock.reader.len() as u32;
            let stream_index = select_stream(
                connection.stream_inflight.as_slice(),
                reader_count,
                HIGH_PRIORITY,
            ) as usize
                % connection_lock.reader.len();
            let inflight = StreamInflightGuard::new(&connection.stream_inflight[stream_index]);

            // Skip any previous header in case this is a resend
            let total_size: usize = chunks.iter().skip(1).map(|buffer| buffer.len()).sum();
            if total_size > connection.max_chunk_size {
                lore_debug!(
                    "Client '{command}' message too big - message size '{total_size}' exceeds {}",
                    connection.max_chunk_size
                );
                return Err(SendFailure::not_dispatched(
                    QuicClientError::ClientMessageTooBig,
                ));
            }

            // Registered with the stream's reader (upstream `PendingCommands`, shared by the
            // stream's writer and reader) before any byte goes out. A reader that has already
            // stopped takes nothing: no byte was written, so the command is not dispatched.
            let writer = connection_lock.writer[stream_index].clone();
            let command_id = writer.pending.next_id();
            if v4 {
                let header =
                    CommandHeader::new_with_session(command, command_id, total_size, session_id);
                chunks[0] = Bytes::from_owner(header.to_bytes_v4());
            } else {
                let header = CommandHeader::new(command, command_id, total_size);
                chunks[0] = Bytes::from_owner(header.to_bytes());
            }
            let (tx, rx) = oneshot::channel();
            let queued = writer.pending.observed().then(Instant::now);
            if !writer.pending.wait_for(command_id, tx, queued) {
                return Err(SendFailure::not_dispatched(refused_or(
                    connection_lock.connection.close_reason().as_ref(),
                    QuicClientError::Terminated,
                )));
            }
            (writer, rx, stream_index as u32, inflight)
        };

        // FORK-LOCAL (Tideshift, WP-124): a managed write leaves here for the bounded send. Boxed,
        // and inside this block, so the read path's future carries only the box's variant and none
        // of the bounded send's timers.
        //
        // A command that waits for its answer inside a managed wait scope (a session start, a
        // Query, a Get under a managed push) leaves too. Without it a read sent on a live
        // connection whose path then goes black waits for quinn's idle timeout, then reconnects
        // under a fresh managed bound, and the push pays two bounds plus the idle timeout.
        // `classify` turns the bound's expiry on a read into a terminal managed expiry, never a
        // reconnect. A runtime check rather than a const generic: the read path's instantiations
        // carry only the box, and an unmanaged caller takes the unchanged path below.
        //
        // FORK-LOCAL (Tideshift, silence bound): an unmanaged command that waits for its answer
        // leaves too when its process asked for the silence bound (the desktop does, see
        // [`bound_unmanaged_silence`]). Otherwise a server that accepted the request and never
        // answers holds it forever on a live connection.
        if MANAGED
            || (AWAIT_RESPONSE
                && (crate::caller_operation::in_managed_wait_scope()
                    || connection.bounds_silence()))
        {
            return Box::pin(send_bounded(&connection, &writer, chunks, rx)).await;
        }
        (writer.send.clone(), rx, stream_index, inflight)
    };

    {
        // Through a [`FrameWrite`], which records the stream's progress for a managed send waiting
        // on this writer (see [`send_bounded`]) and finishes the frame should this future be
        // dropped part way. `write_chunks` either takes bytes or fails, never both, so a failure
        // before the frame's first byte proves none of it left: not dispatched, as the managed
        // send already treats it. Once any byte was taken, a failure is a lost answer.
        let send = writer.lock_owned().await;
        let mut frame = FrameWrite::new(
            send,
            chunks,
            &connection.stream_inflight,
            stream_index,
            connection.created,
        );
        frame.write().await.map_err(|(err, started)| {
            let failure = write_failure(err);
            if started {
                failure
            } else {
                SendFailure::not_dispatched(failure.error)
            }
        })?;
    }

    if !AWAIT_RESPONSE {
        return Ok(Bytes::default());
    }

    // The request is fully written by here, so the server has seen the command either way.
    // What is left is whether an answer came back, and the two ways it can fail to are not the
    // same thing to the replay contract.
    answer_result(rx.await)
}

/// A failed write. A failed write may still have flushed earlier chunks to the peer, so it counts
/// as dispatched. Treating a partial write as harmless is the assumption that would let a mutable
/// command be sent twice.
///
/// A stream reset, or stopped by the server, takes no further frame, so a write to one fails as a
/// lost connection does (upstream 16bfdaaa, 680a7622), and `send_with_reconnect` reconnects.
fn write_failure(err: quinn::WriteError) -> SendFailure {
    match err {
        quinn::WriteError::ConnectionLost(lost) => {
            SendFailure::response_lost(refused_or(Some(&lost), QuicClientError::Terminated))
        }
        quinn::WriteError::ClosedStream => SendFailure::response_lost(QuicClientError::Terminated),
        quinn::WriteError::Stopped(_) => {
            lore_warn!("QUIC write: {err}");
            SendFailure::response_lost(QuicClientError::Terminated)
        }
        err @ quinn::WriteError::ZeroRttRejected => {
            lore_warn!("{}: {err}", QuicClientError::WriteChunks);
            SendFailure::response_lost(QuicClientError::WriteChunks)
        }
    }
}

/// FORK-LOCAL (Tideshift): the error for a command that found its connection gone, `lost` being
/// why it went, when known.
///
/// A peer close with a TLS alert code is a refused handshake, such as our client certificate
/// under mutual TLS. With TLS 1.3 it arrives after the client already treats the connection as
/// up, so a stream open or a write can see it before the stream reader does. The reader reports
/// it as the non-retryable [`QuicClientError::CrytpoError`]; these sites must too. As
/// `Terminated` or `StreamOpen` it reconnected, the replacement looked up for the same reason,
/// and the resend failed with a transport error instead of a disconnect. Any other loss keeps
/// `otherwise`.
#[lore_macro::test_pub]
fn refused_or(
    lost: Option<&quinn::ConnectionError>,
    otherwise: QuicClientError,
) -> QuicClientError {
    match lost {
        Some(quinn::ConnectionError::ConnectionClosed(close)) if close.error_code.is_crypto() => {
            QuicClientError::CrytpoError
        }
        _ => otherwise,
    }
}

/// A frame being written to a stream, with the stream's writer held while it is. A stream carries
/// one frame after another, so a frame cut short would put the next frame's header inside its
/// payload, and the server would read the two as one request. Dropped part way through its write,
/// as when the command's future is dropped, it hands a copy of the rest of the frame and the writer
/// to [`finish_frame`], spawned without the command's context as it serves every later command on
/// the stream, and counts the finish as a request outstanding on the stream, which
/// [`select_stream`] balances on, until the finish releases the writer; dropped before any of the
/// frame was written, it sends nothing. The rest is copied as the finish outlives the command, and
/// a chunk may be memory its caller lends only until the command is done.
///
/// FORK-LOCAL (Tideshift): holds the fork's [`StreamSend`] guard, records the stream's progress for
/// a managed send waiting on the writer (see [`send_bounded`]), and its failure says whether any
/// byte of the frame left, which the replay contract branches on.
struct FrameWrite<'a> {
    /// The stream's writer while the write is under way; `None` once it has returned.
    send: Option<tokio::sync::OwnedMutexGuard<StreamSend>>,
    chunks: &'a mut [Bytes],
    /// The requests outstanding on each of the connection's streams.
    stream_inflight: &'a Arc<[AtomicU64; STREAM_COUNT as usize]>,
    /// The index of the frame's stream.
    stream_index: u32,
    /// The length of the frame's header, its first chunk, which keeps that length until the write
    /// takes some of the frame.
    header_size: u32,
    /// When the connection was created, the base of the stream's progress stamps.
    created: Instant,
}

impl<'a> FrameWrite<'a> {
    /// The frame `chunks` hold, to be written to the stream at `stream_index` whose writer
    /// `send` holds.
    fn new(
        send: tokio::sync::OwnedMutexGuard<StreamSend>,
        chunks: &'a mut [Bytes],
        stream_inflight: &'a Arc<[AtomicU64; STREAM_COUNT as usize]>,
        stream_index: u32,
        created: Instant,
    ) -> Self {
        Self {
            send: Some(send),
            header_size: chunks[0].len() as u32,
            chunks,
            stream_inflight,
            stream_index,
            created,
        }
    }

    /// Whether any byte of the frame has been taken by the stream.
    fn started(&self) -> bool {
        self.chunks[0].len() != self.header_size as usize
    }

    /// Writes the frame, then releases the stream's writer. Each `write_chunks` is cancel safe and
    /// empties or shortens in place the chunks it takes, so `chunks` hold what is left to write at
    /// every await. A failure carries whether any byte of the frame had left before it.
    async fn write(&mut self) -> Result<(), (quinn::WriteError, bool)> {
        while let Some(send) = self.send.as_mut()
            && self.chunks.iter().any(|chunk| !chunk.is_empty())
        {
            match send.stream.write_chunks(self.chunks).await {
                Ok(written) => {
                    if written.bytes > 0 {
                        send.mark_progress(self.created);
                    }
                }
                Err(err) => {
                    self.send = None;
                    return Err((err, self.started()));
                }
            }
        }
        self.send = None;
        Ok(())
    }
}

impl Drop for FrameWrite<'_> {
    fn drop(&mut self) {
        let Some(send) = self.send.take() else {
            return;
        };
        if !self.started() {
            return;
        }
        let mut rest = Vec::with_capacity(self.chunks.iter().map(Bytes::len).sum());
        for chunk in self.chunks.iter() {
            rest.extend_from_slice(chunk);
        }
        self.stream_inflight[self.stream_index as usize].fetch_add(1, Ordering::Relaxed);
        lore_spawn_net_nocontext!(finish_frame(
            send,
            Bytes::from(rest),
            self.stream_inflight.clone(),
            self.stream_index
        ));
    }
}

/// Writes `rest`, the remainder of a dropped frame, to the stream whose writer `send` holds, and
/// resets the stream when the write does not finish within [`FINISH_FRAME_TIMEOUT`]. The request
/// [`FrameWrite`] counted for it on the stream at `stream_index` of `stream_inflight` is taken off
/// once the writer is released.
async fn finish_frame(
    mut send: tokio::sync::OwnedMutexGuard<StreamSend>,
    mut rest: Bytes,
    stream_inflight: Arc<[AtomicU64; STREAM_COUNT as usize]>,
    stream_index: u32,
) {
    if tokio::time::timeout(
        finish_frame_timeout(),
        send.stream
            .write_all_chunks(std::slice::from_mut(&mut rest)),
    )
    .await
    .is_err()
    {
        lore_warn!(
            "QUIC stream {} reset: the rest of a dropped frame was not written within {:?}",
            send.stream.id(),
            finish_frame_timeout()
        );
        let _ = send.stream.reset(VarInt::from_u32(0));
    }
    drop(send);
    stream_inflight[stream_index as usize].fetch_sub(1, Ordering::Relaxed);
}

/// What a received answer, or a closed answer channel, means to the replay contract.
fn answer_result(
    answer: Result<Result<Bytes, QuicClientError>, oneshot::error::RecvError>,
) -> Result<Bytes, SendFailure> {
    answer
        .map_err(|err| {
            lore_warn!("{}: {err}", QuicClientError::Read);
            SendFailure::response_lost(QuicClientError::Read)
        })?
        .map_err(|error| match error {
            // The reader task fails every still-pending command with exactly one of these two
            // when its stream ends (`ResponseReader::new`'s task, which drains `pending` on
            // exit). Reaching this arm therefore means the connection died with the answer
            // still outstanding, not that the server said no.
            QuicClientError::Terminated | QuicClientError::CrytpoError => {
                SendFailure::response_lost(error)
            }
            // Everything else was decoded from a response header the server actually sent.
            _ => SendFailure::answered(error),
        })
}

/// The application close code a managed send uses when it closes a stalled connection.
const MANAGED_STALL_CLOSE_CODE: u32 = 1;

/// FORK-LOCAL (Tideshift, WP-124): the rest of a managed write's send, bounded by progress in
/// each of its three phases. Each phase gives up after the connection's managed idle bound with
/// no progress, never after a fixed age, so a long upload that keeps moving is never cut.
///
/// 1. **Writer lock.** Progress is bytes this stream accepted from whoever holds the lock. No
///    progress: [`QuicClientError::WriterLockTimeout`], not dispatched, and the connection stays.
/// 2. **Write**, through `write_chunks`, which is cancel-safe ("if this does not resolve, no bytes
///    were written"). Progress is bytes this stream accepted from this command. No progress before
///    the first byte: the pending write is dropped and the result is
///    [`QuicClientError::WriteTimeout`], not dispatched; the connection stays. No progress after a
///    partial write: the connection this stream belongs to is closed, never the one installed
///    now, and the pending write is left to fail with `ConnectionLost`, a lost answer. Cancelling
///    it instead would leave a partial frame on a live stream, which the commands after it would
///    be read against.
/// 3. **Answer.** Progress is any answer on the connection. No progress:
///    [`QuicClientError::AnswerTimeout`], a lost answer. Only the receiver is dropped. The command
///    stays in the reader's pending map, so a late answer is logged rather than read as an
///    unexpected command, which would end the stream.
///
/// The close in phase 2 is shared harm, accepted (WP-124): every session on that connection must
/// rebind, and every command in flight on it loses its answer. It needs a full idle bound with no
/// byte accepted after this command already wrote some, which is a broken peer.
///
/// A command that times out before dispatch stays registered with the reader until the stream
/// ends; no answer can come for it, so the entry only costs its slot.
///
/// A read inside a managed wait scope takes this send too (see [`send_command_tracked`]), and is
/// bounded the same way: idle per connection, not per stream. Bytes received on any stream of the
/// connection count as progress for its answer, and the connection is shared process-wide per url
/// and identity, so sibling traffic extends a stalled read, as it does a stalled write. Per-stream
/// progress stamps are a WP-124 follow-up, wanted only if a server that hangs one stream on a
/// healthy connection is ever seen.
///
/// FORK-LOCAL (Tideshift, silence bound): an unmanaged command takes this send too when its
/// process asked for it ([`bound_unmanaged_silence`]). Every phase above is already a silence
/// bound, counted from the last progress and never from the send, so it is the same send.
async fn send_bounded(
    connection: &QuicConnection,
    writer: &StreamWriter,
    chunks: &mut [Bytes],
    rx: oneshot::Receiver<Result<Bytes, QuicClientError>>,
) -> Result<Bytes, SendFailure> {
    let idle = connection.managed_idle();
    let created = connection.created;
    let deadline =
        |last: u64| tokio::time::Instant::from_std(created + Duration::from_millis(last) + idle);

    // Phase 1: the writer lock.
    let mut send = {
        let lock = writer.send.lock();
        tokio::pin!(lock);
        let base = elapsed_millis(created);
        loop {
            let last = writer.progress.load(Ordering::Relaxed).max(base);
            tokio::select! {
                biased;
                send = &mut lock => break send,
                () = tokio::time::sleep_until(deadline(last)) => {
                    if writer.progress.load(Ordering::Relaxed) > last {
                        continue;
                    }
                    lore_warn!("bounded QUIC send: no progress on its stream for {idle:?}; not sent");
                    return Err(SendFailure::not_dispatched(QuicClientError::WriterLockTimeout));
                }
            }
        }
    };

    // Phase 2: the write.
    let mut bufs: &mut [Bytes] = chunks;
    let mut wrote = false;
    let mut closed = false;
    let mut last = elapsed_millis(created);
    while !bufs.is_empty() {
        let written = {
            let write = send.stream.write_chunks(bufs);
            tokio::pin!(write);
            loop {
                tokio::select! {
                    biased;
                    result = &mut write => break result,
                    () = tokio::time::sleep_until(deadline(last)), if !closed => {
                        if !wrote {
                            lore_warn!(
                                "bounded QUIC send: the stream took no byte for {idle:?}; not sent"
                            );
                            return Err(SendFailure::not_dispatched(QuicClientError::WriteTimeout));
                        }
                        lore_warn!(
                            "bounded QUIC send: the stream took no byte for {idle:?} after a partial write; closing its connection"
                        );
                        writer.connection.close(
                            VarInt::from_u32(MANAGED_STALL_CLOSE_CODE),
                            b"managed write made no progress",
                        );
                        closed = true;
                    }
                }
            }
        }
        .map_err(|err| {
            // `write_chunks` either takes bytes or fails, never both, so a failure before this
            // command's first byte proves none of it left. Then it is not dispatched, and a
            // replacement session may carry it. Once any byte was taken, a failure is the lost
            // answer `write_failure` reports.
            if wrote {
                write_failure(err)
            } else {
                let failure = write_failure(err);
                SendFailure::not_dispatched(failure.error)
            }
        })?;
        if written.bytes > 0 {
            wrote = true;
            send.mark_progress(created);
            last = elapsed_millis(created);
        }
        bufs = &mut bufs[written.chunks..];
    }
    drop(send);

    // Phase 3: the answer.
    let mut rx = rx;
    let base = elapsed_millis(created);
    let answer = loop {
        let last = connection.last_recv.load(Ordering::Relaxed).max(base);
        tokio::select! {
            biased;
            answer = &mut rx => break answer,
            () = tokio::time::sleep_until(deadline(last)) => {
                if connection.last_recv.load(Ordering::Relaxed) > last {
                    continue;
                }
                lore_warn!("bounded QUIC send: no byte received on its connection for {idle:?}; the answer is lost");
                return Err(SendFailure::response_lost(QuicClientError::AnswerTimeout));
            }
        }
    };
    answer_result(answer)
}

/// Send a command and return once its bytes are written, discarding the response.
///
/// Completes without a network round trip: the write lands in the connection's send buffer,
/// which for a small message on a healthy connection has credit to spare. Only for commands whose
/// response carries nothing a caller can act on - a failure after the write is invisible here.
pub async fn send_without_response(
    connection: Arc<QuicConnection>,
    command: QuicOpCode,
    session_id: u32,
    v4: bool,
    chunks: &mut [Bytes],
) -> Result<(), QuicClientError> {
    send_command::<false, false>(connection, command, session_id, v4, chunks)
        .await
        .map(|_| ())
}
