// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
pub mod chunking;
pub mod client;
pub mod command_header;
pub mod frame_queue;
pub mod net_runtime;
pub mod response_observer;
#[cfg(not(feature = "test-util"))]
pub(crate) mod response_reader;
#[cfg(feature = "test-util")]
pub mod response_reader;
pub mod slow_response;
pub mod storage_service;

use std::sync::Arc;
use std::sync::Weak;

use command_header::CommandHeader;
use lore_base::types::Partition;
use lore_credential::domain_from_url_str_or_url;
use lore_error_set::prelude::*;
use thiserror::Error;

use crate::auth::AuthEndpoint;
use crate::connection::Connection;
use crate::connection::SuppliedCredentials;
use crate::error::ProtocolError;
use crate::quic::client::CongestionAlgorithm;
use crate::quic::storage_service::client::StorageClient;
use crate::traits::Storage;

pub const PACKET_THRESHOLD: u32 = 3;
pub const TIME_THRESHOLD: f32 = 9.0 / 8.0;
pub const MAX_RTT_MS: u64 = 2000;

pub type QuicOpCode = u8;
pub type QuicErrorStatus = u32;

pub const RESERVED_ERROR_CODE_START: u32 = 200;

/// FORK-LOCAL (Tideshift, WP-124): `lore-storage/0.4` status for an undeclared write a strict
/// server refuses (`unsupported-client`). Final and pre-dispatch.
pub const STORAGE_UNSUPPORTED_CLIENT_STATUS: QuicErrorStatus = RESERVED_ERROR_CODE_START;

/// FORK-LOCAL (Tideshift, WP-124): `lore-storage/0.4` status for a command on a session whose
/// token has expired (`session-expired`). Answered before any handler runs, so it proves the
/// command was not dispatched; the session stays refused until the client starts a new one.
pub const STORAGE_SESSION_EXPIRED_STATUS: QuicErrorStatus = RESERVED_ERROR_CODE_START + 1;

/// These are the error status that a service can return.
/// Service-agnostic errors can occur (such as failing to read bytes) surfaced
/// by the server scaffolding, and some errors might be raised by the service
/// implementation, using the common error status or the reserved range.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum QuicServiceError {
    // core service-agnostic errors that can occur from handling requests
    InvalidCommand = 1,
    NotAuthorized = 2,
    Failed = 3,
    NotFound = 4,
    Oversized = 5,
    SlowDown = 100,
    OutcomeUnknown = 101,
    // service specific implementations can use 200-299
    ImplementationReserved = RESERVED_ERROR_CODE_START,
    ImplementationReservedEnd = 299,
}

#[derive(Clone, Debug, Error)]
pub enum QuicClientError {
    #[error("Failed to open bidirectional stream")]
    StreamOpen,
    #[error("The client did not send the message because it is larger than the agreed chunk size")]
    ClientMessageTooBig,
    #[error("Failed to write chunks to stream")]
    WriteChunks,
    #[error("Failed to read chunks from stream")]
    ReadChunks,
    #[error("Server returned error code {0}")]
    ServerError(QuicErrorStatus),
    #[error("Failed writing command to stream")]
    Write,
    #[error("Failed reading response from stream")]
    Read,
    #[error("A cryptography error has occurred that cannot be retried")]
    CrytpoError,
    #[error("Server sent an invalid response: {0:?}")]
    InvalidResponse(CommandHeader),
    #[error("Server sent an unexpected response, command not pending: {0:?}")]
    UnexpectedCommand(CommandHeader),
    #[error("Connection terminated")]
    Terminated,
    #[error("Failed to acquire command permit")]
    Permit,
    #[error("Slow down")]
    SlowDown,
    #[error("Not authorized")]
    NotAuthorized,
    #[error("Not found")]
    NotFound,
    #[error("Oversized fragment rejected by server")]
    Oversized,
    #[error("Server reported that a lower transport lost the mutable operation outcome")]
    OutcomeUnknown,
    /// The session id offered was not issued on the connection the command was about to be
    /// written to. Raised at the write boundary, before any byte is framed, so the command was
    /// not dispatched and the caller's session layer can resolve a replacement and try again.
    #[error("Session id does not belong to the current connection")]
    SessionRebindRequired,
    /// FORK-LOCAL (Tideshift, WP-124): a managed write waited the whole idle bound for its
    /// stream's writer while the holder wrote nothing. Raised before any byte of the command was
    /// written, so it is not dispatched. Not `Terminated`/`StreamOpen`: those reconnect, and the
    /// connection is not at fault.
    #[error("No progress on the stream writer within the managed idle bound")]
    WriterLockTimeout,
    /// FORK-LOCAL (Tideshift, WP-124): the stream accepted no byte of a managed write within the
    /// idle bound. Raised only when no byte of the command was written, so it is not dispatched
    /// and the connection stays open.
    #[error("The stream accepted no byte of the command within the managed idle bound")]
    WriteTimeout,
    /// FORK-LOCAL (Tideshift, WP-124): a managed write was sent and nothing came back on its
    /// connection within the idle bound. The answer is lost; the command is never resent.
    #[error("No answer on the connection within the managed idle bound")]
    AnswerTimeout,
}

#[derive(Debug)]
pub struct UnknownCommand(pub QuicOpCode);

pub async fn storage(
    connection: Weak<Connection>,
    remote_url: &str,
    auth_endpoint: &AuthEndpoint,
    identity: &str,
    partition: Partition,
    credentials: &Arc<SuppliedCredentials>,
    congestion_algorithm: CongestionAlgorithm,
) -> Result<Arc<dyn Storage>, ProtocolError> {
    let remote_domain = domain_from_url_str_or_url(remote_url)
        .internal_with(|| format!("remote {remote_url} is invalid"))?;

    let storage = StorageClient::connect(
        connection,
        remote_url,
        remote_domain,
        auth_endpoint,
        identity,
        partition,
        credentials,
        None,
        congestion_algorithm,
    )
    .await
    .forward_with::<ProtocolError, _>(|| format!("connecting to {remote_url}"))?;

    Ok(storage)
}
