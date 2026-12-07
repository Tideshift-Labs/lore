// SPDX-FileCopyrightText: 2026 Tideshift Labs
// Copyright 2026 Khurram Virani
// SPDX-License-Identifier: MIT
//! FORK-LOCAL (Tideshift): a canary for the `Send` proof of the client futures an embedder spawns.
//!
//! `tokio::spawn` needs its future to be `Send`, and rustc proves that by walking every future
//! the state machine holds. When the walk is deeper than the crate's `recursion_limit` (128 by
//! default), the build fails with E0275 ("overflow evaluating the requirement `...: Send`"), in
//! the crate that spawns, not in `lore`. This is a different query from the layout depth that
//! `query_depth_canary.rs` watches, so it has its own crate and its own limit.
//!
//! lorehub-desktop spawns the exact-selection commit. In the 2026-12 upstream sync, upstream
//! `lore-io` (5d2b70dc) deepened the walk, and on Linux, where it runs through the FUSE provider,
//! the fork's own `exact_selection_transaction` test overflowed 128; Windows needed 127. Now
//! `exact_selection.rs` type-erases its stage and commit futures (`Pin<Box<dyn Future + Send>>`),
//! which proves `Send` once at each and ends the walk there. `Box::pin` alone does not:
//! `Pin<Box<T>>: Send` still walks `T`.
//!
//! Measured with `cargo check -p lore --test send_depth_canary` by bisecting this limit, on the
//! commit that added this file (parent 5f086397), rustc 1.100.0, 2026-12-06: 102 on both Windows
//! and Linux. With only the stage future erased, Windows still needed 127, so this canary fails
//! without the commit erasure. The limit is 104, so a new level or two of nesting fails here, well
//! before 128 breaks a caller. When this fails, type-erase at a seam; do not raise the limit
//! unless you have measured again on both platforms.
//!
//! What this does not watch: the walk below each seam is proved once, inside `lore-revision`, at
//! its default limit of 128. Growth there fails the fork's own build, not a caller's.
//!
//! The test only builds the future. It never polls it, so it does no I/O.

#![recursion_limit = "104"]

use lore_revision::interface::LoreGlobalArgs;

/// Requires `future` to be `Send`, as `tokio::spawn` does.
fn assert_send<T: Send>(future: T) -> T {
    future
}

#[test]
fn the_exact_selection_commit_future_proves_send() {
    let options = lore_revision::exact_selection::ExactSelectionOptions {
        message: String::new(),
        files: Vec::new(),
        revision_metadata: Vec::new(),
        stats: false,
    };
    drop(assert_send(lore::revision::commit_exact_selection(
        LoreGlobalArgs::default(),
        options,
        None,
    )));
}
