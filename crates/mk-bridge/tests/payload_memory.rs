//! Peak-memory measurement for the payload path: a counting global
//! allocator tracks live bytes while `seal_attachment` and
//! `open_attachment` run through `Bridge::call` at 4 MiB and 20 MiB. The
//! bound is 2x the blob plus 1 MiB of slack — input payload plus sealed
//! output, no hex copies anywhere.
//!
//! Run with `--nocapture` to see the numbers.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cognitive_complexity,
    clippy::print_stdout,
    clippy::doc_markdown,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::excessive_nesting,
    clippy::future_not_send,
    clippy::manual_let_else,
    clippy::map_unwrap_or,
    clippy::missing_const_for_fn,
    clippy::missing_panics_doc,
    clippy::needless_pass_by_value,
    clippy::shadow_reuse,
    clippy::shadow_unrelated,
    clippy::significant_drop_tightening,
    clippy::too_many_lines,
    clippy::unused_async,
    clippy::unwrap_in_result,
    unreachable_pub,
    dead_code,
    reason = "test code"
)]

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use dhat as _;
use hex as _;
use mk_bridge::protocol::*;
use mk_core as _;
use serde as _;
use support::*;
use thiserror as _;
use tokio as _;
use tracing as _;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// A counting global allocator: live bytes in `CURRENT`, the high-water
/// mark in `PEAK`.
struct Counting;

// The realloc default (alloc + copy + dealloc) keeps the counts exact.
// A counting allocator cannot exist without `unsafe` — `GlobalAlloc` is
// an unsafe trait — so the impl carries the crate's only allowance.
// SAFETY: every method forwards to `System` with the exact pointer and
// layout the caller contract guarantees, adding only atomic accounting.
#[allow(unsafe_code, reason = "GlobalAlloc is an unsafe trait")]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards to `System` with the caller's layout, exactly
        // the contract `GlobalAlloc::alloc` already imposes on its caller.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: forwards to `System` with the pointer and layout the
        // caller guarantees came from this allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live() -> usize {
    CURRENT.load(Ordering::Relaxed)
}

/// Reset the high-water mark to the current live bytes; the peak delta
/// from here is what one call costs.
fn reset_peak() {
    PEAK.store(live(), Ordering::Relaxed);
}

fn peak_delta() -> usize {
    PEAK.load(Ordering::Relaxed) - live_at_reset()
}

// The peak baseline is the live bytes at reset time; because
// deallocations move `CURRENT` only down, the delta is `PEAK - baseline`
// where the baseline is fixed at reset.
thread_local! {
    static BASELINE: Cell<usize> = const { Cell::new(0) };
}

fn live_at_reset() -> usize {
    BASELINE.with(Cell::get)
}

fn reset() {
    BASELINE.with(|cell| cell.set(live()));
    reset_peak();
}

/// xorshift64-filled pseudo-random bytes (no entropy dependency).
fn random_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn media_component() -> ComponentUpdate {
    let policy =
        mk_core::media::EncryptedMediaPolicy::blossom(&["https://blob.example/".to_owned()]);
    let update = policy.to_component().expect("component encodes");
    ComponentUpdate {
        component_id: update.component_id,
        data: update.data,
    }
}

struct MediaSetup {
    group: Vec<u8>,
    reference: MediaReference,
    message: [u8; 32],
}

/// Build a two-member media group, seal `plaintext` through A's bridge in
/// the one measured call, publish it, and hand B the reference it needs
/// for measured opens. Returns the setup plus the sealed ciphertext.
async fn media_setup(size: usize) -> (Member, Member, FakeRelay, MediaSetup, Vec<u8>) {
    let mut relay = FakeRelay::new();
    let mut a = Member::new();
    a.open().await;
    let mut b = Member::new();
    b.open().await;
    b.publish_identity(&mut relay).await;

    let response = a
        .call(Request::CreateGroup(CreateGroupRequest {
            name: "mem".to_owned(),
            description: String::new(),
            relays: vec![RELAY.to_owned()],
            invitees: vec![Invitee {
                key_package: key_package_of(&relay, &b.account_hex()),
                inbox_relays: vec![RELAY.to_owned()],
            }],
            own_devices: Vec::new(),
            admins: Vec::new(),
            components: vec![media_component()],
        }))
        .await;
    let OpResult::GroupCreated(created) = ok_result(response) else {
        panic!("create_group");
    };
    let group = created.group.id.clone();
    a.publish(&mut relay).await;

    let welcomes = welcomes_for(&relay, &b.account_hex());
    b.call(Request::Ingest(IngestRequest { events: welcomes }))
        .await;
    b.sync(&mut relay, &group).await;
    a.sync(&mut relay, &group).await;

    // Setup ends here: the seal measurement starts before the plaintext
    // is even allocated, so the input payload counts against the peak.
    reset();
    let plaintext = random_bytes(size);
    let (sealed, mut sealed_payloads) = a
        .call_with_payloads(
            Request::SealAttachment(SealAttachmentRequest {
                group: group.clone(),
                attachment: AttachmentInput {
                    plaintext: Payload(0),
                    media_type: "image/png".to_owned(),
                    filename: "blob.bin".to_owned(),
                    dim: None,
                    thumbhash: None,
                },
            }),
            vec![plaintext],
        )
        .await;
    let peak = peak_delta();
    let OpResult::SealedAttachment(sealed) = ok_result(sealed) else {
        panic!("seal_attachment");
    };
    let ciphertext = sealed_payloads.pop().expect("sealed payload");
    println!(
        "seal_attachment {size} bytes: peak live heap delta {peak} bytes ({:.2}x), bound {} bytes",
        peak as f64 / size as f64,
        2 * size + 1024 * 1024,
    );
    assert!(
        peak <= 2 * size + 1024 * 1024,
        "seal peak {peak} exceeds 2x + 1 MiB for {size}"
    );
    a.advance(1_000);
    let sent = a
        .call(Request::SendMedia(SendMediaRequest {
            group: group.clone(),
            caption: String::new(),
            attachments: vec![MediaAttachmentRef {
                handle: sealed.handle,
                locators: vec![Locator {
                    kind: "blossom-v1".to_owned(),
                    value: "https://blob.example/a".to_owned(),
                }],
            }],
            tags: Vec::new(),
        }))
        .await;
    assert!(matches!(sent, Response::Ok { .. }), "send_media: {sent:?}");
    a.publish(&mut relay).await;

    let route = b.route_hex(&group).await;
    let mut reference = None;
    let mut transport_id = None;
    for _ in 0..8 {
        let events = b.ingest_and_drain(group_events(&relay, &route)).await;
        for event in &events {
            if let SessionEvent::MessageReceived { message, .. } = event {
                for attachment in &message.attachments {
                    if let AttachmentResult::Ok { reference: r } = attachment {
                        reference = Some(r.clone());
                        transport_id = Some(message.transport_id);
                    }
                }
            }
        }
        b.advance(2_000);
    }
    let setup = MediaSetup {
        group,
        reference: reference.expect("B resolved the media reference"),
        message: transport_id.expect("B received the media message"),
    };
    (a, b, relay, setup, ciphertext)
}

#[tokio::test(flavor = "current_thread")]
async fn seal_and_open_memory_profile() {
    for size in [4 * 1024 * 1024, 20 * 1024 * 1024] {
        let (_a, mut b, _relay, setup, ciphertext) = media_setup(size).await;
        // The open measurement: baseline before the ciphertext payload is
        // handed over, so the input counts against the peak.
        reset();
        let payload = ciphertext.clone();
        let (response, mut payloads) = b
            .call_with_payloads(
                Request::OpenAttachment(OpenAttachmentRequest {
                    group: setup.group.clone(),
                    message: setup.message,
                    reference: setup.reference.clone(),
                    ciphertext: Payload(0),
                }),
                vec![payload],
            )
            .await;
        let peak = peak_delta();
        let OpResult::Attachment(_) = ok_result(response) else {
            panic!("open_attachment");
        };
        let plaintext = payloads.pop().expect("plaintext payload");
        assert_eq!(plaintext.len(), size, "plaintext round-trips");
        println!(
            "open_attachment {size} bytes: peak live heap delta {peak} bytes ({:.2}x), bound {} bytes",
            peak as f64 / size as f64,
            2 * size + 1024 * 1024,
        );
        assert!(
            peak <= 2 * size + 1024 * 1024,
            "open peak {peak} exceeds 2x + 1 MiB for {size}"
        );
    }
}
