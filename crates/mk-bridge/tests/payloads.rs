//! Payload protocol tests: the binary payload rules of protocol 11 —
//! exactly-once references, bounds, rejection ordering — exercised
//! through `Bridge::call` bytes, plus the `PayloadSlots` resolver unit
//! cases that no single-field request can reach structurally.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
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

use dhat as _;
use hex as _;
use mk_bridge::protocol::*;
use mk_bridge::{MAX_PAYLOAD_BYTES, MAX_PAYLOADS};
use mk_core as _;
use serde as _;
use serde_json::json;
use support::*;
use thiserror as _;
use tokio as _;
use tracing as _;

fn seal_request(index: u32) -> Request {
    Request::SealAttachment(SealAttachmentRequest {
        group: vec![0xde, 0xad],
        attachment: AttachmentInput {
            plaintext: Payload(index),
            media_type: "image/png".to_owned(),
            filename: "pic.png".to_owned(),
            dim: None,
            thumbhash: None,
        },
    })
}

/// A valid payload-less call proves the bridge is still usable after a
/// rejection.
fn assert_usable(member: &mut Member) {
    let response = member.call_bytes(&call_envelope(
        member_time(member),
        json!({"type": "groups"}),
    ));
    assert!(
        matches!(response, Response::Ok { .. }),
        "bridge usable after rejection: {response:?}"
    );
}

fn member_time(member: &Member) -> Time {
    Time {
        unix_ms: member.unix_ms,
        monotonic_ms: member.mono_ms,
    }
}

fn assert_payload_rejection(response: &Response) {
    assert_eq!(error_kind(response), "invalid_request", "{response:?}");
    assert_eq!(error_reason(response), "payload", "{response:?}");
}

#[tokio::test]
async fn payload_index_out_of_range() {
    let mut member = Member::new();
    member.open().await;
    let request = serde_json::to_value(seal_request(1)).expect("encodes");
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(member_time(&member), request),
            vec![vec![1, 2, 3]],
        )
        .0;
    assert_payload_rejection(&response);
    assert_usable(&mut member);
}

#[tokio::test]
async fn unreferenced_extra_payload() {
    let mut member = Member::new();
    member.open().await;
    let request = serde_json::to_value(seal_request(0)).expect("encodes");
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(member_time(&member), request),
            vec![vec![1, 2, 3], vec![4]],
        )
        .0;
    assert_payload_rejection(&response);
    assert_usable(&mut member);
}

#[tokio::test]
async fn missing_payload_reference() {
    let mut member = Member::new();
    member.open().await;
    let request = serde_json::to_value(seal_request(0)).expect("encodes");
    let response = member
        .call_bytes_with_payloads(&call_envelope(member_time(&member), request), Vec::new())
        .0;
    assert_payload_rejection(&response);
    assert_usable(&mut member);
}

#[tokio::test]
async fn payload_on_payloadless_request() {
    let mut member = Member::new();
    member.open().await;
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(member_time(&member), json!({"type": "groups"})),
            vec![vec![1]],
        )
        .0;
    assert_payload_rejection(&response);
    assert_usable(&mut member);
}

#[tokio::test]
async fn too_many_payloads() {
    let mut member = Member::new();
    member.open().await;
    let payloads = vec![Vec::new(); MAX_PAYLOADS + 1];
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(member_time(&member), json!({"type": "groups"})),
            payloads,
        )
        .0;
    assert_payload_rejection(&response);
    assert_usable(&mut member);
}

#[tokio::test]
async fn total_payload_bytes_too_large() {
    let mut member = Member::new();
    member.open().await;
    let oversized = vec![0u8; MAX_PAYLOAD_BYTES + 1];
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(member_time(&member), json!({"type": "groups"})),
            vec![oversized],
        )
        .0;
    assert_eq!(error_kind(&response), "too_large", "{response:?}");
    assert_usable(&mut member);
}

#[tokio::test]
async fn seal_plaintext_at_payload_limit_is_too_large() {
    let mut member = Member::new();
    member.open().await;
    // Exactly MAX_PAYLOAD_BYTES of plaintext: the ciphertext would carry
    // a 16-byte tag on top, exceeding what a peer's open may receive.
    let plaintext = vec![0u8; MAX_PAYLOAD_BYTES];
    let request = serde_json::to_value(seal_request(0)).expect("encodes");
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(member_time(&member), request),
            vec![plaintext],
        )
        .0;
    assert_eq!(error_kind(&response), "too_large", "{response:?}");
    assert_usable(&mut member);
}

#[tokio::test]
async fn payload_on_signer_reply_while_suspended() {
    let mut member = Member::new();
    member.open().await;
    // ensure_key_package suspends on the signer; `call_once` does not answer.
    let pending = member.call_once(Request::EnsureKeyPackage(EnsureKeyPackageRequest {
        write_relays: vec![RELAY.to_owned()],
    }));
    assert!(
        matches!(pending, Response::SignerPending { .. }),
        "suspended: {pending:?}"
    );
    let response = member
        .call_bytes_with_payloads(
            &call_envelope(
                member_time(&member),
                json!({"type": "signer_reply", "replies": []}),
            ),
            vec![vec![1]],
        )
        .0;
    assert_payload_rejection(&response);
    // The operation is still suspended, unharmed: an empty reply batch
    // keeps it pending, and the bridge answers.
    let still = member.call_once(Request::SignerReply(SignerReplyRequest {
        replies: Vec::new(),
    }));
    assert!(
        matches!(still, Response::SignerPending { .. }),
        "still suspended: {still:?}"
    );
}
