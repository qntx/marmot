//! Exact conformance observation reads through the public `Session` API.
//! Requires the `testing` feature: the reads are a synthetic-harness surface
//! and production builds must not expose the exporter commitment.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    clippy::tests_outside_test_module,
    clippy::shadow_reuse,
    clippy::doc_markdown,
    reason = "test code"
)]

use mk_core as _;
use tokio as _;

use base64 as _;
use cgka_engine as _;
use cgka_traits as _;
use chacha20poly1305 as _;
use getrandom as _;
use hex as _;
use hkdf as _;
#[cfg(feature = "testing")]
use marmot_forensics as _;
use nostr as _;
use openmls as _;
use openmls_rust_crypto as _;
use openmls_traits as _;
use proptest as _;
use serde as _;
use serde_json as _;
use sha2 as _;
use storage_sqlite as _;
use thiserror as _;
use transport_nostr_peeler as _;
use url as _;
use zeroize as _;

#[cfg(feature = "testing")]
mod support;

#[cfg(feature = "testing")]
mod conformance_observation_tests {
    use super::support::*;

    use mk_core::conformance::{
        ConformanceCanonicalStateSnapshot, ConformanceInputEvent, IngestOutcome, MessageState,
    };
    use mk_core::{AppMessage, GroupAccess, GroupChange, GroupId, OutboundPurpose, SessionEvent};

    const RELAY: &str = "ws://127.0.0.1:7777";

    fn sha256_hex(value: &str) -> bool {
        value.len() == 64
            && value
                .chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    }

    /// Rewrite `gid`'s stored `cgka_groups` row so hydration quarantines the
    /// copy while keeping its record decodable.
    fn quarantine_group_row(rows: &mut [(Vec<u8>, Vec<u8>)], gid: &GroupId) {
        let mut tampered = false;
        for (key, value) in rows.iter_mut() {
            // A `cgka_groups` row key is `[1]` + length-prefixed group id.
            if key.first() != Some(&1) || key.len() != 1 + 4 + gid.0.len() || key[5..] != gid.0[..]
            {
                continue;
            }
            let mut record: serde_json::Value = serde_json::from_slice(value).expect("group row");
            record["protocol_profile"] = serde_json::Value::String("legacy".to_owned());
            *value = serde_json::to_vec(&record).expect("re-encode group row");
            tampered = true;
        }
        assert!(tampered, "a stored record row must exist for the group");
    }

    /// Both exact reads are real protocol state: two converged members agree
    /// byte-for-byte on the canonical snapshot, the GroupContext hash names
    /// the selected branch, the exporter commitment is a distinct hash, and
    /// reopening from durable rows reproduces the same observation.
    #[tokio::test(flavor = "current_thread")]
    async fn exact_state_is_shared_and_restart_stable() {
        let relay = FakeRelay::new();
        let mut a = open_member().await;
        let mut b = open_member().await;
        publish_identity(&mut a, &relay, RELAY).await;
        publish_identity(&mut b, &relay, RELAY).await;
        let gid = group_with(&mut a, &relay, RELAY, &[&b], "exact-observation").await;
        join_via_welcome(&mut b, &relay, RELAY).await;
        sync_member(&mut b, &relay, RELAY, &gid).await;
        sync_member(&mut a, &relay, RELAY, &gid).await;

        let left = a
            .session
            .conformance_canonical_state_snapshot(&gid)
            .expect("canonical read")
            .expect("live canonical state");
        let right = b
            .session
            .conformance_canonical_state_snapshot(&gid)
            .expect("canonical read")
            .expect("live canonical state");
        assert_eq!(left, right, "converged members must agree exactly");

        let ConformanceCanonicalStateSnapshot::Live(live) = &left else {
            panic!("a joined member's canonical state must be live");
        };
        assert!(
            sha256_hex(&live.group_context_sha256),
            "GroupContext digest is lowercase SHA-256 hex"
        );
        assert!(
            sha256_hex(&live.exporter_commitment_sha256),
            "exporter commitment is lowercase SHA-256 hex"
        );
        assert_eq!(
            live.selected_branch_id, live.group_context_sha256,
            "the canonical GroupContext hash names the selected branch"
        );
        assert_ne!(
            live.exporter_commitment_sha256, live.group_context_sha256,
            "the exporter commitment is a separate domain-separated read"
        );
        assert_eq!(
            live.epoch,
            a.session.group(&gid).expect("group").expect("group").epoch
        );

        let rows_before = a.host.durable_rows();
        assert!(
            a.session
                .conformance_pending_work_snapshot(&gid)
                .expect("pending-work read")
                .is_some(),
            "a live copy answers pending work"
        );
        assert!(
            a.session
                .conformance_structural_progress_snapshot(&gid)
                .expect("structural-progress read")
                .is_some(),
            "a live copy answers structural progress"
        );
        assert_eq!(
            a.session
                .conformance_canonical_state_snapshot(&gid)
                .expect("canonical re-read"),
            Some(left.clone()),
            "re-reading is idempotent"
        );
        assert_eq!(
            a.host.durable_rows(),
            rows_before,
            "the three exact reads never write durable rows"
        );
        assert!(
            a.session.awaiting_durability().is_none(),
            "the exact reads stage no storage batch"
        );

        let reopened = reopen_member(&b).await;
        let after_restart = reopened
            .session
            .conformance_canonical_state_snapshot(&gid)
            .expect("canonical read after restart")
            .expect("live canonical state after restart");
        assert_eq!(
            after_restart, right,
            "the exact observation is durable-state reproducible"
        );
    }

    /// A copy without readable live protocol state must not invent either
    /// exact read: unknown groups have no copy, and a quarantined group has a
    /// durable record but no trustworthy live state.
    #[tokio::test(flavor = "current_thread")]
    async fn copies_without_live_state_do_not_fabricate_observations() {
        let relay = FakeRelay::new();
        let mut a = open_member().await;
        let mut b = open_member().await;
        publish_identity(&mut a, &relay, RELAY).await;
        publish_identity(&mut b, &relay, RELAY).await;
        let gid = group_with(&mut a, &relay, RELAY, &[&b], "quarantined-exact").await;
        join_via_welcome(&mut b, &relay, RELAY).await;
        sync_member(&mut a, &relay, RELAY, &gid).await;
        sync_member(&mut b, &relay, RELAY, &gid).await;

        let unknown = GroupId(vec![0x42; 16]);
        assert!(
            b.session
                .conformance_canonical_state_snapshot(&unknown)
                .expect("unknown canonical read")
                .is_none()
        );
        assert!(
            b.session
                .conformance_pending_work_snapshot(&unknown)
                .expect("unknown pending-work read")
                .is_none()
        );
        assert!(
            b.session
                .conformance_structural_progress_snapshot(&unknown)
                .expect("unknown structural-progress read")
                .is_none()
        );

        let mut rows = b.host.durable_rows();
        quarantine_group_row(&mut rows, &gid);
        let mut b = reopen_member_from_rows(&b, rows).await;
        let events = b.session.drain_events().expect("drain hydration events");
        assert!(
            events.iter().any(|event| matches!(
                event,
                SessionEvent::HydrationQuarantined { group } if *group == gid
            )),
            "the tampered copy must quarantine at open"
        );
        let snapshot = b.session.group(&gid).expect("group").expect("group record");
        assert_eq!(snapshot.access, GroupAccess::Quarantined);
        assert!(snapshot.live.is_none());

        assert!(
            b.session
                .conformance_canonical_state_snapshot(&gid)
                .expect("quarantined canonical read")
                .is_none(),
            "a quarantined copy must not fabricate canonical state"
        );
        assert!(
            b.session
                .conformance_pending_work_snapshot(&gid)
                .expect("quarantined pending-work read")
                .is_none(),
            "a quarantined copy must not fabricate pending work"
        );
        assert!(
            b.session
                .conformance_structural_progress_snapshot(&gid)
                .expect("quarantined structural-progress read")
                .is_none(),
            "a quarantined copy must not fabricate structural progress"
        );
    }

    /// One host round for `member`: ingest the group's backlog, tick,
    /// advance the clock past convergence cutoffs and publish.
    async fn cycle(member: &mut Member, relay: &FakeRelay, route: &str) -> Vec<SessionEvent> {
        let mut events = ingest_backlog(member, &group_events(relay, RELAY, route)).await;
        member.session.tick().await.expect("tick");
        member.clock.advance(2_000);
        flush(member, relay).await;
        events.extend(member.session.drain_events().expect("drain"));
        events
    }

    /// Whether `events` announce the group's terminal disband.
    fn announces_disband(events: &[SessionEvent]) -> bool {
        events.iter().any(|event| {
            matches!(
                event,
                SessionEvent::GroupStateChanged {
                    change: GroupChange::Disbanded,
                    ..
                }
            )
        })
    }

    /// Whether `member` holds `gid` as a disbanded copy.
    fn copy_disbanded(member: &Member, gid: &GroupId) -> bool {
        matches!(
            member.session.group(gid),
            Ok(Some(snapshot)) if snapshot.access == GroupAccess::Disbanded
        )
    }

    /// A disbanded copy is record-only (`live` is `None`), yet its terminal
    /// lifecycle is authentic protocol state: all three exact reads answer
    /// it, the pending-work and structural reads report it settled with no
    /// unresolved convergence input, and the answer survives a restart.
    #[tokio::test(flavor = "current_thread")]
    async fn disbanded_copy_answers_every_exact_read() {
        let relay = FakeRelay::new();
        let mut a = open_member().await;
        let mut b = open_member().await;
        publish_identity(&mut a, &relay, RELAY).await;
        publish_identity(&mut b, &relay, RELAY).await;
        let gid = group_with(&mut a, &relay, RELAY, &[&b], "disbanded-exact").await;
        join_via_welcome(&mut b, &relay, RELAY).await;
        sync_member(&mut a, &relay, RELAY, &gid).await;
        sync_member(&mut b, &relay, RELAY, &gid).await;
        let route = a.route_hex(&gid);

        a.session.disband(&gid).await.expect("disband");
        let mut a_events = Vec::new();
        let mut rounds = 0;
        while rounds < 12 && !(announces_disband(&a_events) && copy_disbanded(&b, &gid)) {
            a_events.extend(cycle(&mut a, &relay, &route).await);
            let _ = cycle(&mut b, &relay, &route).await;
            rounds += 1;
        }

        let assert_terminal = |member: &Member| {
            let snapshot = member.session.group(&gid).expect("group").expect("record");
            assert_eq!(snapshot.access, GroupAccess::Disbanded);
            assert!(snapshot.live.is_none(), "a disbanded copy is record-only");
            let canonical = member
                .session
                .conformance_canonical_state_snapshot(&gid)
                .expect("canonical read")
                .expect("disbanded canonical state");
            assert!(
                matches!(canonical, ConformanceCanonicalStateSnapshot::Disbanded(_)),
                "the canonical read reports the disband tombstone"
            );
            let pending = member
                .session
                .conformance_pending_work_snapshot(&gid)
                .expect("pending-work read")
                .expect("a disbanded copy answers pending work");
            assert_eq!(
                pending.non_stable_epoch_state, 0,
                "disbanded is a settled lifecycle"
            );
            assert_eq!(
                pending.unresolved_convergence_inputs, 0,
                "a tombstoned group owns no unresolved convergence input"
            );
            let structural = member
                .session
                .conformance_structural_progress_snapshot(&gid)
                .expect("structural-progress read")
                .expect("a disbanded copy answers structural progress");
            assert_eq!(
                structural.pending_work, pending,
                "the structural read is built from the same pending snapshot"
            );
        };
        assert_terminal(&a);
        assert_terminal(&b);
        assert_terminal(&reopen_member(&b).await);
    }

    /// The scenario-input seam reports the engine facts the simulator's
    /// ledger needs: the sender's stored aliases and disposition of its own
    /// application message plus the outbound's inner id, and on the receiver
    /// the raw ingest outcome and the delivery under that same inner id.
    #[tokio::test(flavor = "current_thread")]
    async fn scenario_input_seam_reports_engine_facts() {
        let relay = FakeRelay::new();
        let mut a = open_member().await;
        let mut b = open_member().await;
        publish_identity(&mut a, &relay, RELAY).await;
        publish_identity(&mut b, &relay, RELAY).await;
        let gid = group_with(&mut a, &relay, RELAY, &[&b], "scenario-inputs").await;
        join_via_welcome(&mut b, &relay, RELAY).await;
        sync_member(&mut b, &relay, RELAY, &gid).await;
        sync_member(&mut a, &relay, RELAY, &gid).await;
        a.session.drain_conformance_input_events();
        b.session.drain_conformance_input_events();
        let _ = b.session.take_conformance_ingest_outcome();

        a.clock.advance(1_000);
        let sent = a
            .session
            .send_message(
                &gid,
                AppMessage {
                    kind: 9,
                    tags: Vec::new(),
                    content: "ledger".to_owned(),
                },
            )
            .await
            .expect("send");
        if let Some(seq) = a.session.awaiting_durability() {
            a.session.acknowledge_durable(seq);
        }
        let item = a
            .session
            .take_outbound()
            .expect("take_outbound")
            .into_iter()
            .find(|item| item.purpose == OutboundPurpose::ApplicationMessage)
            .expect("the application message is staged");
        assert_eq!(
            a.session
                .conformance_outbound_app_event_id(&item.id)
                .expect("outbound inner id"),
            Some(sent.message.id().to_hex()),
            "the staged outbound names the sent inner event"
        );
        let aliases = a
            .session
            .conformance_message_aliases(&item.event.id)
            .expect("sender aliases");
        assert_eq!(
            aliases.first().map(|alias| alias.as_slice().to_vec()),
            Some(item.event.id.0.to_vec()),
            "the transport id is the first alias"
        );
        assert!(
            a.session
                .conformance_message_state(&aliases)
                .expect("sender state")
                .is_some(),
            "the sender stores its own application message"
        );
        assert_eq!(
            a.session
                .conformance_message_state(&[mk_core::conformance::MessageId::new(vec![7; 32])])
                .expect("absent state"),
            None
        );

        b.session.ingest(&item.event).await.expect("ingest");
        assert_eq!(
            b.session.take_conformance_ingest_outcome(),
            Some(Ok(IngestOutcome::Processed)),
            "the raw engine outcome is captured"
        );
        assert_eq!(b.session.take_conformance_ingest_outcome(), None);
        let events = b.session.drain_events().expect("drain");
        let delivered = events
            .iter()
            .find_map(|event| match event {
                SessionEvent::MessageReceived { message, .. } => Some(message.id.clone()),
                _ => None,
            })
            .expect("delivered");
        assert_eq!(
            b.session.drain_conformance_input_events(),
            vec![ConformanceInputEvent::Delivered {
                logical_id: delivered.clone()
            }],
            "delivery is captured under the inner event id"
        );
        assert_eq!(delivered, sent.message.id().to_hex());
        assert_eq!(
            b.session
                .conformance_message_state(&aliases)
                .expect("receiver state"),
            Some(MessageState::Processed)
        );
    }
}
