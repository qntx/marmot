//! Scenario-input accounting for the exact oracle.
//!
//! A line-for-line port of the pinned simulator's crate-private
//! `ScenarioInputTracker` (`cgka-conformance-simulator/src/scenario_input_ledger.rs`
//! at MDK rev `3fce954`): the upstream tracker is not exported, and the exact
//! observation contract (`observe_client_exact`) requires every subject to
//! report the same per-input dispositions and pending count it computes. The
//! transitions below must stay identical to upstream; only the error type of
//! `record_ingest` differs (`Result<&IngestOutcome, ()>` in both).

use std::collections::BTreeMap;
use std::time::Instant;

use cgka_conformance_simulator::{
    ScenarioInputDisposition, ScenarioInputKind, ScenarioInputLedgerEntry,
};
use cgka_traits::engine::AppMessageInvalidationReason;
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory, StaleReason};
use cgka_traits::message::MessageState;
use cgka_traits::types::MessageId;

/// Upstream `ScenarioInputKind::label`.
pub(crate) const fn kind_label(kind: ScenarioInputKind) -> &'static str {
    match kind {
        ScenarioInputKind::Commit => "commit",
        ScenarioInputKind::Proposal => "proposal",
        ScenarioInputKind::Application => "application",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScenarioInputMetadata {
    pub scenario_id: String,
    pub kind: ScenarioInputKind,
    pub sender: String,
    pub logical_id: Option<String>,
    pub payload: Option<String>,
    pub aliases: Vec<MessageId>,
}

#[derive(Debug, Default)]
pub(crate) struct ScenarioInputTracker {
    entries: BTreeMap<String, ScenarioInputLedgerEntry>,
    metadata: BTreeMap<String, ScenarioInputMetadata>,
    scenario_by_logical_id: BTreeMap<String, String>,
    blocked_send_started: BTreeMap<String, Instant>,
}

impl ScenarioInputTracker {
    pub(crate) fn record_send_attempt(&mut self, metadata: &ScenarioInputMetadata) {
        self.remember_metadata(metadata);
        let entry = self.entry(metadata);
        entry.send_attempts += 1;
        entry.disposition = ScenarioInputDisposition::Pending;
        entry.pending = true;
    }

    pub(crate) fn record_send_accepted(&mut self, metadata: &ScenarioInputMetadata, queued: bool) {
        self.remember_metadata(metadata);
        if queued {
            self.blocked_send_started
                .entry(metadata.scenario_id.clone())
                .or_insert_with(Instant::now);
        }
        let entry = self.entry(metadata);
        entry.send_accepted += 1;
        if queued {
            entry.send_queued += 1;
        }
        entry.disposition = ScenarioInputDisposition::Pending;
        entry.pending = true;
    }

    pub(crate) fn record_published(&mut self, metadata: &ScenarioInputMetadata) {
        self.remember_metadata(metadata);
        self.finish_blocked_interval(&metadata.scenario_id);
        let entry = self.entry(metadata);
        entry.published += 1;
        if metadata.kind == ScenarioInputKind::Application {
            entry.disposition = ScenarioInputDisposition::Accepted;
            entry.pending = false;
        }
    }

    pub(crate) fn record_confirmed(&mut self, scenario_id: &str) {
        if let Some(entry) = self.entries.get_mut(scenario_id) {
            entry.disposition = ScenarioInputDisposition::Accepted;
            entry.pending = false;
        }
    }

    pub(crate) fn record_rolled_back(&mut self, scenario_id: &str) {
        self.finish_blocked_interval(scenario_id);
        if let Some(entry) = self.entries.get_mut(scenario_id) {
            entry.disposition = ScenarioInputDisposition::RolledBack;
            push_unique(&mut entry.invalidated, "publish_rolled_back");
            entry.pending = false;
        }
    }

    pub(crate) fn record_resource_refused(&mut self, metadata: &ScenarioInputMetadata) {
        self.remember_metadata(metadata);
        self.finish_blocked_interval(&metadata.scenario_id);
        let entry = self.entry(metadata);
        entry.resource_refused += 1;
        entry.disposition = ScenarioInputDisposition::ResourceRefused;
        entry.pending = false;
    }

    pub(crate) fn record_ingest(
        &mut self,
        metadata: &ScenarioInputMetadata,
        outcome: Result<&IngestOutcome, ()>,
    ) {
        self.remember_metadata(metadata);
        let entry = self.entry(metadata);
        entry.ingest_attempts += 1;
        match outcome {
            Ok(IngestOutcome::Processed) => {
                entry.ingest_accepted += 1;
                entry.disposition = ScenarioInputDisposition::Accepted;
                entry.pending = false;
            }
            Ok(IngestOutcome::GroupRecovery { .. }) => {
                entry.disposition = ScenarioInputDisposition::Pending;
                entry.pending = true;
            }
            Ok(IngestOutcome::Buffered { .. }) => {
                entry.ingest_accepted += 1;
                entry.disposition = ScenarioInputDisposition::Pending;
                entry.pending = true;
            }
            Ok(IngestOutcome::TransportDeferred { .. }) => {
                entry.transport_deferred += 1;
                entry.disposition = ScenarioInputDisposition::Pending;
                entry.pending = true;
            }
            Ok(IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            }) => {
                entry.deduplicated += 1;
                if entry.pending {
                    entry.disposition = ScenarioInputDisposition::Deduplicated;
                }
            }
            Ok(IngestOutcome::Stale {
                reason: StaleReason::BeyondAppRetention,
            }) => {
                entry.expired = 1;
                entry.disposition = ScenarioInputDisposition::Expired;
                entry.pending = false;
            }
            Ok(IngestOutcome::Stale { reason }) => {
                push_unique(&mut entry.invalidated, stale_reason(reason));
                entry.disposition = ScenarioInputDisposition::Stale;
                entry.pending = false;
            }
            Ok(IngestOutcome::Ignored { .. }) => {
                entry.ignored += 1;
                entry.disposition = ScenarioInputDisposition::Ignored;
                entry.pending = false;
            }
            Ok(IngestOutcome::LocalState { .. }) => {
                entry.local_state += 1;
                entry.disposition = ScenarioInputDisposition::Ignored;
                entry.pending = false;
            }
            Ok(IngestOutcome::ResourceRefused { .. }) => {
                entry.resource_refused += 1;
                entry.disposition = ScenarioInputDisposition::ResourceRefused;
                entry.pending = false;
            }
            Ok(IngestOutcome::Rejected { category }) => {
                entry.rejected += 1;
                push_unique_owned(&mut entry.invalidated, format!("{category:?}"));
                entry.disposition = ScenarioInputDisposition::Rejected;
                entry.pending = false;
            }
            Err(()) => {
                entry.ingest_errors += 1;
            }
        }
    }

    pub(crate) fn record_delivered_logical(&mut self, logical_id: &str) {
        let Some(scenario_id) = self.scenario_by_logical_id.get(logical_id).cloned() else {
            return;
        };
        let Some(entry) = self.entries.get_mut(&scenario_id) else {
            return;
        };
        entry.delivered += 1;
        entry.disposition = ScenarioInputDisposition::Delivered;
        entry.pending = false;
    }

    pub(crate) fn record_app_invalidated(
        &mut self,
        metadata: &ScenarioInputMetadata,
        reason: AppMessageInvalidationReason,
    ) {
        self.remember_metadata(metadata);
        let entry = self.entry(metadata);
        let reason = invalidation_reason(reason).to_owned();
        if reason == "beyond_app_retention" {
            entry.expired = 1;
            entry.disposition = ScenarioInputDisposition::Expired;
        } else {
            entry.disposition = ScenarioInputDisposition::Invalidated;
        }
        push_unique_owned(&mut entry.invalidated, reason);
        entry.pending = false;
    }

    pub(crate) fn record_commit_invalidated(
        &mut self,
        metadata: &ScenarioInputMetadata,
        reason: &'static str,
    ) {
        self.remember_metadata(metadata);
        let entry = self.entry(metadata);
        push_unique(&mut entry.invalidated, reason);
        entry.disposition = ScenarioInputDisposition::Invalidated;
        entry.pending = false;
    }

    pub(crate) fn state_queries(&self) -> Vec<(String, ScenarioInputKind, Vec<MessageId>)> {
        self.metadata
            .values()
            .map(|metadata| {
                (
                    metadata.scenario_id.clone(),
                    metadata.kind,
                    metadata.aliases.clone(),
                )
            })
            .collect()
    }

    pub(crate) fn record_storage_state(
        &mut self,
        scenario_id: &str,
        kind: ScenarioInputKind,
        state: MessageState,
    ) {
        let Some(entry) = self.entries.get_mut(scenario_id) else {
            return;
        };
        match state {
            MessageState::Processed => {
                if !is_terminal(&entry.disposition)
                    && (kind != ScenarioInputKind::Application
                        || entry.disposition != ScenarioInputDisposition::Delivered)
                {
                    entry.disposition = ScenarioInputDisposition::Accepted;
                }
                entry.pending = false;
            }
            MessageState::Created | MessageState::Retryable | MessageState::PeelDeferred => {
                if !is_terminal(&entry.disposition) {
                    entry.disposition = ScenarioInputDisposition::Pending;
                    entry.pending = true;
                }
            }
            MessageState::ConvergenceDeferred => {
                if !is_terminal(&entry.disposition) {
                    entry.disposition = ScenarioInputDisposition::Deferred;
                    entry.pending = false;
                }
            }
            MessageState::Sent => {
                if kind == ScenarioInputKind::Application {
                    entry.disposition = ScenarioInputDisposition::Accepted;
                    entry.pending = false;
                }
            }
            MessageState::Failed => {
                if !is_terminal(&entry.disposition) {
                    entry.disposition = ScenarioInputDisposition::Rejected;
                    entry.pending = false;
                }
            }
            MessageState::EpochInvalidated => {
                if !matches!(
                    entry.disposition,
                    ScenarioInputDisposition::Expired | ScenarioInputDisposition::RolledBack
                ) {
                    entry.disposition = ScenarioInputDisposition::Invalidated;
                }
                entry.pending = false;
            }
        }
    }

    /// Reconcile a previously retained opaque transport object whose durable
    /// row is no longer present: a released `PeelDeferred` row is a
    /// resource-budget refusal.
    pub(crate) fn record_storage_absence(&mut self, scenario_id: &str) {
        let Some(entry) = self.entries.get_mut(scenario_id) else {
            return;
        };
        if entry.pending && entry.transport_deferred > 0 {
            entry.resource_refused = entry.resource_refused.max(1);
            entry.disposition = ScenarioInputDisposition::ResourceRefused;
            entry.pending = false;
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<ScenarioInputLedgerEntry> {
        self.entries.values().cloned().collect()
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.entries.values().filter(|entry| entry.pending).count()
    }

    pub(crate) fn metadata_for_logical(&self, logical_id: &str) -> Option<ScenarioInputMetadata> {
        self.scenario_by_logical_id
            .get(logical_id)
            .and_then(|scenario_id| self.metadata.get(scenario_id))
            .cloned()
    }

    fn remember_metadata(&mut self, metadata: &ScenarioInputMetadata) {
        if let Some(logical_id) = &metadata.logical_id {
            self.scenario_by_logical_id
                .insert(logical_id.clone(), metadata.scenario_id.clone());
        }
        self.metadata
            .entry(metadata.scenario_id.clone())
            .and_modify(|existing| {
                for alias in &metadata.aliases {
                    if !existing.aliases.contains(alias) {
                        existing.aliases.push(alias.clone());
                    }
                }
            })
            .or_insert_with(|| metadata.clone());
    }

    fn entry(&mut self, metadata: &ScenarioInputMetadata) -> &mut ScenarioInputLedgerEntry {
        self.entries
            .entry(metadata.scenario_id.clone())
            .or_insert_with(|| ScenarioInputLedgerEntry {
                scenario_id: metadata.scenario_id.clone(),
                kind: metadata.kind,
                sender: metadata.sender.clone(),
                logical_id: metadata.logical_id.clone(),
                payload: metadata.payload.clone().unwrap_or_default(),
                disposition: ScenarioInputDisposition::Pending,
                ..Default::default()
            })
    }

    fn finish_blocked_interval(&mut self, scenario_id: &str) {
        let Some(started) = self.blocked_send_started.remove(scenario_id) else {
            return;
        };
        let Some(entry) = self.entries.get_mut(scenario_id) else {
            return;
        };
        entry.blocked_send_duration_us = entry
            .blocked_send_duration_us
            .saturating_add(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
}

const fn is_terminal(disposition: &ScenarioInputDisposition) -> bool {
    matches!(
        disposition,
        ScenarioInputDisposition::Delivered
            | ScenarioInputDisposition::Expired
            | ScenarioInputDisposition::Invalidated
            | ScenarioInputDisposition::Rejected
            | ScenarioInputDisposition::Stale
            | ScenarioInputDisposition::Ignored
            | ScenarioInputDisposition::ResourceRefused
            | ScenarioInputDisposition::RolledBack
    )
}

fn push_unique(values: &mut Vec<String>, value: &str) {
    if !values.iter().any(|existing| existing == value) {
        values.push(value.to_owned());
    }
}

fn push_unique_owned(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

const fn invalidation_reason(reason: AppMessageInvalidationReason) -> &'static str {
    match reason {
        AppMessageInvalidationReason::LosingBranch => "losing_branch",
        AppMessageInvalidationReason::BeyondAnchor => "beyond_anchor",
        AppMessageInvalidationReason::BeyondAppRetention => "beyond_app_retention",
        AppMessageInvalidationReason::UndecryptableInCanonicalState => {
            "undecryptable_in_canonical_state"
        }
    }
}

#[allow(
    deprecated,
    reason = "StaleReason keeps its pre-Ignored variants in the pinned API"
)]
const fn stale_reason(reason: &StaleReason) -> &'static str {
    match reason {
        StaleReason::AlreadySeen => "already_seen",
        StaleReason::AlreadyAtEpoch { .. } => "already_at_epoch",
        StaleReason::NotForThisClient => "not_for_this_client",
        StaleReason::UnknownGroup => "unknown_group",
        StaleReason::OwnEcho => "own_echo",
        StaleReason::PreMembership => "pre_membership",
        StaleReason::PredatesLocalCopy => "predates_local_copy",
        StaleReason::BeyondAnchor => "beyond_anchor",
        StaleReason::BeyondRollbackHorizon => "beyond_rollback_horizon",
        StaleReason::BeyondAppRetention => "beyond_app_retention",
        StaleReason::LosingBranch => "losing_branch",
        StaleReason::InvalidAgainstCanonicalState => "invalid_against_canonical_state",
        StaleReason::SelfEvicted => "self_evicted",
        StaleReason::Quarantined => "quarantined",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::types::{EpochId, GroupId};

    fn metadata(kind: ScenarioInputKind) -> ScenarioInputMetadata {
        ScenarioInputMetadata {
            scenario_id: format!("step-4:{}", kind_label(kind)),
            kind,
            sender: "alice".into(),
            logical_id: (kind == ScenarioInputKind::Application).then(|| "event-id".into()),
            payload: (kind == ScenarioInputKind::Application).then(|| "hello".into()),
            aliases: vec![MessageId::new(vec![1])],
        }
    }

    #[test]
    fn duplicate_attempt_does_not_hide_the_single_delivery() {
        let mut tracker = ScenarioInputTracker::default();
        let metadata = metadata(ScenarioInputKind::Application);
        tracker.record_ingest(&metadata, Ok(&IngestOutcome::Processed));
        tracker.record_delivered_logical("event-id");
        tracker.record_ingest(
            &metadata,
            Ok(&IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            }),
        );
        let entry = &tracker.snapshot()[0];
        assert_eq!(entry.ingest_attempts, 2, "both attempts count");
        assert_eq!(entry.ingest_accepted, 1, "one acceptance");
        assert_eq!(entry.delivered, 1, "one delivery");
        assert_eq!(entry.deduplicated, 1, "one duplicate");
        assert_eq!(entry.disposition, ScenarioInputDisposition::Delivered);
        assert!(!entry.pending, "delivered is settled");
    }

    #[test]
    fn buffered_commit_is_pending_until_storage_accepts_it() {
        let mut tracker = ScenarioInputTracker::default();
        let metadata = metadata(ScenarioInputKind::Commit);
        tracker.record_ingest(
            &metadata,
            Ok(&IngestOutcome::Buffered {
                group_id: GroupId::new(vec![1]),
                epoch: EpochId(1),
            }),
        );
        assert_eq!(tracker.pending_count(), 1, "buffered input is pending");
        tracker.record_storage_state(
            &metadata.scenario_id,
            metadata.kind,
            MessageState::Processed,
        );
        assert_eq!(tracker.pending_count(), 0, "processed storage settles it");
        assert_eq!(
            tracker.snapshot()[0].disposition,
            ScenarioInputDisposition::Accepted
        );
    }

    #[test]
    fn released_transport_deferred_row_is_resource_refused() {
        let mut tracker = ScenarioInputTracker::default();
        let metadata = metadata(ScenarioInputKind::Application);
        tracker.record_ingest(
            &metadata,
            Ok(&IngestOutcome::TransportDeferred {
                group_id: GroupId::new(vec![1]),
                lineage: cgka_traits::ingest::DeferralLineage::Uncontested,
            }),
        );
        assert_eq!(tracker.pending_count(), 1, "deferred input is pending");
        tracker.record_storage_absence(&metadata.scenario_id);
        let entry = &tracker.snapshot()[0];
        assert_eq!(entry.disposition, ScenarioInputDisposition::ResourceRefused);
        assert_eq!(entry.resource_refused, 1, "one refusal");
        assert!(!entry.pending, "a released row is settled");
    }

    #[test]
    fn unconfirmed_commit_stays_pending_until_confirmed_or_rolled_back() {
        let mut tracker = ScenarioInputTracker::default();
        let metadata = metadata(ScenarioInputKind::Commit);
        tracker.record_send_attempt(&metadata);
        tracker.record_send_accepted(&metadata, false);
        tracker.record_published(&metadata);
        assert_eq!(
            tracker.pending_count(),
            1,
            "a published commit awaits confirmation"
        );
        tracker.record_rolled_back(&metadata.scenario_id);
        let entry = &tracker.snapshot()[0];
        assert_eq!(entry.disposition, ScenarioInputDisposition::RolledBack);
        assert_eq!(entry.invalidated, vec!["publish_rolled_back".to_owned()]);
        assert!(!entry.pending, "a rolled-back commit is settled");
    }
}
