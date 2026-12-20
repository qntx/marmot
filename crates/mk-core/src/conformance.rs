//! Read-only conformance observation behind the `testing` feature.
//!
//! The exact projection is owned by the pinned MDK engine's
//! `test-conformance-snapshot` seam: it TLS-serializes the canonical MLS
//! `GroupContext` for its SHA-256 and derives the adopted 32-byte conformance
//! exporter internally, publishing only the domain-separated commitment. This
//! module exposes that read through [`crate::Session`] without adding mutation
//! paths or exporting the raw secret. It also captures the engine's
//! privacy-safe convergence-decision audit events for the conformance harness.
//!
//! The scenario-input ledger the simulator's exact oracle requires joins
//! harness action ids to engine facts the public session vocabulary
//! deliberately coarsens: the raw `IngestOutcome` of each ingest, the
//! ledger-relevant engine events (delivery, resource refusal, app and commit
//! invalidation, each with its engine reason), and the durable disposition of
//! a stored message under its transport/content aliases. This module records
//! and reads exactly those facts — message ids, inner event ids and reasons,
//! never payload bytes — so the harness can account for every scenario input
//! the way the pinned simulator's `HarnessClient` does.

use std::sync::{Arc, Mutex, PoisonError};

pub use cgka_engine::conformance_snapshot::{
    ConformanceCanonicalStateSnapshot, ConformancePendingWorkSnapshot,
    ConformanceStructuralProgressSnapshot,
};
use cgka_traits::app_event::MarmotAppEvent;
pub use cgka_traits::engine::AppMessageInvalidationReason;
use cgka_traits::engine::GroupEvent;
use cgka_traits::error::EngineError;
pub use cgka_traits::ingest::IngestOutcome;
pub use cgka_traits::message::MessageState;
pub use cgka_traits::types::MessageId;
pub use marmot_forensics::AuditEventKind;
use marmot_forensics::{AuditRecord, ForensicRecorder};

use crate::session::{Session, SessionError, engine_gid, outbound_id_of, session_engine_error};
use crate::{EventId, GroupAccess, GroupId, OutboundId};

/// Shared append-only capture of convergence-decision audit events.
///
/// The buffer is in-memory and incarnation-local: a restarted harness client
/// must explicitly carry forward anything it still owes its observation
/// window, just as it does for drained session events.
#[derive(Clone, Debug, Default)]
pub(crate) struct ConformanceDecisionCapture {
    decisions: Arc<Mutex<Vec<AuditEventKind>>>,
}

impl ConformanceDecisionCapture {
    /// A recorder handle for the engine builder.
    pub(crate) fn recorder(&self) -> ConformanceDecisionRecorder {
        ConformanceDecisionRecorder {
            capture: self.clone(),
        }
    }

    /// Remove and return every captured decision, oldest first.
    fn drain(&self) -> Vec<AuditEventKind> {
        std::mem::take(&mut *self.decisions())
    }

    /// Reset the capture window.
    fn clear(&self) {
        self.decisions().clear();
    }

    /// Append one audit event kind.
    fn push(&self, kind: AuditEventKind) {
        self.decisions().push(kind);
    }

    /// The buffer, recovered from a poisoned lock: the recorder only appends
    /// whole values, so a panic elsewhere never leaves it half-written.
    fn decisions(&self) -> std::sync::MutexGuard<'_, Vec<AuditEventKind>> {
        self.decisions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One ledger-relevant engine event, projected to ids and reasons.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConformanceInputEvent {
    /// An application message decrypted on the canonical branch, named by
    /// its inner `MarmotAppEvent` id.
    Delivered {
        /// The inner event id (hex).
        logical_id: String,
    },
    /// A retained transport object was released by the resource budget.
    ResourceRefused {
        /// The released object's id.
        message: MessageId,
    },
    /// A delivered application message did not become canonical output.
    AppInvalidated {
        /// The invalidated message's id.
        message: MessageId,
        /// Why it was invalidated.
        reason: AppMessageInvalidationReason,
    },
    /// A losing-branch commit was rolled back.
    CommitRolledBack {
        /// The rolled-back commit's transport id.
        commit: MessageId,
    },
    /// A commit's state notifications were withdrawn.
    GroupStateInvalidated {
        /// The superseded commit's transport id.
        commit: MessageId,
    },
}

impl ConformanceInputEvent {
    /// Project one engine event; `None` for events the ledger ignores.
    fn project(event: &GroupEvent) -> Option<Self> {
        match event {
            GroupEvent::MessageReceived { payload, .. } => MarmotAppEvent::decode(payload)
                .ok()
                .map(|inner| Self::Delivered {
                    logical_id: inner.id,
                }),
            GroupEvent::TransportObjectResourceRefused { message_id, .. } => {
                Some(Self::ResourceRefused {
                    message: message_id.clone(),
                })
            }
            GroupEvent::AppMessageInvalidated {
                message_id, reason, ..
            } => Some(Self::AppInvalidated {
                message: message_id.clone(),
                reason: *reason,
            }),
            GroupEvent::CommitRolledBack {
                invalidated_commit_id,
                ..
            } => Some(Self::CommitRolledBack {
                commit: invalidated_commit_id.clone(),
            }),
            GroupEvent::GroupStateInvalidated {
                invalidated_commit_id,
                ..
            } => Some(Self::GroupStateInvalidated {
                commit: invalidated_commit_id.clone(),
            }),
            _ => None,
        }
    }
}

/// Session-owned capture of the engine facts the scenario-input ledger
/// consumes. In-memory and incarnation-local like the decision capture.
#[derive(Debug, Default)]
pub(crate) struct ConformanceInputCapture {
    ingest: Option<Result<IngestOutcome, ()>>,
    events: Vec<ConformanceInputEvent>,
}

impl ConformanceInputCapture {
    /// Record the engine's raw answer to the latest transport ingest.
    pub(crate) fn note_ingest(&mut self, result: &Result<IngestOutcome, EngineError>) {
        self.ingest = Some(result.as_ref().map_err(|_| ()).cloned());
    }

    /// Record the ledger-relevant subset of a drained engine event batch.
    pub(crate) fn note_events(&mut self, events: &[GroupEvent]) {
        self.events
            .extend(events.iter().filter_map(ConformanceInputEvent::project));
    }
}

/// Engine audit recorder retaining only convergence decisions.
pub(crate) struct ConformanceDecisionRecorder {
    capture: ConformanceDecisionCapture,
}

impl ForensicRecorder for ConformanceDecisionRecorder {
    fn record(&self, record: AuditRecord) {
        if matches!(&record.kind, AuditEventKind::ConvergenceDecision { .. }) {
            self.capture.push(record.kind);
        }
    }
}

impl Session {
    /// Exact canonical protocol state for one group, or `None` when this
    /// device holds no readable copy. A quarantined or undecodable copy is
    /// record-only and returns `None` rather than fabricating live state.
    /// Terminal disband evidence is authentic protocol state, so a disbanded
    /// copy may still answer [`ConformanceCanonicalStateSnapshot::Disbanded`].
    ///
    /// The live variant carries the SHA-256 of the canonical TLS-serialized
    /// MLS `GroupContext` and the domain-separated commitment to
    /// `MLS-Exporter("marmot", "convergence-conformance-v1", 32)`. The raw
    /// exporter secret never crosses this surface.
    ///
    /// # Errors
    /// [`SessionError`] for storage or engine failures.
    pub fn conformance_canonical_state_snapshot(
        &self,
        group: &GroupId,
    ) -> Result<Option<ConformanceCanonicalStateSnapshot>, SessionError> {
        if !self.conformance_readable(group)? {
            return Ok(None);
        }
        self.engine
            .conformance_canonical_state_snapshot(&engine_gid(group))
            .map(Some)
            .map_err(session_engine_error)
    }

    /// Aggregate convergence work outstanding in one group, or `None` when
    /// this device holds no readable copy. Like the canonical read, only a
    /// missing or quarantined copy is refused: a disbanded copy is settled
    /// terminal lifecycle state the engine seam answers without pending
    /// convergence inputs.
    ///
    /// # Errors
    /// [`SessionError`] for storage or engine failures.
    pub fn conformance_pending_work_snapshot(
        &self,
        group: &GroupId,
    ) -> Result<Option<ConformancePendingWorkSnapshot>, SessionError> {
        if !self.conformance_readable(group)? {
            return Ok(None);
        }
        self.engine
            .conformance_pending_work_snapshot(&engine_gid(group))
            .map(Some)
            .map_err(session_engine_error)
    }

    /// Sanitized structural convergence progress for one group, or `None`
    /// when this device holds no readable copy. Refuses exactly what
    /// [`Self::conformance_pending_work_snapshot`] refuses.
    ///
    /// # Errors
    /// [`SessionError`] for storage or engine failures.
    pub fn conformance_structural_progress_snapshot(
        &self,
        group: &GroupId,
    ) -> Result<Option<ConformanceStructuralProgressSnapshot>, SessionError> {
        if !self.conformance_readable(group)? {
            return Ok(None);
        }
        self.engine
            .conformance_structural_progress_snapshot(&engine_gid(group))
            .map(Some)
            .map_err(session_engine_error)
    }

    /// Whether the exact reads may consult the engine for `group`: a stored
    /// copy that is not quarantined. The engine's own liveness gate
    /// (`ensure_group_live`) refuses quarantined and unhydrated groups but
    /// answers disbanded terminal state, so a record-only disbanded copy
    /// passes through while a quarantined one is never presented as state.
    fn conformance_readable(&self, group: &GroupId) -> Result<bool, SessionError> {
        Ok(self
            .group(group)?
            .is_some_and(|snapshot| snapshot.access != GroupAccess::Quarantined))
    }

    /// The engine's raw outcome for the most recent transport event this
    /// session handed to the engine, taken once. `Err(())` is an engine
    /// error; `None` when no ingest reached the engine since the last take
    /// (a rejected signature or encoding never does).
    pub const fn take_conformance_ingest_outcome(&mut self) -> Option<Result<IngestOutcome, ()>> {
        self.conformance_inputs.ingest.take()
    }

    /// Drain the ledger-relevant engine events observed by
    /// [`Self::drain_events`] since the last drain, oldest first.
    pub fn drain_conformance_input_events(&mut self) -> Vec<ConformanceInputEvent> {
        std::mem::take(&mut self.conformance_inputs.events)
    }

    /// The durable state of the first stored message found under any of
    /// `aliases`, or `None` when no row exists (the pinned engine's
    /// `conformance_message_state`).
    ///
    /// # Errors
    /// [`SessionError`] for storage failures.
    pub fn conformance_message_state(
        &self,
        aliases: &[MessageId],
    ) -> Result<Option<MessageState>, SessionError> {
        self.engine
            .conformance_message_state(aliases)
            .map_err(session_engine_error)
    }

    /// The transport id and, when it differs, the content-derived id under
    /// which this device stores a locally produced message (the pinned
    /// engine's `conformance_message_aliases`).
    ///
    /// # Errors
    /// [`SessionError`] when no row exists under `transport` or storage
    /// fails.
    pub fn conformance_message_aliases(
        &self,
        transport: &EventId,
    ) -> Result<Vec<MessageId>, SessionError> {
        self.engine
            .conformance_message_aliases(&MessageId::new(transport.0.to_vec()))
            .map_err(session_engine_error)
    }

    /// The inner application event id a staged application-message outbound
    /// carries, or `None` when `outbound` is not a stored application
    /// message — the correlation a regenerated queued send needs.
    ///
    /// # Errors
    /// [`SessionError`] for storage failures.
    pub fn conformance_outbound_app_event_id(
        &self,
        outbound: &OutboundId,
    ) -> Result<Option<String>, SessionError> {
        for fanout in self
            .engine
            .outbound_fanouts()
            .map_err(session_engine_error)?
        {
            if outbound_id_of(fanout.message_id())? == *outbound {
                return Ok(fanout
                    .application_message()
                    .map(|application| application.app_event_id.clone()));
            }
        }
        Ok(None)
    }

    /// Drain convergence decisions captured since the last drain, oldest
    /// first. The events contain only the pinned engine's privacy-safe
    /// hashes, counts, epochs, rule names, and error tags.
    #[must_use]
    pub fn drain_conformance_decisions(&self) -> Vec<AuditEventKind> {
        self.conformance_decisions.drain()
    }

    /// Clear captured convergence decisions without returning them.
    pub fn clear_conformance_decisions(&self) {
        self.conformance_decisions.clear();
    }
}
