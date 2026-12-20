//! Read-only conformance observation behind the `testing` feature.
//!
//! The exact projection is owned by the pinned MDK engine's
//! `test-conformance-snapshot` seam: it TLS-serializes the canonical MLS
//! `GroupContext` for its SHA-256 and derives the adopted 32-byte conformance
//! exporter internally, publishing only the domain-separated commitment. This
//! module exposes that read through [`crate::Session`] without adding mutation
//! paths or exporting the raw secret. It also captures the engine's
//! privacy-safe convergence-decision audit events for the conformance harness.

use std::sync::{Arc, Mutex, PoisonError};

pub use cgka_engine::conformance_snapshot::{
    ConformanceCanonicalStateSnapshot, ConformancePendingWorkSnapshot,
    ConformanceStructuralProgressSnapshot,
};
pub use marmot_forensics::AuditEventKind;
use marmot_forensics::{AuditRecord, ForensicRecorder};

use crate::session::{Session, SessionError, engine_gid, session_engine_error};
use crate::{GroupAccess, GroupId};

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
