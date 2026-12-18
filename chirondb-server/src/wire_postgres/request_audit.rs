//! Request envelopes for legacy native SQL execution/publication.
//! A received envelope is not an authorization decision or a success outcome.
//!
//! The envelope of every `Q`, `D` and `E` frame is appended to the audit hash
//! chain before execution, without waiting. Its receipt is held by a
//! [`ResponseGate`] and settled before any byte of the frame's response leaves
//! the server: [`ResponseGate::acknowledge_read`] (grouped under
//! `ReadAck::Grouped`, durable otherwise) only when a handler has seen the
//! statement complete as a successful pure read; every other response waits
//! for the envelope's fsync in [`GatedWriter`]. Dropping an unsettled receipt
//! also waits.
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use tokio::io::AsyncWrite;

use crate::{Db, Result, audit::AuditReceipt, rbac::Permission};

#[derive(Debug, Default)]
enum Envelope {
    #[default]
    Settled,
    Pending(AuditReceipt),
    /// A settlement failed; the connection answers nothing but `58030`.
    Failed,
}

/// The audit receipt of the frame being answered, shared by the connection
/// loop (which records and may acknowledge it) and its [`GatedWriter`].
#[derive(Clone, Debug, Default)]
pub(super) struct ResponseGate(Arc<Mutex<Envelope>>);

impl ResponseGate {
    /// Append the frame's envelope before execution or cached publication.
    pub(super) fn record(&self, db: &Db, principal: &Permission, frame: u8) -> Result<()> {
        let operation = match frame {
            b'Q' => "pgwire_query",
            // Legacy Describe can execute a native read; Execute can publish it.
            b'D' => "pgwire_describe",
            b'E' => "pgwire_execute",
            _ => return Ok(()),
        };
        // A previous frame that published nothing still owes its durable wait.
        self.wait()?;
        let receipt = db.audit_request_received_deferred(
            operation,
            &crate::audit::AuditContext {
                principal_id: principal.id.clone(),
                tenant_id: principal.tenant_id.clone(),
                transport: "pgwire".to_string(),
                request_id: None,
            },
        )?;
        *self.lock() = Envelope::Pending(receipt);
        Ok(())
    }

    /// The statement completed as a successful pure read and nothing of its
    /// response has been written yet. Uses the writer's read acknowledgement
    /// (bounded, fail-closed grouping under `ReadAck::Grouped`). A failure
    /// makes the next response write emit `58030` and close the connection.
    pub(super) fn acknowledge_read(&self) {
        let mut envelope = self.lock();
        match std::mem::take(&mut *envelope) {
            Envelope::Pending(receipt) => {
                if receipt.acknowledge_read().is_err() {
                    *envelope = Envelope::Failed;
                }
            }
            // Settled stays settled; Failed stays failed.
            other => *envelope = other,
        }
    }

    /// Wait for the pending envelope's group fsync (the default for every
    /// response that was not acknowledged as a successful read).
    pub(super) fn wait(&self) -> Result<()> {
        let mut envelope = self.lock();
        let waited = match std::mem::take(&mut *envelope) {
            Envelope::Settled => Ok(()),
            Envelope::Pending(receipt) => receipt.wait(),
            Envelope::Failed => Err(crate::GaussError::AuditUnavailable(
                "request envelope acknowledgement failed".to_string(),
            )),
        };
        if waited.is_err() {
            *envelope = Envelope::Failed;
        }
        waited
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Envelope> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Native results a successful pure read may publish under grouped
/// acknowledgement: row sets and plans only, never a mutation or definition.
pub(super) fn pure_read_results(results: &[crate::SqlResult]) -> bool {
    !results.is_empty()
        && results.iter().all(|result| {
            matches!(
                result,
                crate::SqlResult::Rows { .. } | crate::SqlResult::Explain { .. }
            )
        })
}

/// Transport below the session writer. Before any response byte is written
/// or flushed it settles a still-pending envelope durably. After a failed
/// settlement it writes `FATAL 58030 audit unavailable` once and fails.
pub(super) struct GatedWriter<W> {
    inner: W,
    gate: ResponseGate,
    fatal: Option<(Vec<u8>, usize)>,
}

impl<W> GatedWriter<W> {
    pub(super) fn new(inner: W, gate: ResponseGate) -> Self {
        Self {
            inner,
            gate,
            fatal: None,
        }
    }
    pub(super) fn get_ref(&self) -> &W {
        &self.inner
    }
}

fn audit_unavailable_frame() -> Vec<u8> {
    let body = b"SFATAL\0VFATAL\0C58030\0Maudit unavailable\0\0";
    let mut frame = vec![b'E'];
    frame.extend(((body.len() + 4) as u32).to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

impl<W: AsyncWrite + Unpin> GatedWriter<W> {
    /// `Ready(Ok)` when the response may pass; otherwise drives the `58030`
    /// frame out and then reports the connection as failed.
    fn poll_gate(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fatal.is_none() && self.gate.wait().is_err() {
            self.fatal = Some((audit_unavailable_frame(), 0));
        }
        let Some((frame, written)) = self.fatal.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        while *written < frame.len() {
            let count = ready!(Pin::new(&mut self.inner).poll_write(cx, &frame[*written..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            *written += count;
        }
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        Poll::Ready(Err(io::Error::other("audit unavailable")))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for GatedWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_gate(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_gate(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_and_publication_frames_record_distinct_durable_envelopes() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let principal = Permission::unrestricted_for("reader");
        let gate = ResponseGate::default();
        // Each record settles the previous frame's envelope durably; the
        // final wait is the settlement every non-read response takes.
        for frame in [b'Q', b'D', b'E'] {
            gate.record(&db, &principal, frame).unwrap();
        }
        gate.wait().unwrap();
        let text = std::fs::read_to_string(directory.path().join("audit/audit.jsonl")).unwrap();
        let rows = text
            .lines()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 3);
        for (row, operation) in
            rows.iter()
                .zip(["pgwire_query", "pgwire_describe", "pgwire_execute"])
        {
            assert_eq!(row["operation"], operation);
            assert_eq!(row["outcome"], "received");
            assert_eq!(row["principal_id"], "reader");
            assert_eq!(row["transport"], "pgwire");
        }
        crate::audit::verify_hash_chain(directory.path()).unwrap();
    }

    #[test]
    fn control_frames_do_not_create_spurious_query_events() {
        let directory = tempfile::tempdir().unwrap();
        let db = Db::open(directory.path()).unwrap();
        let principal = Permission::unrestricted_for("reader");
        let gate = ResponseGate::default();
        for frame in [b'P', b'B', b'S', b'H', b'X'] {
            gate.record(&db, &principal, frame).unwrap();
        }
        assert!(matches!(*gate.lock(), Envelope::Settled));
        let path = directory.path().join("audit/audit.jsonl");
        assert!(!path.exists() || std::fs::read(path).unwrap().is_empty());
    }
}

#[cfg(all(test, feature = "fault-injection"))]
mod wire_tests;
