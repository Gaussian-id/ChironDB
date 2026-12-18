//! Mutable existence is exactly the unacknowledged tail of a pinned ledger.

use super::*;

impl MutableGraphState {
    pub(crate) fn contains_edge_id(&self, id: EdgeId) -> Result<bool> {
        if self.edge_ids.contains(id.raw()) {
            return Ok(true);
        }
        self.sealed_ledger.contains(id)
    }

    /// After a compacted ledger is attached: retire live retry records whose
    /// EdgeIds compaction physically removed, exactly as
    /// `GraphRecoveryControl::capture_compacted` did for the published
    /// catalog. Otherwise the next seal copies them into its catalog and
    /// recovery validation rejects that generation as corrupt.
    pub(crate) fn retire_compacted_idempotency(&mut self) -> Result<()> {
        let mut retired = Vec::new();
        for (key, result) in &self.idempotency {
            for id in &result.edge_ids {
                if !self.contains_edge_id(*id)? {
                    retired.push(key.clone());
                    break;
                }
            }
        }
        for key in retired {
            self.idempotency.remove(&key);
        }
        Ok(())
    }

    pub(super) fn attach_sealed_ledger(
        &mut self,
        pin: crate::graph_generation::ledger::SealedLedger,
    ) {
        // These are creation LSNs. A property update or pending promotion does
        // not recreate a key already covered by the published cut.
        self.edge_ids = self
            .persist_changes
            .ledger
            .keys()
            .map(|id| id.raw())
            .collect();
        self.sealed_ledger = pin;
    }

    #[cfg(test)]
    pub(crate) fn unsealed_ledger_keys(&self) -> u64 {
        self.edge_ids.len()
    }
}
