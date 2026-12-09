//! Bounded work admission. Strict callers retain their per-tenant quota;
//! elastic callers may borrow idle global slots, with least-active tenants
//! served first and FIFO order between equally active tenants.
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;

#[derive(Clone, Debug)]
pub(super) struct WorkLimiter {
    state: Arc<Mutex<WorkState>>,
    changed: Arc<Notify>,
    global_limit: usize,
    tenant_limit: usize,
}

#[derive(Debug, Default)]
struct WorkState {
    total: usize,
    per_tenant: HashMap<String, usize>,
    next_ticket: u64,
    waiting: VecDeque<(u64, String, Policy)>,
}

#[derive(Clone, Copy, Debug)]
enum Policy {
    Strict,
    BorrowIdle,
    /// Like `BorrowIdle`, but a slot beyond the strict quota is taken only
    /// when another global slot stays free for other tenants' strict calls.
    BorrowReserve,
}

#[derive(Debug)]
pub struct WorkPermit {
    state: Arc<Mutex<WorkState>>,
    changed: Arc<Notify>,
    tenant: String,
}

struct Queued {
    limiter: WorkLimiter,
    ticket: u64,
}

impl Default for WorkLimiter {
    fn default() -> Self {
        let global = chirondb_core::resource_profile::current().query_workers;
        Self::new(global, global.div_ceil(4).max(1))
    }
}

impl WorkLimiter {
    fn new(global_limit: usize, tenant_limit: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(WorkState::default())),
            changed: Arc::new(Notify::new()),
            global_limit,
            tenant_limit,
        }
    }

    fn available(&self, state: &WorkState, tenant: &str, policy: Policy) -> bool {
        let within_quota = state.per_tenant.get(tenant).copied().unwrap_or(0) < self.tenant_limit;
        // Drain borrowed slots so a strict request from this same principal
        // can reach its unchanged per-principal quota.
        let no_own_strict_waiter = || {
            !state
                .waiting
                .iter()
                .any(|(_, owner, policy)| owner == tenant && matches!(policy, Policy::Strict))
        };
        state.total < self.global_limit
            && match policy {
                Policy::Strict => within_quota,
                Policy::BorrowIdle => no_own_strict_waiter(),
                Policy::BorrowReserve => {
                    within_quota || (state.total + 1 < self.global_limit && no_own_strict_waiter())
                }
            }
    }

    fn first_eligible(&self, state: &WorkState) -> Option<u64> {
        state
            .waiting
            .iter()
            .filter(|(_, tenant, policy)| self.available(state, tenant, *policy))
            .min_by_key(|(ticket, tenant, _)| {
                (state.per_tenant.get(tenant).copied().unwrap_or(0), *ticket)
            })
            .map(|(ticket, _, _)| *ticket)
    }

    fn admit(&self, state: &mut WorkState, tenant: &str) -> WorkPermit {
        state.total += 1;
        *state.per_tenant.entry(tenant.to_owned()).or_default() += 1;
        WorkPermit {
            state: Arc::clone(&self.state),
            changed: Arc::clone(&self.changed),
            tenant: tenant.to_owned(),
        }
    }

    pub(super) fn try_acquire(&self, tenant: &str) -> Option<WorkPermit> {
        self.try_acquire_with_policy(tenant, Policy::Strict)
    }

    fn try_acquire_with_policy(&self, tenant: &str, policy: Policy) -> Option<WorkPermit> {
        let mut state = self.state.lock().ok()?;
        let active = state.per_tenant.get(tenant).copied().unwrap_or(0);
        let queued_has_priority = state.waiting.iter().any(|(_, owner, queued_policy)| {
            self.available(&state, owner, *queued_policy)
                && state.per_tenant.get(owner).copied().unwrap_or(0) <= active
        });
        if !self.available(&state, tenant, policy) || queued_has_priority {
            return None;
        }
        Some(self.admit(&mut state, tenant))
    }

    #[cfg(test)]
    pub(super) async fn acquire(&self, tenant: &str) -> Option<WorkPermit> {
        self.acquire_with_policy(tenant, Policy::Strict).await
    }

    pub(super) async fn acquire_borrowing(&self, tenant: &str) -> Option<WorkPermit> {
        self.acquire_with_policy(tenant, Policy::BorrowIdle).await
    }

    /// Borrowing that never takes the last free global slot beyond quota.
    pub(super) async fn acquire_borrowing_with_reserve(&self, tenant: &str) -> Option<WorkPermit> {
        self.acquire_with_policy(tenant, Policy::BorrowReserve)
            .await
    }

    async fn acquire_with_policy(&self, tenant: &str, policy: Policy) -> Option<WorkPermit> {
        if let Some(permit) = self.try_acquire_with_policy(tenant, policy) {
            return Some(permit);
        }
        let ticket = {
            let mut state = self.state.lock().ok()?;
            let capacity = self.global_limit.saturating_mul(8).max(8);
            let tenant_capacity = capacity.div_ceil(4).max(8);
            if state.waiting.len() >= capacity
                || state
                    .waiting
                    .iter()
                    .filter(|(_, owner, _)| owner == tenant)
                    .count()
                    >= tenant_capacity
            {
                return None;
            }
            let ticket = state.next_ticket;
            state.next_ticket = ticket.checked_add(1)?;
            state.waiting.push_back((ticket, tenant.to_owned(), policy));
            ticket
        };
        // A queued strict request makes its tenant's borrowers ineligible,
        // which can promote another sleeping waiter to first eligible.
        self.changed.notify_waiters();
        let _queued = Queued {
            limiter: self.clone(),
            ticket,
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                // Register before checking state so a released permit cannot
                // be lost between the check and the await.
                changed.as_mut().enable();
                {
                    let mut state = self.state.lock().ok()?;
                    if self.first_eligible(&state) == Some(ticket) {
                        state.waiting.retain(|(id, _, _)| *id != ticket);
                        let permit = self.admit(&mut state, tenant);
                        self.changed.notify_waiters();
                        return Some(permit);
                    }
                }
                changed.await;
            }
        })
        .await
        .ok()
        .flatten()
    }

    #[cfg(test)]
    pub(super) fn for_test(global: usize, tenant: usize) -> Self {
        Self::new(global, tenant)
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        if let Ok(mut state) = self.limiter.state.lock() {
            state
                .waiting
                .retain(|(ticket, _, _)| *ticket != self.ticket);
        }
        self.limiter.changed.notify_waiters();
    }
}

impl Drop for WorkPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.total = state.total.saturating_sub(1);
            if let Some(count) = state.per_tenant.get_mut(&self.tenant) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_tenant.remove(&self.tenant);
                }
            }
        }
        self.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn queued(limiter: &WorkLimiter, count: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while limiter.state.lock().unwrap().waiting.len() != count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn queued_tenant_keeps_its_quota_without_blocking_another_tenant() {
        let limiter = WorkLimiter::new(4, 1);
        let first = limiter.try_acquire("a").unwrap();
        let pending = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire("a").await })
        };
        queued(&limiter, 1).await;
        assert!(limiter.try_acquire("a").is_none());
        let other = limiter.try_acquire("b").unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 2);
        drop(first);
        let admitted = pending.await.unwrap().unwrap();
        assert_eq!(limiter.state.lock().unwrap().per_tenant["a"], 1);
        drop((admitted, other));
        assert_eq!(limiter.state.lock().unwrap().total, 0);
    }

    #[tokio::test]
    async fn bounded_queue_releases_canceled_waiters_and_does_not_allow_barging() {
        let limiter = WorkLimiter::new(4, 1);
        let first = limiter.try_acquire("a").unwrap();
        let mut pending = Vec::new();
        for _ in 0..8 {
            let limiter = limiter.clone();
            pending.push(tokio::spawn(async move { limiter.acquire("a").await }));
        }
        queued(&limiter, 8).await;
        assert!(limiter.acquire("a").await.is_none());
        for task in pending {
            task.abort();
            let _ = task.await;
        }
        queued(&limiter, 0).await;
        drop(first);
        assert!(limiter.try_acquire("a").is_some());
    }

    #[tokio::test]
    async fn canceled_request_retains_admission_until_blocking_commit_finishes() {
        let limiter = WorkLimiter::new(4, 1);
        let permit = Arc::new(limiter.try_acquire("a").unwrap());
        let retained = Arc::clone(&permit);
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, finish) = std::sync::mpsc::channel();
        let request = tokio::spawn(async move {
            let _request_permit = permit;
            tokio::task::spawn_blocking(move || {
                let _work = retained;
                entered.send(()).unwrap();
                finish.recv().unwrap();
            })
            .await
        });
        started.await.unwrap();
        request.abort();
        let _ = request.await;
        assert!(limiter.try_acquire("a").is_none());
        release.send(()).unwrap();
        assert!(limiter.acquire("a").await.is_some());
    }

    #[tokio::test]
    async fn elastic_search_borrows_only_within_global_limit_and_yields_to_other_tenants() {
        let limiter = WorkLimiter::new(4, 1);
        let mut active = Vec::new();
        for _ in 0..4 {
            active.push(limiter.acquire_borrowing("a").await.unwrap());
        }
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        let waiting_a = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("a").await })
        };
        queued(&limiter, 1).await;
        let waiting_b = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("b").await })
        };
        queued(&limiter, 2).await;
        drop(active.pop());
        let b = tokio::time::timeout(Duration::from_secs(2), waiting_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            !waiting_a.is_finished(),
            "borrower must yield to a tenant below its share"
        );
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        drop(b);
        let a = waiting_a.await.unwrap().unwrap();
        assert_eq!(limiter.state.lock().unwrap().per_tenant["a"], 4);
        drop((a, active));
        assert_eq!(limiter.state.lock().unwrap().total, 0);
    }

    #[tokio::test]
    async fn elastic_queue_stays_bounded_and_cancellation_unblocks_strict_callers() {
        let limiter = WorkLimiter::new(1, 1);
        let first = limiter.acquire_borrowing("a").await.unwrap();
        let mut pending = Vec::new();
        for _ in 0..8 {
            let limiter = limiter.clone();
            pending.push(tokio::spawn(
                async move { limiter.acquire_borrowing("a").await },
            ));
        }
        queued(&limiter, 8).await;
        assert!(limiter.acquire_borrowing("a").await.is_none());
        for task in pending {
            task.abort();
            let _ = task.await;
        }
        queued(&limiter, 0).await;
        drop(first);
        assert!(limiter.try_acquire("a").is_some());
    }

    #[tokio::test]
    async fn strict_tenant_cannot_be_starved_by_elastic_backlog() {
        let limiter = WorkLimiter::new(2, 1);
        let a1 = limiter.acquire_borrowing("a").await.unwrap();
        let a2 = limiter.acquire_borrowing("a").await.unwrap();
        let waiting_a = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("a").await })
        };
        queued(&limiter, 1).await;
        let waiting_b = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire("b").await })
        };
        queued(&limiter, 2).await;
        drop(a1);
        let b = tokio::time::timeout(Duration::from_secs(2), waiting_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!waiting_a.is_finished());
        drop(a2);
        let a = waiting_a.await.unwrap().unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 2);
        drop((a, b));
    }

    #[tokio::test]
    async fn borrowed_capacity_rebalances_between_backlogged_tenants_above_their_share() {
        let limiter = WorkLimiter::new(4, 1);
        let mut a = Vec::new();
        for _ in 0..3 {
            a.push(limiter.acquire_borrowing("a").await.unwrap());
        }
        let b1 = limiter.acquire_borrowing("b").await.unwrap();
        let waiting_a = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("a").await })
        };
        queued(&limiter, 1).await;
        let waiting_b = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("b").await })
        };
        queued(&limiter, 2).await;
        drop(a.pop());
        let b2 = tokio::time::timeout(Duration::from_secs(2), waiting_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!waiting_a.is_finished());
        assert_eq!(limiter.state.lock().unwrap().per_tenant["a"], 2);
        assert_eq!(limiter.state.lock().unwrap().per_tenant["b"], 2);
        drop(a.pop());
        let a3 = waiting_a.await.unwrap().unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        drop((a, a3, b1, b2));
    }

    #[tokio::test]
    async fn strict_sync_caller_can_take_idle_capacity_ahead_of_an_over_share_borrower() {
        let limiter = WorkLimiter::new(4, 1);
        let mut active = Vec::new();
        for _ in 0..4 {
            active.push(limiter.acquire_borrowing("a").await.unwrap());
        }
        let waiting_a = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("a").await })
        };
        queued(&limiter, 1).await;
        drop(active.pop());
        // Before the woken borrower polls, an under-share strict caller must
        // receive the same fair priority as an asynchronously queued caller.
        let b = limiter.try_acquire("b").unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        assert!(!waiting_a.is_finished());
        drop(active.pop());
        let a = waiting_a.await.unwrap().unwrap();
        drop((active, a, b));
    }

    #[tokio::test]
    async fn same_tenant_strict_request_drains_borrowed_slots_without_starvation() {
        let limiter = WorkLimiter::new(2, 1);
        let a1 = limiter.acquire_borrowing("a").await.unwrap();
        let a2 = limiter.acquire_borrowing("a").await.unwrap();
        let borrower = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("a").await })
        };
        queued(&limiter, 1).await;
        let strict = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire("a").await })
        };
        queued(&limiter, 2).await;
        drop(a1);
        tokio::task::yield_now().await;
        assert!(!borrower.is_finished());
        assert!(!strict.is_finished());
        assert_eq!(limiter.state.lock().unwrap().total, 1);
        drop(a2);
        let admitted = tokio::time::timeout(Duration::from_secs(2), strict)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(admitted);
        let borrowed = tokio::time::timeout(Duration::from_secs(2), borrower)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(borrowed);
        assert_eq!(limiter.state.lock().unwrap().total, 0);
    }

    #[tokio::test]
    async fn waiting_principal_gets_the_first_released_borrowed_slot() {
        // D1 bound: a principal below the borrower's share is admitted on the
        // first permit release; the borrower cannot take that slot first.
        let limiter = WorkLimiter::new(4, 1);
        let mut a = Vec::new();
        for _ in 0..4 {
            a.push(limiter.acquire_borrowing("a").await.unwrap());
        }
        let a_queued = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("a").await })
        };
        queued(&limiter, 1).await;
        let b_waiting = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("b").await })
        };
        queued(&limiter, 2).await;
        drop(a.pop());
        // Before B's task is polled, A must not barge into the freed slot by
        // any path: synchronous, elastic, or strict.
        assert!(
            limiter
                .try_acquire_with_policy("a", Policy::BorrowIdle)
                .is_none()
        );
        assert!(limiter.try_acquire("a").is_none());
        let barged = tokio::time::timeout(Duration::ZERO, limiter.acquire_borrowing("a")).await;
        assert!(barged.is_err());
        let b = tokio::time::timeout(Duration::from_secs(2), b_waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!a_queued.is_finished());
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        assert_eq!(limiter.state.lock().unwrap().per_tenant["a"], 3);
        drop(b);
        let a4 = a_queued.await.unwrap().unwrap();
        drop((a, a4));
        assert_eq!(limiter.state.lock().unwrap().total, 0);
    }

    #[tokio::test]
    async fn borrower_gets_no_new_slot_while_another_principal_waits() {
        let limiter = WorkLimiter::new(4, 1);
        let mut a = Vec::new();
        for _ in 0..4 {
            a.push(limiter.acquire_borrowing("a").await.unwrap());
        }
        let b_waiting = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire_borrowing("b").await })
        };
        queued(&limiter, 1).await;
        // Release two slots while B is still queued: A may take neither until
        // B has been served, then may borrow the remaining idle slot.
        drop(a.pop());
        drop(a.pop());
        assert!(
            limiter
                .try_acquire_with_policy("a", Policy::BorrowIdle)
                .is_none()
        );
        assert_eq!(limiter.state.lock().unwrap().total, 2);
        let b = tokio::time::timeout(Duration::from_secs(2), b_waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 3);
        let a3 = limiter
            .try_acquire_with_policy("a", Policy::BorrowIdle)
            .unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        drop((a, a3, b));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn global_limit_holds_under_concurrent_mixed_principals() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const GLOBAL: usize = 4;
        let limiter = WorkLimiter::new(GLOBAL, 1);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for worker in 0..24 {
            let (limiter, in_flight, peak) =
                (limiter.clone(), Arc::clone(&in_flight), Arc::clone(&peak));
            tasks.push(tokio::spawn(async move {
                let tenant = ["a", "b", "c"][worker % 3];
                let mut admitted = 0usize;
                for round in 0..50 {
                    let permit = match (worker + round) % 4 {
                        0 => limiter.acquire(tenant).await,
                        1 => limiter.acquire_borrowing_with_reserve(tenant).await,
                        _ => limiter.acquire_borrowing(tenant).await,
                    };
                    // Each worker has one outstanding request, below both
                    // queue caps, so a refusal here is a lost wakeup.
                    let permit = permit.expect("idle capacity left a waiter queued");
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    assert!(limiter.state.lock().unwrap().total <= GLOBAL);
                    tokio::task::yield_now().await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    drop(permit);
                    admitted += 1;
                }
                admitted
            }));
        }
        let admitted = tokio::time::timeout(Duration::from_secs(10), async {
            let mut admitted = 0;
            for task in tasks {
                admitted += task.await.unwrap();
            }
            admitted
        })
        .await
        .expect("admission stalled with idle capacity");
        assert_eq!(admitted, 24 * 50);
        assert!(peak.load(Ordering::SeqCst) <= GLOBAL);
        let state = limiter.state.lock().unwrap();
        assert_eq!((state.total, state.waiting.len()), (0, 0));
    }

    #[tokio::test]
    async fn reserve_borrowing_keeps_one_slot_free_and_quota_unaffected() {
        let limiter = WorkLimiter::new(4, 1);
        let mut a = Vec::new();
        for _ in 0..3 {
            a.push(
                limiter
                    .try_acquire_with_policy("a", Policy::BorrowReserve)
                    .unwrap(),
            );
        }
        assert!(
            limiter
                .try_acquire_with_policy("a", Policy::BorrowReserve)
                .is_none()
        );
        // The reserved slot is usable by another tenant's strict caller, and
        // a tenant within its own quota may still take the last slot.
        let b = limiter
            .try_acquire_with_policy("b", Policy::BorrowReserve)
            .unwrap();
        assert_eq!(limiter.state.lock().unwrap().total, 4);
        drop(b);
        assert!(limiter.try_acquire("b").is_some());
        drop(a);
        // Global 2 / tenant 1: no borrowing at all, quota slot still granted.
        let small = WorkLimiter::new(2, 1);
        let held = small
            .try_acquire_with_policy("a", Policy::BorrowReserve)
            .unwrap();
        assert!(
            small
                .try_acquire_with_policy("a", Policy::BorrowReserve)
                .is_none()
        );
        drop(held);
    }
}
