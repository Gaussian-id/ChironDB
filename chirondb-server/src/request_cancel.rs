//! Request-scoped cancellation for blocking engine work.
//!
//! HTTP and gRPC drop a handler's future when the client disconnects or
//! cancels; ChironWire ends its connection task. Engine work runs on a
//! blocking thread that a dropped future cannot stop, so each request owns a
//! [`CancelOnDrop`] guard whose flag the engine polls cooperatively. An
//! optional budget raises the same flag when it expires.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chirondb_core::GaussError;

/// Raises its flag when dropped, i.e. when the request that owns it goes away.
pub(crate) struct CancelOnDrop(Arc<AtomicBool>);

impl CancelOnDrop {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Upper bound on a caller-supplied budget, so a typo cannot pin a worker.
pub(crate) const MAX_BUDGET: Duration = Duration::from_secs(600);

/// Runs `work` on a blocking thread with a cancellation flag that is raised
/// when the returned future is dropped or `budget` expires.
///
/// A result that is already final (for example a committed write) is always
/// returned as-is: the budget only turns into an error when the engine
/// actually stopped because of it.
pub(crate) async fn run_cancellable<T, F>(
    budget: Option<Duration>,
    work: F,
) -> chirondb_core::Result<T>
where
    F: FnOnce(Arc<AtomicBool>) -> chirondb_core::Result<T> + Send + 'static,
    T: Send + 'static,
{
    let guard = CancelOnDrop::new();
    let flag = guard.flag();
    let mut task = tokio::task::spawn_blocking({
        let flag = guard.flag();
        move || work(flag)
    });
    let joined = match budget {
        None => (&mut task).await,
        Some(budget) => {
            let budget = budget.min(MAX_BUDGET);
            tokio::select! {
                joined = &mut task => joined,
                () = tokio::time::sleep(budget) => {
                    flag.store(true, Ordering::Release);
                    let joined = task.await;
                    return match joined {
                        Ok(Ok(value)) => Ok(value),
                        Ok(Err(_)) => Err(budget_exceeded(budget)),
                        Err(error) => Err(worker_failed(error)),
                    };
                }
            }
        }
    };
    drop(guard);
    joined.map_err(worker_failed)?
}

fn budget_exceeded(budget: Duration) -> GaussError {
    GaussError::SqlLimitExceeded(format!(
        "{}{}; it was canceled and nothing was committed",
        chirondb_core::error::messages::REQUEST_BUDGET_PREFIX,
        budget.as_millis()
    ))
}

fn worker_failed(error: tokio::task::JoinError) -> GaussError {
    GaussError::Io(std::io::Error::other(format!(
        "request worker failed: {error}"
    )))
}

/// Parses a `budget_ms` value; zero means "no budget".
pub(crate) fn budget_from_millis(milliseconds: Option<u64>) -> Option<Duration> {
    milliseconds
        .filter(|milliseconds| *milliseconds > 0)
        .map(Duration::from_millis)
}

/// The deadline a gRPC client attached with the standard `grpc-timeout`
/// header (`<value><unit>`, unit one of H M S m u n).
pub(crate) fn grpc_timeout(metadata: &tonic::metadata::MetadataMap) -> Option<Duration> {
    let value = metadata.get("grpc-timeout")?.to_str().ok()?;
    let (digits, unit) = value.split_at(value.len().checked_sub(1)?);
    let amount = digits.parse::<u64>().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(amount.saturating_mul(3600)),
        "M" => Duration::from_secs(amount.saturating_mul(60)),
        "S" => Duration::from_secs(amount),
        "m" => Duration::from_millis(amount),
        "u" => Duration::from_micros(amount),
        "n" => Duration::from_nanos(amount),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn spin_until_cancelled(flag: &AtomicBool) -> chirondb_core::Result<&'static str> {
        let started = Instant::now();
        while !flag.load(Ordering::Acquire) {
            if started.elapsed() > Duration::from_secs(10) {
                return Ok("never cancelled");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Err(GaussError::InvalidRequest("query canceled".into()))
    }

    #[tokio::test]
    async fn budget_cancels_running_work_and_reports_the_budget() {
        let started = Instant::now();
        let error = run_cancellable(Some(Duration::from_millis(50)), |flag| {
            spin_until_cancelled(&flag)
        })
        .await
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(error.to_string().contains("budget_ms=50"), "{error}");
    }

    #[tokio::test]
    async fn finished_work_is_returned_even_when_the_budget_fires() {
        let value = run_cancellable(Some(Duration::from_millis(10)), |_flag| {
            std::thread::sleep(Duration::from_millis(50));
            Ok(7)
        })
        .await
        .unwrap();
        assert_eq!(value, 7);
    }

    #[tokio::test]
    async fn dropping_the_request_cancels_the_worker() {
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let request = tokio::spawn(run_cancellable(None, move |flag| {
            let outcome = spin_until_cancelled(&flag);
            observed_tx.send(outcome.is_err()).unwrap();
            outcome
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;
        request.abort();
        let cancelled = tokio::task::spawn_blocking(move || {
            observed_rx.recv_timeout(Duration::from_secs(5)).unwrap()
        })
        .await
        .unwrap();
        assert!(cancelled, "the blocking worker saw the dropped request");
    }

    #[test]
    fn grpc_timeout_header_units() {
        let mut metadata = tonic::metadata::MetadataMap::new();
        for (value, expected) in [
            ("250m", Duration::from_millis(250)),
            ("2S", Duration::from_secs(2)),
            ("1M", Duration::from_secs(60)),
            ("1500u", Duration::from_micros(1500)),
        ] {
            metadata.insert("grpc-timeout", value.parse().unwrap());
            assert_eq!(grpc_timeout(&metadata), Some(expected), "{value}");
        }
        metadata.insert("grpc-timeout", "x".parse().unwrap());
        assert_eq!(grpc_timeout(&metadata), None);
    }
}
