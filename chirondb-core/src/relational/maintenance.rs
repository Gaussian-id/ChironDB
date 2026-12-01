//! Temporarily quiesce checkpoint publication while Db freezes a content root.
//! Db holds its exclusive lifecycle gate, so no new SQL commit can schedule a
//! worker before this guard restores the previous cancellation state.
use super::*;

pub(crate) struct CheckpointPause {
    engine: Arc<RelationalEngine>,
    was_cancelled: bool,
}

impl RelationalEngine {
    /// Writers keep committing while a checkpoint runs: its install keeps the
    /// changes committed after its capture. Only when the live overlay reaches
    /// the high-water mark (`memory::checkpoint_high_water`), or the storage
    /// pool the checkpoint itself needs is under pressure
    /// (`memory::storage_under_checkpoint_pressure`), does a writer wait for
    /// the install to release memory.
    /// Reads and durable receipt replay bypass this.
    ///
    /// A writer that has to wait gives its SQL admission slot back for the
    /// wait, so readers and other requests are admitted meanwhile, and checks
    /// the headroom again once it is readmitted.
    pub(super) fn readmit_with_checkpoint_headroom(
        &self,
        mut admission: SqlAdmissionPermit<'static>,
    ) -> Result<SqlAdmissionPermit<'static>> {
        let deadline = Instant::now() + INTENT_WAIT_TIMEOUT;
        while !self.has_checkpoint_headroom() {
            drop(admission);
            self.wait_for_checkpoint_headroom(deadline)?;
            admission = SQL_ADMISSION.acquire()?;
        }
        Ok(admission)
    }

    fn checkpoint_in_flight(&self) -> bool {
        self.checkpoint_worker
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    fn has_checkpoint_headroom(&self) -> bool {
        if !self.checkpoint_in_flight() {
            self.pressure_checkpoint
                .store(false, AtomicOrdering::Release);
            // A checkpoint that ran out of memory left its overlay in place.
            // Growing it would make the next checkpoint need even more, and
            // past some size none fits: every retry of a refused writer would
            // then fail again. Run the checkpoint again first (transient
            // holders such as journal entries awaiting their markers are
            // released by then) and wait for it.
            return self.checkpoint_cancel.load(AtomicOrdering::Acquire)
                || !self.checkpoint_memory_failed.load(AtomicOrdering::Acquire)
                || self.state.read().retained_bytes() < memory::flush_threshold()
                || !self.start_pressure_checkpoint();
        }
        self.checkpoint_cancel.load(AtomicOrdering::Acquire)
            || (self.state.read().retained_bytes() < memory::checkpoint_high_water()
                && !memory::storage_under_checkpoint_pressure()
                && !self.pressure_checkpoint.load(AtomicOrdering::Acquire))
    }

    /// Commits start checkpoints only after they succeed. Committed overlay
    /// rows also stay charged to the storage pool, and one large commit
    /// briefly needs several times its write set there, so a client sending
    /// only large writes could fail forever below the retained-pool threshold
    /// with no checkpoint ever starting. A request that ran out of SQL memory
    /// therefore starts one when there is overlay to move to segments. The
    /// retry it is told to make waits for that checkpoint in
    /// `readmit_with_checkpoint_headroom`; retries that ran alongside it would
    /// take the memory the checkpoint needs and could make it fail.
    pub(super) fn relieve_memory_pressure(&self, error: GaussError) -> GaussError {
        if error.detail().code != "sql.resource_exhausted.memory_pressure"
            || self.checkpoint_cancel.load(AtomicOrdering::Acquire)
            || self.checkpoint_in_flight()
        {
            return error;
        }
        self.start_pressure_checkpoint();
        error
    }

    /// Start a checkpoint that writers wait for, when there is overlay to
    /// move to segments. Returns whether one was scheduled.
    fn start_pressure_checkpoint(&self) -> bool {
        let checkpoint = {
            let state = self.state.read();
            if !state
                .tables
                .values()
                .any(|table| table.rows.changed_row_ids().next().is_some())
            {
                return false;
            }
            match self.wal.lock() {
                Ok(wal) => wal
                    .len()
                    .and_then(|watermark| capture_relational_checkpoint(&state, watermark)),
                Err(_) => Err(GaussError::WalUnavailable(
                    "relational WAL lock poisoned".into(),
                )),
            }
        };
        self.pressure_checkpoint
            .store(true, AtomicOrdering::Release);
        self.checkpoint_after_commit(checkpoint, "memory pressure");
        true
    }

    fn wait_for_checkpoint_headroom(&self, deadline: Instant) -> Result<()> {
        loop {
            check_sql_cancelled()?;
            if self.has_checkpoint_headroom() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(GaussError::ResourceExhausted(
                    crate::error::messages::CHECKPOINT_MEMORY_PRESSURE.into(),
                ));
            }
            std::thread::sleep(SQL_WAIT_CHECK_INTERVAL);
        }
    }

    pub(super) fn drain_background_checkpoint(
        &self,
        mut checkpoint: CapturedRelationalCheckpoint,
        flush_threshold: u64,
    ) -> Result<()> {
        loop {
            self.publish_checkpoint(&checkpoint)?;
            let sequence = checkpoint.manifest.sequence;
            // Release captured roots before reserving the next projection.
            drop(checkpoint);
            check_sql_cancelled()?;
            checkpoint = {
                let state = self.state.read();
                if state.sequence <= sequence || state.retained_bytes() < flush_threshold {
                    return Ok(());
                }
                let watermark = self
                    .wal
                    .lock()
                    .map_err(|_| GaussError::WalUnavailable("relational WAL lock poisoned".into()))?
                    .len()?;
                capture_relational_checkpoint(&state, watermark)?
            };
            // A concurrent writer can make the first captured table root stale.
            // Keep draining pressure without requiring another admitted mutation.
        }
    }

    pub(crate) fn pause_checkpoints(self: &Arc<Self>) -> Result<CheckpointPause> {
        self.pause_checkpoints_until(Instant::now() + Duration::from_secs(300))
    }

    pub(crate) fn pause_checkpoints_until(
        self: &Arc<Self>,
        deadline: Instant,
    ) -> Result<CheckpointPause> {
        let guard = CheckpointPause {
            engine: Arc::clone(self),
            was_cancelled: self.checkpoint_cancel.swap(true, AtomicOrdering::AcqRel),
        };
        if !self.cancel_and_drain_checkpoint(deadline) {
            return Err(GaussError::WalUnavailable(
                "timed out quiescing relational checkpoints".into(),
            ));
        }
        Ok(guard)
    }

    pub(crate) fn ensure_restore_idle(&self) -> Result<()> {
        if !self.interactive.is_empty()? {
            return Err(GaussError::InvalidRequest(
                "restore requires all SQL transactions to end".into(),
            ));
        }
        Ok(())
    }
}

impl Drop for CheckpointPause {
    fn drop(&mut self) {
        self.engine
            .checkpoint_cancel
            .store(self.was_cancelled, AtomicOrdering::Release);
    }
}

#[cfg(all(test, feature = "fault-injection"))]
mod tests {
    use super::*;
    use crate::SqlStatementRequest;

    fn request(sql: &str) -> SqlExecutionRequest {
        SqlExecutionRequest {
            statements: vec![SqlStatementRequest {
                sql: sql.into(),
                parameters: vec![],
            }],
            idempotency_key: None,
            retry_id: None,
        }
    }

    fn schedule(engine: &RelationalEngine) {
        let captured = capture_relational_checkpoint(
            &engine.state.read(),
            engine.wal.lock().unwrap().len().unwrap(),
        );
        engine.checkpoint_after_commit(captured, "maintenance-test");
    }

    /// Writers keep committing below the high-water mark while a checkpoint
    /// is in flight; commit 384-row batches until the overlay reaches it.
    /// Returns the next free id.
    fn fill_to_high_water(engine: &RelationalEngine, mut next: i64) -> i64 {
        for _ in 0..256 {
            if engine.state.read().retained_bytes() >= memory::checkpoint_high_water() {
                return next;
            }
            let values = (next..next + 384)
                .map(|id| format!("({id},'{}')", "x".repeat(512)))
                .collect::<Vec<_>>()
                .join(",");
            let started = Instant::now();
            engine
                .execute(request(&format!("INSERT INTO items VALUES {values}")))
                .unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "a writer below the high-water mark waited for the checkpoint"
            );
            next += 384;
        }
        panic!("fixture never reached the checkpoint high-water mark");
    }

    fn pressured_checkpoint_writer(cancel_pending: bool) {
        let temp = tempfile::tempdir().unwrap();
        let total = memory::with_pool(16 * 1024 * 1024, |pool| {
            let engine =
                RelationalEngine::open(temp.path(), TransactionJournal::open(temp.path()).unwrap())
                    .unwrap();
            engine
                .execute(request(
                    "CREATE TABLE items (id BIGINT PRIMARY KEY, text TEXT)",
                ))
                .unwrap();
            engine.enable_background_checkpoints(Arc::new(()));
            let marker = temp.path().join("marker");
            let release = temp.path().join("release");
            let env = crate::failpoint::test_env(
                "pause:relational_checkpoint.after_segments",
                &marker,
                &release,
            );
            let values = (0..384)
                .map(|id| format!("({id},'{}')", "x".repeat(512)))
                .collect::<Vec<_>>()
                .join(",");
            let mut seed = request(&format!("INSERT INTO items VALUES {values}"));
            seed.idempotency_key = Some("pressure-seed".into());
            let first = engine.execute(seed.clone()).unwrap().response;
            assert!(first.committed, "durable ACK must not wait for checkpoint");
            let deadline = Instant::now() + Duration::from_secs(10);
            while !marker.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let reached = marker.exists();
            let total = fill_to_high_water(&engine, 384);
            let pressure = engine.state.read().retained_bytes() >= memory::checkpoint_high_water();
            let replay = engine.execute(seed).unwrap().response;
            let read = engine
                .execute(request("SELECT COUNT(*) FROM items"))
                .unwrap()
                .response;
            let sequence = engine.state.read().sequence;
            let watermark = engine.wal.lock().unwrap().len().unwrap();
            let cancellation = Arc::new(AtomicBool::new(false));
            let pending_cancel = Arc::clone(&cancellation);
            let pending_engine = Arc::clone(&engine);
            let (send, receive) = std::sync::mpsc::channel();
            let writer = std::thread::spawn(move || {
                memory::with_pool_handle(pool, |_| {
                    let result = pending_engine.execute_with_audit_cancellable(
                        request("INSERT INTO items VALUES (-1, 'next')"),
                        &AuditContext::embedded(),
                        pending_cancel,
                    );
                    send.send(result).unwrap();
                });
            });
            let early = receive.recv_timeout(Duration::from_millis(150)).ok();
            let was_waiting = early.is_none();
            let untouched = engine.state.read().sequence == sequence
                && engine.wal.lock().unwrap().len().unwrap() == watermark;
            let result = if cancel_pending {
                cancellation.store(true, AtomicOrdering::Release);
                early.or_else(|| receive.recv_timeout(Duration::from_secs(2)).ok())
            } else {
                fs::write(&release, b"continue").unwrap();
                early.or_else(|| receive.recv_timeout(Duration::from_secs(10)).ok())
            };
            // Always release the paused worker before any assertion can unwind.
            fs::write(&release, b"continue").unwrap();
            writer.join().unwrap();
            assert!(engine.cancel_and_drain_checkpoint(Instant::now() + Duration::from_secs(10)));
            drop(env);
            assert!(
                reached && pressure,
                "fixture did not pause a pressured checkpoint"
            );
            assert_eq!(replay.transaction_id, first.transaction_id);
            assert!(matches!(&read.results[0], SqlResult::Rows { rows, .. }
                if rows == &vec![vec![RelationalValue::Integer(total)]]));
            assert!(
                was_waiting && untouched,
                "new write bypassed checkpoint pressure"
            );
            let result = result.expect("pending writer did not finish");
            if cancel_pending {
                assert!(
                    result
                        .err()
                        .expect("write should cancel")
                        .to_string()
                        .contains("cancel")
                );
                assert_eq!(engine.state.read().sequence, sequence);
                assert_eq!(engine.wal.lock().unwrap().len().unwrap(), watermark);
            } else {
                assert!(result.unwrap().response.committed);
            }
            total
        });
        let reopened =
            RelationalEngine::open(temp.path(), TransactionJournal::open(temp.path()).unwrap())
                .unwrap();
        let count = reopened
            .execute(request("SELECT COUNT(*) FROM items"))
            .unwrap()
            .response;
        let expected = if cancel_pending { total } else { total + 1 };
        assert!(matches!(&count.results[0], SqlResult::Rows { rows, .. }
            if rows == &vec![vec![RelationalValue::Integer(expected)]]));
    }

    #[test]
    fn pressured_checkpoint_admits_reads_replays_and_releases_the_next_writer() {
        pressured_checkpoint_writer(false);
    }

    #[test]
    fn pressured_checkpoint_writer_cancels_before_any_commit() {
        pressured_checkpoint_writer(true);
    }

    /// Writers waiting for checkpoint headroom must not hold admission slots:
    /// with every slot's worth of writers waiting, a read is still admitted.
    #[test]
    fn writers_waiting_for_checkpoint_headroom_do_not_hold_admission() {
        let temp = tempfile::tempdir().unwrap();
        memory::with_pool(16 * 1024 * 1024, |pool| {
            let engine =
                RelationalEngine::open(temp.path(), TransactionJournal::open(temp.path()).unwrap())
                    .unwrap();
            engine
                .execute(request(
                    "CREATE TABLE items (id BIGINT PRIMARY KEY, text TEXT)",
                ))
                .unwrap();
            engine.enable_background_checkpoints(Arc::new(()));
            let marker = temp.path().join("marker");
            let release = temp.path().join("release");
            let env = crate::failpoint::test_env(
                "pause:relational_checkpoint.after_segments",
                &marker,
                &release,
            );
            let values = (0..384)
                .map(|id| format!("({id},'{}')", "x".repeat(512)))
                .collect::<Vec<_>>()
                .join(",");
            engine
                .execute(request(&format!("INSERT INTO items VALUES {values}")))
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !marker.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let reached = marker.exists();
            fill_to_high_water(&engine, 384);
            let pressure = engine.state.read().retained_bytes() >= memory::checkpoint_high_water();
            let slots = (SQL_ADMISSION.capacity / SQL_ADMISSION.reservation.max(1)) as usize;
            let (send, receive) = std::sync::mpsc::channel();
            let writers = (0..slots)
                .map(|writer| {
                    let engine = Arc::clone(&engine);
                    let send = send.clone();
                    let pool = Arc::clone(&pool);
                    std::thread::spawn(move || {
                        memory::with_pool_handle(pool, |_| {
                            let result = engine.execute(request(&format!(
                                "INSERT INTO items VALUES ({}, 'next')",
                                -1 - writer as i64
                            )));
                            send.send(result.map(|_| ())).unwrap();
                        });
                    })
                })
                .collect::<Vec<_>>();
            std::thread::sleep(Duration::from_millis(200));
            let writers_waiting = receive.try_recv().is_err();
            let (read_send, read_receive) = std::sync::mpsc::channel();
            let read_engine = Arc::clone(&engine);
            let read_pool = Arc::clone(&pool);
            let reader = std::thread::spawn(move || {
                memory::with_pool_handle(read_pool, |_| {
                    let result = read_engine.execute(request("SELECT COUNT(*) FROM items"));
                    read_send.send(result.map(|_| ())).unwrap();
                });
            });
            let read = read_receive.recv_timeout(Duration::from_secs(5));
            // Always release the paused worker before any assertion can unwind.
            fs::write(&release, b"continue").unwrap();
            for writer in writers {
                writer.join().unwrap();
            }
            reader.join().unwrap();
            assert!(engine.cancel_and_drain_checkpoint(Instant::now() + Duration::from_secs(10)));
            drop(env);
            assert!(
                reached && pressure,
                "fixture did not pause a pressured checkpoint"
            );
            assert!(
                writers_waiting,
                "writers did not wait for checkpoint headroom"
            );
            assert!(
                matches!(read, Ok(Ok(()))),
                "read was not admitted while writers waited: {read:?}"
            );
            for _ in 0..slots {
                receive
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap()
                    .unwrap();
            }
        });
    }

    #[test]
    fn stale_worker_drains_newer_overlay_without_another_successful_write() {
        let temp = tempfile::tempdir().unwrap();
        memory::with_pool(16 * 1024 * 1024, |_| {
            let journal = TransactionJournal::open(temp.path()).unwrap();
            let engine = RelationalEngine::open(temp.path(), journal).unwrap();
            engine
                .execute(request(
                    "CREATE TABLE items (id BIGINT PRIMARY KEY, text TEXT)",
                ))
                .unwrap();
            let insert = |first, end| {
                let values = (first..end)
                    .map(|id| format!("({id},'{}')", "x".repeat(512)))
                    .collect::<Vec<_>>()
                    .join(",");
                engine
                    .execute(request(&format!("INSERT INTO items VALUES {values}")))
                    .unwrap();
            };
            insert(0, 128);
            engine.enable_background_checkpoints(Arc::new(()));
            let marker = temp.path().join("marker");
            let release = temp.path().join("release");
            let env = crate::failpoint::test_env(
                "pause:relational_checkpoint.after_segments",
                &marker,
                &release,
            );
            schedule(&engine);
            let deadline = Instant::now() + Duration::from_secs(10);
            while !marker.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let reached = marker.exists();
            insert(128, 384);
            let sequence = engine.state.read().sequence;
            let pressure = engine.state.read().retained_bytes() >= memory::flush_threshold();
            fs::write(&release, b"continue").unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while engine
                .checkpoint_worker
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let published = read_relational_checkpoint(&engine.checkpoint_path)
                .unwrap()
                .map(|checkpoint| checkpoint.sequence);
            let installed = engine.state.read().tables["items"]
                .rows
                .installed_sequence();
            let drained = engine.state.read().retained_bytes() < memory::flush_threshold();
            assert!(engine.cancel_and_drain_checkpoint(Instant::now() + Duration::from_secs(10)));
            drop(env);
            assert!(reached, "worker did not reach the publication boundary");
            assert!(pressure, "fixture did not create retained overlay pressure");
            // The stale capture installs; the writes after it stay in the
            // overlay (durable in the WAL) unless they alone pass the threshold.
            assert!(
                published.is_some_and(|published| published <= sequence),
                "checkpoint was not published"
            );
            assert_eq!(installed, published, "stale checkpoint was not installed");
            assert!(drained, "stale checkpoint left overlays under pressure");
        });
        let journal = TransactionJournal::open(temp.path()).unwrap();
        let engine = RelationalEngine::open(temp.path(), journal).unwrap();
        let response = engine
            .execute(request("SELECT COUNT(*) FROM items"))
            .unwrap()
            .response;
        let SqlResult::Rows { rows, .. } = &response.results[0] else {
            panic!("count did not return rows");
        };
        assert_eq!(rows[0][0], RelationalValue::Integer(384));
    }

    #[test]
    fn checkpoint_pause_drains_worker_and_resumes_publication() {
        let temp = tempfile::tempdir().unwrap();
        let journal = TransactionJournal::open(temp.path()).unwrap();
        let engine = RelationalEngine::open(temp.path(), Arc::clone(&journal)).unwrap();
        engine.enable_background_checkpoints(Arc::new(()));
        let marker = temp.path().join("marker");
        let release = temp.path().join("release");
        let env = crate::failpoint::test_env(
            "pause:relational_checkpoint.after_segments",
            &marker,
            &release,
        );
        engine
            .execute(request("CREATE TABLE documents (id BIGINT PRIMARY KEY)"))
            .unwrap();
        schedule(&engine);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let reached = marker.exists();
        let (send, receive) = std::sync::mpsc::channel();
        let paused_engine = Arc::clone(&engine);
        let pausing =
            std::thread::spawn(move || send.send(paused_engine.pause_checkpoints()).unwrap());
        let drained_before_release = receive.recv_timeout(Duration::from_millis(100)).is_ok();
        fs::write(&release, b"continue").unwrap();
        pausing.join().unwrap();
        assert!(
            reached,
            "checkpoint worker did not reach its publication boundary"
        );
        assert!(
            !drained_before_release,
            "pause returned with an active checkpoint worker"
        );
        let pause = receive
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        drop(env);
        let before = read_relational_checkpoint(&engine.checkpoint_path)
            .unwrap()
            .map(|c| c.sequence);
        engine
            .execute(request("CREATE TABLE paused (id BIGINT PRIMARY KEY)"))
            .unwrap();
        schedule(&engine);
        assert_eq!(
            read_relational_checkpoint(&engine.checkpoint_path)
                .unwrap()
                .map(|c| c.sequence),
            before
        );
        drop(pause);
        engine
            .execute(request("CREATE TABLE resumed (id BIGINT PRIMARY KEY)"))
            .unwrap();
        schedule(&engine);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if read_relational_checkpoint(&engine.checkpoint_path)
                .unwrap()
                .is_some_and(|c| c.sequence == 3)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "checkpoint publication did not resume"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(engine.cancel_and_drain_checkpoint(Instant::now() + Duration::from_secs(10)));
        drop(engine);
        drop(journal);
        let journal = TransactionJournal::open(temp.path()).unwrap();
        let reopened = RelationalEngine::open(temp.path(), journal).unwrap();
        assert_eq!(reopened.table_definitions().len(), 3);
    }
}
