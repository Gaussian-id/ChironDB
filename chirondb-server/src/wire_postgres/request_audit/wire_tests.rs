//! End-to-end acknowledgement of pgwire request envelopes. Each scenario runs
//! in a child process with `pause:audit.before_group_sync` armed, so the
//! audit group committer holds its first fsync until the test releases it.
//! A response that arrives while the sync is held waited for no fsync.
use super::super::{AuthConfig, Db, PROTOCOL_V3, handle_connection};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

const CHILD: &str = "CHIRON_PGWIRE_ENVELOPE_CHILD";
const MODULE: &str = "wire_postgres::request_audit::wire_tests::";
const HELD: Duration = Duration::from_millis(400);
const REPLY: Duration = Duration::from_secs(10);
/// Received envelopes the parent's fixture setup leaves in the chain.
const SETUP_QUERIES: usize = 2;

type Message = (u8, Vec<u8>);

struct Client {
    writer: WriteHalf<DuplexStream>,
    messages: mpsc::UnboundedReceiver<Message>,
    handler: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn read_messages(mut reader: ReadHalf<DuplexStream>, sink: mpsc::UnboundedSender<Message>) {
    loop {
        let mut header = [0; 5];
        if reader.read_exact(&mut header).await.is_err() {
            return;
        }
        let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize - 4;
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).await.is_err() || sink.send((header[0], body)).is_err() {
            return;
        }
    }
}

impl Client {
    async fn connect(db: &Db, auth: AuthConfig, password: Option<&str>) -> Self {
        let (server, client) = tokio::io::duplex(1 << 20);
        let body = b"user\0reader\0database\0db\0\0";
        let mut prefix = [0; 8];
        prefix[..4].copy_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        prefix[4..].copy_from_slice(&PROTOCOL_V3.to_be_bytes());
        let handler = tokio::spawn(handle_connection(db.clone(), auth, server, prefix));
        let (reader, writer) = tokio::io::split(client);
        let (sink, messages) = mpsc::unbounded_channel();
        tokio::spawn(read_messages(reader, sink));
        let mut client = Self {
            writer,
            messages,
            handler,
        };
        client.writer.write_all(body).await.unwrap();
        if let Some(password) = password {
            assert_eq!(client.next().await.0, b'R');
            client.send(b'p', format!("{password}\0").as_bytes()).await;
        }
        client.ready().await.expect("startup completes");
        client
    }

    async fn send(&mut self, kind: u8, body: &[u8]) {
        let mut frame = vec![kind];
        frame.extend(((body.len() + 4) as u32).to_be_bytes());
        frame.extend(body);
        self.writer.write_all(&frame).await.unwrap();
    }

    async fn next(&mut self) -> Message {
        tokio::time::timeout(REPLY, self.messages.recv())
            .await
            .expect("server reply")
            .expect("connection open")
    }

    /// Every message up to and including ReadyForQuery.
    async fn ready(&mut self) -> Option<Vec<Message>> {
        let mut out = Vec::new();
        loop {
            let message = tokio::time::timeout(REPLY, self.messages.recv())
                .await
                .ok()??;
            let done = message.0 == b'Z';
            out.push(message);
            if done {
                return Some(out);
            }
        }
    }

    /// No byte of a response has left the server.
    fn nothing_yet(&mut self) -> bool {
        matches!(
            self.messages.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        )
    }

    async fn expect(&mut self, kind: u8) {
        assert_eq!(self.next().await.0, kind);
    }

    async fn query(&mut self, sql: &str) -> Vec<Message> {
        self.send(b'Q', format!("{sql}\0").as_bytes()).await;
        self.ready().await.expect("query completes")
    }

    async fn close(mut self) {
        self.send(b'X', &[]).await;
        self.handler.await.unwrap().unwrap();
    }
}

fn parse(sql: &str) -> Vec<u8> {
    let mut bytes = format!("\0{sql}\0").into_bytes();
    bytes.extend(0i16.to_be_bytes());
    bytes
}

/// Unnamed portal over the unnamed statement, no parameters, text results.
fn bind() -> Vec<u8> {
    let mut bytes = b"\0\0".to_vec();
    bytes.extend([0; 6]);
    bytes
}

fn has_sqlstate(messages: &[Message], sqlstate: &str) -> bool {
    let field = format!("C{sqlstate}\0");
    messages.iter().any(|(kind, body)| {
        *kind == b'E' && body.windows(field.len()).any(|w| w == field.as_bytes())
    })
}

fn kinds(messages: &[Message]) -> Vec<u8> {
    messages.iter().map(|message| message.0).collect()
}

/// A durable envelope wait blocks its Tokio worker (as the pre-change
/// synchronous append did); leave headroom for every concurrently held client.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(16)
        .enable_all()
        .build()
        .unwrap()
}

struct Child {
    data: PathBuf,
    marker: PathBuf,
    release: PathBuf,
}

impl Child {
    /// Wait until the group committer is parked before its first fsync.
    async fn sync_held(&self) {
        let deadline = Instant::now() + REPLY;
        while !self.marker.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(self.marker.exists(), "group sync never reached its pause");
        assert!(!self.release.exists());
    }

    fn release_sync(&self) {
        std::fs::write(&self.release, b"continue").unwrap();
    }

    fn envelopes(&self) -> Vec<serde_json::Value> {
        let text = std::fs::read_to_string(self.data.join("audit/audit.jsonl")).unwrap();
        crate::audit::verify_hash_chain(&self.data).unwrap();
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| row["outcome"] == "received")
            .collect()
    }
}

/// A failed assertion must not leave a handler parked in its audit wait:
/// runtime shutdown would join that worker forever. Held inside the future,
/// it releases the sync while unwinding, before the runtime is dropped.
struct ReleaseOnDrop(PathBuf);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.0, b"continue");
    }
}

/// Parent: build the fixture without failpoints, then rerun `test` in a child
/// with the group sync paused. Child: returns its paths.
fn paused_child(test: &str) -> Option<Child> {
    child_with(test, "pause:audit.before_group_sync")
}

fn child_with(test: &str, failpoint: &str) -> Option<Child> {
    if let Some(shared) = std::env::var_os(CHILD) {
        let shared = PathBuf::from(shared);
        return Some(Child {
            data: shared.join("data"),
            marker: shared.join("marker"),
            release: shared.join("release"),
        });
    }
    let scratch = tempfile::tempdir().unwrap();
    setup(&scratch.path().join("data"));
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("{MODULE}{test}"), "--nocapture"])
        .env(CHILD, scratch.path())
        .env("CHIRONDB_FAILPOINT", failpoint)
        .env("CHIRONDB_FAILPOINT_MARKER", scratch.path().join("marker"))
        .env("CHIRONDB_FAILPOINT_RELEASE", scratch.path().join("release"))
        .status()
        .unwrap();
    assert!(status.success(), "child scenario {test} failed");
    None
}

fn setup(data: &Path) {
    runtime().block_on(async {
        let db = Db::open(data).unwrap();
        let mut client = Client::connect(&db, AuthConfig::disabled(), None).await;
        for sql in [
            "CREATE TABLE items (id BIGINT PRIMARY KEY, v BIGINT NOT NULL)",
            "INSERT INTO items VALUES (1, 10), (2, 20)",
        ] {
            assert!(!kinds(&client.query(sql).await).contains(&b'E'), "{sql}");
        }
        client.close().await;
        drop(db);
    });
}

#[test]
fn grouped_read_query_is_answered_while_group_sync_is_held() {
    let Some(child) = paused_child("grouped_read_query_is_answered_while_group_sync_is_held")
    else {
        return;
    };
    runtime().block_on(async {
        let _release = ReleaseOnDrop(child.release.clone());
        let db = Db::open(&child.data).unwrap();
        assert_eq!(db.audit_read_ack(), crate::audit::ReadAck::Grouped);
        let mut client = Client::connect(&db, AuthConfig::disabled(), None).await;
        child.sync_held().await;
        client
            .send(b'Q', b"SELECT id, v FROM items WHERE id = 1\0")
            .await;
        let reply = tokio::time::timeout(Duration::from_secs(3), client.ready())
            .await
            .ok()
            .flatten();
        let reply = reply.expect("grouped read must not wait for the held group sync");
        assert_eq!(kinds(&reply), b"TDCZ");
        // Extended protocol: Describe executes the read, Execute publishes it.
        client
            .send(b'P', &parse("SELECT id, v FROM items WHERE id = 2"))
            .await;
        client.send(b'B', &bind()).await;
        client.send(b'D', b"P\0").await;
        client.send(b'E', b"\0\0\0\0\0").await;
        client.send(b'S', &[]).await;
        let described = tokio::time::timeout(Duration::from_secs(3), client.ready())
            .await
            .ok()
            .flatten()
            .expect("grouped Describe/Execute read must not wait");
        assert_eq!(kinds(&described), b"12TDCZ");
        // Execute without Describe runs the read itself.
        client
            .send(b'P', &parse("SELECT v FROM items WHERE id = 1"))
            .await;
        client.send(b'B', &bind()).await;
        client.send(b'E', b"\0\0\0\0\0").await;
        client.send(b'S', &[]).await;
        let executed = tokio::time::timeout(Duration::from_secs(3), client.ready())
            .await
            .ok()
            .flatten()
            .expect("grouped Execute read must not wait");
        assert_eq!(kinds(&executed), b"12TDCZ");
        assert!(!child.release.exists());
        // Released only now: every reply above waited for no audit fsync.
        child.release_sync();
        client.close().await;
        drop(db);
        let envelopes = child.envelopes();
        let operations = envelopes[SETUP_QUERIES..]
            .iter()
            .map(|row| row["operation"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            operations,
            [
                "pgwire_query",
                "pgwire_describe",
                "pgwire_execute",
                "pgwire_execute"
            ]
        );
        assert!(envelopes.iter().all(|row| row["transport"] == "pgwire"));
    });
}

#[test]
fn held_group_sync_withholds_every_response_that_is_not_a_successful_grouped_read() {
    let Some(child) = paused_child(
        "held_group_sync_withholds_every_response_that_is_not_a_successful_grouped_read",
    ) else {
        return;
    };
    runtime().block_on(async {
        let _release = ReleaseOnDrop(child.release.clone());
        let db = Db::open(&child.data).unwrap();
        assert_eq!(db.audit_read_ack(), crate::audit::ReadAck::Grouped);
        let key = format!("synthetic-{}", uuid::Uuid::new_v4());
        let read_only =
            AuthConfig::from_optional_key(Some(key.clone())).with_rbac(crate::rbac::RbacConfig {
                keys: vec![crate::rbac::ApiKeyEntry {
                    id: Some("read-only".into()),
                    key: key.clone(),
                    tenant_id: None,
                    role: crate::rbac::Role::ReadOnly,
                    allowed_collections: vec![],
                    max_collections: None,
                    capabilities: vec![],
                }],
            });
        let mut insert = Client::connect(&db, AuthConfig::disabled(), None).await;
        let mut failing = Client::connect(&db, AuthConfig::disabled(), None).await;
        let mut denied = Client::connect(&db, read_only, Some(&key)).await;
        let mut batch = Client::connect(&db, AuthConfig::disabled(), None).await;
        let mut extended = Client::connect(&db, AuthConfig::disabled(), None).await;
        let mut durable = Client::connect(&db, AuthConfig::disabled(), None).await;
        child.sync_held().await;

        // Parse/Bind carry no envelope and answer while the sync is held.
        extended
            .send(b'P', &parse("INSERT INTO items VALUES (4, 40)"))
            .await;
        extended.send(b'B', &bind()).await;
        extended.expect(b'1').await;
        extended.expect(b'2').await;

        // One case at a time, reads and refusals before any write, so no
        // case is withheld only because an earlier one holds engine state.
        let mut withheld = Vec::new();
        failing.send(b'Q', b"SELECT id FROM missing_table\0").await;
        tokio::time::sleep(HELD).await;
        withheld.push(("failing statement", failing.nothing_yet()));
        denied
            .send(b'Q', b"INSERT INTO items VALUES (5, 50)\0")
            .await;
        tokio::time::sleep(HELD).await;
        withheld.push(("authorization denial", denied.nothing_yet()));
        batch
            .send(
                b'Q',
                b"SELECT id FROM items WHERE id = 1; SELECT id FROM items WHERE id = 2\0",
            )
            .await;
        tokio::time::sleep(HELD).await;
        withheld.push(("multi-statement batch", batch.nothing_yet()));
        extended.send(b'E', b"\0\0\0\0\0").await;
        extended.send(b'S', &[]).await;
        tokio::time::sleep(HELD).await;
        withheld.push(("extended Execute insert", extended.nothing_yet()));
        insert
            .send(b'Q', b"INSERT INTO items VALUES (3, 30)\0")
            .await;
        tokio::time::sleep(HELD).await;
        withheld.push(("insert", insert.nothing_yet()));
        // Track A policy: a successful read waits under ReadAck::Durable.
        db.set_audit_read_ack(crate::audit::ReadAck::Durable);
        durable
            .send(b'Q', b"SELECT id, v FROM items WHERE id = 1\0")
            .await;
        tokio::time::sleep(HELD).await;
        withheld.push(("durable read", durable.nothing_yet()));
        child.release_sync();
        for (case, silent) in withheld {
            assert!(silent, "{case} answered before its envelope was durable");
        }

        let inserted = insert.ready().await.unwrap();
        assert_eq!(kinds(&inserted), b"CZ");
        let failed = failing.ready().await.unwrap();
        assert_eq!(kinds(&failed), b"EZ");
        assert!(has_sqlstate(&failed, "42P01"));
        let refused = denied.ready().await.unwrap();
        assert!(has_sqlstate(&refused, "42501"), "{refused:?}");
        assert_eq!(batch.ready().await.unwrap().last().unwrap().0, b'Z');
        assert_eq!(kinds(&extended.ready().await.unwrap()), b"CZ");
        assert_eq!(kinds(&durable.ready().await.unwrap()), b"TDCZ");
        for client in [insert, failing, denied, batch, extended, durable] {
            client.close().await;
        }
        drop(db);
        let envelopes = child.envelopes();
        // insert, failing, denied, batch (one Q each), extended E, durable Q.
        assert_eq!(envelopes.len(), SETUP_QUERIES + 6);
    });
}

#[test]
fn failed_group_sync_closes_grouped_reads_with_audit_unavailable() {
    let Some(child) = child_with(
        "failed_group_sync_closes_grouped_reads_with_audit_unavailable",
        "error:audit.before_group_sync",
    ) else {
        return;
    };
    runtime().block_on(async {
        let db = Db::open(&child.data).unwrap();
        assert_eq!(db.audit_read_ack(), crate::audit::ReadAck::Grouped);
        let mut client = Client::connect(&db, AuthConfig::disabled(), None).await;
        // The connection's grouped authentication record makes the
        // committer attempt (and fail) its first sync.
        let deadline = Instant::now() + REPLY;
        loop {
            client
                .send(b'Q', b"SELECT id, v FROM items WHERE id = 1\0")
                .await;
            let mut reply = Vec::new();
            while let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_secs(2), client.messages.recv()).await
            {
                let done = message.0 == b'Z';
                reply.push(message);
                if done {
                    break;
                }
            }
            if has_sqlstate(&reply, "58030") {
                assert!(reply.iter().all(|m| m.0 != b'D'), "rows after sync error");
                // The handler ends: the connection is closed after 58030.
                tokio::time::timeout(REPLY, client.handler)
                    .await
                    .expect("connection closes after 58030")
                    .unwrap()
                    .ok();
                break;
            }
            assert_eq!(kinds(&reply), b"TDCZ");
            assert!(Instant::now() < deadline, "sync error never surfaced");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
}
