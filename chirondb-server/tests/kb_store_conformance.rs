//! Knowledge-base store conformance on ChironDB, over the loopback HTTP API.
//!
//! A retrieval application keeps its knowledge base (documents, chunks, entity graph) and
//! its memory (conversations, episodes) in a store and the original files on
//! disk. This suite runs the store operations that application performs,
//! with the data model it would use on ChironDB:
//!
//! - every record is a row in a native SQL table (stable text ids, UNIQUE
//!   dedup, `ON CONFLICT DO UPDATE` counters, graph edges as rows);
//! - `chunk_vec` holds a dense vector per embedded chunk, written only once
//!   the embedding exists;
//! - `chunk_text` is a text-only (`vector_dim` 0) collection with the English
//!   analyzer, so a chunk is searchable by words before it has a vector.
//!
//! `KB_STORE_SCALE=1` adds the 1,000-document / 50,000-chunk gate;
//! `KB_STORE_UNINDEXED=1` runs it without the chunk indexes.
use chirondb::{Db, RelationalValue, SqlResult, api};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;

const DIM: usize = 8;

struct Store {
    _data: TempDir,
    base: String,
    client: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Store {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Store {
    async fn start() -> Self {
        let data = TempDir::new().unwrap();
        let db = Db::open(data.path()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            api::serve_listener(db, listener).await.unwrap();
        });
        Self {
            _data: data,
            base: format!("http://{address}"),
            client: reqwest::Client::new(),
            server,
        }
    }

    async fn post(&self, path: &str, body: Value) -> (reqwest::StatusCode, Value) {
        let response = self
            .client
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn put(&self, path: &str, body: Value) -> Value {
        let response = self
            .client
            .put(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(
            response.status().is_success(),
            "{path}: {}",
            response.status()
        );
        response.json().await.unwrap()
    }

    /// One atomic SQL request; panics with the server message on failure.
    async fn sql(&self, statements: &[(&str, Vec<Value>)]) -> Vec<Value> {
        let (status, body) = self.try_sql(statements).await;
        assert!(status.is_success(), "{statements:?}: {body}");
        body["results"].as_array().unwrap().clone()
    }

    async fn try_sql(&self, statements: &[(&str, Vec<Value>)]) -> (reqwest::StatusCode, Value) {
        let statements = statements
            .iter()
            .map(|(sql, parameters)| json!({"sql": sql, "parameters": parameters}))
            .collect::<Vec<_>>();
        self.post("/v1/sql", json!({"statements": statements}))
            .await
    }

    async fn rows(&self, sql: &str, parameters: Vec<Value>) -> Vec<Vec<RelationalValue>> {
        let results = self.sql(&[(sql, parameters)]).await;
        let result: SqlResult = serde_json::from_value(results[0].clone()).unwrap();
        match result {
            SqlResult::Rows { rows, .. } => rows,
            other => panic!("{sql} returned {other:?}"),
        }
    }

    async fn affected(&self, sql: &str, parameters: Vec<Value>) -> u64 {
        let results = self.sql(&[(sql, parameters)]).await;
        match serde_json::from_value::<SqlResult>(results[0].clone()).unwrap() {
            SqlResult::Mutation { affected_rows } => affected_rows,
            other => panic!("{sql} returned {other:?}"),
        }
    }

    async fn text_search(&self, query: &str, kb: &str, k: usize) -> Vec<String> {
        let (status, body) = self
            .post(
                "/v1/collections/chunk_text/text_hybrid_search",
                json!({"query": query, "text_field": "text", "k": k, "filter": {"kb": kb}, "budget_ms": 2000}),
            )
            .await;
        assert!(status.is_success(), "{body}");
        hit_ids(&body)
    }

    async fn knn(&self, vector: &[f32], kb: &str, k: usize) -> Vec<String> {
        let (status, body) = self
            .post(
                "/v1/collections/chunk_vec/search",
                json!({"vector": vector, "k": k, "filter": {"kb": kb}}),
            )
            .await;
        assert!(status.is_success(), "{body}");
        hit_ids(&body)
    }

    async fn count(&self, collection: &str, filter: Value) -> u64 {
        let (status, body) = self
            .post(
                &format!("/v1/collections/{collection}/count"),
                json!({"filter": filter}),
            )
            .await;
        assert!(status.is_success(), "{body}");
        body["count"].as_u64().unwrap()
    }

    async fn delete_by_filter(&self, collection: &str, filter: Value) -> u64 {
        let (status, body) = self
            .post(
                &format!("/v1/collections/{collection}/points/delete/filter"),
                json!({"filter": filter}),
            )
            .await;
        assert!(status.is_success(), "{body}");
        body["deleted"].as_u64().unwrap()
    }
}

fn hit_ids(body: &Value) -> Vec<String> {
    body["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["id"].as_str().unwrap().to_string())
        .collect()
}

fn text(value: &str) -> Value {
    json!({"type": "text", "value": value})
}

fn integer(value: i64) -> Value {
    json!({"type": "integer", "value": value})
}

fn timestamp() -> Value {
    json!({"type": "timestamp_utc", "value": "2026-11-24T00:00:00Z"})
}

fn embedding(seed: usize) -> Vec<f32> {
    (0..DIM)
        .map(|i| ((seed * 31 + i * 7) % 17) as f32 / 17.0 + if i == seed % DIM { 1.0 } else { 0.0 })
        .collect()
}

const SCHEMA: &[&str] = &[
    "CREATE TABLE kb (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', \
     embedder TEXT, dims INTEGER, ontology JSONB, deleting BOOLEAN NOT NULL DEFAULT false, \
     created_at TIMESTAMP WITH TIME ZONE NOT NULL, updated_at TIMESTAMP WITH TIME ZONE NOT NULL)",
    "CREATE TABLE document (id TEXT PRIMARY KEY, kb TEXT NOT NULL REFERENCES kb(id), title TEXT NOT NULL, \
     filename TEXT NOT NULL, kind TEXT NOT NULL, bytes BIGINT NOT NULL, sha256 TEXT NOT NULL, path TEXT NOT NULL, \
     status TEXT NOT NULL, error TEXT, pages INTEGER, n_chunks INTEGER NOT NULL DEFAULT 0, \
     n_chars BIGINT NOT NULL DEFAULT 0, n_embedded INTEGER NOT NULL DEFAULT 0, n_graphed INTEGER NOT NULL DEFAULT 0, \
     created_at TIMESTAMP WITH TIME ZONE NOT NULL, updated_at TIMESTAMP WITH TIME ZONE NOT NULL, UNIQUE (kb, sha256))",
    "CREATE TABLE chunk (id TEXT PRIMARY KEY, kb TEXT NOT NULL, doc TEXT NOT NULL, ord INTEGER NOT NULL, \
     text TEXT NOT NULL, heading TEXT NOT NULL DEFAULT '', page INTEGER, chars INTEGER NOT NULL, \
     embedding vector(8), pieces BYTEA, search_text TEXT NOT NULL DEFAULT '', context TEXT NOT NULL DEFAULT '', \
     graph_done BOOLEAN NOT NULL DEFAULT false)",
    "CREATE TABLE entity (id TEXT PRIMARY KEY, kb TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, \
     type TEXT NOT NULL, mentions INTEGER NOT NULL DEFAULT 0, community INTEGER, UNIQUE (kb, key))",
    "CREATE TABLE mentions (chunk TEXT NOT NULL, entity TEXT NOT NULL, kb TEXT NOT NULL, PRIMARY KEY (chunk, entity))",
    "CREATE TABLE related (id TEXT PRIMARY KEY, kb TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, \
     predicate TEXT NOT NULL, weight INTEGER NOT NULL DEFAULT 0, quote TEXT NOT NULL DEFAULT '')",
    "CREATE TABLE related_evidence (rel TEXT NOT NULL, chunk TEXT NOT NULL, PRIMARY KEY (rel, chunk))",
    "CREATE TABLE community (id TEXT PRIMARY KEY, kb TEXT NOT NULL, n INTEGER NOT NULL, size INTEGER NOT NULL)",
    // The secondary indexes such an application declares on its store. Per-document and
    // per-base statements probe them instead of scanning every chunk.
    "CREATE INDEX document_kb ON document (kb)",
    "CREATE INDEX chunk_kb ON chunk (kb)",
    "CREATE INDEX chunk_doc ON chunk (doc)",
    "CREATE INDEX entity_kb ON entity (kb)",
    "CREATE INDEX mentions_kb ON mentions (kb)",
    "CREATE INDEX related_kb ON related (kb)",
    "CREATE INDEX community_kb ON community (kb)",
];

async fn create_schema(store: &Store) {
    // `KB_STORE_UNINDEXED=1` drops the chunk indexes: per-document totals
    // and deletes must still work on a large unindexed chunk table.
    let unindexed = std::env::var_os("KB_STORE_UNINDEXED").is_some();
    let statements = SCHEMA
        .iter()
        .filter(|sql| !(unindexed && sql.contains(" ON chunk ")))
        .map(|sql| (*sql, vec![]))
        .collect::<Vec<_>>();
    store.sql(&statements).await;
    store
        .post(
            "/v1/collections",
            json!({"name": "chunk_vec", "vector_dim": DIM, "metric": "cosine"}),
        )
        .await;
    let (status, body) = store
        .post(
            "/v1/collections",
            json!({"name": "chunk_text", "vector_dim": 0, "text_analyzer": "english"}),
        )
        .await;
    assert!(status.is_success(), "{body}");
}

async fn create_kb(store: &Store, id: &str, name: &str) {
    store
        .sql(&[(
            "INSERT INTO kb (id, name, created_at, updated_at) VALUES ($1, $2, $3, $3)",
            vec![text(id), text(name), timestamp()],
        )])
        .await;
}

/// `store_document` + `store_chunks`: one document row, chunk rows in
/// batches, and their text postings, before any embedding exists.
async fn ingest(store: &Store, kb: &str, doc: &str, sha: &str, chunks: &[String]) {
    store
        .sql(&[(
            "INSERT INTO document (id, kb, title, filename, kind, bytes, sha256, path, status, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, 'pdf', 1024, $5, $6, 'chunking', $7, $7)",
            vec![
                text(doc),
                text(kb),
                text(doc),
                text(&format!("{doc}.pdf")),
                text(sha),
                text(&format!("data/runtime/kb/{kb}/{sha}.pdf")),
                timestamp(),
            ],
        )])
        .await;
    for (batch_index, batch) in chunks.chunks(500).enumerate() {
        let mut sql =
            String::from("INSERT INTO chunk (id, kb, doc, ord, text, search_text, chars) VALUES ");
        let mut parameters = Vec::new();
        let mut points = Vec::new();
        for (offset, body) in batch.iter().enumerate() {
            let ord = batch_index * 500 + offset;
            let id = format!("{doc}-c{ord}");
            if offset > 0 {
                sql.push_str(", ");
            }
            let base = parameters.len();
            sql.push_str(&format!(
                "(${}, ${}, ${}, ${}, ${}, ${}, ${})",
                base + 1,
                base + 2,
                base + 3,
                base + 4,
                base + 5,
                base + 6,
                base + 7
            ));
            parameters.extend([
                text(&id),
                text(kb),
                text(doc),
                integer(ord as i64),
                text(body),
                text(&body.to_lowercase()),
                integer(body.chars().count() as i64),
            ]);
            points.push(
                json!({"id": id, "vector": [], "payload": {"text": body, "kb": kb, "doc": doc}}),
            );
        }
        store.sql(&[(&sql, parameters)]).await;
        store
            .put(
                "/v1/collections/chunk_text/points",
                json!({"points": points, "wait": true}),
            )
            .await;
    }
    store
        .sql(&[(
            "UPDATE document SET n_chunks = $1, n_chars = (SELECT SUM(chars) FROM chunk WHERE doc = $2), status = 'embedding' WHERE id = $2",
            vec![integer(chunks.len() as i64), text(doc)],
        )])
        .await;
}

/// `store_vectors`: the slow lane embeds 8-64 chunks at a time.
async fn embed(store: &Store, kb: &str, doc: &str, ords: std::ops::Range<usize>) {
    let points = ords
        .clone()
        .map(|ord| {
            json!({"id": format!("{doc}-c{ord}"), "vector": embedding(ord), "payload": {"kb": kb, "doc": doc}})
        })
        .collect::<Vec<_>>();
    store
        .put(
            "/v1/collections/chunk_vec/points",
            json!({"points": points, "wait": true}),
        )
        .await;
    store
        .sql(&[(
            "UPDATE document SET n_embedded = n_embedded + $1 WHERE id = $2",
            vec![integer(ords.len() as i64), text(doc)],
        )])
        .await;
}

#[tokio::test]
async fn kb_store_operations() {
    let store = Store::start().await;
    create_schema(&store).await;
    create_kb(&store, "kb1", "Handbook").await;
    create_kb(&store, "kb2", "Policies").await;
    // Base names are unique case-insensitively in the application check.
    assert_eq!(
        store
            .rows(
                "SELECT id FROM kb WHERE lower(name) = lower($1)",
                vec![text("HANDBOOK")]
            )
            .await,
        [vec![RelationalValue::Text("kb1".into())]]
    );

    let chunks = (0..1200)
        .map(|i| {
            format!("Section {i}: the refund policy covers damaged items and returns number {i}")
        })
        .collect::<Vec<_>>();
    ingest(&store, "kb1", "d1", "sha-a", &chunks).await;
    ingest(
        &store,
        "kb2",
        "d2",
        "sha-b",
        &["Shipping times for kb2 orders".to_string()],
    )
    .await;
    // FR-K04: (kb, sha256) dedup.
    let (status, _) = store
        .try_sql(&[(
            "INSERT INTO document (id, kb, title, filename, kind, bytes, sha256, path, status, created_at, updated_at) \
             VALUES ('dup', 'kb1', 't', 'f', 'pdf', 1, 'sha-a', '/x', 'queued', $1, $1)",
            vec![timestamp()],
        )])
        .await;
    assert!(status.is_client_error());
    assert_eq!(
        store
            .rows(
                "SELECT id, status FROM document WHERE kb = $1 AND sha256 = $2",
                vec![text("kb1"), text("sha-a")]
            )
            .await,
        [vec![
            RelationalValue::Text("d1".into()),
            RelationalValue::Text("embedding".into())
        ]]
    );

    // A chunk is searchable by words before it has any vector; English
    // stemming lets "refunds" find "refund".
    let found = store
        .text_search("refunds for damaged item 7", "kb1", 5)
        .await;
    assert_eq!(found.len(), 5);
    assert!(found.contains(&"d1-c7".to_string()), "{found:?}");
    assert!(store.text_search("refund", "kb2", 5).await.is_empty());

    for start in (0..1200).step_by(64) {
        embed(&store, "kb1", "d1", start..(start + 64).min(1200)).await;
    }
    embed(&store, "kb2", "d2", 0..1).await;
    assert_eq!(
        store
            .rows(
                "SELECT n_chunks, n_embedded FROM document WHERE id = 'd1'",
                vec![]
            )
            .await,
        [vec![
            RelationalValue::Integer(1200),
            RelationalValue::Integer(1200)
        ]]
    );
    // Filtered kNN serves only the base asked for.
    let near = store.knn(&embedding(9), "kb1", 10).await;
    assert_eq!(near.len(), 10);
    assert!(near.iter().all(|id| id.starts_with("d1-")));
    assert_eq!(store.knn(&embedding(9), "kb2", 10).await, ["d2-c0"]);

    // unfinished_documents and list_kbs in one query each.
    assert_eq!(
        store
            .rows(
                "SELECT id FROM document WHERE status NOT IN ('ready', 'failed') ORDER BY id",
                vec![]
            )
            .await
            .len(),
        2
    );
    let listed = store
        .rows(
            "SELECT k.id, k.name, COUNT(d.id) AS documents, COALESCE(SUM(d.n_chunks), 0) AS chunks \
             FROM kb k LEFT JOIN document d ON d.kb = k.id WHERE k.deleting = false GROUP BY k.id, k.name ORDER BY k.id",
            vec![],
        )
        .await;
    assert_eq!(
        listed[0][2..],
        [RelationalValue::Integer(1), RelationalValue::Integer(1200)]
    );
    assert_eq!(
        listed[1][2..],
        [RelationalValue::Integer(1), RelationalValue::Integer(1)]
    );

    // store_extraction: entities, mentions and a weighted edge with evidence,
    // replayed twice as the slow lane would after a retry.
    for chunk in ["d1-c0", "d1-c1"] {
        store
            .sql(&[
                (
                    "INSERT INTO entity (id, kb, key, name, type) VALUES ('e1','kb1','alice','Alice','Person'), \
                     ('e2','kb1','acme','Acme','Org') ON CONFLICT (id) DO UPDATE SET mentions = entity.mentions + 1",
                    vec![],
                ),
                (
                    "INSERT INTO mentions (chunk, entity, kb) VALUES ($1,'e1','kb1'), ($1,'e2','kb1') ON CONFLICT DO NOTHING",
                    vec![text(chunk)],
                ),
                (
                    "INSERT INTO related (id, kb, src, dst, predicate, weight, quote) \
                     VALUES ('r1','kb1','e1','e2','works_at',1,'Alice works at Acme') \
                     ON CONFLICT (id) DO UPDATE SET weight = related.weight + 1",
                    vec![],
                ),
                (
                    "INSERT INTO related_evidence (rel, chunk) VALUES ('r1', $1) ON CONFLICT DO NOTHING",
                    vec![text(chunk)],
                ),
                ("UPDATE chunk SET graph_done = true WHERE id = $1", vec![text(chunk)]),
            ])
            .await;
    }
    store
        .sql(&[(
            "INSERT INTO entity (id, kb, key, name, type) VALUES ('e3','kb1','orphan','Orphan','Thing')",
            vec![],
        )])
        .await;
    // facts_for: edges touching a seed set, strongest first, with names.
    let facts = store
        .rows(
            "SELECT r.id, s.name, t.name, r.predicate, r.weight FROM related r \
             JOIN entity s ON s.id = r.src JOIN entity t ON t.id = r.dst \
             WHERE r.kb = $1 AND (r.src IN ('e1') OR r.dst IN ('e1')) ORDER BY r.weight DESC LIMIT 200",
            vec![text("kb1")],
        )
        .await;
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0][4], RelationalValue::Integer(2));

    // prune_graph after a chunk disappears.
    store
        .affected("DELETE FROM chunk WHERE id = 'd1-c1'", vec![])
        .await;
    assert_eq!(
        store
            .affected(
                "DELETE FROM related_evidence WHERE chunk NOT IN (SELECT id FROM chunk)",
                vec![]
            )
            .await,
        1
    );
    assert_eq!(
        store
            .affected(
                "DELETE FROM mentions WHERE chunk NOT IN (SELECT id FROM chunk)",
                vec![]
            )
            .await,
        2
    );
    let orphans = store
        .rows(
            "SELECT e.id FROM entity e LEFT JOIN mentions m ON m.entity = e.id WHERE e.kb = 'kb1' AND m.entity IS NULL",
            vec![],
        )
        .await;
    assert_eq!(orphans, [vec![RelationalValue::Text("e3".into())]]);
    assert_eq!(
        store
            .affected(
                "DELETE FROM entity WHERE kb = 'kb1' AND id NOT IN (SELECT entity FROM mentions)",
                vec![]
            )
            .await,
        1
    );

    // clear_vectors (re-embed with another model) then finish_delete_kb in
    // bounded batches; NFR-K15: nothing deleted is ever served again.
    assert_eq!(
        store
            .delete_by_filter("chunk_vec", json!({"kb": "kb1"}))
            .await,
        1200
    );
    assert!(store.knn(&embedding(9), "kb1", 10).await.is_empty());
    store
        .affected("UPDATE kb SET deleting = true WHERE id = 'kb1'", vec![])
        .await;
    let mut batches = 0;
    loop {
        let removed = store
            .affected(
                "DELETE FROM chunk WHERE id IN (SELECT id FROM chunk WHERE kb = $1 LIMIT 500)",
                vec![text("kb1")],
            )
            .await;
        if removed == 0 {
            break;
        }
        batches += 1;
    }
    assert_eq!(batches, 3);
    store
        .delete_by_filter("chunk_text", json!({"kb": "kb1"}))
        .await;
    store
        .sql(&[
            ("DELETE FROM related_evidence WHERE rel IN (SELECT id FROM related WHERE kb = 'kb1')", vec![]),
            ("DELETE FROM related WHERE kb = 'kb1'", vec![]),
            ("DELETE FROM mentions WHERE kb = 'kb1'", vec![]),
            ("DELETE FROM entity WHERE kb = 'kb1'", vec![]),
            ("DELETE FROM document WHERE kb = 'kb1'", vec![]),
            ("DELETE FROM kb WHERE id = 'kb1'", vec![]),
        ])
        .await;
    assert!(store.text_search("refund", "kb1", 10).await.is_empty());
    assert_eq!(store.count("chunk_text", json!({"kb": "kb1"})).await, 0);
    assert_eq!(store.count("chunk_text", json!({"kb": "kb2"})).await, 1);
    assert_eq!(
        store.rows("SELECT COUNT(*) FROM chunk", vec![]).await,
        [vec![RelationalValue::Integer(1)]]
    );
}

#[tokio::test]
async fn memory_store_operations() {
    let store = Store::start().await;
    store
        .sql(&[
            (
                "CREATE TABLE conversation (id TEXT PRIMARY KEY, title TEXT NOT NULL, created_at TIMESTAMP WITH TIME ZONE NOT NULL, \
                 updated_at TIMESTAMP WITH TIME ZONE NOT NULL)",
                vec![],
            ),
            (
                "CREATE TABLE message (id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, conversation TEXT NOT NULL \
                 REFERENCES conversation(id) ON DELETE CASCADE, role TEXT NOT NULL, content TEXT NOT NULL, \
                 created_at TIMESTAMP WITH TIME ZONE NOT NULL)",
                vec![],
            ),
            (
                "CREATE TABLE mem_file (path TEXT PRIMARY KEY, body TEXT NOT NULL, access_count INTEGER NOT NULL DEFAULT 0, \
                 updated_at TIMESTAMP WITH TIME ZONE NOT NULL)",
                vec![],
            ),
            (
                "CREATE TABLE episode (id TEXT PRIMARY KEY, conversation TEXT NOT NULL, question TEXT NOT NULL, \
                 answer TEXT NOT NULL, created_at TIMESTAMP WITH TIME ZONE NOT NULL)",
                vec![],
            ),
        ])
        .await;
    store
        .post(
            "/v1/collections",
            json!({"name": "episode_text", "vector_dim": 0, "text_analyzer": "english"}),
        )
        .await;
    store
        .sql(&[
            (
                "INSERT INTO conversation VALUES ('c1', 'Refunds', $1, $1)",
                vec![timestamp()],
            ),
            (
                "INSERT INTO message (conversation, role, content, created_at) VALUES ('c1','user','How do refunds work?',$1), \
                 ('c1','assistant','Refunds are issued within 14 days.',$1)",
                vec![timestamp()],
            ),
            (
                "INSERT INTO mem_file VALUES ('/memory/prefs.md', 'Prefers short answers', 0, $1), \
                 ('/memory/projects/acme.md', 'Acme onboarding', 0, $1)",
                vec![timestamp()],
            ),
        ])
        .await;
    // Identity ids replace AUTOINCREMENT; RETURNING hands them back.
    let inserted = store
        .rows(
            "INSERT INTO message (conversation, role, content, created_at) VALUES ('c1','user','thanks',$1) RETURNING id",
            vec![timestamp()],
        )
        .await;
    assert_eq!(inserted, [vec![RelationalValue::Integer(3)]]);
    // Reads bump access counters in place; prefix listing uses LIKE.
    assert_eq!(
        store
            .affected(
                "UPDATE mem_file SET access_count = access_count + 1 WHERE path = $1",
                vec![text("/memory/prefs.md")]
            )
            .await,
        1
    );
    let listed = store
        .rows(
            "SELECT path, access_count, substr(body, 1, 6) FROM mem_file WHERE path LIKE $1 ORDER BY path",
            vec![text("/memory/%")],
        )
        .await;
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0][1], RelationalValue::Integer(1));
    assert_eq!(listed[0][2], RelationalValue::Text("Prefer".into()));
    // Optional filters without the `?1 IS NULL OR` pattern: COALESCE.
    assert_eq!(
        store
            .rows(
                "SELECT COUNT(*) FROM message WHERE conversation = COALESCE($1, conversation)",
                vec![json!({"type": "null"})],
            )
            .await,
        [vec![RelationalValue::Integer(3)]]
    );

    // Recall: episodes are rows plus text postings; the gateway's recall
    // ranks by BM25 here instead of scanning every episode.
    for (id, question, answer) in [
        (
            "ep1",
            "How do refunds work?",
            "Refunds are issued within 14 days.",
        ),
        ("ep2", "Who onboards Acme?", "The Acme team lead."),
    ] {
        store
            .sql(&[(
                "INSERT INTO episode VALUES ($1, 'c1', $2, $3, $4)",
                vec![text(id), text(question), text(answer), timestamp()],
            )])
            .await;
        store
            .put(
                "/v1/collections/episode_text/points",
                json!({"points": [{"id": id, "vector": [], "payload": {"text": format!("{question} {answer}"), "conversation": "c1"}}], "wait": true}),
            )
            .await;
    }
    let (status, body) = store
        .post(
            "/v1/collections/episode_text/text_hybrid_search",
            json!({"query": "refunded", "text_field": "text", "k": 5}),
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert_eq!(hit_ids(&body), ["ep1"]);

    // Deleting a conversation cascades to its messages in one transaction.
    store
        .affected("DELETE FROM conversation WHERE id = 'c1'", vec![])
        .await;
    assert_eq!(
        store.rows("SELECT COUNT(*) FROM message", vec![]).await,
        [vec![RelationalValue::Integer(0)]]
    );
}

/// NFR-K07 / NFR-K03 gate: 1,000 documents and 50,000 chunks. Opt-in:
/// `KB_STORE_SCALE=1 cargo test --release --test kb_store_conformance -- --nocapture`.
#[tokio::test]
async fn kb_store_scale_gate() {
    if std::env::var_os("KB_STORE_SCALE").is_none() {
        return;
    }
    let store = Store::start().await;
    create_schema(&store).await;
    create_kb(&store, "kb1", "Scale").await;
    let words = [
        "refund", "policy", "shipping", "invoice", "warranty", "return", "order", "account",
    ];
    let started = Instant::now();
    for doc in 0..1000 {
        let chunks = (0..50)
            .map(|i| {
                format!(
                    "Document {doc} section {i}: the {} {} terms for customers and the {} process",
                    words[(doc + i) % words.len()],
                    words[(doc * 3 + i) % words.len()],
                    words[(i * 5) % words.len()]
                )
            })
            .collect::<Vec<_>>();
        ingest(
            &store,
            "kb1",
            &format!("d{doc}"),
            &format!("sha{doc}"),
            &chunks,
        )
        .await;
    }
    let ingest_elapsed = started.elapsed();
    assert_eq!(
        store.count("chunk_text", json!({"kb": "kb1"})).await,
        50_000
    );

    let mut latencies = Vec::new();
    for query in 0..40 {
        let begin = Instant::now();
        let hits = store
            .text_search(
                &format!("{} terms customers", words[query % words.len()]),
                "kb1",
                10,
            )
            .await;
        latencies.push(begin.elapsed());
        assert_eq!(hits.len(), 10);
    }
    latencies.sort();
    let p95 = latencies[latencies.len() * 95 / 100 - 1];
    let begin = Instant::now();
    let documents = store
        .rows(
            "SELECT COUNT(*), SUM(n_chunks) FROM document WHERE kb = 'kb1'",
            vec![],
        )
        .await;
    let count_elapsed = begin.elapsed();
    assert_eq!(documents[0][1], RelationalValue::Integer(50_000));
    let begin = Instant::now();
    let deleted = store
        .delete_by_filter("chunk_text", json!({"kb": "kb1"}))
        .await;
    let delete_elapsed = begin.elapsed();
    assert_eq!(deleted, 50_000);
    println!(
        "kb store scale gate: ingest {ingest_elapsed:?}, BM25 common-word p95 {p95:?}, SQL count {count_elapsed:?}, delete 50k postings {delete_elapsed:?}"
    );
    assert!(p95 < Duration::from_millis(200), "NFR-K03 BM25 p95 {p95:?}");
    assert!(
        delete_elapsed < Duration::from_secs(60),
        "FR-K66 delete {delete_elapsed:?}"
    );
}
