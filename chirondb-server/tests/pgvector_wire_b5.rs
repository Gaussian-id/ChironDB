//! B5 acceptance — pg_catalog intercept + complete reject taxonomy through
//! the wire (`.SPEC/gaussdb-vector_cleaned.md` §3.0.1 + §7).
//!
//! - Every row of the §3.0.1 reject taxonomy returns SQLSTATE `0A000` with
//!   the documented Hint URL anchor.
//! - psql / driver catalog probes (`SELECT version()`, `pg_class`, etc.) are
//!   served by `pg_catalog::intercept` without going through the parser.

use chirondb::Db;
use chirondb::auth::AuthConfig;
use chirondb::wire;
use chirondb::wire_postgres::PROTOCOL_V3;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn make_db() -> (Db, TempDir) {
    let dir = TempDir::new().unwrap();
    let db = Db::open(dir.path()).unwrap();
    (db, dir)
}

async fn spawn_server(db: Db, auth: AuthConfig) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = wire::serve_listener_with_auth(db, auth, listener).await;
    });
    port
}

async fn read_message(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0_u8; 5];
    stream.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0_u8; len - 4];
    stream.read_exact(&mut payload).await.unwrap();
    (hdr[0], payload)
}

async fn connect(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(b"user\0alice\0database\0mydb\0application_name\0pgcatalog-test\0");
    body.push(0);
    let total = 4 + 4 + body.len();
    let mut hdr = Vec::with_capacity(total);
    hdr.extend_from_slice(&(total as u32).to_be_bytes());
    hdr.extend_from_slice(&PROTOCOL_V3.to_be_bytes());
    hdr.extend_from_slice(&body);
    stream.write_all(&hdr).await.unwrap();
    loop {
        let (t, _) = read_message(&mut stream).await;
        if t == b'Z' {
            break;
        }
    }
    stream
}

async fn query_collect_replies(stream: &mut TcpStream, sql: &str) -> Vec<(u8, Vec<u8>)> {
    let mut q = Vec::new();
    q.push(b'Q');
    let body_len = sql.len() + 1;
    q.extend_from_slice(&((4 + body_len) as u32).to_be_bytes());
    q.extend_from_slice(sql.as_bytes());
    q.push(0);
    stream.write_all(&q).await.unwrap();
    let mut out = Vec::new();
    loop {
        let (t, body) = read_message(stream).await;
        if t == b'Z' {
            break;
        }
        out.push((t, body));
    }
    out
}

fn extract_error(replies: &[(u8, Vec<u8>)]) -> (String, String) {
    for (t, body) in replies {
        if *t != b'E' {
            continue;
        }
        let mut sqlstate = String::new();
        let mut message = String::new();
        let mut hint = String::new();
        let mut i = 0;
        while i < body.len() && body[i] != 0 {
            let code = body[i];
            i += 1;
            let end = body[i..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(body.len() - i);
            let value = String::from_utf8_lossy(&body[i..i + end]).into_owned();
            i += end + 1;
            match code {
                b'C' => sqlstate = value,
                b'M' => message = value,
                b'H' => hint = value,
                _ => {}
            }
        }
        let _ = message;
        return (sqlstate, hint);
    }
    panic!("no ErrorResponse in {replies:?}");
}

async fn assert_reject(stream: &mut TcpStream, sql: &str, hint_anchor: &str) {
    let r = query_collect_replies(stream, sql).await;
    let (sqlstate, hint) = extract_error(&r);
    assert_eq!(sqlstate, "0A000", "{sql}");
    assert!(
        hint.ends_with(hint_anchor),
        "{sql}: expected hint to end with {hint_anchor}, got {hint:?}"
    );
}

#[tokio::test]
async fn reject_taxonomy_complete_through_wire() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;

    // Need a real table for some queries.
    let _ = query_collect_replies(
        &mut s,
        "CREATE TABLE items (id INTEGER PRIMARY KEY, embedding vector(2));",
    )
    .await;

    // §3.0.1 row 1: JOIN
    assert_reject(
        &mut s,
        "SELECT a.id FROM items a JOIN items b ON a.id = b.id;",
        "#joins",
    )
    .await;
    // §3.0.1 row 1 variant: comma-list join
    assert_reject(
        &mut s,
        "SELECT a.id FROM items a, items b WHERE a.id = b.id;",
        "#joins",
    )
    .await;
    // §3.0.1 row 2: CTE
    assert_reject(&mut s, "WITH x AS (SELECT 1) SELECT * FROM x;", "#cte").await;
    // §3.0.1 row 3: subquery
    assert_reject(
        &mut s,
        "SELECT id FROM items WHERE id IN (SELECT id FROM other);",
        "#subquery",
    )
    .await;
    // Transaction control is now owned by the native relational session.
    // Compatibility statements outside such a session retain the legacy
    // pgvector routing and rejection taxonomy below.
    let begin = query_collect_replies(&mut s, "BEGIN;").await;
    assert!(begin.iter().any(|(kind, _)| *kind == b'C'));
    let rollback = query_collect_replies(&mut s, "ROLLBACK;").await;
    assert!(rollback.iter().any(|(kind, _)| *kind == b'C'));
    // §3.0.1 row 5: PREPARE/EXECUTE
    assert_reject(&mut s, "PREPARE q AS SELECT 1;", "#extended-protocol").await;
    // §3.0.1 row 6: aggregates / GROUP BY
    assert_reject(
        &mut s,
        "SELECT category, count(*) FROM items GROUP BY category;",
        "#aggregates",
    )
    .await;
    // §3.0.1 row 7: multi-table mutations / plain UPDATE
    assert_reject(&mut s, "UPDATE items SET id = 1;", "#mutations").await;
    // §3.0.1 row 8: EXPLAIN ANALYZE
    assert_reject(
        &mut s,
        "EXPLAIN ANALYZE SELECT id FROM items ORDER BY embedding <-> '[0,0]'::vector LIMIT 1;",
        "#explain",
    )
    .await;
    // §3.0.1 row 9: USING ivfflat
    assert_reject(
        &mut s,
        "CREATE INDEX ON items USING ivfflat (embedding vector_l2_ops);",
        "#index-am",
    )
    .await;
    // §3.0.1 row 10: <+> L1
    assert_reject(
        &mut s,
        "SELECT id FROM items ORDER BY embedding <+> '[1, 2]'::vector LIMIT 1;",
        "#operators",
    )
    .await;

    // Rev 3.4 D9: graph is native-protocol-only. ChironQL, constrained
    // retrieval clauses, Cypher/SQL-PGQ shapes and graph DDL all fail as one
    // stable PostgreSQL unsupported-feature class.
    for sql in [
        "RELATE items a -> CITES -> b;",
        "UNRELATE items EDGE opaque-token;",
        "UPDATE EDGE opaque-token SET {weight: 1};",
        "TRAVERSE items FROM a VIA CITES RETURN NODES;",
        "SEARCH items NEAR [1,0] CONNECTED TO a VIA CITES;",
        "SELECT id FROM items CONNECTED TO a WITHIN 2 HOPS;",
        "SELECT * FROM GRAPH_TABLE (items MATCH (a)-[e]->(b));",
        "SELECT * FROM cypher('items', 'MATCH (n) RETURN n');",
        "CREATE PROPERTY GRAPH item_graph;",
    ] {
        assert_reject(&mut s, sql, "#graph").await;
    }
}

#[tokio::test]
async fn graph_words_in_values_and_identifiers_do_not_false_positive() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;

    for sql in [
        "CREATE TABLE graph (id INTEGER PRIMARY KEY, embedding vector(2), traverse TEXT);",
        "INSERT INTO graph (id, embedding, traverse) VALUES (1, '[0,0]'::vector, 'CONNECTED TO root VIA cites');",
        "SELECT traverse FROM graph; -- TRAVERSE graph FROM root",
    ] {
        let replies = query_collect_replies(&mut s, sql).await;
        if replies.iter().any(|(kind, _)| *kind == b'E') {
            let (_, hint) = extract_error(&replies);
            assert!(
                !hint.ends_with("#graph"),
                "unexpected graph false positive for {sql}: {replies:?}"
            );
        }
    }
}

#[tokio::test]
async fn pg_catalog_version_intercept() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;
    let r = query_collect_replies(&mut s, "SELECT version();").await;
    let row = r
        .iter()
        .find_map(|(t, b)| if *t == b'D' { Some(b.clone()) } else { None })
        .unwrap();
    // First field length + bytes.
    let len = i32::from_be_bytes([row[2], row[3], row[4], row[5]]);
    assert!(len > 0);
    let text = String::from_utf8_lossy(&row[6..6 + len as usize]).into_owned();
    assert!(text.contains("PostgreSQL"));
}

/// (column name, type OID) pairs from the first RowDescription.
fn row_description(replies: &[(u8, Vec<u8>)]) -> Vec<(String, u32)> {
    let (_, body) = replies
        .iter()
        .find(|(t, _)| *t == b'T')
        .unwrap_or_else(|| panic!("no RowDescription in {replies:?}"));
    let mut fields = Vec::new();
    let mut i = 2;
    for _ in 0..i16::from_be_bytes([body[0], body[1]]) {
        let end = i + body[i..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&body[i..end]).into_owned();
        let oid = u32::from_be_bytes(body[end + 7..end + 11].try_into().unwrap());
        fields.push((name, oid));
        i = end + 19;
    }
    fields
}

/// Text values of every DataRow.
fn data_rows(replies: &[(u8, Vec<u8>)]) -> Vec<Vec<Option<String>>> {
    replies
        .iter()
        .filter(|(t, _)| *t == b'D')
        .map(|(_, body)| {
            let mut i = 2;
            (0..i16::from_be_bytes([body[0], body[1]]))
                .map(|_| {
                    let len = i32::from_be_bytes(body[i..i + 4].try_into().unwrap());
                    i += 4;
                    (len >= 0).then(|| {
                        let value = String::from_utf8_lossy(&body[i..i + len as usize]);
                        i += len as usize;
                        value.into_owned()
                    })
                })
                .collect()
        })
        .collect()
}

fn command_tag(replies: &[(u8, Vec<u8>)]) -> String {
    let (_, body) = replies
        .iter()
        .find(|(t, _)| *t == b'C')
        .unwrap_or_else(|| panic!("no CommandComplete in {replies:?}"));
    String::from_utf8_lossy(&body[..body.len() - 1]).into_owned()
}

#[tokio::test]
async fn select_one_returns_one_row() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;
    for (sql, column) in [
        ("SELECT 1", "?column?"),
        ("select 1;", "?column?"),
        ("  SeLeCt   1  ;  ", "?column?"),
        ("SELECT 1 AS x", "x"),
    ] {
        let r = query_collect_replies(&mut s, sql).await;
        assert!(r.iter().all(|(t, _)| *t != b'E'), "{sql}: {r:?}");
        assert_eq!(row_description(&r), [(column.to_string(), 23)], "{sql}");
        assert_eq!(data_rows(&r), [[Some("1".to_string())]], "{sql}");
        assert_eq!(command_tag(&r), "SELECT 1", "{sql}");
    }
}

#[tokio::test]
async fn select_one_over_extended_protocol_returns_one_row() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;
    let mut frames = Vec::new();
    for (kind, body) in [
        (b'P', b"\0SELECT 1\0\0\0".to_vec()),
        (b'B', b"\0\0\0\0\0\0\0\0".to_vec()),
        (b'D', b"P\0".to_vec()),
        (b'E', b"\0\0\0\0\0".to_vec()),
        (b'S', Vec::new()),
    ] {
        frames.push(kind);
        frames.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        frames.extend_from_slice(&body);
    }
    s.write_all(&frames).await.unwrap();
    let mut r = Vec::new();
    loop {
        let (t, body) = read_message(&mut s).await;
        if t == b'Z' {
            break;
        }
        r.push((t, body));
    }
    assert!(r.iter().all(|(t, _)| *t != b'E'), "{r:?}");
    assert_eq!(row_description(&r), [("?column?".to_string(), 23)]);
    assert_eq!(data_rows(&r), [[Some("1".to_string())]]);
    assert_eq!(command_tag(&r), "SELECT 1");
}

#[tokio::test]
async fn select_without_from_non_constant_still_rejected() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;
    for sql in ["SELECT now();", "SELECT x;"] {
        assert_reject(&mut s, sql, "#select-shapes").await;
    }
    // The pgvector parser has no arithmetic in a projection (42601).
    let r = query_collect_replies(&mut s, "SELECT 1 + 1;").await;
    assert!(r.iter().all(|(t, _)| *t != b'D'), "{r:?}");
    extract_error(&r);
}

/// The catalog probes SQLancer's PostgreSQL provider sends before it
/// generates its first statement (`PostgresGlobalState.setConnection`,
/// `PostgresProvider.readFunctions`, `PostgresSchema.fromConnection`).
#[tokio::test]
async fn sqlancer_startup_catalog_probes_return_rows() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;
    for sql in [
        "CREATE TABLE t0 (c0 INTEGER PRIMARY KEY);",
        "CREATE INDEX i0 ON t0 (c0);",
    ] {
        let r = query_collect_replies(&mut s, sql).await;
        assert!(r.iter().all(|(t, _)| *t != b'E'), "{sql}: {r:?}");
    }
    for (sql, first_column) in [
        (
            "SELECT collname FROM pg_collation WHERE collname LIKE '%utf8' or collname = 'C';",
            "collname",
        ),
        ("select opcname FROM pg_opclass;", "opcname"),
        ("SELECT oprname FROM pg_operator;", "oprname"),
        ("SELECT amname FROM pg_am WHERE amtype = 't';", "amname"),
        ("SELECT proname, provolatile FROM pg_proc;", "proname"),
        ("SELECT datname FROM pg_database;", "datname"),
        (
            "SELECT t.table_name, t.table_schema, t.table_type, t.is_insertable_into, c.relkind FROM information_schema.tables t JOIN pg_class c ON c.relname = t.table_name JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = t.table_schema WHERE t.table_schema='public' OR t.table_schema LIKE 'pg_temp_%' ORDER BY t.table_name;",
            "table_name",
        ),
        (
            "select column_name, data_type from INFORMATION_SCHEMA.COLUMNS where table_name = 't0' ORDER BY column_name",
            "column_name",
        ),
        (
            "SELECT indexname FROM pg_indexes WHERE tablename='t0' ORDER BY indexname;",
            "indexname",
        ),
    ] {
        let r = query_collect_replies(&mut s, sql).await;
        assert!(r.iter().all(|(t, _)| *t != b'E'), "{sql}: {r:?}");
        assert_eq!(row_description(&r)[0].0, first_column, "{sql}");
        assert!(!data_rows(&r).is_empty(), "{sql}: no rows");
    }
    let r = query_collect_replies(
        &mut s,
        "SELECT stxname FROM pg_statistic_ext ORDER BY stxname;",
    )
    .await;
    assert!(r.iter().all(|(t, _)| *t != b'E'), "{r:?}");
    assert_eq!(row_description(&r)[0].0, "stxname");
    assert!(data_rows(&r).is_empty());
}

#[tokio::test]
async fn pg_class_lists_collections() {
    let (db, _g) = make_db();
    let port = spawn_server(db, AuthConfig::disabled()).await;
    let mut s = connect(port).await;
    let _ = query_collect_replies(
        &mut s,
        "CREATE TABLE alpha (id INTEGER PRIMARY KEY, embedding vector(2));",
    )
    .await;
    let _ = query_collect_replies(
        &mut s,
        "CREATE TABLE beta (id INTEGER PRIMARY KEY, embedding vector(2));",
    )
    .await;
    let r = query_collect_replies(
        &mut s,
        "SELECT c.oid, c.relname, c.relkind FROM pg_catalog.pg_class c;",
    )
    .await;
    let row_count = r.iter().filter(|(t, _)| *t == b'D').count();
    assert_eq!(row_count, 2);
}
