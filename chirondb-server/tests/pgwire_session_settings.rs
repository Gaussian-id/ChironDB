//! Session settings over the PostgreSQL wire: `statement_timeout`.

use chirondb::auth::AuthConfig;
use chirondb::wire_postgres::PROTOCOL_V3;
use chirondb::{Db, wire};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Reply = Vec<(u8, Vec<u8>)>;

async fn server() -> (u16, TempDir) {
    let dir = TempDir::new().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = wire::serve_listener_with_auth(db, AuthConfig::disabled(), listener).await;
    });
    (port, dir)
}

async fn message(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0_u8; 5];
    stream.read_exact(&mut header).await.unwrap();
    let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    let mut payload = vec![0_u8; length - 4];
    stream.read_exact(&mut payload).await.unwrap();
    (header[0], payload)
}

/// Reads up to ReadyForQuery, or to a fatal error that ends the session.
async fn replies(stream: &mut TcpStream) -> Reply {
    let mut all = Vec::new();
    loop {
        let next = message(stream).await;
        let done = next.0 == b'Z' || (next.0 == b'E' && next.1.starts_with(b"SFATAL"));
        all.push(next);
        if done {
            return all;
        }
    }
}

async fn connect(port: u16, options: Option<&str>) -> (TcpStream, Reply) {
    let mut body = b"user\0alice\0database\0gaussdb\0".to_vec();
    if let Some(options) = options {
        body.extend_from_slice(b"options\0");
        body.extend_from_slice(options.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut startup = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    startup.extend_from_slice(&PROTOCOL_V3.to_be_bytes());
    startup.extend_from_slice(&body);
    stream.write_all(&startup).await.unwrap();
    let reply = replies(&mut stream).await;
    (stream, reply)
}

async fn query(stream: &mut TcpStream, sql: &str) -> Reply {
    let mut frame = vec![b'Q'];
    frame.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    frame.extend_from_slice(sql.as_bytes());
    frame.push(0);
    stream.write_all(&frame).await.unwrap();
    replies(stream).await
}

fn sqlstate(reply: &Reply) -> Option<String> {
    let (_, body) = reply.iter().find(|(kind, _)| *kind == b'E')?;
    body.split(|byte| *byte == 0)
        .find_map(|field| field.strip_prefix(b"C"))
        .map(|code| String::from_utf8(code.to_vec()).unwrap())
}

async fn run(stream: &mut TcpStream, sql: &str) {
    let reply = query(stream, sql).await;
    assert_eq!(sqlstate(&reply), None, "{sql}");
}

/// The first column of the first row.
async fn value(stream: &mut TcpStream, sql: &str) -> String {
    let reply = query(stream, sql).await;
    assert_eq!(sqlstate(&reply), None, "{sql}");
    let (_, row) = reply.iter().find(|(kind, _)| *kind == b'D').unwrap();
    let length = u32::from_be_bytes(row[2..6].try_into().unwrap()) as usize;
    String::from_utf8(row[6..6 + length].to_vec()).unwrap()
}

/// 4,000 rows compared pair by pair: far longer than the 100 ms the tests allow.
const SLOW: &str = "SELECT COUNT(*) FROM pairs a JOIN pairs b ON a.id <> b.id";

async fn fill(stream: &mut TcpStream) {
    run(stream, "CREATE TABLE pairs (id INTEGER PRIMARY KEY)").await;
    let rows: Vec<_> = (0..4_000).map(|id| format!("({id})")).collect();
    run(
        stream,
        &format!("INSERT INTO pairs (id) VALUES {}", rows.join(",")),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn set_statement_timeout_stops_a_slow_query_and_the_session_goes_on() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    fill(&mut client).await;

    run(&mut client, "SET statement_timeout TO 100").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "100ms");
    let reply = query(&mut client, SLOW).await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("57014"));

    // The limit is per statement: idle time and earlier statements do not count.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(value(&mut client, "SELECT 1").await, "1");
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_options_set_the_timeout_and_reset_returns_to_it() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    fill(&mut client).await;

    let (mut client, _) =
        connect(port, Some("-c statement_timeout=100 -c search_path=public")).await;
    let reply = query(&mut client, SLOW).await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("57014"));

    run(&mut client, "SET statement_timeout = '2min'").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "2min");
    run(&mut client, "SET statement_timeout TO DEFAULT").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "100ms");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timeout_the_server_cannot_read_is_refused() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    for bad in ["'soon'", "-1", "'5 parsecs'", "99999999999"] {
        let reply = query(&mut client, &format!("SET statement_timeout TO {bad}")).await;
        assert_eq!(sqlstate(&reply).as_deref(), Some("22023"), "{bad}");
    }
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "0");

    let (_, reply) = connect(port, Some("-c statement_timeout=soon")).await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("22023"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_scopes_the_timeout_as_postgresql_does() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    fill(&mut client).await;

    run(&mut client, "BEGIN").await;
    run(&mut client, "SET LOCAL statement_timeout TO 100").await;
    let reply = query(&mut client, SLOW).await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("57014"));
    assert_eq!(reply.last(), Some(&(b'Z', vec![b'E'])));
    run(&mut client, "ROLLBACK").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "0");

    run(&mut client, "BEGIN").await;
    run(&mut client, "SET statement_timeout TO 5000").await;
    run(&mut client, "ROLLBACK").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "0");

    run(&mut client, "BEGIN").await;
    run(&mut client, "SET statement_timeout TO 5000").await;
    run(&mut client, "COMMIT").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "5s");
}

/// Parse, Bind, Execute and Sync of `sql` without parameters.
async fn execute(stream: &mut TcpStream, sql: &str) -> Reply {
    let mut parse = vec![0];
    parse.extend_from_slice(sql.as_bytes());
    parse.extend_from_slice(&[0, 0, 0]);
    let mut frames = Vec::new();
    for (kind, body) in [
        (b'P', parse.as_slice()),
        (b'B', &[0; 8]),
        (b'E', &[0; 5]),
        (b'S', &[]),
    ] {
        frames.push(kind);
        frames.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        frames.extend_from_slice(body);
    }
    stream.write_all(&frames).await.unwrap();
    replies(stream).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_session_refuses_every_write() {
    let (port, _dir) = server().await;
    let (mut writer, _) = connect(port, None).await;
    run(&mut writer, "CREATE TABLE notes (id BIGINT PRIMARY KEY)").await;
    run(&mut writer, "INSERT INTO notes VALUES (1)").await;
    run(
        &mut writer,
        "CREATE TABLE shapes (id INTEGER PRIMARY KEY, embedding vector(2))",
    )
    .await;

    let (mut client, _) = connect(port, Some("-c default_transaction_read_only=on")).await;
    for sql in [
        "INSERT INTO notes VALUES (2)",
        "UPDATE notes SET id = 3",
        "DELETE FROM notes",
        "CREATE TABLE more (id BIGINT PRIMARY KEY)",
        "DROP TABLE notes",
        "CREATE INDEX by_id ON notes (id)",
        "/* SELECT */ DELETE FROM notes",
        "INSERT INTO shapes (id, embedding) VALUES (1, '[1,2]'::vector)",
        "CREATE TABLE more (id TEXT, embedding vector(2))",
        "SELECT 1; DROP TABLE shapes",
        "DROP TABLE shapes",
    ] {
        let reply = query(&mut client, sql).await;
        assert_ne!(sqlstate(&reply), None, "{sql}");
        if !sql.starts_with("SELECT 1;") {
            assert_eq!(sqlstate(&reply).as_deref(), Some("25006"), "{sql}");
        }
    }
    let reply = execute(&mut client, "INSERT INTO notes VALUES (2)").await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("25006"));
    assert_eq!(
        sqlstate(&execute(&mut client, "SELECT id FROM notes").await),
        None
    );

    assert_eq!(value(&mut client, "SELECT COUNT(*) FROM notes").await, "1");
    run(
        &mut writer,
        "INSERT INTO shapes (id, embedding) VALUES (1, '[1,2]'::vector)",
    )
    .await;
    for name in ["default_transaction_read_only", "transaction_read_only"] {
        assert_eq!(value(&mut client, &format!("SHOW {name}")).await, "on");
    }

    run(&mut client, "BEGIN READ WRITE").await;
    run(&mut client, "INSERT INTO notes VALUES (2)").await;
    run(&mut client, "COMMIT").await;
    assert_eq!(value(&mut client, "SELECT COUNT(*) FROM notes").await, "2");
    let reply = query(&mut client, "SET default_transaction_read_only TO maybe").await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("22023"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_transaction_ends_with_its_commit() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    run(&mut client, "CREATE TABLE notes (id BIGINT PRIMARY KEY)").await;
    for begin in ["BEGIN READ ONLY", "start transaction read only;"] {
        run(&mut client, begin).await;
        assert_eq!(value(&mut client, "SHOW transaction_read_only").await, "on");
        assert_eq!(value(&mut client, "SELECT COUNT(*) FROM notes").await, "0");
        run(&mut client, "SAVEPOINT before").await;
        for reply in [query(&mut client, "INSERT INTO notes VALUES (1)").await, {
            run(&mut client, "ROLLBACK TO before").await;
            execute(&mut client, "INSERT INTO notes VALUES (1)").await
        }] {
            assert_eq!(sqlstate(&reply).as_deref(), Some("25006"));
            assert_eq!(reply.last(), Some(&(b'Z', vec![b'E'])));
        }
        run(&mut client, "ROLLBACK").await;
        assert_eq!(
            value(&mut client, "SHOW transaction_read_only").await,
            "off"
        );
    }
    // A LOCAL value does not outlive the transaction because of a later SET.
    run(&mut client, "BEGIN").await;
    run(&mut client, "SET LOCAL statement_timeout TO 5000").await;
    run(&mut client, "SET default_transaction_read_only TO on").await;
    run(&mut client, "INSERT INTO notes VALUES (1)").await;
    run(&mut client, "COMMIT").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "0");
    let reply = query(&mut client, "INSERT INTO notes VALUES (2)").await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("25006"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_statements_of_a_semantic_layer_run_on_the_wire() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    run(
        &mut client,
        "CREATE TABLE public.sales (id BIGINT PRIMARY KEY, amount BIGINT)",
    )
    .await;
    run(&mut client, "INSERT INTO sales VALUES (1, 5), (2, 30)").await;
    for (sql, expected) in [
        (
            "SELECT amount FROM public.sales WHERE id = 1 UNION ALL SELECT id FROM sales",
            "5",
        ),
        (
            "SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY amount) FROM sales",
            "17.5",
        ),
        (
            "SELECT VAR_POP(amount) FILTER (WHERE id > 0) AS \"Spread\" FROM sales",
            "156.25",
        ),
        (
            "SELECT column_name FROM information_schema.key_column_usage \
             WHERE table_name = 'sales'",
            "id",
        ),
    ] {
        assert_eq!(value(&mut client, sql).await, expected, "{sql}");
        assert_eq!(sqlstate(&execute(&mut client, sql).await), None, "{sql}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_way_to_ask_for_read_only_is_obeyed() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    run(&mut client, "CREATE TABLE notes (id BIGINT PRIMARY KEY)").await;
    const WRITE: &str = "INSERT INTO notes VALUES (1)";
    for ask in [
        "SET TRANSACTION READ ONLY",
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY",
        "SET LOCAL transaction_read_only = on",
        "SET transaction_read_only TO on",
    ] {
        run(&mut client, "BEGIN").await;
        run(&mut client, ask).await;
        assert_eq!(value(&mut client, "SHOW transaction_read_only").await, "on");
        let reply = query(&mut client, WRITE).await;
        assert_eq!(sqlstate(&reply).as_deref(), Some("25006"), "{ask}");
        run(&mut client, "ROLLBACK").await;
        // It ended with its transaction.
        assert_eq!(
            value(&mut client, "SHOW transaction_read_only").await,
            "off",
            "{ask}"
        );
    }

    run(
        &mut client,
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
    )
    .await;
    let reply = execute(&mut client, WRITE).await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("25006"));
    run(&mut client, "BEGIN").await;
    run(&mut client, "SET TRANSACTION READ WRITE").await;
    run(&mut client, WRITE).await;
    run(&mut client, "ROLLBACK").await;
    run(
        &mut client,
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
    )
    .await;
    run(&mut client, WRITE).await;

    let reply = query(
        &mut client,
        "BEGIN READ ONLY; INSERT INTO notes VALUES (2); COMMIT",
    )
    .await;
    assert_ne!(sqlstate(&reply), None);
    assert_eq!(value(&mut client, "SELECT COUNT(*) FROM notes").await, "1");
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_returns_to_the_value_of_the_connection() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, Some("-c statement_timeout=5000")).await;
    for reset in ["RESET statement_timeout", "RESET ALL"] {
        run(&mut client, "SET statement_timeout TO 100").await;
        run(&mut client, reset).await;
        assert_eq!(value(&mut client, "SHOW statement_timeout").await, "5s");
    }
    run(&mut client, "BEGIN").await;
    run(&mut client, "SET statement_timeout TO 100").await;
    run(&mut client, "RESET statement_timeout").await;
    run(&mut client, "COMMIT").await;
    assert_eq!(value(&mut client, "SHOW statement_timeout").await, "5s");
    // A setting the server does not act on.
    run(&mut client, "RESET search_path").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_setting_fails_the_transaction_in_the_extended_protocol() {
    let (port, _dir) = server().await;
    let (mut client, _) = connect(port, None).await;
    run(&mut client, "BEGIN").await;
    let reply = execute(&mut client, "SET statement_timeout TO 'soon'").await;
    assert_eq!(sqlstate(&reply).as_deref(), Some("22023"));
    assert_eq!(reply.last(), Some(&(b'Z', vec![b'E'])));
}
