# PostgreSQL wire and pgvector compatibility

Port `7403` speaks the PostgreSQL v3 protocol. A table with a `vector(N)`
column is a ChironDB vector collection and accepts a small pgvector-compatible
set of statements. Tables without a vector column are native relational tables
and use the relational executor (joins, transactions, CTEs and the rest of the
documented SQL subset); see [Getting started](GETTING_STARTED.md#postgresql-and-pgvector-boundary).

The server error `Hint` links to the sections below.

## Connecting

With API-key authentication the password is a ChironDB API key. A protected
installation authenticates the user with SCRAM instead; see
[ChironQL security](CHIRONQL_SECURITY.md).

```bash
# Plain listener (local development)
PGPASSWORD="$CHIRONDB_API_KEY" psql 'host=127.0.0.1 port=7403 user=chiron dbname=gaussdb sslmode=disable'

# TLS listener: the whole port is TLS, so verify the server certificate
PGPASSWORD="$CHIRONDB_API_KEY" psql \
  'host=db.example.com port=7403 user=chiron dbname=gaussdb sslmode=verify-full sslrootcert=ca.pem'
```

With TLS enabled, `sslmode=disable` fails. Without an API key configured the
server does not ask for a password.

## Vector tables

```sql
CREATE EXTENSION vector;
CREATE TABLE items (id INTEGER PRIMARY KEY, embedding vector(3) NOT NULL, name TEXT);
INSERT INTO items (id, embedding, name) VALUES (1, '[0.1, 0.2, 0.3]'::vector, 'a');
SELECT id, name FROM items ORDER BY embedding <-> '[0.1, 0.2, 0.3]'::vector LIMIT 5;
DELETE FROM items WHERE id = 1;
DROP TABLE items;
```

Write vector values as `'[…]'::vector`. A bare string such as `'[1,0,0]'`
is stored as text and the row is rejected for a missing vector.

## ddl

One `vector(N)` column per table. `CREATE TABLE` without a vector column
creates a native relational table instead.

## dml

`INSERT` writes vector points (literal values only). `DELETE` needs a `WHERE`
predicate.

## select-shapes

A vector search is `SELECT … FROM t [WHERE …] ORDER BY <vector column> <op>
'[…]'::vector LIMIT k`. `SELECT` without `FROM` is answered only for one integer
constant with an optional `AS` alias, such as the `SELECT 1` health check that
drivers and poolers send. Other `SELECT` statements without `FROM` are not
supported, except the catalog calls below, such as `SELECT version()`.

## catalog

Common driver and tool probes are answered from a small, read-only catalog:
`version()`, `current_database()`, `current_schema()`, `SHOW server_version`,
`pg_class`, `pg_namespace`, `pg_attribute`, `pg_type`, `pg_index`,
`information_schema.tables` and `information_schema.columns`. The startup
queries of the SQLancer PostgreSQL provider on `pg_collation`, `pg_opclass`,
`pg_operator`, `pg_am`, `pg_proc`, `pg_database`, `pg_statistic_ext` and
`pg_indexes` are answered too. Only these exact query shapes are recognized as
probes. A changed `pg_indexes` query still gets the general `pg_index` rows,
and a changed table listing still gets the general `pg_class` rows, as before;
both ignore the `WHERE` clause. Other changed probes and other catalog queries
are not answered.

`information_schema.table_constraints` and `information_schema.key_column_usage`
list the primary, unique and foreign keys that the caller may see. For a
foreign key, `key_column_usage` also has `referenced_table_schema`,
`referenced_table_name` and `referenced_column_name`, so no join is needed.
`WHERE` takes `column = 'value'` conditions joined with `AND`, and `ORDER BY`
takes `table_name, constraint_name, ordinal_position` or the first of these.
Other forms are refused.

## session-settings

`statement_timeout` and `default_transaction_read_only` can be set with `SET`,
`SET LOCAL` and the `options` of the connection, returned to the value of the
connection with `RESET`, and read with `SHOW`. A statement that runs out of time
fails with SQLSTATE `57014`; a pgvector search that has already started is not
interrupted. `BEGIN READ ONLY`, `START TRANSACTION READ ONLY` and
`SET TRANSACTION READ ONLY` make a transaction read-only, and
`SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY` the whole session. A write
then fails with SQLSTATE `25006`. `ROLLBACK TO SAVEPOINT` does not undo a `SET`;
`ROLLBACK` does. Other settings are accepted and have no effect.

## operators

`<->` (L2), `<#>` (dot) and `<=>` (cosine). `<+>` (L1) is not supported.

Ordering follows the operator, but the distance values that `<#>` and `<=>`
return can differ from pgvector's.

## where

`WHERE` accepts comparisons with a literal (`=`, `<`, `<=`, `>`, `>=`),
`col IN (…)` and `AND`. `NOT` works only on `col IN (…)` or `col = literal`.
`OR` is not supported; use an `IN` list or separate queries.

## index-am

Vector tables are indexed automatically. `CREATE INDEX … USING hnsw`,
`ivfflat` and `UNIQUE` indexes are rejected with SQLSTATE `0A000`.

## joins

`JOIN` is not supported on vector tables. Native relational tables (no vector
column) support joins.

## cte

`WITH` is not supported on vector tables; split the statement.

## subquery

Subqueries are not supported on vector tables. Fetch ids first, then use
`WHERE id IN (…)`.

## aggregates

`GROUP BY`, `HAVING` and aggregates are not supported on vector tables.

## mutations

`UPDATE` and multi-table mutations are not supported on vector tables.

## transactions

pgvector statements cannot run inside a relational transaction.

## extended-protocol

Vector-table statements use the simple query protocol. Native relational SQL
supports the extended protocol.

## explain

`EXPLAIN ANALYZE` is not supported.

## extensions

Only `CREATE EXTENSION vector` is accepted (as a no-op).

## types

Column types are `INTEGER`, `BIGINT`, `SMALLINT`, `REAL`, `DOUBLE PRECISION`,
`TEXT`, `VARCHAR`, `BOOLEAN` and `vector(N)`; others are rejected.

## graph

Graph statements are not part of the PostgreSQL surface; use ChironQL or a
native ChironDB API.
