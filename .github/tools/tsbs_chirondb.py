#!/usr/bin/env python3
"""Load TSBS devops cpu-only data into ChironDB and check query results.

Data comes from the official generator in TimescaleDB format:

    tsbs_generate_data --use-case=cpu-only --format=timescaledb ...

`load` creates the `tags` and `cpu` tables over HTTP `/v1/sql` and inserts
the rows. `csv` writes the same rows as two CSV files for PostgreSQL COPY, so
the reference database holds byte-identical values. `compare` checks two
`tsbs_run_queries_timescaledb --print-responses` outputs, one from ChironDB
and one from the reference, for equal results.

Queries come from `tsbs_generate_queries --format=timescaledb
--timescale-use-tags=false --timescale-use-json=false`: the hostname lives on
`cpu`, as in TSBS's in-table partition tag layout. Standard library only.
"""

import argparse
import concurrent.futures
import csv
import datetime
import gzip
import json
import math
import os
import sys
import time
import urllib.error
import urllib.request

TAG_COLUMNS = (
    "hostname", "region", "datacenter", "rack", "os", "arch", "team",
    "service", "service_version", "service_environment",
)
CPU_FIELDS = (
    "usage_user", "usage_system", "usage_idle", "usage_nice", "usage_iowait",
    "usage_irq", "usage_softirq", "usage_steal", "usage_guest", "usage_guest_nice",
)
SCHEMA = (
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, "
    + ", ".join(f"{name} TEXT" for name in TAG_COLUMNS) + ")",
    "CREATE TABLE cpu (time TIMESTAMPTZ NOT NULL, tags_id INTEGER, hostname TEXT, "
    + ", ".join(f"{name} DOUBLE PRECISION" for name in CPU_FIELDS) + ")",
)


def read_points(path):
    """Yield (tags dict, nanosecond timestamp, field values) from TSBS output."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as source:
        header = source.readline().rstrip("\n").split(",")
        if header[0] != "tags":
            raise ValueError("expected TSBS TimescaleDB format: first line starts with 'tags'")
        tag_names = [item.split(" ")[0] for item in header[1:]]
        if tuple(tag_names) != TAG_COLUMNS:
            raise ValueError(f"unexpected tags {tag_names}; use --use-case=cpu-only")
        fields = None
        for line in source:
            line = line.rstrip("\n")
            if not line:
                break
            table, *names = line.split(",")
            if table == "cpu":
                fields = names
        if tuple(fields or ()) != CPU_FIELDS:
            raise ValueError(f"unexpected cpu fields {fields}")
        while True:
            tag_line = source.readline()
            if not tag_line:
                return
            row_line = source.readline()
            kind, tag_text = tag_line.rstrip("\n").split(",", 1)
            table, timestamp, *values = row_line.rstrip("\n").split(",")
            if kind != "tags" or table != "cpu" or len(values) != len(CPU_FIELDS):
                raise ValueError(f"malformed point near {tag_line!r}")
            tags = dict(pair.split("=", 1) for pair in tag_text.split(","))
            yield tags, int(timestamp), [float(value) for value in values]


def rfc3339(nanos):
    seconds, rest = divmod(nanos, 1_000_000_000)
    moment = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    return text + (f".{rest:09d}".rstrip("0") if rest else "") + "Z"


def rows(path):
    """(tags rows by hostname, cpu rows), with tag ids in first-seen order."""
    tag_ids = {}
    tag_rows = []
    for tags, nanos, values in read_points(path):
        host = tags["hostname"]
        if host not in tag_ids:
            tag_ids[host] = len(tag_ids) + 1
            tag_rows.append([tag_ids[host]] + [tags.get(name, "") for name in TAG_COLUMNS])
        yield ("cpu", [rfc3339(nanos), tag_ids[host], host] + values)
    for row in tag_rows:
        yield ("tags", row)


def literal(value):
    if isinstance(value, str):
        return "'" + value.replace("'", "''") + "'"
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("TSBS values must be finite")
        return repr(value)
    return str(value)


class Client:
    def __init__(self, url, api_key):
        self.url = url.rstrip("/") + "/v1/sql"
        self.headers = {"content-type": "application/json"}
        if api_key:
            self.headers["authorization"] = f"Bearer {api_key}"

    def execute(self, statements):
        body = json.dumps({"statements": [{"sql": sql} for sql in statements]}).encode()
        request = urllib.request.Request(self.url, body, self.headers)
        try:
            with urllib.request.urlopen(request, timeout=600) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{error.code}: {error.read().decode()[:500]}") from None


def insert_sql(table, columns, batch):
    values = ", ".join("(" + ", ".join(map(literal, row)) + ")" for row in batch)
    return f"INSERT INTO {table} ({', '.join(columns)}) VALUES {values}"


def load(args):
    client = Client(args.url, os.environ.get("CHIRONDB_API_KEY"))
    for statement in SCHEMA:
        client.execute([statement])
    columns = {
        "cpu": ("time", "tags_id", "hostname") + CPU_FIELDS,
        "tags": ("id",) + TAG_COLUMNS,
    }
    started = time.monotonic()
    loaded = {"cpu": 0, "tags": 0}
    pending = set()
    batches = {"cpu": [], "tags": []}

    def submit(pool, table):
        batch, batches[table] = batches[table], []
        loaded[table] += len(batch)
        pending.add(pool.submit(client.execute, [insert_sql(table, columns[table], batch)]))

    with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
        for table, row in rows(args.data):
            batches[table].append(row)
            if len(batches[table]) >= args.batch_rows:
                submit(pool, table)
            if len(pending) >= args.workers * 2:
                done, _ = concurrent.futures.wait(pending, return_when="FIRST_COMPLETED")
                for future in done:
                    future.result()
                pending.difference_update(done)
        for table in batches:
            if batches[table]:
                submit(pool, table)
        for future in concurrent.futures.as_completed(pending):
            future.result()
    elapsed = time.monotonic() - started
    report = {
        "cpu_rows": loaded["cpu"],
        "hosts": loaded["tags"],
        "seconds": round(elapsed, 3),
        "rows_per_second": round(loaded["cpu"] / elapsed, 1) if elapsed else None,
        "batch_rows": args.batch_rows,
        "workers": args.workers,
    }
    print(json.dumps(report))


def write_csv(args):
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "cpu.csv"), "w", newline="") as cpu, open(
        os.path.join(args.out, "tags.csv"), "w", newline=""
    ) as tags:
        writers = {"cpu": csv.writer(cpu), "tags": csv.writer(tags)}
        for table, row in rows(args.data):
            writers[table].writerow([repr(value) if isinstance(value, float) else value for value in row])
    with open(os.path.join(args.out, "schema.sql"), "w") as schema:
        schema.write(";\n".join(SCHEMA) + ";\n")


def responses(path):
    """Query text -> result rows from `--print-responses` output."""
    decoder = json.JSONDecoder()
    text = open(path).read()
    found = {}
    index = 0
    while True:
        index = text.find("{", index)
        if index < 0:
            return found
        try:
            item, end = decoder.raw_decode(text, index)
        except json.JSONDecodeError:
            index += 1
            continue
        if isinstance(item, dict) and "query" in item and "results" in item:
            found[" ".join(item["query"].split())] = item["results"]
        index = end


def normalize(value):
    """Comparable form: numbers rounded to 9 significant digits, times as UTC."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return float(f"{float(value):.9g}")
    if isinstance(value, str):
        try:
            moment = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if moment.tzinfo is not None:
                return moment.astimezone(datetime.timezone.utc).isoformat()
        except ValueError:
            pass
    return value


def canonical(results):
    return [{key: normalize(value) for key, value in row.items()} for row in results]


def same_rows(query, left, right):
    """Equal results; order counts only when the query has an ORDER BY."""
    left, right = canonical(left), canonical(right)
    if "order by" not in query.lower():
        key = lambda row: json.dumps(row, sort_keys=True)  # noqa: E731
        left, right = sorted(left, key=key), sorted(right, key=key)
    return left == right


def compare(args):
    left, right = responses(args.chirondb), responses(args.reference)
    report = {"queries": len(left), "matched": 0, "mismatched": [], "missing": []}
    for query, rows_left in left.items():
        if query not in right:
            report["missing"].append(query)
        elif same_rows(query, rows_left, right[query]):
            report["matched"] += 1
        else:
            report["mismatched"].append(
                {"query": query, "chirondb_rows": len(rows_left), "reference_rows": len(right[query])}
            )
    print(json.dumps(report, indent=2))
    return 0 if report["queries"] and report["matched"] == report["queries"] else 1


def quantiles(path):
    """Latency quantiles (ms) of one query type from a runner `--results-file`."""
    totals = json.load(open(path))["Totals"]["overallQuantiles"]
    labels = [label for label in totals if label != "all_queries"]
    return totals[labels[0]] if len(labels) == 1 else totals["all_queries"]


def summary(args):
    """Markdown table from a run directory written by the benchmark run script."""
    print("| Query type | Results match | ChironDB p50 / p99 ms | PostgreSQL p50 / p99 ms | p50 ratio |")
    print("|---|---|---|---|---|")
    for name in sorted(os.listdir(args.run)):
        if not (name.startswith("compare-") and name.endswith(".json")):
            continue
        query = name[len("compare-"):-len(".json")]
        result = json.load(open(os.path.join(args.run, name)))
        cells = [query, f"{result['matched']}/{result['queries']}"]
        latency = {}
        for target in ("chirondb", "postgres"):
            path = os.path.join(args.run, f"results-{target}-{query}.json")
            latency[target] = quantiles(path) if os.path.exists(path) else None
            q = latency[target]
            cells.append(f"{q['q50']:.1f} / {q['q99']:.1f}" if q else "failed")
        ratio = (
            f"{latency['chirondb']['q50'] / latency['postgres']['q50']:.1f}×"
            if latency["chirondb"] and latency["postgres"] and latency["postgres"]["q50"]
            else "—"
        )
        print("| " + " | ".join(cells + [ratio]) + " |")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    loader = commands.add_parser("load", help="create tables and insert rows over HTTP")
    loader.add_argument("--url", default="http://127.0.0.1:7401")
    loader.add_argument("--data", required=True, help="TSBS TimescaleDB-format file (.gz ok)")
    loader.add_argument("--batch-rows", type=int, default=1000)
    loader.add_argument("--workers", type=int, default=4)
    exporter = commands.add_parser("csv", help="write the same rows for PostgreSQL COPY")
    exporter.add_argument("--data", required=True)
    exporter.add_argument("--out", required=True)
    checker = commands.add_parser("compare", help="compare --print-responses outputs")
    checker.add_argument("--chirondb", required=True)
    checker.add_argument("--reference", required=True)
    summarizer = commands.add_parser("summary", help="markdown table of a run directory")
    summarizer.add_argument("--run", required=True)
    args = parser.parse_args()
    if args.command == "summary":
        summary(args)
    elif args.command == "load":
        load(args)
    elif args.command == "csv":
        write_csv(args)
    else:
        sys.exit(compare(args))


if __name__ == "__main__":
    main()
