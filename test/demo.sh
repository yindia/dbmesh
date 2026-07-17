#!/usr/bin/env bash
# End-to-end demo: drive real MySQL and PostgreSQL clients through Envoy, show
# allowed queries succeeding and denied queries rejected with a rule-named error,
# then read the audit events back from the Kinesis stream.
#
# Run from the repo root: `make demo` (or `bash test/demo.sh`).
set -uo pipefail

COMPOSE="docker compose -f deploy/docker-compose.yaml"
MYSQL="$COMPOSE exec -T mysql mysql -h envoy -P 3306 -uroot -prootpw --ssl-mode=DISABLED shop -N"
PSQL="$COMPOSE exec -T postgres psql postgresql://app:app@envoy:5432/shop?sslmode=disable -v ON_ERROR_STOP=0 -c"

hr()   { printf '\n\033[1;34m== %s ==\033[0m\n' "$1"; }
ok()   { printf '  \033[32mALLOW\033[0m %s\n' "$1"; }
deny() { printf '  \033[31mDENY \033[0m %s\n' "$1"; }

run_mysql() { echo "$2" | $MYSQL 2>&1 | sed 's/^/      /'; }
run_pg()    { $PSQL "$2" 2>&1 | sed 's/^/      /'; }

hr "MySQL — seed"
ok "CREATE TABLE orders";              run_mysql ok "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)"
ok "INSERT INTO orders";               run_mysql ok "INSERT INTO orders VALUES (1, 100) ON DUPLICATE KEY UPDATE total=100"

hr "MySQL — allowed"
ok "SELECT * FROM orders";             run_mysql ok "SELECT * FROM orders"
ok "UPDATE ... WHERE (bounded)";       run_mysql ok "UPDATE orders SET total=200 WHERE id=1"

hr "MySQL — denied (deny_mode=close: connection dropped at filter, never reaches DB)"
deny "DROP TABLE orders  -> deny_ddl";               run_mysql deny "DROP TABLE orders"
deny "DELETE (no WHERE)  -> deny_unbounded_delete";  run_mysql deny "DELETE FROM orders"
deny "SELECT credit_cards-> deny_table";             run_mysql deny "SELECT * FROM credit_cards"

hr "PostgreSQL — seed"
ok "CREATE TABLE orders";              run_pg ok "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)"
ok "INSERT INTO orders";               run_pg ok "INSERT INTO orders VALUES (1, 100) ON CONFLICT (id) DO NOTHING"

hr "PostgreSQL — allowed"
ok "SELECT * FROM orders";             run_pg ok "SELECT * FROM orders"
ok "DELETE ... WHERE (bounded)";       run_pg ok "DELETE FROM orders WHERE id=999"

hr "PostgreSQL — denied (deny_mode=close: connection dropped at filter, never reaches DB)"
deny "DROP TABLE orders  -> deny_ddl";               run_pg deny "DROP TABLE orders"
deny "DELETE (no WHERE)  -> deny_unbounded_delete";  run_pg deny "DELETE FROM orders"
deny "SELECT credit_cards-> deny_table";             run_pg deny "SELECT * FROM credit_cards"

hr "Prepared statements (MySQL COM_STMT_PREPARE / Postgres Parse)"
echo "  Driving real driver prepared statements through Envoy — enforcement"
echo "  happens at PREPARE time, on the binary/extended wire protocols."
if command -v go >/dev/null 2>&1; then
  ( cd test && go run ./prepared ) 2>&1 | sed 's/^/  /'
else
  echo "  (skipped: Go not on PATH)"
fi

hr "Complex queries & adversarial edge cases"
echo "  Complex LEGITIMATE queries (joins, CTEs, window fns, subqueries,"
echo "  INSERT..SELECT, multi-statement) must be ALLOWED; adversarial queries that"
echo "  hide intent (CTEs, EXPLAIN, comments, comma joins, USING, TABLE/COPY/"
echo "  HANDLER/GRANT/MERGE/DO, sql_mode/charset tricks, schema-qualified) DENIED."
echo "  Also covers PREPARE/EXECUTE user-variable indirection (de-opaqued via"
echo "  per-connection state) and latin1 charset transcoding of a non-ASCII table."
if command -v go >/dev/null 2>&1; then
  ( cd test && go run ./edgecases ) 2>&1 | sed 's/^/  /'
else
  echo "  (skipped: Go not on PATH)"
fi

# Read the audit trail from the walkthrough BEFORE the load test — the load test
# floods the stream with thousands of events and can overwhelm LocalStack's
# single-node Kinesis, so we sample the (small) walkthrough stream first.
hr "Audit events from Kinesis (sql-audit)"
echo "  One JSON event per intercepted query. Denials name the rule in"
echo "  rule_matched even in deny_mode=close (recorded at decision time, before"
echo "  the connection is closed)."
sleep 2
# Read the audit trail without ever hanging the demo. Two layers of protection:
#   1. AWS CLI connect/read timeouts + AWS_MAX_ATTEMPTS=1 bound each awslocal call.
#   2. A portable host watchdog (no GNU `timeout` needed — works on macOS): the
#      whole `docker compose exec` runs in the background writing to a temp file;
#      a killer subshell terminates it after KINESIS_TIMEOUT seconds. python then
#      reads whatever was captured (empty -> "unavailable"), so the demo continues.
KINESIS_TIMEOUT="${KINESIS_TIMEOUT:-45}"
KOUT="$(mktemp -t sqlaudit.XXXXXX)"
$COMPOSE exec -T -e AWS_MAX_ATTEMPTS=1 localstack bash -c '
  aws_k() { awslocal --cli-connect-timeout 4 --cli-read-timeout 8 kinesis "$@" 2>/dev/null; }
  SHARD=""
  for attempt in 1 2 3; do
    SHARD=$(aws_k list-shards --stream-name sql-audit --query "Shards[0].ShardId" --output text)
    [ -n "$SHARD" ] && [ "$SHARD" != "None" ] && break
    sleep 1
  done
  if [ -z "$SHARD" ] || [ "$SHARD" = "None" ]; then echo "__UNAVAILABLE__"; exit 0; fi
  ITER=$(aws_k get-shard-iterator --stream-name sql-audit --shard-id "$SHARD" \
           --shard-iterator-type TRIM_HORIZON --query ShardIterator --output text)
  [ -z "$ITER" ] && { echo "__UNAVAILABLE__"; exit 0; }
  for attempt in 1 2 3; do
    OUT=$(aws_k get-records --shard-iterator "$ITER" --limit 200 --output json)
    echo "$OUT" | grep -q "\"Records\"" && { echo "$OUT"; exit 0; }
    sleep 1
  done
  echo "__UNAVAILABLE__"
' >"$KOUT" 2>/dev/null &
KPID=$!
( sleep "$KINESIS_TIMEOUT"; kill -TERM "$KPID" 2>/dev/null; sleep 1; kill -KILL "$KPID" 2>/dev/null ) >/dev/null 2>&1 &
KILLER=$!
wait "$KPID" 2>/dev/null
kill -TERM "$KILLER" 2>/dev/null; wait "$KILLER" 2>/dev/null
python3 -c '
import sys, json, base64
raw = open(sys.argv[1]).read().strip() if len(sys.argv) > 1 else ""
if not raw or "__UNAVAILABLE__" in raw:
    print("  (Kinesis unavailable/slow — skipping; publishing is verified via the"); print("   sqlfilter_events_published_total_ok metric)"); sys.exit(0)
try:
    data = json.loads(raw)
except Exception as e:
    print("  could not parse get-records output:", e); sys.exit(0)
recs = data.get("Records", [])
evs = [json.loads(base64.b64decode(r["Data"])) for r in recs]
allows = [e for e in evs if e.get("verdict") == "allow"]
denies = [e for e in evs if e.get("verdict") == "deny"]
print(f"  {len(recs)} event(s) ({len(allows)} allow, {len(denies)} deny); sampling both:\n")
for ev in allows[:2] + denies[:3]:
    print(json.dumps(ev, indent=2)); print()
' "$KOUT"
rm -f "$KOUT"

hr "Load test — concurrent traffic through Envoy (finale: drives the dashboard)"
LOAD_CONCURRENCY="${LOAD_CONCURRENCY:-100}"
LOAD_DURATION="${LOAD_DURATION:-15s}"
LOAD_DENY="${LOAD_DENY:-0.2}"
echo "  ${LOAD_CONCURRENCY} workers firing an allow/deny mix at both protocols for"
echo "  ${LOAD_DURATION}; every outcome is verified under concurrency, and this"
echo "  drives the Grafana dashboard with real load. Denials (deny_mode=close)"
echo "  are blocked at the filter and never reach the DB."
if command -v go >/dev/null 2>&1; then
  ( cd test && go run ./loadtest -c "$LOAD_CONCURRENCY" -d "$LOAD_DURATION" -deny "$LOAD_DENY" ) 2>&1 | sed 's/^/  /'
else
  echo "  (skipped: Go not on PATH)"
fi

echo
echo "Done. Envoy admin/stats: http://localhost:9901/stats?filter=sqlfilter — Grafana: http://localhost:3000"
