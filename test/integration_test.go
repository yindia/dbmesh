//go:build integration

// Package test drives real MySQL and PostgreSQL clients through the running
// Envoy stack (see deploy/docker-compose.yaml) to verify end-to-end enforcement.
//
// Prerequisite: `make up` (stack running, ports 3306/5432/9901 exposed).
// Run: `make integration-test`.
package test

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/lib/pq"
)

const (
	mysqlDSN = "root:rootpw@tcp(127.0.0.1:3306)/shop?tls=false&timeout=10s"
	pgDSN    = "postgres://app:app@127.0.0.1:5432/shop?sslmode=disable"
)

func init() {
	// deny_mode=close severs the connection per denial; silence the driver's
	// global "unexpected EOF" logging so test output stays readable.
	mysql.SetLogger(mysqlLog{})
}

type mysqlLog struct{}

func (mysqlLog) Print(...any) {}

// isConnClosed matches the connection-severed errors a deny_mode=close denial
// produces client-side (the rule itself is recorded in the audit event/metric).
func isConnClosed(s string) bool {
	for _, m := range []string{"invalid connection", "bad connection", "EOF",
		"broken pipe", "connection reset", "server closed the connection",
		"use of closed network connection"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func openWithRetry(t *testing.T, driver, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatalf("open %s: %v", driver, err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if err = db.Ping(); err == nil {
			return db
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("could not reach %s through Envoy: %v", driver, err)
	return nil
}

// mustExec asserts a statement succeeds (allowed path).
func mustExec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, err := db.Exec(q); err != nil {
		t.Fatalf("expected ALLOW for %q, got error: %v", q, err)
	}
}

// mustDeny asserts a statement is rejected by the filter (never reaching the DB).
// deny_mode=close severs the connection; deny_mode=rewrite returns an error
// naming the rule. The rule name is asserted only when it's delivered (rewrite).
func mustDeny(t *testing.T, db *sql.DB, q, rule string) {
	t.Helper()
	_, err := db.Exec(q)
	if err == nil {
		t.Fatalf("expected DENY (%s) for %q, but it succeeded", rule, q)
	}
	s := err.Error()
	if !strings.Contains(s, "denied by rule") && !isConnClosed(s) {
		t.Fatalf("expected DENY (%s) for %q, got a non-deny error: %v", rule, q, err)
	}
	if strings.Contains(s, "denied by rule") && !strings.Contains(s, rule) {
		t.Fatalf("expected error to name rule %q for %q, got: %v", rule, q, err)
	}
}

func TestMySQLEnforcement(t *testing.T) {
	db := openWithRetry(t, "mysql", mysqlDSN)
	defer db.Close()

	mustExec(t, db, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	mustExec(t, db, "INSERT INTO orders VALUES (1,100) ON DUPLICATE KEY UPDATE total=100")
	mustExec(t, db, "SELECT * FROM orders")
	mustExec(t, db, "UPDATE orders SET total=200 WHERE id=1")

	mustDeny(t, db, "DROP TABLE orders", "deny_ddl")
	mustDeny(t, db, "DELETE FROM orders", "deny_unbounded_delete")
	mustDeny(t, db, "SELECT * FROM credit_cards", "deny_table")

	// Connection remains usable after a rewrite-mode denial.
	mustExec(t, db, "SELECT 1")
}

func TestPostgresEnforcement(t *testing.T) {
	db := openWithRetry(t, "postgres", pgDSN)
	defer db.Close()

	mustExec(t, db, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	mustExec(t, db, "INSERT INTO orders VALUES (1,100) ON CONFLICT (id) DO NOTHING")
	mustExec(t, db, "SELECT * FROM orders")
	mustExec(t, db, "DELETE FROM orders WHERE id=999")

	mustDeny(t, db, "DROP TABLE orders", "deny_ddl")
	mustDeny(t, db, "DELETE FROM orders", "deny_unbounded_delete")
	mustDeny(t, db, "SELECT * FROM credit_cards", "deny_table")
}

// mustPrepareOK asserts a server-side prepared statement is created (allowed).
// db.Prepare uses the binary/extended prepared-statement protocol
// (MySQL COM_STMT_PREPARE, Postgres Parse), not a simple query.
func mustPrepareOK(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	stmt, err := db.Prepare(q)
	if err != nil {
		t.Fatalf("expected ALLOW preparing %q, got: %v", q, err)
	}
	stmt.Close()
}

// mustPrepareDeny asserts a prepared statement is rejected at prepare time with
// an error naming the rule.
func mustPrepareDeny(t *testing.T, db *sql.DB, q, rule string) {
	t.Helper()
	stmt, err := db.Prepare(q)
	if err == nil {
		stmt.Close()
		t.Fatalf("expected DENY (%s) preparing %q, but it succeeded", rule, q)
	}
	s := err.Error()
	if !strings.Contains(s, "denied by rule") && !isConnClosed(s) {
		t.Fatalf("expected DENY (%s) preparing %q, got a non-deny error: %v", rule, q, err)
	}
	if strings.Contains(s, "denied by rule") && !strings.Contains(s, rule) {
		t.Fatalf("preparing %q: expected rule %q, got: %v", q, rule, err)
	}
}

// TestMySQLPreparedStatements verifies enforcement on the binary
// COM_STMT_PREPARE path, including denial across the prepare/execute boundary.
func TestMySQLPreparedStatements(t *testing.T) {
	db := openWithRetry(t, "mysql", mysqlDSN)
	defer db.Close()
	mustExec(t, db, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")

	mustPrepareOK(t, db, "SELECT total FROM orders WHERE id = ?")
	mustPrepareOK(t, db, "DELETE FROM orders WHERE id = ?")
	mustPrepareDeny(t, db, "SELECT * FROM credit_cards WHERE id = ?", "deny_table")
	mustPrepareDeny(t, db, "DELETE FROM orders", "deny_unbounded_delete")
	mustPrepareDeny(t, db, "DROP TABLE orders", "deny_ddl")

	// Prepared allowed statement still works after denials, and executes.
	stmt, err := db.Prepare("SELECT total FROM orders WHERE id = ?")
	if err != nil {
		t.Fatalf("prepare after denials failed: %v", err)
	}
	defer stmt.Close()
	if _, err := stmt.Query(1); err != nil {
		t.Fatalf("execute prepared after denials failed: %v", err)
	}
}

// TestPostgresPreparedStatements verifies enforcement on the extended-protocol
// Parse path.
func TestPostgresPreparedStatements(t *testing.T) {
	db := openWithRetry(t, "postgres", pgDSN)
	defer db.Close()
	mustExec(t, db, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")

	mustPrepareOK(t, db, "SELECT total FROM orders WHERE id = $1")
	mustPrepareOK(t, db, "DELETE FROM orders WHERE id = $1")
	mustPrepareDeny(t, db, "SELECT * FROM credit_cards WHERE id = $1", "deny_table")
	mustPrepareDeny(t, db, "DELETE FROM orders", "deny_unbounded_delete")
	mustPrepareDeny(t, db, "DROP TABLE orders", "deny_ddl")
}

// TestBypassAttemptsBlocked verifies the hardened classifier catches statements
// that hide their real operation/table behind multi-statement batches, CTEs,
// EXPLAIN, executable comments, comma joins, USING, the TABLE form, and
// subqueries — the confirmed edge-case bypasses.
func TestBypassAttemptsBlocked(t *testing.T) {
	myMulti := openWithRetry(t, "mysql", mysqlDSN+"&multiStatements=true")
	defer myMulti.Close()
	my := openWithRetry(t, "mysql", mysqlDSN)
	defer my.Close()
	pg := openWithRetry(t, "postgres", pgDSN)
	defer pg.Close()

	mustExec(t, my, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	mustExec(t, pg, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")

	// MySQL bypass vectors.
	mustDeny(t, myMulti, "SELECT 1; DROP TABLE orders", "deny_ddl")
	mustDeny(t, my, "SELECT * FROM orders o, credit_cards c WHERE o.id=c.oid", "deny_table")
	mustDeny(t, my, "/*!40000 DROP TABLE orders */", "deny_ddl")
	mustDeny(t, my, "PREPARE p1 FROM 'DROP TABLE orders'", "deny_ddl")

	// PostgreSQL bypass vectors.
	mustDeny(t, pg, "WITH t AS (SELECT 1) DELETE FROM orders", "deny_unbounded_delete")
	mustDeny(t, pg, "EXPLAIN ANALYZE DELETE FROM orders", "deny_unbounded_delete")
	mustDeny(t, pg, "TABLE credit_cards", "deny_table")
	mustDeny(t, pg, "DELETE FROM logs USING credit_cards WHERE logs.cid=credit_cards.id", "deny_table")
	mustDeny(t, pg, "SELECT * FROM (SELECT * FROM credit_cards) x", "deny_table")

	// Round-2 vectors.
	mustDeny(t, my, "SELECT 1--+(SELECT 1 FROM credit_cards)", "deny_table")     // MySQL --+ not a comment
	mustDeny(t, my, "HANDLER credit_cards OPEN", "deny_table")                    // direct table read
	mustDeny(t, my, "LOAD DATA INFILE '/tmp/x' INTO TABLE credit_cards", "deny_table")
	mustDeny(t, my, "DELETE FROM orders /*!99999 WHERE id<0 */", "deny_unbounded_delete") // gated WHERE decoy
	mustDeny(t, pg, "WITH t AS (UPDATE credit_cards SET total=1 RETURNING *) SELECT 1", "deny_table") // data-modifying CTE
	mustDeny(t, pg, "COPY credit_cards TO STDOUT", "deny_table")                  // bulk exfil
	mustDeny(t, pg, "COPY credit_cards FROM PROGRAM 'echo x'", "deny_table")      // server-side RCE vector
	mustDeny(t, pg, "SELECT * FROM generate_series(1,(SELECT count(*) FROM credit_cards))", "deny_table") // TVF arg subquery
	mustDeny(t, pg, "SELECT 1 UNION SELECT id FROM credit_cards", "deny_table")   // UNION
	mustDeny(t, pg, "MERGE INTO credit_cards t USING orders s ON t.id=s.id WHEN MATCHED THEN DELETE", "deny_table")
	mustDeny(t, pg, "DO $$BEGIN DROP TABLE orders; END$$", "deny_ddl")            // PG DO block: inner verb classified
	mustDeny(t, pg, "DO $$BEGIN DELETE FROM credit_cards; END$$", "deny_unbounded_delete")

	// Controls: legitimate statements still pass.
	mustExec(t, my, "SELECT * FROM orders WHERE id=1")
	mustExec(t, pg, "DELETE FROM orders WHERE id=99999")
}

// TestComplexAllowed verifies legitimate complex queries are NOT false-positived
// by the classifier (joins, CTEs, window functions, subqueries, INSERT..SELECT).
func TestComplexAllowed(t *testing.T) {
	for _, tc := range []struct{ driver, dsn, win string }{
		{"mysql", mysqlDSN, "ROW_NUMBER() OVER (ORDER BY total DESC) rn"},
		{"postgres", pgDSN, "ROW_NUMBER() OVER (ORDER BY total DESC) AS rn"},
	} {
		t.Run(tc.driver, func(t *testing.T) {
			db := openWithRetry(t, tc.driver, tc.dsn)
			defer db.Close()
			mustExec(t, db, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
			mustExec(t, db, "CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY, name VARCHAR(64))")
			for _, q := range []string{
				"SELECT o.id, u.name FROM orders o JOIN users u ON o.id=u.id WHERE o.total >= 0",
				"WITH r AS (SELECT id FROM orders WHERE total >= 0) SELECT r.id FROM r JOIN users u ON u.id=r.id",
				"SELECT id, " + tc.win + " FROM orders",
				"SELECT total, COUNT(*) c FROM orders GROUP BY total HAVING COUNT(*) >= 1",
				"SELECT * FROM orders WHERE id IN (SELECT id FROM users)",
				"UPDATE orders SET total=total WHERE id IN (SELECT id FROM users)",
				"INSERT INTO orders SELECT * FROM orders WHERE 1=0",
			} {
				mustExec(t, db, q)
			}
		})
	}
}

// TestPostgresPipelinedDenyCloses proves that a denied query inside a pipelined
// extended-protocol batch (multiple Syncs) causes a fast connection close rather
// than a desync/hang. With the rewrite (single failing statement) this would
// under-deliver ReadyForQuery and the client would block until the deadline.
func TestPostgresPipelinedDenyCloses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, err := pgconn.Connect(ctx, pgDSN)
	if err != nil {
		t.Fatalf("pgconn connect: %v", err)
	}
	defer conn.Close(context.Background())

	p := conn.StartPipeline(ctx)
	p.SendQueryParams("SELECT * FROM credit_cards WHERE id=$1", [][]byte{[]byte("1")}, nil, nil, nil) // denied
	p.SendPipelineSync()
	p.SendQueryParams("SELECT 1", nil, nil, nil, nil) // allowed sibling in the same flush
	p.SendPipelineSync()
	if err := p.Flush(); err != nil {
		return // connection already closed on flush — fast + correct
	}

	start := time.Now()
	successes := 0
	for i := 0; i < 10; i++ {
		res, err := p.GetResults()
		if err != nil || res == nil {
			break // connection closed / pipeline error / exhausted
		}
		if rr, ok := res.(*pgconn.ResultReader); ok {
			if _, err := rr.Close(); err == nil {
				successes++
			}
		}
	}
	elapsed := time.Since(start)
	_ = p.Close()

	if elapsed > 3*time.Second {
		t.Fatalf("pipelined deny hung for %v — connection was not closed fast", elapsed)
	}
	if successes >= 2 {
		t.Fatalf("denied query in the pipeline was not blocked (both queries succeeded)")
	}
}

// TestConcurrentLoad drives many connections in parallel through Envoy to shake
// out races/panics under load and confirm enforcement holds concurrently.
func TestConcurrentLoad(t *testing.T) {
	seed := openWithRetry(t, "mysql", mysqlDSN)
	mustExec(t, seed, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	seed.Close()

	const workers, iters = 16, 20
	var wg sync.WaitGroup
	errs := make(chan error, workers*iters*2)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			db, err := sql.Open("mysql", mysqlDSN)
			if err != nil {
				errs <- err
				return
			}
			defer db.Close()
			for i := 0; i < iters; i++ {
				// Allowed — retry once on a connection drop: the interleaved
				// denied DROP severs its connection in deny_mode=close, which can
				// briefly churn the pool.
				if _, err := db.Exec("SELECT * FROM orders WHERE id=1"); err != nil {
					if isConnClosed(err.Error()) {
						_, err = db.Exec("SELECT * FROM orders WHERE id=1")
					}
					if err != nil {
						errs <- fmt.Errorf("allowed query failed: %w", err)
					}
				}
				// Denied — close mode severs the connection; rewrite names the rule.
				_, err := db.Exec("DROP TABLE orders")
				if err == nil || (!strings.Contains(err.Error(), "deny_ddl") && !isConnClosed(err.Error())) {
					errs <- fmt.Errorf("DROP not denied under load: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	n := 0
	for err := range errs {
		if n < 5 {
			t.Error(err)
		}
		n++
	}
	if n > 0 {
		t.Fatalf("%d errors under concurrent load", n)
	}
}

// TestMetricsExposed confirms the filter's proxy-wasm counters reach Envoy.
func TestMetricsExposed(t *testing.T) {
	resp, err := http.Get("http://127.0.0.1:9901/stats?filter=sqlfilter")
	if err != nil {
		t.Fatalf("query Envoy admin: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "sqlfilter_queries_total") {
		t.Fatalf("expected sqlfilter_queries_total in stats, got:\n%s", body)
	}
}
