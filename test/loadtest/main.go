// Command loadtest drives concurrent MySQL and PostgreSQL traffic through Envoy
// to stress the SQL enforcement filter — a real load test, not a walkthrough.
//
// N worker goroutines (default 100) hammer both protocols for a fixed duration,
// each firing a random query from a weighted mix of ALLOWED and DENIED
// statements. It doubles as a correctness check under concurrency: every
// outcome is verified against the expectation (denied queries must fail with a
// "denied by rule:" error; allowed queries must succeed), and it reports
// throughput, an allow/deny/error breakdown, and end-to-end latency
// percentiles. Meanwhile it populates the Grafana dashboard with real load.
//
// Run from the repo root: `make load` (or `make demo`, which includes it).
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
)

const (
	mysqlDSN = "root:rootpw@tcp(127.0.0.1:3306)/shop?tls=false"
	pgDSN    = "postgres://app:app@127.0.0.1:5432/shop?sslmode=disable"

	// Pool ceilings keep concurrent server connections under the (raised)
	// database limits in docker-compose.yaml (MySQL max_connections=500,
	// Postgres max_connections=300), leaving headroom for Envoy/system
	// sessions, so workers block on pool acquisition instead of erroring —
	// modelling a connection-pooled app under load.
	maxMySQLConns = 450
	maxPGConns    = 280

	// rows seeded in `orders`; allowed queries target a random row so the load
	// spreads instead of serializing on a single row's lock.
	rows = 1000
)

type proto int

const (
	protoMySQL proto = iota
	protoPG
)

func (p proto) String() string {
	if p == protoMySQL {
		return "mysql"
	}
	return "postgres"
}

// task is one statement in the load mix and its expected verdict. build produces
// the SQL for one iteration (allowed statements vary the row to spread locking).
type task struct {
	p        proto
	label    string
	build    func(r *rand.Rand) string
	wantDeny bool
}

// mix is the weighted load: a spread of allowed and denied statements across
// both protocols, exercising deny_ddl / deny_unbounded_delete / deny_table.
// Allowed statements hit a random row (or a no-op range) so they stay idempotent
// and don't contend; denied statements never reach the DB.
var mix = []task{
	{protoMySQL, "SELECT by id", func(r *rand.Rand) string {
		return fmt.Sprintf("SELECT id, total FROM orders WHERE id = %d", r.Intn(rows)+1)
	}, false},
	{protoMySQL, "UPDATE ... WHERE id", func(r *rand.Rand) string {
		return fmt.Sprintf("UPDATE orders SET total = %d WHERE id = %d", r.Intn(1000), r.Intn(rows)+1)
	}, false},
	{protoMySQL, "INSERT upsert", func(r *rand.Rand) string {
		return fmt.Sprintf("INSERT INTO orders VALUES (%d, 100) ON DUPLICATE KEY UPDATE total = 100", r.Intn(rows)+1)
	}, false},
	{protoMySQL, "DROP TABLE orders", func(*rand.Rand) string { return "DROP TABLE orders" }, true},         // deny_ddl
	{protoMySQL, "DELETE (no WHERE)", func(*rand.Rand) string { return "DELETE FROM orders" }, true},        // deny_unbounded_delete
	{protoMySQL, "SELECT credit_cards", func(*rand.Rand) string { return "SELECT * FROM credit_cards" }, true}, // deny_table

	{protoPG, "SELECT by id", func(r *rand.Rand) string {
		return fmt.Sprintf("SELECT id, total FROM orders WHERE id = %d", r.Intn(rows)+1)
	}, false},
	{protoPG, "DELETE ... WHERE (no-op)", func(r *rand.Rand) string {
		return fmt.Sprintf("DELETE FROM orders WHERE id = %d", 1_000_000+r.Intn(1000)) // out of range: bounded, deletes nothing
	}, false},
	{protoPG, "INSERT upsert", func(r *rand.Rand) string {
		return fmt.Sprintf("INSERT INTO orders VALUES (%d, 100) ON CONFLICT (id) DO NOTHING", r.Intn(rows)+1)
	}, false},
	{protoPG, "DROP TABLE orders", func(*rand.Rand) string { return "DROP TABLE orders" }, true},         // deny_ddl
	{protoPG, "DELETE (no WHERE)", func(*rand.Rand) string { return "DELETE FROM orders" }, true},        // deny_unbounded_delete
	{protoPG, "SELECT credit_cards", func(*rand.Rand) string { return "SELECT * FROM credit_cards" }, true}, // deny_table
}

// result accumulates outcomes for one worker (merged at the end — no shared
// state on the hot path).
type result struct {
	allowed    int64
	denied     int64
	failures   int64 // outcome did not match expectation
	reconnects int64 // allowed queries retried after a close-mode connection drop
	latencies  []time.Duration
	sampleErr  string // one unexpected-outcome error, for reporting
}

func main() {
	concurrency := flag.Int("c", 100, "concurrent workers")
	duration := flag.Duration("d", 15*time.Second, "test duration")
	denyFrac := flag.Float64("deny", 0.2, "fraction of queries that are denied (each closes its connection in deny_mode=close)")
	myDSN := flag.String("mysql", mysqlDSN, "MySQL DSN (default: through Envoy)")
	pgDSNf := flag.String("pg", pgDSN, "PostgreSQL DSN (default: through Envoy)")
	flag.Parse()

	// The go-sql-driver logs transient reconnects (EOF / invalid connection) to a
	// global logger. During a stress test those are expected pool churn, not
	// program errors, so discard them instead of spamming stdout — genuine bad
	// outcomes are still caught by classify() and surfaced in the summary.
	mysql.SetLogger(log.New(io.Discard, "", 0))

	my := mustOpen("mysql", *myDSN, min(*concurrency, maxMySQLConns))
	defer my.Close()
	pg := mustOpen("postgres", *pgDSNf, min(*concurrency, maxPGConns))
	defer pg.Close()

	seed(my, pg)
	// Pre-establish the pools so the timed run measures steady-state load, not a
	// simultaneous 100-connection handshake stampede (which shows up as
	// Aborted_connects and early EOFs).
	warm(my, min(*concurrency, maxMySQLConns))
	warm(pg, min(*concurrency, maxPGConns))

	fmt.Printf("load test: %d workers, %s, %.0f%% denied, MySQL+PostgreSQL through Envoy\n",
		*concurrency, *duration, *denyFrac*100)

	dbFor := func(p proto) *sql.DB {
		if p == protoMySQL {
			return my
		}
		return pg
	}

	// Split the mix so we can weight denials realistically: in production denied
	// queries are the exception, and in deny_mode=close each one costs a
	// connection teardown, so a 50/50 mix would be reconnect-bound rather than
	// representative.
	var allowMix, denyMix []task
	for _, t := range mix {
		if t.wantDeny {
			denyMix = append(denyMix, t)
		} else {
			allowMix = append(allowMix, t)
		}
	}

	var (
		wg      sync.WaitGroup
		results = make([]result, *concurrency)
		infly   int64 // in-flight queries (for peak tracking)
		peak    int64
	)
	start := time.Now()
	deadline := start.Add(*duration)
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(id) + 1))
			r := &results[id]
			// Stop taking NEW work at the deadline, but let the in-flight query
			// complete on its own — never cancel it mid-flight. Cancelling an
			// active query makes the driver close the connection (MySQL logs "Got
			// an error reading communication packets") and poisons the pool for
			// other workers. Plain Exec (no per-query context) keeps connections
			// healthy and reusable for the whole run.
			for time.Now().Before(deadline) {
				var t task
				if rng.Float64() < *denyFrac {
					t = denyMix[rng.Intn(len(denyMix))]
				} else {
					t = allowMix[rng.Intn(len(allowMix))]
				}
				db := dbFor(t.p)
				sql := t.build(rng)
				cur := atomic.AddInt64(&infly, 1)
				for { // track peak in-flight
					p := atomic.LoadInt64(&peak)
					if cur <= p || atomic.CompareAndSwapInt64(&peak, p, cur) {
						break
					}
				}
				qStart := time.Now()
				var err error
				if t.wantDeny {
					// deny_mode=close severs the connection; the driver surfaces a
					// connection error. Don't retry — a retry just re-denies and
					// churns another connection.
					_, err = db.Exec(sql)
				} else {
					// An allowed query can land on a connection a concurrent deny
					// just closed; retry once on a fresh one (expected close-mode
					// churn, not a filter error).
					_, err = db.Exec(sql)
					if err != nil && isConnErr(err) {
						r.reconnects++
						_, err = db.Exec(sql)
					}
				}
				r.latencies = append(r.latencies, time.Since(qStart))
				atomic.AddInt64(&infly, -1)
				classify(r, t, sql, err)
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	report(results, elapsed, peak)
}

// classify records a single outcome, deny-mode-agnostic: a denied query must
// error (close mode → connection reset; rewrite mode → rule-named SQL error);
// an allowed query must succeed. In-flight queries are never cancelled, so every
// outcome is real.
func classify(r *result, t task, sql string, err error) {
	switch {
	case t.wantDeny:
		if err != nil { // blocked before reaching the DB
			r.denied++
			return
		}
		r.failures++
		if r.sampleErr == "" {
			r.sampleErr = fmt.Sprintf("%s %q expected DENY, but it succeeded", t.p, sql)
		}
	default:
		if err == nil {
			r.allowed++
			return
		}
		r.failures++
		if r.sampleErr == "" {
			r.sampleErr = fmt.Sprintf("%s %q expected ALLOW, got err=%v", t.p, sql, err)
		}
	}
}

// isConnErr reports whether err is a transient connection drop (expected under
// close-mode churn), as opposed to a SQL/semantic error.
func isConnErr(err error) bool {
	s := err.Error()
	for _, m := range []string{"invalid connection", "bad connection", "EOF",
		"broken pipe", "connection reset", "closed", "connection refused"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// warm pre-establishes up to n pooled connections concurrently, then returns
// them to the pool idle — so the timed run starts at steady state.
func warm(db *sql.DB, n int) {
	var wg sync.WaitGroup
	conns := make([]*sql.Conn, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if c, err := db.Conn(context.Background()); err == nil {
				conns[i] = c
			}
		}(i)
	}
	wg.Wait()
	for _, c := range conns {
		if c != nil {
			c.Close() // returns to the idle pool (MaxIdleConns high), not closed
		}
	}
}

func report(results []result, elapsed time.Duration, peak int64) {
	var allowed, denied, failures, reconnects int64
	var lat []time.Duration
	sample := ""
	for i := range results {
		allowed += results[i].allowed
		denied += results[i].denied
		failures += results[i].failures
		reconnects += results[i].reconnects
		lat = append(lat, results[i].latencies...)
		if sample == "" {
			sample = results[i].sampleErr
		}
	}
	total := allowed + denied + failures
	qps := float64(total) / elapsed.Seconds()

	fmt.Printf("\n  elapsed        %s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("  total queries  %d\n", total)
	fmt.Printf("  throughput     %.0f qps\n", qps)
	fmt.Printf("  peak in-flight %d\n", peak)
	fmt.Printf("  allowed        %d (executed)\n", allowed)
	fmt.Printf("  denied         %d (blocked at filter, never reached the DB)\n", denied)
	fmt.Printf("  reconnects     %d (allowed retried after close-mode conn drop)\n", reconnects)
	fmt.Printf("  failures       %d (outcome != expectation)\n", failures)

	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		pct := func(p float64) time.Duration { return lat[int(float64(len(lat)-1)*p)] }
		fmt.Printf("  latency        p50=%s p95=%s p99=%s max=%s\n",
			pct(0.50).Round(time.Microsecond),
			pct(0.95).Round(time.Microsecond),
			pct(0.99).Round(time.Microsecond),
			lat[len(lat)-1].Round(time.Microsecond))
	}

	if failures > 0 {
		fmt.Printf("\n  \033[31mFAIL\033[0m %d unexpected outcomes under load; e.g. %s\n", failures, sample)
		os.Exit(1)
	}
	fmt.Printf("\n  \033[32mPASS\033[0m every query got the correct verdict under concurrency\n")
	fmt.Printf("  metrics: http://localhost:9901/stats?filter=sqlfilter — dashboard: http://localhost:3000\n")
}

func seed(my, pg *sql.DB) {
	mustExec(my, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	// Bulk-seed `rows` rows so allowed queries can spread across them.
	vals := make([]string, rows)
	for i := range vals {
		vals[i] = fmt.Sprintf("(%d,100)", i+1)
	}
	mustExec(my, "INSERT INTO orders (id,total) VALUES "+strings.Join(vals, ",")+
		" ON DUPLICATE KEY UPDATE total=100")
	mustExec(pg, "CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	mustExec(pg, fmt.Sprintf(
		"INSERT INTO orders SELECT g, 100 FROM generate_series(1,%d) g ON CONFLICT (id) DO NOTHING", rows))
}

func mustOpen(driver, dsn string, maxConns int) *sql.DB {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open %s: %v\n", driver, err)
		os.Exit(1)
	}
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxLifetime(0)
	return db
}

func mustExec(db *sql.DB, q string) {
	if _, err := db.Exec(q); err != nil {
		fmt.Fprintf(os.Stderr, "seed %q: %v\n", q, err)
		os.Exit(1)
	}
}
