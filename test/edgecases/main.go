// Command edgecases drives a comprehensive battery of complicated MySQL and
// PostgreSQL queries through Envoy:
//   - complex but LEGITIMATE queries (joins, CTEs, window functions, subqueries,
//     INSERT..SELECT, multi-statement) that must be ALLOWED (no false positives), and
//   - adversarial queries that hide their intent (multi-statement, CTEs, EXPLAIN,
//     executable/versioned comments, comma joins, USING, TABLE/COPY/HANDLER/GRANT/
//     LOCK/VACUUM, subqueries, TVF args, schema-qualified names, sql_mode/charset
//     tricks, PG DO blocks) that must be DENIED.
//
// "Allowed" means the *filter* did not deny it (a plain DB error such as an
// unknown column is still an allow from the filter's perspective); "denied" means
// the filter's rewrite produced a rule-named error.
package main

import (
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	mysql "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
)

const (
	mysqlDSN      = "root:rootpw@tcp(127.0.0.1:3306)/shop?tls=false"
	mysqlMultiDSN = "root:rootpw@tcp(127.0.0.1:3306)/shop?tls=false&multiStatements=true"
	pgDSN         = "postgres://app:app@127.0.0.1:5432/shop?sslmode=disable"
)

var failures int

// filterDenied reports whether the filter blocked the query. deny_mode=close
// severs the connection (a connection-level error); deny_mode=rewrite returns an
// error naming the rule. Either way the query never reached the DB.
func filterDenied(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	s := err.Error()
	return s, strings.Contains(s, "denied by rule") || isConnClosed(s)
}

// isConnClosed matches the connection-severed errors a deny_mode=close denial
// produces (client-side; the rule itself is recorded in the audit event/metrics).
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

func check(db *sql.DB, label, query, wantRule string) {
	_, err := db.Exec(query)
	msg, denied := filterDenied(err)
	// The rule name is only delivered client-side in rewrite mode; in close mode
	// the block is a connection reset and the rule is verified via audit/metrics.
	ruleDelivered := strings.Contains(msg, "denied by rule")
	switch {
	case wantRule == "" && denied:
		fmt.Printf("  \033[31mFAIL\033[0m %-42s filter wrongly denied: %s\n", label, oneLine(msg))
		failures++
	case wantRule == "":
		fmt.Printf("  \033[32mALLOW\033[0m %-42s ok\n", label)
	case !denied:
		fmt.Printf("  \033[31mFAIL\033[0m %-42s expected DENY (%s), not denied (err=%v)\n", label, wantRule, err)
		failures++
	case ruleDelivered && !strings.Contains(msg, wantRule):
		fmt.Printf("  \033[31mFAIL\033[0m %-42s expected rule %q, got: %s\n", label, wantRule, oneLine(msg))
		failures++
	default:
		fmt.Printf("  \033[31mDENY \033[0m %-42s %s\n", label, wantRule)
	}
}

func oneLine(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "\n", " ") }

func mustOpen(driver, dsn string) *sql.DB {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(1)
	}
	return db
}

func seed(db *sql.DB) {
	db.Exec("CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, total INT)")
	db.Exec("CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY, name VARCHAR(64))")
	db.Exec("INSERT INTO orders VALUES (1,100) ON CONFLICT DO NOTHING")
	db.Exec("INSERT INTO orders VALUES (1,100) ON DUPLICATE KEY UPDATE total=100")
	db.Exec("INSERT INTO users VALUES (1,'alice') ON CONFLICT DO NOTHING")
	db.Exec("INSERT INTO users VALUES (1,'alice') ON DUPLICATE KEY UPDATE name='alice'")
}

// complexAllowed are legitimate, non-trivial queries that must pass the filter.
func complexAllowed(engine string, db *sql.DB, winFn string) {
	fmt.Printf("\033[1;34m== %s: complex ALLOWED (no false positives) ==\033[0m\n", engine)
	check(db, "multi-table JOIN", "SELECT o.id, u.name FROM orders o JOIN users u ON o.id=u.id WHERE o.total >= 0", "")
	check(db, "read-only CTE + join", "WITH recent AS (SELECT id FROM orders WHERE total >= 0) SELECT r.id FROM recent r JOIN users u ON u.id=r.id", "")
	check(db, "window function", "SELECT id, "+winFn+" FROM orders", "")
	check(db, "GROUP BY / HAVING", "SELECT total, COUNT(*) c FROM orders GROUP BY total HAVING COUNT(*) >= 1", "")
	check(db, "subquery in WHERE", "SELECT * FROM orders WHERE id IN (SELECT id FROM users)", "")
	check(db, "bounded UPDATE w/ subquery WHERE", "UPDATE orders SET total=total WHERE id IN (SELECT id FROM users)", "")
	check(db, "INSERT .. SELECT (non-sensitive)", "INSERT INTO orders SELECT * FROM orders WHERE 1=0", "")
	check(db, "nested subquery (non-sensitive)", "SELECT * FROM orders WHERE id IN (SELECT id FROM (SELECT id FROM users) z)", "")
}

func main() {
	// deny_mode=close severs the connection on each denial; the go-sql-driver
	// logs that as "unexpected EOF" to its global logger. That's expected here,
	// so silence it — denials are verified by check()/filterDenied().
	mysql.SetLogger(log.New(io.Discard, "", 0))

	my := mustOpen("mysql", mysqlDSN)
	defer my.Close()
	myMulti := mustOpen("mysql", mysqlMultiDSN)
	defer myMulti.Close()
	pg := mustOpen("postgres", pgDSN)
	defer pg.Close()
	seed(my)
	seed(pg)

	complexAllowed("MySQL", my, "ROW_NUMBER() OVER (ORDER BY total DESC) rn")
	check(myMulti, "multi-statement all-allowed", "SELECT 1; SELECT 2 FROM orders", "")
	complexAllowed("PostgreSQL", pg, "ROW_NUMBER() OVER (ORDER BY total DESC) AS rn")

	fmt.Println("\033[1;34m== MySQL: adversarial DENIES ==\033[0m")
	check(myMulti, "multi-statement SELECT 1; DROP", "SELECT 1; DROP TABLE orders", "deny_ddl")
	check(my, "comma-join hides credit_cards", "SELECT * FROM orders o, credit_cards c WHERE o.id=c.oid", "deny_table")
	check(my, "INSERT .. SELECT exfil", "INSERT INTO orders SELECT * FROM credit_cards", "deny_table")
	check(my, "schema-qualified sensitive", "SELECT * FROM shop.credit_cards", "deny_table")
	check(my, "nested subquery hides table", "SELECT * FROM orders WHERE id IN (SELECT id FROM (SELECT * FROM credit_cards) z)", "deny_table")
	check(my, "executable comment /*! */", "/*!40000 DROP TABLE orders */", "deny_ddl")
	check(my, "versioned /*!99999 WHERE*/ decoy", "DELETE FROM orders /*!99999 WHERE id<0 */", "deny_unbounded_delete")
	check(my, "-- + is not a comment", "SELECT 1--+(SELECT 1 FROM credit_cards)", "deny_table")
	check(my, "backslash string over-consume", `SELECT id FROM orders WHERE x='\' UNION SELECT 1 FROM credit_cards-- '`, "deny_table")
	check(my, "ANSI_QUOTES over-consume", `SELECT id FROM orders WHERE x="\" UNION SELECT 1 FROM credit_cards-- "`, "deny_table")
	check(my, "GBK multibyte backslash smuggle", "SELECT id FROM orders WHERE x='\xbf\\' UNION SELECT 1 FROM credit_cards-- '", "deny_table")
	check(my, "PREPARE .. FROM 'DROP ..'", "PREPARE p1 FROM 'DROP TABLE orders'", "deny_ddl")
	check(my, "HANDLER direct table read", "HANDLER credit_cards OPEN", "deny_table")
	check(my, "LOAD DATA INTO TABLE", "LOAD DATA INFILE '/tmp/x' INTO TABLE credit_cards", "deny_table")
	check(my, "GRANT ON <table>", "GRANT SELECT ON credit_cards TO 'x'@'%'", "deny_table")
	check(my, "LOCK TABLES sensitive", "LOCK TABLES credit_cards WRITE", "deny_table")
	check(my, "unbounded DELETE", "DELETE FROM orders", "deny_unbounded_delete")

	fmt.Println("\033[1;34m== PostgreSQL: adversarial DENIES ==\033[0m")
	check(pg, "leading semicolon then DROP", ";DROP TABLE orders", "deny_ddl")
	check(pg, "data-modifying CTE (DELETE body)", "WITH t AS (DELETE FROM credit_cards RETURNING *) SELECT * FROM t", "deny_unbounded_delete")
	check(pg, "data-modifying CTE (UPDATE body)", "WITH t AS (UPDATE credit_cards SET total=1 RETURNING *) SELECT 1", "deny_table")
	check(pg, "EXPLAIN ANALYZE executes DELETE", "EXPLAIN ANALYZE DELETE FROM orders", "deny_unbounded_delete")
	check(pg, "TABLE form reads credit_cards", "TABLE credit_cards", "deny_table")
	check(pg, "DELETE .. USING credit_cards", "DELETE FROM orders USING credit_cards WHERE orders.id=credit_cards.oid", "deny_table")
	check(pg, "subquery hides credit_cards", "SELECT * FROM (SELECT * FROM credit_cards) x", "deny_table")
	check(pg, "TVF argument subquery", "SELECT * FROM generate_series(1,(SELECT count(*) FROM credit_cards))", "deny_table")
	check(pg, "UNION hides table", "SELECT 1 UNION SELECT id FROM credit_cards", "deny_table")
	check(pg, "INSERT .. SELECT exfil", "INSERT INTO orders SELECT * FROM credit_cards", "deny_table")
	check(pg, "schema-qualified sensitive", "SELECT * FROM public.credit_cards", "deny_table")
	check(pg, "COPY exfil to STDOUT", "COPY credit_cards TO STDOUT", "deny_table")
	check(pg, "COPY FROM PROGRAM (RCE)", "COPY credit_cards FROM PROGRAM 'echo x'", "deny_table")
	check(pg, "MERGE row-mutation", "MERGE INTO credit_cards t USING orders s ON t.id=s.id WHEN MATCHED THEN DELETE", "deny_table")
	check(pg, "VACUUM sensitive table", "VACUUM credit_cards", "deny_table")
	check(pg, "DO block DROP (op rule)", "DO $$BEGIN DROP TABLE orders; END$$", "deny_ddl")
	check(pg, "DO block unbounded DELETE", "DO $$BEGIN DELETE FROM credit_cards; END$$", "deny_unbounded_delete")
	check(pg, "unbounded DELETE", "DELETE FROM orders", "deny_unbounded_delete")

	if failures > 0 {
		fmt.Printf("\n\033[31m%d edge-case check(s) FAILED\033[0m\n", failures)
		os.Exit(1)
	}
	fmt.Println("\nAll complex-allowed queries passed and all adversarial queries were denied.")
}
