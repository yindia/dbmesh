// Command prepared exercises server-side prepared statements through Envoy to
// verify the filter enforces on the binary/extended prepared-statement wire
// protocols (MySQL COM_STMT_PREPARE, PostgreSQL Parse), not just simple queries.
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
	mysqlDSN = "root:rootpw@tcp(127.0.0.1:3306)/shop?tls=false"
	pgDSN    = "postgres://app:app@127.0.0.1:5432/shop?sslmode=disable"
)

var failures int

// expectAllowPrepare prepares stmt and expects success (execution optional).
func expectAllowPrepare(db *sql.DB, label, query string) {
	stmt, err := db.Prepare(query)
	if err != nil {
		fmt.Printf("  \033[31mFAIL\033[0m %-40s prepare should ALLOW, got: %v\n", label, err)
		failures++
		return
	}
	defer stmt.Close()
	fmt.Printf("  \033[32mALLOW\033[0m %-40s prepared OK\n", label)
}

// expectDenyPrepare prepares stmt and expects the filter to block it. In
// deny_mode=close the prepare fails with a connection reset; in rewrite mode the
// error names the rule. Either way it must not reach the DB. The specific rule is
// recorded in the audit event / denials metric.
func expectDenyPrepare(db *sql.DB, label, query, rule string) {
	stmt, err := db.Prepare(query)
	if err == nil {
		stmt.Close()
		fmt.Printf("  \033[31mFAIL\033[0m %-40s prepare should DENY (%s), but succeeded\n", label, rule)
		failures++
		return
	}
	// Verify the rule name only when it's actually delivered (rewrite mode).
	if strings.Contains(err.Error(), "denied by rule") && !strings.Contains(err.Error(), rule) {
		fmt.Printf("  \033[31mFAIL\033[0m %-40s expected rule %q, got: %v\n", label, rule, err)
		failures++
		return
	}
	fmt.Printf("  \033[31mDENY \033[0m %-40s %s\n", label, oneLine(err.Error()))
}

func oneLine(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "\n", " ") }

func run(driver, dsn string) {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		fmt.Printf("open %s: %v\n", driver, err)
		failures++
		return
	}
	defer db.Close()

	ph := "?"
	if driver == "postgres" {
		ph = "$1"
	}
	// Allowed: prepared parameterized SELECT / bounded DELETE.
	expectAllowPrepare(db, "PREPARE SELECT ... WHERE id="+ph, "SELECT total FROM orders WHERE id = "+ph)
	expectAllowPrepare(db, "PREPARE DELETE ... WHERE id="+ph, "DELETE FROM orders WHERE id = "+ph)

	// Denied at PREPARE time — the filter inspects the statement text.
	expectDenyPrepare(db, "PREPARE SELECT credit_cards", "SELECT * FROM credit_cards WHERE id = "+ph, "deny_table")
	expectDenyPrepare(db, "PREPARE DELETE (no WHERE)", "DELETE FROM orders", "deny_unbounded_delete")

	// Connection still usable after denials.
	expectAllowPrepare(db, "PREPARE SELECT (after denials)", "SELECT total FROM orders WHERE id = "+ph)
}

func main() {
	// Silence the go-sql-driver global logger: deny_mode=close severs the
	// connection on a denied prepare, which the driver logs as "unexpected EOF".
	mysql.SetLogger(log.New(io.Discard, "", 0))

	fmt.Println("\033[1;34m== MySQL prepared statements (COM_STMT_PREPARE) ==\033[0m")
	run("mysql", mysqlDSN)
	fmt.Println("\033[1;34m== PostgreSQL prepared statements (Parse/extended) ==\033[0m")
	run("postgres", pgDSN)

	if failures > 0 {
		fmt.Printf("\n%d prepared-statement check(s) FAILED\n", failures)
		os.Exit(1)
	}
	fmt.Println("\nAll prepared-statement checks passed.")
}
