package sqlmeta

import "testing"

// Benchmarks quantify classification cost, including the MySQL sql_mode
// double-lex path (queries containing a backslash or double-quote are lexed
// twice). Run: go test -bench=. -benchmem ./sqlmeta/
func benchAnalyze(b *testing.B, sql string, d Dialect) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Analyze(sql, d, 512, true)
	}
}

func BenchmarkMySQLSimple(b *testing.B) { // no quotes → single lex
	benchAnalyze(b, "SELECT id, total FROM orders WHERE id = 1", DialectMySQL)
}
func BenchmarkMySQLWithString(b *testing.B) { // contains ' → double lex
	benchAnalyze(b, "SELECT id FROM orders WHERE name = 'alice' AND note = 'x'", DialectMySQL)
}
func BenchmarkMySQLDoubleLex(b *testing.B) { // backslash triggers the 2nd lex pass
	benchAnalyze(b, `SELECT id FROM orders WHERE name = 'a\'b' AND note = "x"`, DialectMySQL)
}
func BenchmarkMySQLJoin(b *testing.B) {
	benchAnalyze(b, "SELECT o.id FROM orders o JOIN users u ON o.uid=u.id WHERE o.total > 100", DialectMySQL)
}
func BenchmarkPostgresSimple(b *testing.B) { // PG never double-lexes
	benchAnalyze(b, "SELECT id, total FROM orders WHERE id = $1", DialectPostgres)
}
func BenchmarkPostgresCTE(b *testing.B) {
	benchAnalyze(b, "WITH t AS (SELECT id FROM orders WHERE total > 10) SELECT * FROM t JOIN users u ON u.id=t.id", DialectPostgres)
}
func BenchmarkMultiStatement(b *testing.B) {
	benchAnalyze(b, "SELECT 1; INSERT INTO orders VALUES (1,2); DELETE FROM sessions WHERE id=3", DialectMySQL)
}
