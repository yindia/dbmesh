package sqlmeta

import "testing"

// FuzzAnalyze ensures the classifier never panics on arbitrary input for either
// dialect and with/without literal stripping. (The data-path recover in main.go
// is a backstop; the package itself must not panic.)
func FuzzAnalyze(f *testing.F) {
	seeds := []string{
		"SELECT * FROM orders WHERE id = 1",
		"WITH t AS (DELETE FROM credit_cards RETURNING *) SELECT * FROM t",
		"DO $$BEGIN DROP TABLE orders; END$$",
		"/*!99999 WHERE */ DELETE FROM x",
		"SELECT '\\' UNION SELECT 1 FROM y-- '",
		"COPY t FROM PROGRAM 'x'",
		";;;",
		"'unterminated",
		"$$unterminated dollar",
		"SELECT * FROM `a b`.`c d`",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, d := range []Dialect{DialectMySQL, DialectPostgres} {
			for _, strip := range []bool{false, true} {
				for _, m := range Analyze(s, d, 512, strip) {
					// Invariants: operation/category always set, Query bounded.
					if m.Operation == "" || m.Category == "" {
						t.Fatalf("empty op/cat for %q: %+v", s, m)
					}
					if len(m.Query) > 512 {
						t.Fatalf("query exceeds max for %q: %d", s, len(m.Query))
					}
				}
			}
		}
	})
}
