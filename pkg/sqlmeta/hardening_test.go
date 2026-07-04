package sqlmeta

import (
	"strings"
	"testing"
)

// --- #3: opaque prepared statements (indirect PREPARE bypass) ---

func TestOpaquePrepare(t *testing.T) {
	tests := []struct {
		name       string
		sql        string
		d          Dialect
		wantOp     string
		wantOpaque bool
	}{
		// MySQL PREPARE FROM a variable hides the real SQL — must be opaque.
		{"mysql prepare from var", "PREPARE p FROM @x", DialectMySQL, "PREPARE", true},
		{"mysql prepare from expr", "PREPARE stmt FROM CONCAT('DROP ', 'TABLE orders')", DialectMySQL, "PREPARE", true},
		// PREPARE from a literal is inspectable — re-analyzed to the inner verb.
		{"mysql prepare from literal", "PREPARE p FROM 'DROP TABLE orders'", DialectMySQL, "DROP", false},
		// PREPARE with no FROM (bare) is not opaque.
		{"mysql prepare bare", "PREPARE p", DialectMySQL, "PREPARE", false},
		// Postgres PREPARE ... AS is inline and inspectable.
		{"pg prepare as", "PREPARE p AS SELECT * FROM credit_cards", DialectPostgres, "SELECT", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := Classify(tt.sql, tt.d, 0, false)
			if m.Operation != tt.wantOp {
				t.Errorf("op = %q, want %q", m.Operation, tt.wantOp)
			}
			if m.Opaque != tt.wantOpaque {
				t.Errorf("opaque = %v, want %v", m.Opaque, tt.wantOpaque)
			}
		})
	}
}

// The classic bypass: hide SQL in a user variable, then prepare/execute it.
// The opaque PREPARE must surface in the analyzed statements so enforcement can
// fail closed on the whole batch.
func TestIndirectPrepareBatchIsOpaque(t *testing.T) {
	sql := "SET @x='DROP TABLE orders'; PREPARE p FROM @x; EXECUTE p"
	var sawOpaque bool
	for _, m := range Analyze(sql, DialectMySQL, 0, false) {
		if m.Opaque {
			sawOpaque = true
		}
	}
	if !sawOpaque {
		t.Fatalf("indirect PREPARE batch produced no opaque statement: %q", sql)
	}
}

// --- #6: classifier DoS guards ---

// Oversize input is marked opaque instead of being lexed (bounds hot-path cost).
func TestOversizeIsOpaque(t *testing.T) {
	big := "SELECT * FROM orders WHERE x IN (" + strings.Repeat("1,", maxLexBytes) + "1)"
	if len(big) <= maxLexBytes {
		t.Fatalf("test setup: input not over cap (%d)", len(big))
	}
	metas := Analyze(big, DialectMySQL, 512, false)
	if len(metas) != 1 || !metas[0].Opaque {
		t.Fatalf("oversize input not marked opaque: %+v", metas)
	}
	if len(metas[0].Query) > 512 {
		t.Fatalf("opaque Query not truncated: %d", len(metas[0].Query))
	}
}

// A pathological dollar-quote (long tag, huge near-matching body, unterminated)
// must classify in linear time — i.e., the call returns promptly instead of the
// old O(n²) tag scan hanging. Correctness + termination is the assertion; the
// benchmark below tracks cost.
func TestDollarQuoteLinearTermination(t *testing.T) {
	tag := "$" + strings.Repeat("a", 200) + "$"
	// Body is 400 KB of the near-match "a" so a naive scan would re-compare the
	// full tag at every offset; unterminated so it must run to EOF.
	body := strings.Repeat("a", 400*1024)
	sql := "DO " + tag + body // no closing tag
	metas := Analyze(sql, DialectPostgres, 512, false)
	if len(metas) == 0 {
		t.Fatal("no classification produced")
	}
	// A well-formed dollar-quoted body should be treated as one string token, so
	// nothing dangerous is extracted from inside it.
	closed := "SELECT * FROM t WHERE note = " + tag + "DROP TABLE x" + tag
	m := Classify(closed, DialectPostgres, 0, false)
	if m.Operation != "SELECT" || m.HasWhere != true {
		t.Fatalf("dollar-quoted body leaked into classification: %+v", m)
	}
	for _, tb := range m.Tables {
		if strings.EqualFold(tb, "x") {
			t.Fatalf("table hidden in dollar-quote was extracted: %+v", m.Tables)
		}
	}
}

func BenchmarkDollarQuoteWorstCase(b *testing.B) {
	tag := "$" + strings.Repeat("a", 100) + "$"
	sql := "DO " + tag + strings.Repeat("a", 256*1024)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Analyze(sql, DialectPostgres, 512, false)
	}
}
