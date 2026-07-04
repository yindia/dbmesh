package sqlmeta

import (
	"strings"
	"testing"
	"time"
)

// Classification must stay bounded on crafted pathological input: no
// super-linear blowup, and the most expensive input the lexer will ever accept
// (just under maxLexBytes) must finish well under a hard bound. Inputs beyond
// the cap become Opaque (fast). Both a DoS and a hot-path-latency guard.
func TestNoSuperLinearBlowup(t *testing.T) {
	const sz = maxLexBytes - 1024 // just under the cap → worst-case full lex
	const bound = time.Second
	cases := []struct {
		name string
		sql  string
	}{
		{"nested parens", strings.Repeat("(", sz)},
		{"semicolons", strings.Repeat(";", sz)},
		{"dollars", strings.Repeat("$", sz)},
		{"dollar near-tag", "$t$" + strings.Repeat("$t", sz/2)},
		{"backslashes in string", "'" + strings.Repeat("\\", sz)},
		{"dots", "SELECT * FROM " + strings.Repeat("a.", sz/2)},
		{"commas", "SELECT * FROM " + strings.Repeat("a,", sz/2)},
		{"ats", strings.Repeat("@", sz)},
		{"quotes", strings.Repeat("'", sz)},
		{"unterminated block comment", "/*" + strings.Repeat("a", sz)},
		{"gated comments", strings.Repeat("/*!12345 x */", sz/13)},
		{"word soup", strings.Repeat("SELECT FROM WHERE JOIN ", sz/23)},
		{"nested prepare", strings.Repeat("PREPARE p FROM '", 6) + "DROP TABLE x" + strings.Repeat("'", 6)},
		{"star dance", strings.Repeat("*/", sz/2)},
		{"double-quote toggles", strings.Repeat(`\"`, sz/2)},
	}
	for _, c := range cases {
		for _, d := range []Dialect{DialectMySQL, DialectPostgres} {
			start := time.Now()
			_ = Analyze(c.sql, d, 512, false)
			if el := time.Since(start); el > bound {
				t.Errorf("BLOWUP: %s dialect=%d took %s (>%s) for %d bytes", c.name, d, el, bound, len(c.sql))
			} else {
				t.Logf("%-26s dialect=%d %8s (%d bytes)", c.name, d, el.Round(time.Microsecond), len(c.sql))
			}
		}
	}
}
