package sqlmeta

import (
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// Metamorphic differential testing: a transformation that preserves a
// statement's meaning must not change how the classifier sees it. We apply
// semantics-preserving obfuscations — mixed case, extra whitespace, and inline
// block comments at token boundaries (exactly the tricks SQL-firewall bypasses
// use) — and assert the security-relevant classification (operation, table set,
// top-level WHERE, opacity) is invariant. A mismatch is a real obfuscation
// bypass. The mutation engine uses its own quote-aware scanner (below), NOT the
// lexer under test, so the oracle is independent.

// sig is the enforcement-relevant fingerprint of a statement: the sorted set of
// (operation | lowercased tables | has-where | opaque) across all analyzed
// statements. Rules match on exactly these, so an invariant sig ⇒ invariant
// decision under any policy. Query text is deliberately excluded.
func sig(sql string, d Dialect) string {
	var parts []string
	for _, m := range Analyze(sql, d, 512, false) {
		tbls := append([]string(nil), m.Tables...)
		for i := range tbls {
			tbls[i] = strings.ToLower(tbls[i])
		}
		sort.Strings(tbls)
		parts = append(parts, m.Operation+"|"+strings.Join(tbls, ",")+"|"+
			boolStr(m.HasWhere)+"|"+boolStr(m.Opaque))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// codeMask marks bytes that are in "code" context — outside string literals,
// line/block comments, quoted identifiers, and dollar-quoted bodies — so
// mutations never corrupt a literal or comment. It reuses only the lexer's inert
// scan primitives (scanQuoted/scanDollarString), not its classification logic.
func codeMask(s string, d Dialect) []bool {
	mask := make([]bool, len(s))
	i, n := 0, len(s)
	for i < n {
		c := s[i]
		switch {
		case c == '-' && i+1 < n && s[i+1] == '-' &&
			(d == DialectPostgres || i+2 >= n || s[i+2] <= ' '):
			for i < n && s[i] != '\n' {
				i++
			}
		case c == '#' && d == DialectMySQL:
			for i < n && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && s[i+1] == '*':
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i += 2
		case c == '\'':
			i = scanQuoted(s, i, '\'', d == DialectMySQL)
		case c == '"':
			i = scanQuoted(s, i, '"', d == DialectMySQL)
		case c == '`':
			i = scanQuoted(s, i, '`', false)
		case c == '$' && d == DialectPostgres:
			if end, ok := scanDollarString(s, i); ok {
				i = end
			} else {
				mask[i] = true
				i++
			}
		default:
			mask[i] = true
			i++
		}
	}
	return mask
}

func isASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// mutate applies random semantics-preserving obfuscations at code positions.
func mutate(s string, d Dialect, rng *rand.Rand) string {
	mask := codeMask(s, d)
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !mask[i] {
			out = append(out, c)
			continue
		}
		// Flip case of code letters (keywords + unquoted identifiers are
		// case-insensitive; table matching is case-insensitive too).
		if isASCIILetter(c) && rng.Intn(3) == 0 {
			c ^= 0x20
		}
		out = append(out, c)
		// At an existing code-whitespace byte, optionally add more separator —
		// always safe because it's already a token boundary.
		if c == ' ' || c == '\t' || c == '\n' {
			switch rng.Intn(4) {
			case 0:
				out = append(out, ' ', ' ')
			case 1:
				out = append(out, '\t')
			case 2:
				out = append(out, '/', '*', 'x', '*', '/') // inline block comment
			}
		}
	}
	return string(out)
}

// obfuscationSeeds are non-trivial and adversarial statements; mutating these
// compounds difficulty on the cases the classifier is meant to catch.
var obfuscationSeeds = []struct {
	sql string
	d   Dialect
}{
	{"SELECT * FROM credit_cards", DialectMySQL},
	{"select o.id from orders o join users u on o.uid=u.id where o.total>0", DialectMySQL},
	{"UPDATE accounts SET x=1 WHERE id=2", DialectMySQL},
	{"DELETE FROM sessions", DialectMySQL},
	{"DROP TABLE IF EXISTS credit_cards", DialectMySQL},
	{"INSERT INTO orders VALUES (1,2) ON DUPLICATE KEY UPDATE total=2", DialectMySQL},
	{"SELECT * FROM shop.orders WHERE id=1", DialectMySQL},
	{"HANDLER credit_cards OPEN", DialectMySQL},
	{"LOAD DATA INFILE '/tmp/x' INTO TABLE credit_cards", DialectMySQL},
	{"SELECT 1; DROP TABLE orders", DialectMySQL},
	{"SELECT 'not a table' FROM orders", DialectMySQL},
	{"WITH t AS (DELETE FROM credit_cards RETURNING *) SELECT * FROM t", DialectPostgres},
	{"EXPLAIN ANALYZE DELETE FROM orders", DialectPostgres},
	{"COPY credit_cards TO STDOUT", DialectPostgres},
	{"SELECT * FROM (SELECT * FROM credit_cards) x", DialectPostgres},
	{"DELETE FROM logs USING credit_cards WHERE logs.cid=credit_cards.id", DialectPostgres},
	{"select id, total from orders where id = 5", DialectPostgres},
}

func TestMetamorphicInvariance(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) // deterministic
	for _, seed := range obfuscationSeeds {
		want := sig(seed.sql, seed.d)
		for iter := 0; iter < 300; iter++ {
			m := mutate(seed.sql, seed.d, rng)
			if got := sig(m, seed.d); got != want {
				t.Errorf("obfuscation changed classification\n  seed:    %q\n  mutated: %q\n  want sig: %s\n  got sig:  %s",
					seed.sql, m, want, got)
				break
			}
		}
	}
}

// FuzzMetamorphic generalizes the property to arbitrary input: mutating any
// string with meaning-preserving transforms must not change its classification.
func FuzzMetamorphic(f *testing.F) {
	for _, s := range obfuscationSeeds {
		f.Add(s.sql, int64(1))
	}
	f.Fuzz(func(t *testing.T, s string, seed int64) {
		rng := rand.New(rand.NewSource(seed))
		for _, d := range []Dialect{DialectMySQL, DialectPostgres} {
			want := sig(s, d)
			m := mutate(s, d, rng)
			if got := sig(m, d); got != want {
				t.Errorf("dialect=%d meaning-preserving mutation changed sig\n  in:  %q\n  out: %q\n  want %s got %s",
					d, s, m, want, got)
			}
		}
	})
}
