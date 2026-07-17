package sqlmeta

import "strings"

// Resolver classifies SQL with per-connection state so MySQL text-protocol
// indirection — user variables and prepared statements — resolves to the real
// executed statement instead of staying opaque. It closes the
//
//	SET @x = 'DROP TABLE users'; PREPARE p FROM @x; EXECUTE p
//
// bypass (and the literal PREPARE p FROM 'DROP …' / EXECUTE p variant) by tracking
// SET/PREPARE definitions across calls and substituting them.
//
// Safety: it only resolves when it can extract an UNAMBIGUOUS string literal
// (mode-invariant — no backslash escaping). Anything it can't cleanly resolve is
// left to the stateless classifier, which marks it Opaque (fail-closed). So
// resolution only ever adds inspection; it never creates a new bypass.
//
// Not safe for concurrent use — use one Resolver per connection (the wasm filter
// is single-threaded).
type Resolver struct {
	vars     map[string]string // "@name" (lower) -> string-literal value
	prepared map[string]string // stmt name (lower) -> resolved SQL text
}

// Bounds on per-connection resolver state so a hostile client cannot grow the
// maps without limit (memory-exhaustion DoS — the filter was stateless before).
// Updating an existing key is always allowed; only NEW keys are capped, and a
// prepared body larger than the lexer cap is never stored.
const (
	maxTrackedVars     = 256
	maxTrackedPrepared = 256
)

// NewResolver returns an empty per-connection Resolver.
func NewResolver() *Resolver {
	return &Resolver{vars: map[string]string{}, prepared: map[string]string{}}
}

// Analyze is the stateful equivalent of the package Analyze. For non-MySQL
// dialects (Postgres carries the SQL in the Parse message, nothing to resolve) or
// an over-cap statement it delegates to the stateless Analyze.
func (r *Resolver) Analyze(sql string, d Dialect, maxLen int, stripLiterals bool) []Metadata {
	if r == nil || d != DialectMySQL || len(sql) > maxLexBytes {
		return Analyze(sql, d, maxLen, stripLiterals)
	}
	// The overwhelming common case is a single statement (MySQL disables
	// multi-statement by default). Only split when a ';' is actually present.
	if strings.IndexByte(sql, ';') < 0 {
		return r.oneStmt(sql, d, maxLen, stripLiterals)
	}
	srcs := statementSources(sql, d)
	if len(srcs) <= 1 {
		return r.oneStmt(sql, d, maxLen, stripLiterals)
	}
	var out []Metadata
	seen := map[string]struct{}{}
	for _, s := range srcs {
		for _, m := range r.oneStmt(s, d, maxLen, stripLiterals) {
			k := metaKey(m)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, m)
		}
	}
	return out
}

// oneStmt processes a single statement, updating state and, for the indirection
// statements, classifying the resolved SQL. A leading comment defeats the cheap
// keyword check — that only means "no resolution attempted" (falls through to the
// stateless classifier, which is fail-closed), never a bypass.
func (r *Resolver) oneStmt(stmt string, d Dialect, maxLen int, stripLiterals bool) []Metadata {
	kw := leadingWord(stmt)
	switch {
	case eqFold(kw, "SET"):
		for name, val := range setVarLiterals(stmt, d) {
			if _, exists := r.vars[name]; exists || len(r.vars) < maxTrackedVars {
				r.vars[name] = val
			}
		}
	case eqFold(kw, "PREPARE"):
		if name, text, ok := r.resolvePrepare(stmt, d); ok {
			if len(text) <= maxLexBytes {
				if _, exists := r.prepared[name]; exists || len(r.prepared) < maxTrackedPrepared {
					r.prepared[name] = text
				}
			}
			return Analyze(text, d, maxLen, stripLiterals) // the REAL statement
		}
	case eqFold(kw, "EXECUTE"):
		if name := executeName(stmt, d); name != "" {
			if text, ok := r.prepared[name]; ok {
				return Analyze(text, d, maxLen, stripLiterals)
			}
			// EXECUTE of a statement we never observed being prepared: its body is
			// not inspectable, so mark it opaque (fail-closed under fail_mode=closed)
			// rather than classifying it as a benign op=EXECUTE.
			return []Metadata{{Operation: "EXECUTE", Category: CatOther, Opaque: true}}
		}
	case eqFold(kw, "DEALLOCATE"), eqFold(kw, "DROP"): // DEALLOCATE/DROP PREPARE p
		if name := deallocName(stmt, d); name != "" {
			delete(r.prepared, name)
		}
	}
	return Analyze(stmt, d, maxLen, stripLiterals)
}

// leadingWord returns the leading ASCII word of sql (skipping leading whitespace
// only — a leading comment yields ""), WITHOUT case normalization: callers match
// with eqFold to avoid a per-query allocation on the data path.
func leadingWord(sql string) string {
	i := 0
	for i < len(sql) && isSpace(sql[i]) {
		i++
	}
	start := i
	for i < len(sql) {
		c := sql[i] | 0x20
		if c < 'a' || c > 'z' {
			break
		}
		i++
	}
	return sql[start:i]
}

// statementSources splits sql into per-statement source substrings.
func statementSources(sql string, d Dialect) []string {
	toks := lex(sql, d, modesFor(d, sql)[0])
	stmts := splitStatements(toks)
	out := make([]string, 0, len(stmts))
	for _, st := range stmts {
		if len(st) == 0 {
			continue
		}
		out = append(out, sql[st[0].start:st[len(st)-1].end])
	}
	return out
}

// setVarLiterals extracts `@name = 'literal'` / `@name := 'literal'` assignments
// from a SET statement. System variables (@@x) and non-string / backslash-bearing
// (mode-ambiguous) values are skipped.
func setVarLiterals(stmt string, d Dialect) map[string]string {
	toks := lex(stmt, d, modesFor(d, stmt)[0])
	out := map[string]string{}
	for i := 0; i+1 < len(toks); i++ {
		t := toks[i]
		if t.kind != tWord || !strings.HasPrefix(t.text, "@") || strings.HasPrefix(t.text, "@@") {
			continue
		}
		j := i + 1
		if j < len(toks) && toks[j].kind == tPunct && toks[j].text == ":" { // ':=' assignment
			j++
		}
		if j >= len(toks) || toks[j].kind != tPunct || toks[j].text != "=" {
			continue
		}
		j++
		if j < len(toks) && toks[j].kind == tString && !strings.ContainsRune(toks[j].text, '\\') {
			out[strings.ToLower(t.text)] = unquote(toks[j].text, '\'')
		}
	}
	return out
}

// resolvePrepare returns the prepared-statement name and its resolved SQL text
// for `PREPARE name FROM {'literal' | @var}`. For @var it substitutes a known
// user variable; ok is false when the text can't be cleanly resolved.
func (r *Resolver) resolvePrepare(stmt string, d Dialect) (name, text string, ok bool) {
	toks := lex(stmt, d, modesFor(d, stmt)[0])
	i := firstWordIdx(toks, 0)
	if i < 0 || up(toks[i]) != "PREPARE" || i+1 >= len(toks) {
		return "", "", false
	}
	nt := toks[i+1]
	if nt.kind != tWord && nt.kind != tQuotedIdent {
		return "", "", false
	}
	name = strings.ToLower(nameOf(nt))
	j := keywordIdxAfter(toks, i, "FROM")
	if j < 0 || j+1 >= len(toks) {
		return "", "", false
	}
	op := toks[j+1]
	switch {
	case op.kind == tString && !strings.ContainsRune(op.text, '\\'):
		return name, unquote(op.text, '\''), true
	case op.kind == tWord && strings.HasPrefix(op.text, "@") && !strings.HasPrefix(op.text, "@@"):
		if v, found := r.vars[strings.ToLower(op.text)]; found {
			return name, v, true
		}
	}
	return "", "", false
}

// executeName returns the statement name of `EXECUTE name [USING …]`.
func executeName(stmt string, d Dialect) string {
	toks := lex(stmt, d, modesFor(d, stmt)[0])
	i := firstWordIdx(toks, 0)
	if i < 0 || up(toks[i]) != "EXECUTE" || i+1 >= len(toks) {
		return ""
	}
	nt := toks[i+1]
	if nt.kind != tWord && nt.kind != tQuotedIdent {
		return ""
	}
	return strings.ToLower(nameOf(nt))
}

// deallocName returns the statement name of `DEALLOCATE PREPARE p` / `DROP PREPARE p`.
func deallocName(stmt string, d Dialect) string {
	toks := lex(stmt, d, modesFor(d, stmt)[0])
	i := firstWordIdx(toks, 0)
	if i < 0 {
		return ""
	}
	kw := up(toks[i])
	if (kw != "DEALLOCATE" && kw != "DROP") || i+2 >= len(toks) || up(toks[i+1]) != "PREPARE" {
		return ""
	}
	nt := toks[i+2]
	if nt.kind != tWord && nt.kind != tQuotedIdent {
		return ""
	}
	return strings.ToLower(nameOf(nt))
}

func metaKey(m Metadata) string {
	return m.Operation + "\x00" + strings.Join(m.Tables, ",") + "\x00" + boolStr(m.HasWhere) + "\x00" + boolStr(m.Opaque)
}
