package sqlmeta

import "strings"

// A small, dialect-aware SQL lexer. It is NOT a parser — it produces a flat
// token stream with paren-depth annotations, correctly skipping comments and
// string literals so downstream classification cannot be fooled by keywords,
// table names, or WHERE clauses hidden inside strings/comments.
//
// String/quote semantics depend on MySQL sql_mode (NO_BACKSLASH_ESCAPES,
// ANSI_QUOTES) which is not visible on the wire, so callers lex MySQL both ways
// and union the results (see Analyze) — fail-closed against mode-dependent
// bypasses.

// Dialect selects protocol-specific lexing rules (comment styles, dollar-quotes).
type Dialect int

const (
	DialectMySQL Dialect = iota
	DialectPostgres
)

// lexMode captures the sql_mode-dependent string/quote interpretation.
type lexMode struct {
	backslash   bool // '\'' is an escaped quote inside strings
	dquoteIdent bool // '"' delimits an identifier (ANSI_QUOTES / Postgres) vs a string
}

// modesFor returns the lex interpretations to try for a dialect. MySQL is lexed
// under both the default and NO_BACKSLASH_ESCAPES/ANSI_QUOTES modes so a
// statement cannot hide tables via a mode we can't observe.
func modesFor(d Dialect, src string) []lexMode {
	if d == DialectPostgres {
		return []lexMode{{backslash: false, dquoteIdent: true}}
	}
	def := lexMode{backslash: true, dquoteIdent: false}
	// Only pay for the second pass when quotes/backslashes are present.
	// strings.IndexByte is a fast (often SIMD) scan vs a 2-compare-per-byte loop.
	if strings.IndexByte(src, '\\') < 0 && strings.IndexByte(src, '"') < 0 {
		return []lexMode{def}
	}
	return []lexMode{def, {backslash: false, dquoteIdent: true}}
}

type tokKind int

const (
	tWord        tokKind = iota // unquoted identifier or keyword
	tQuotedIdent                // `x`, "x", value unquoted
	tString                     // '...' / dollar-quoted / "..." (mysql string mode)
	tNum                        // numeric literal
	tPunct                      // , ( ) ; . * = etc. (text is the single char)
	tPlaceholder                // $1 (pg) or ? (bound param)
)

type token struct {
	kind  tokKind
	text  string // words/idents: normalized value; strings: raw; punct: the char
	depth int    // paren depth this token sits at (content inside () is >0)
	start int    // byte offset into src (of the token's first char)
	end   int    // byte offset just past the token
	// gated marks tokens inside a version-gated MySQL executable comment
	// (/*!NNNNN ... */) whose body the server may ignore. Such tokens count for
	// table extraction (fail-closed) but not as a top-level WHERE.
	gated bool
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isWordStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}
func isWordCont(c byte) bool { return isWordStart(c) || isDigit(c) || c == '$' }

// lex tokenizes src for the given dialect and mode.
func lex(src string, d Dialect, m lexMode) []token {
	// Preallocate to avoid geometric slice regrowth (each regrowth is an alloc +
	// copy → GC pressure). ~3 bytes/token is a safe overestimate for SQL.
	toks := make([]token, 0, len(src)/3+8)
	depth := 0
	gated := false // inside a version-gated executable comment
	i := 0
	n := len(src)
	add := func(t token) {
		t.gated = gated
		toks = append(toks, t)
	}
	for i < n {
		c := src[i]

		if isSpace(c) {
			i++
			continue
		}

		// Line comments. MySQL "--" requires a following space/control/EOF;
		// otherwise it is two minus operators.
		if c == '-' && i+1 < n && src[i+1] == '-' {
			if d == DialectMySQL {
				if !(i+2 >= n || isSpace(src[i+2]) || src[i+2] < 0x20) {
					// not a comment: emit '-' and continue
					add(token{kind: tPunct, text: "-", depth: depth, start: i, end: i + 1})
					i++
					continue
				}
			}
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '#' && d == DialectMySQL {
			i++
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Block comments, incl. MySQL executable comments /*! ... */.
		if c == '/' && i+1 < n && src[i+1] == '*' {
			if d == DialectMySQL && i+2 < n && src[i+2] == '!' {
				i += 3
				versioned := false
				for i < n && isDigit(src[i]) {
					versioned = true
					i++
				}
				if versioned {
					gated = true // body may be ignored by older servers
				}
				continue
			}
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		if c == '*' && i+1 < n && src[i+1] == '/' {
			i += 2
			gated = false // end of executable comment body
			continue
		}

		// Single-quoted string.
		if c == '\'' {
			start := i
			i = scanQuoted(src, i, '\'', m.backslash)
			add(token{kind: tString, text: src[start:i], depth: depth, start: start, end: i})
			continue
		}

		// Double quote: identifier (ANSI_QUOTES / PG) or string (MySQL default).
		if c == '"' {
			start := i
			if m.dquoteIdent {
				i = scanQuoted(src, i, '"', false)
				add(token{kind: tQuotedIdent, text: unquote(src[start:i], '"'), depth: depth, start: start, end: i})
			} else {
				i = scanQuoted(src, i, '"', m.backslash)
				add(token{kind: tString, text: src[start:i], depth: depth, start: start, end: i})
			}
			continue
		}

		// Backtick identifier (MySQL).
		if c == '`' {
			start := i
			i = scanQuoted(src, i, '`', false)
			add(token{kind: tQuotedIdent, text: unquote(src[start:i], '`'), depth: depth, start: start, end: i})
			continue
		}

		// Postgres dollar-quote ($$...$$ / $tag$...$tag$) vs placeholder ($1).
		if c == '$' && d == DialectPostgres {
			if i+1 < n && isDigit(src[i+1]) {
				start := i
				i++
				for i < n && isDigit(src[i]) {
					i++
				}
				add(token{kind: tPlaceholder, text: src[start:i], depth: depth, start: start, end: i})
				continue
			}
			if end, ok := scanDollarString(src, i); ok {
				add(token{kind: tString, text: src[i:end], depth: depth, start: i, end: end})
				i = end
				continue
			}
		}

		if c == '?' {
			add(token{kind: tPlaceholder, text: "?", depth: depth, start: i, end: i + 1})
			i++
			continue
		}

		if isDigit(c) {
			start := i
			for i < n && (isDigit(src[i]) || src[i] == '.') {
				i++
			}
			add(token{kind: tNum, depth: depth, start: start, end: i})
			continue
		}

		if isWordStart(c) || c == '@' {
			start := i
			if c == '@' {
				i++
				for i < n && src[i] == '@' {
					i++
				}
			}
			for i < n && isWordCont(src[i]) {
				i++
			}
			if i == start {
				i++
			}
			add(token{kind: tWord, text: src[start:i], depth: depth, start: start, end: i})
			continue
		}

		switch c {
		case '(':
			add(token{kind: tPunct, text: "(", depth: depth, start: i, end: i + 1})
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
			add(token{kind: tPunct, text: ")", depth: depth, start: i, end: i + 1})
		default:
			add(token{kind: tPunct, text: string(c), depth: depth, start: i, end: i + 1})
		}
		i++
	}
	return toks
}

// scanQuoted returns the index just past a quoted run starting at i (src[i]==q).
// Handles doubled-quote escaping (”), and backslash escaping when allowed.
func scanQuoted(src string, i int, q byte, backslash bool) int {
	n := len(src)
	i++
	for i < n {
		c := src[i]
		if backslash && c == '\\' && i+1 < n {
			i += 2
			continue
		}
		if c == q {
			if i+1 < n && src[i+1] == q {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func scanDollarString(src string, i int) (int, bool) {
	n := len(src)
	j := i + 1
	for j < n && (isWordCont(src[j]) && src[j] != '$') {
		j++
	}
	if j >= n || src[j] != '$' {
		return 0, false
	}
	tag := src[i : j+1]
	// Linear closing-tag search (strings.Index is optimized) — a naive
	// position-by-position compare is O(n·len(tag)), a quadratic DoS vector on
	// crafted dollar-quote input.
	if k := strings.Index(src[j+1:], tag); k >= 0 {
		return j + 1 + k + len(tag), true
	}
	return n, true // unterminated: consume to EOF
}

func unquote(s string, q byte) string {
	if len(s) >= 2 && s[0] == q && s[len(s)-1] == q {
		s = s[1 : len(s)-1]
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == q && i+1 < len(s) && s[i+1] == q {
			out = append(out, q)
			i++
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}
