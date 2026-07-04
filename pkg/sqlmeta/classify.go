// Package sqlmeta performs protocol-agnostic, best-effort classification of SQL
// into structured metadata used for eventing and enforcement.
//
// It uses a small dialect-aware lexer (lex.go) rather than a full grammar,
// hardened against enforcement-bypass classes: multi-statement
// splitting, verb unwrapping (WITH/EXPLAIN/PREPARE/DO), data-modifying CTE
// elevation, top-level WHERE scoping (gated-comment aware), table extraction
// across FROM/JOIN/INTO/USING/COPY/HANDLER/TABLE/comma-lists/subqueries, and
// MySQL sql_mode fail-closed lexing.
package sqlmeta

import "strings"

// Metadata is the structured view of a single SQL statement.
type Metadata struct {
	Operation string   // first significant verb, upper-cased (SELECT, DROP, ...)
	Category  string   // SELECT/INSERT/UPDATE/DELETE/DDL/DCL/TCL/OTHER
	Tables    []string // best-effort referenced tables (quoting stripped)
	HasWhere  bool     // top-level WHERE present (for UPDATE/DELETE gating)
	Query     string   // normalized, optionally literal-stripped, truncated text
	// Opaque marks a statement whose actually-executed SQL is not inspectable:
	// a MySQL `PREPARE ... FROM @var` (text hidden in a variable) or input that
	// exceeds the lexer size cap. Enforcement fails closed on it (see main.go).
	Opaque bool
}

const (
	defaultMaxQueryLen = 512
	maxAnalyzeDepth    = 4 // recursion guard for PREPARE/DO body re-analysis
	// maxLexBytes caps how much SQL the lexer will process. Beyond this the
	// statement is marked Opaque (fail-closed) rather than lexed — a DoS guard
	// AND a latency bound on the hot path. Real queries are a few KB; lexing is
	// ~linear at ~0.1ms/KB natively (several× that in the wasm VM), so a generous
	// cap would let one huge query add tens of ms to the data path. 64KB inspects
	// essentially all real traffic while bounding worst-case classification to a
	// few ms. The protocol layer separately caps reassembly (PG 4MiB/MySQL 16MiB).
	maxLexBytes = 64 * 1024
)

// Category constants.
const (
	CatSelect = "SELECT"
	CatInsert = "INSERT"
	CatUpdate = "UPDATE"
	CatDelete = "DELETE"
	CatDDL    = "DDL"
	CatDCL    = "DCL"
	CatTCL    = "TCL"
	CatOther  = "OTHER"
)

var categoryByKeyword = map[string]string{
	"SELECT": CatSelect, "WITH": CatSelect, "TABLE": CatSelect, "VALUES": CatSelect,
	"INSERT": CatInsert, "REPLACE": CatInsert,
	"UPDATE": CatUpdate, "MERGE": CatUpdate,
	"DELETE": CatDelete,
	"CREATE": CatDDL, "DROP": CatDDL, "ALTER": CatDDL, "TRUNCATE": CatDDL, "RENAME": CatDDL,
	"GRANT": CatDCL, "REVOKE": CatDCL,
	"BEGIN": CatTCL, "START": CatTCL, "COMMIT": CatTCL, "ROLLBACK": CatTCL,
	"SAVEPOINT": CatTCL, "RELEASE": CatTCL,
}

// knownOps bounds the operation value used as a metric label. The raw first
// keyword is attacker-controlled (any leading token), so using it directly would
// let a client create unbounded metric series (cardinality DoS). Enforcement and
// events still use the raw Operation; only the metric label is bounded.
var knownOps = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "REPLACE": true,
	"MERGE": true, "CREATE": true, "DROP": true, "ALTER": true, "TRUNCATE": true,
	"RENAME": true, "GRANT": true, "REVOKE": true, "BEGIN": true, "START": true,
	"COMMIT": true, "ROLLBACK": true, "SAVEPOINT": true, "RELEASE": true, "WITH": true,
	"TABLE": true, "VALUES": true, "COPY": true, "HANDLER": true, "LOCK": true,
	"UNLOCK": true, "VACUUM": true, "CALL": true, "DO": true, "SET": true, "USE": true,
	"SHOW": true, "EXPLAIN": true, "DESCRIBE": true, "DESC": true, "PREPARE": true,
	"EXECUTE": true, "LOAD": true, "ANALYZE": true,
}

// MetricOperation returns op if it is a recognized SQL verb, else "OTHER". Use
// this for metric labels to bound cardinality.
func MetricOperation(op string) string {
	if knownOps[op] {
		return op
	}
	return "OTHER"
}

// writeVerbs are data-modifying statements (used for CTE-body elevation).
var writeVerbs = map[string]bool{"INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "REPLACE": true}

// Keywords that end a table-reference list / are never table names.
var tableStop = map[string]bool{
	"WHERE": true, "SET": true, "ON": true, "USING": true, "GROUP": true, "ORDER": true,
	"HAVING": true, "LIMIT": true, "OFFSET": true, "FETCH": true, "WINDOW": true, "FOR": true,
	"UNION": true, "INTERSECT": true, "EXCEPT": true, "RETURNING": true, "VALUES": true,
	"SELECT": true, "JOIN": true, "INNER": true, "LEFT": true, "RIGHT": true, "FULL": true,
	"OUTER": true, "CROSS": true, "NATURAL": true, "AS": true, "INTO": true, "FROM": true,
	"AND": true, "OR": true, "NOT": true, "OUTFILE": true, "DUMPFILE": true, "LATERAL": true,
	"WITH": true, "DO": true, "NOTHING": true, "CONFLICT": true, "PARTITION": true,
	// noise words that must never be captured as tables:
	"TABLE": true, "PROGRAM": true, "STDIN": true, "STDOUT": true, "TO": true,
}

var explainModifiers = map[string]bool{
	"ANALYZE": true, "VERBOSE": true, "FORMAT": true, "COSTS": true, "BUFFERS": true,
	"SETTINGS": true, "WAL": true, "TIMING": true, "SUMMARY": true, "QUERY": true, "PLAN": true, "ON": true, "OFF": true,
}

// Analyze splits sql into top-level statements and classifies each. For MySQL it
// lexes under both sql_mode interpretations and unions the results so a statement
// cannot hide tables via a mode we cannot observe.
func Analyze(sql string, d Dialect, maxLen int, stripLiterals bool) []Metadata {
	return analyzeDepth(sql, d, maxLen, stripLiterals, 0)
}

// Classify classifies sql as a single statement (convenience for tests). Callers
// enforcing policy must use Analyze.
func Classify(sql string, d Dialect, maxLen int, stripLiterals bool) Metadata {
	all := Analyze(sql, d, maxLen, stripLiterals)
	if len(all) == 0 {
		return Metadata{Operation: "OTHER", Category: CatOther}
	}
	return all[0]
}

func analyzeDepth(sql string, d Dialect, maxLen int, stripLiterals bool, depth int) []Metadata {
	if maxLen <= 0 {
		maxLen = defaultMaxQueryLen
	}
	if len(sql) > maxLexBytes {
		// Too large to inspect within bounds — mark Opaque so enforcement can
		// fail closed instead of paying an unbounded parse on the data path.
		q := sql
		if len(q) > maxLen {
			q = q[:maxLen]
		}
		return []Metadata{{Operation: "OTHER", Category: CatOther, Opaque: true, Query: q}}
	}
	modes := modesFor(d, sql)
	// Fast path (the overwhelming common case): a single lex mode and a single
	// statement need no cross-mode/statement de-duplication — skip the seen map
	// and the per-metadata dedup-key allocations entirely.
	if len(modes) == 1 {
		stmts := splitStatements(lex(sql, d, modes[0]))
		if len(stmts) == 1 {
			if len(stmts[0]) == 0 {
				return nil
			}
			return classifyStatement(stmts[0], sql, d, maxLen, stripLiterals, depth)
		}
		return dedupClassify(nil, nil, stmts, sql, d, maxLen, stripLiterals, depth)
	}
	// Multi-mode (MySQL sql_mode union): dedup across all modes/statements.
	var out []Metadata
	seen := map[string]struct{}{}
	for _, m := range modes {
		out = dedupClassify(out, seen, splitStatements(lex(sql, d, m)), sql, d, maxLen, stripLiterals, depth)
	}
	return out
}

// dedupClassify classifies each statement and appends to out, de-duplicating by
// the enforcement fingerprint. A nil seen map allocates a local one.
func dedupClassify(out []Metadata, seen map[string]struct{}, stmts [][]token, sql string, d Dialect, maxLen int, stripLiterals bool, depth int) []Metadata {
	if seen == nil {
		seen = map[string]struct{}{}
	}
	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		for _, meta := range classifyStatement(stmt, sql, d, maxLen, stripLiterals, depth) {
			key := meta.Operation + "\x00" + strings.Join(meta.Tables, ",") + "\x00" + boolStr(meta.HasWhere) + "\x00" + boolStr(meta.Opaque)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, meta)
		}
	}
	return out
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func splitStatements(toks []token) [][]token {
	var stmts [][]token
	start := 0
	for i, t := range toks {
		if t.kind == tPunct && t.text == ";" && t.depth == 0 {
			stmts = append(stmts, toks[start:i])
			start = i + 1
		}
	}
	if start < len(toks) {
		stmts = append(stmts, toks[start:])
	}
	return stmts
}

func classifyStatement(toks []token, src string, d Dialect, maxLen int, stripLiterals bool, depth int) []Metadata {
	r := resolveVerb(toks, d)

	// PREPARE '<sql>' (MySQL) and DO $$...$$ (PG) hide statements — re-analyze.
	if depth < maxAnalyzeDepth {
		if r.inner != "" {
			if inner := analyzeDepth(r.inner, d, maxLen, stripLiterals, depth+1); len(inner) > 0 {
				return inner
			}
		}
	}

	m := Metadata{Operation: r.op, Category: CatOther, Opaque: r.opaque}
	if cat, ok := categoryByKeyword[r.op]; ok {
		m.Category = cat
	}
	m.HasWhere = topLevelWhere(toks)
	m.Tables = extractTables(toks, r.cte, r.op)
	m.Query = normalizeTokens(toks, src, maxLen, stripLiterals)
	return []Metadata{m}
}

type verbInfo struct {
	op     string
	cte    map[string]bool
	inner  string // MySQL PREPARE FROM '<sql>' or PG DO $$<body>$$ to re-analyze
	opaque bool   // executed SQL not inspectable (PREPARE FROM @var)
}

// resolveVerb finds the effective statement verb, unwrapping EXPLAIN, WITH (with
// data-modifying-CTE elevation), PREPARE, and DO.
func resolveVerb(toks []token, d Dialect) verbInfo {
	// cte stays nil for the ~99% of statements that are not WITH — allocated only
	// in the WITH case below, saving a map alloc per query.
	r := verbInfo{op: "OTHER"}
	i := firstWordIdx(toks, 0)
	if i < 0 {
		return r
	}
	switch up(toks[i]) {
	case "EXPLAIN", "DESCRIBE", "DESC":
		if j := firstRealVerbAfter(toks, i+1); j >= 0 {
			r.op = up(toks[j])
		}
	case "WITH":
		r.cte = map[string]bool{}
		verbIdx, bodyWrite := parseCTEs(toks, i, r.cte)
		primary := "WITH"
		if k := firstWordIdxFrom(toks, verbIdx); k >= 0 {
			primary = up(toks[k])
		}
		// A data-modifying CTE body makes the whole statement a write.
		if bodyWrite != "" && !writeVerbs[primary] {
			primary = bodyWrite
		}
		r.op = primary
	case "PREPARE":
		if d == DialectMySQL {
			// MySQL: PREPARE name FROM {'literal' | @var}. Only a lone string
			// literal operand is inspectable — re-analyze it. A user variable (or
			// anything else) hides the real SQL (SET @x='DROP ...'; PREPARE p
			// FROM @x; EXECUTE p), so mark it opaque and fail closed.
			if j := keywordIdxAfter(toks, i, "FROM"); j >= 0 {
				if j+1 < len(toks) && toks[j+1].kind == tString && j+2 == len(toks) {
					r.op, r.inner = "PREPARE", unquote(toks[j+1].text, '\'')
					return r
				}
				r.op, r.opaque = "PREPARE", true
				return r
			}
		}
		if j := firstWordAfterKeyword(toks, i, "AS"); j >= 0 {
			r.op = up(toks[j])
		} else {
			r.op = "PREPARE"
		}
	case "DO":
		if d == DialectPostgres {
			if s := firstDollarBody(toks); s != "" {
				r.op, r.inner = "DO", plpgsqlInner(s, d)
				return r
			}
		}
		r.op = "DO"
	default:
		r.op = up(toks[i])
	}
	return r
}

// parseCTEs consumes "WITH [RECURSIVE] name [(cols)] AS (...) [, ...]" recording
// CTE names, and returns (index of the primary verb, most-dangerous write verb
// found as the leading verb of any CTE body).
func parseCTEs(toks []token, withIdx int, cte map[string]bool) (int, string) {
	i := withIdx + 1
	bodyWrite := ""
	if i < len(toks) && toks[i].kind == tWord && up(toks[i]) == "RECURSIVE" {
		i++
	}
	for i < len(toks) {
		if toks[i].kind != tWord && toks[i].kind != tQuotedIdent {
			break
		}
		cte[strings.ToLower(nameOf(toks[i]))] = true
		i++
		i = skipParenGroup(toks, i) // optional (col list)
		if i < len(toks) && toks[i].kind == tWord && up(toks[i]) == "AS" {
			i++
		}
		// Peek the body's leading verb before skipping it.
		if i < len(toks) && toks[i].kind == tPunct && toks[i].text == "(" {
			if w := firstWordIdxFrom(toks, i+1); w >= 0 && writeVerbs[up(toks[w])] {
				bodyWrite = mostDangerous(bodyWrite, up(toks[w]))
			}
		}
		i = skipParenGroup(toks, i)
		if i < len(toks) && toks[i].kind == tPunct && toks[i].text == "," {
			i++
			continue
		}
		break
	}
	return i, bodyWrite
}

func mostDangerous(a, b string) string {
	rank := map[string]int{"DELETE": 4, "UPDATE": 3, "MERGE": 2, "INSERT": 1, "REPLACE": 1}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// topLevelWhere reports a non-gated WHERE at paren depth 0.
func topLevelWhere(toks []token) bool {
	for _, t := range toks {
		if t.kind == tWord && t.depth == 0 && !t.gated && eqFold(t.text, "WHERE") {
			return true
		}
	}
	return false
}

// extractTables captures table references. FROM/JOIN/INTO/USING apply at any
// depth (so subquery tables are caught); leading UPDATE/TRUNCATE/COPY/HANDLER,
// UPDATE inside a CTE body, the TABLE form, and ON-clauses for GRANT/REVOKE and
// INDEX DDL are handled specially. CTE names and functions are excluded.
func extractTables(toks []token, cte map[string]bool, op string) []string {
	var out []string
	add := func(name string) {
		if name == "" {
			return
		}
		// cte is non-nil only for WITH statements; only then pay the ToLower.
		if cte != nil && cte[strings.ToLower(name)] {
			return
		}
		// Linear case-insensitive dedup over the (tiny) result set — no map alloc.
		for _, e := range out {
			if strings.EqualFold(e, name) {
				return
			}
		}
		out = append(out, name)
	}

	firstWord := firstWordIdx(toks, 0)
	// Object name lives after ON for these forms (GRANT ... ON [TABLE] x,
	// CREATE/DROP/ALTER INDEX ... ON x). Gate the whole-statement INDEX scan to
	// DDL so DML never pays for it.
	onIntro := op == "GRANT" || op == "REVOKE" ||
		((op == "CREATE" || op == "DROP" || op == "ALTER") && hasWord(toks, "INDEX"))

	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind != tWord {
			continue
		}
		switch {
		case eqFold(t.text, "FROM") || eqFold(t.text, "JOIN"):
			i = collectTableList(toks, i+1, true, add) - 1
		case eqFold(t.text, "INTO"):
			// LOAD DATA ... INTO TABLE x: skip the TABLE keyword.
			i = collectTableList(toks, skipWord(toks, i+1, "TABLE"), false, add) - 1
		case eqFold(t.text, "USING"):
			if i+1 < len(toks) && toks[i+1].text == "(" {
				continue // JOIN ... USING(cols)
			}
			i = collectTableList(toks, i+1, false, add) - 1
		case eqFold(t.text, "TABLE"):
			i = collectTableList(toks, skipIfExists(toks, i+1), false, add) - 1
		case onIntro && eqFold(t.text, "ON"):
			i = collectTableList(toks, skipWord(toks, i+1, "TABLE"), false, add) - 1
		case i == firstWord && eqFold(t.text, "UPDATE"):
			i = collectTableList(toks, skipUpdateModifiers(toks, i+1), false, add) - 1
		case eqFold(t.text, "UPDATE") && i > 0 && toks[i-1].kind == tPunct && toks[i-1].text == "(":
			// UPDATE target inside a data-modifying CTE body.
			i = collectTableList(toks, skipUpdateModifiers(toks, i+1), false, add) - 1
		case i == firstWord && (eqFold(t.text, "COPY") || eqFold(t.text, "HANDLER")):
			i = collectTableList(toks, i+1, false, add) - 1
		case i == firstWord && eqFold(t.text, "LOCK"):
			i = collectTableList(toks, skipWord(toks, i+1, "TABLES"), false, add) - 1
		case i == firstWord && eqFold(t.text, "VACUUM"):
			i = collectTableList(toks, skipVacuumOpts(toks, i+1), false, add) - 1
		case i == firstWord && eqFold(t.text, "RENAME"):
			i = collectRenameList(toks, skipWord(toks, i+1, "TABLE"), add) - 1
		case i == firstWord && eqFold(t.text, "TRUNCATE"):
			if !(i+1 < len(toks) && toks[i+1].kind == tWord && eqFold(toks[i+1].text, "TABLE")) {
				i = collectTableList(toks, i+1, false, add) - 1
			}
		}
	}
	return out
}

// collectTableList reads a comma-separated list of table references from idx.
func collectTableList(toks []token, idx int, funcSkip bool, add func(string)) int {
	for idx < len(toks) {
		name, ni := readTableRef(toks, idx, funcSkip)
		if ni == idx {
			return idx
		}
		add(name)
		idx = ni
		if idx < len(toks) && toks[idx].kind == tWord && up(toks[idx]) == "AS" {
			idx++
		}
		if idx < len(toks) && isAliasCandidate(toks[idx]) {
			idx++
		}
		if idx < len(toks) && toks[idx].kind == tPunct && toks[idx].text == "," {
			idx++
			continue
		}
		return idx
	}
	return idx
}

// collectRenameList grabs both sides of RENAME pairs (a TO b, c TO d).
func collectRenameList(toks []token, idx int, add func(string)) int {
	for idx < len(toks) {
		name, ni := readTableRef(toks, idx, false)
		if ni == idx {
			// allow TO / comma separators between identifiers
			if idx < len(toks) && toks[idx].kind == tWord && up(toks[idx]) == "TO" {
				idx++
				continue
			}
			if idx < len(toks) && toks[idx].kind == tPunct && toks[idx].text == "," {
				idx++
				continue
			}
			return idx
		}
		add(name)
		idx = ni
	}
	return idx
}

// readTableRef reads one (possibly schema-qualified) table identifier at idx.
// With funcSkip, an identifier followed by "(" is a function: the name is not
// returned, but idx stops at "(" so the caller walks the arguments (a nested
// subquery FROM must still be captured).
func readTableRef(toks []token, idx int, funcSkip bool) (string, int) {
	if idx >= len(toks) {
		return "", idx
	}
	t := toks[idx]
	if t.kind != tWord && t.kind != tQuotedIdent {
		return "", idx
	}
	if t.kind == tWord && tableStop[up(t)] {
		return "", idx
	}
	name := nameOf(t)
	idx++
	// Only build a joined name when a schema/qualifier dot actually follows —
	// the common unqualified table returns its name with no slice+Join alloc.
	if idx+1 < len(toks) && toks[idx].kind == tPunct && toks[idx].text == "." &&
		(toks[idx+1].kind == tWord || toks[idx+1].kind == tQuotedIdent) {
		parts := []string{name}
		for idx+1 < len(toks) && toks[idx].kind == tPunct && toks[idx].text == "." &&
			(toks[idx+1].kind == tWord || toks[idx+1].kind == tQuotedIdent) {
			parts = append(parts, nameOf(toks[idx+1]))
			idx += 2
		}
		if funcSkip && idx < len(toks) && toks[idx].kind == tPunct && toks[idx].text == "(" {
			return "", idx // function: let the caller walk into the arguments
		}
		return strings.Join(parts, "."), idx
	}
	if funcSkip && idx < len(toks) && toks[idx].kind == tPunct && toks[idx].text == "(" {
		return "", idx // function: let the caller walk into the arguments
	}
	return name, idx
}

func isAliasCandidate(t token) bool {
	if t.kind == tQuotedIdent {
		return true
	}
	return t.kind == tWord && !tableStop[up(t)]
}

func skipIfExists(toks []token, idx int) int {
	for idx < len(toks) && toks[idx].kind == tWord {
		switch up(toks[idx]) {
		case "IF", "NOT", "EXISTS":
			idx++
		default:
			return idx
		}
	}
	return idx
}

func skipUpdateModifiers(toks []token, idx int) int {
	for idx < len(toks) && toks[idx].kind == tWord {
		switch up(toks[idx]) {
		case "LOW_PRIORITY", "IGNORE":
			idx++
		default:
			return idx
		}
	}
	return idx
}

func skipVacuumOpts(toks []token, idx int) int {
	idx = skipParenGroup(toks, idx) // VACUUM (opts)
	for idx < len(toks) && toks[idx].kind == tWord {
		switch up(toks[idx]) {
		case "FULL", "FREEZE", "VERBOSE", "ANALYZE":
			idx++
		default:
			return idx
		}
	}
	return idx
}

// skipWord advances past a single expected keyword if present.
func skipWord(toks []token, idx int, kw string) int {
	if idx < len(toks) && toks[idx].kind == tWord && up(toks[idx]) == kw {
		return idx + 1
	}
	return idx
}

// ---- token helpers ----

func up(t token) string     { return strings.ToUpper(t.text) }
func nameOf(t token) string { return strings.Trim(t.text, "`\"[]") }

// eqFold reports whether s equals kw ignoring ASCII case. kw MUST be uppercase
// ASCII. Zero-allocation replacement for up(t) == "KW" in hot per-token loops
// (up() allocates a new string per token). ASCII-only case folding is safe for
// SQL keywords — no non-ASCII byte folds to an ASCII keyword letter.
func eqFold(s, kw string) bool {
	if len(s) != len(kw) {
		return false
	}
	for i := 0; i < len(kw); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		if c != kw[i] {
			return false
		}
	}
	return true
}

func firstWordIdx(toks []token, from int) int { return firstWordIdxFrom(toks, from) }

func firstWordIdxFrom(toks []token, from int) int {
	for i := from; i < len(toks); i++ {
		if toks[i].kind == tWord {
			return i
		}
	}
	return -1
}

func firstRealVerbAfter(toks []token, from int) int {
	for i := from; i < len(toks); i++ {
		if toks[i].kind != tWord || toks[i].depth != 0 {
			continue
		}
		if explainModifiers[up(toks[i])] {
			continue
		}
		return i
	}
	return -1
}

func firstWordAfterKeyword(toks []token, from int, kw string) int {
	for i := from; i < len(toks); i++ {
		if toks[i].kind == tWord && up(toks[i]) == kw {
			return firstWordIdxFrom(toks, i+1)
		}
	}
	return -1
}

// keywordIdxAfter returns the index of the first word token equal to kw at or
// after `from`, else -1.
func keywordIdxAfter(toks []token, from int, kw string) int {
	for i := from; i < len(toks); i++ {
		if toks[i].kind == tWord && up(toks[i]) == kw {
			return i
		}
	}
	return -1
}

// firstDollarBody returns the inner text of the first dollar-quoted string.
func firstDollarBody(toks []token) string {
	for _, t := range toks {
		if t.kind == tString && strings.HasPrefix(t.text, "$") {
			return stripDollar(t.text)
		}
	}
	return ""
}

// plpgsqlInner returns the executable portion of a PL/pgSQL block body,
// stripping an optional leading DECLARE section and the outer BEGIN ... END
// wrapper so inner statements are classified by their real verbs (not "BEGIN").
func plpgsqlInner(body string, d Dialect) string {
	toks := lex(body, d, modesFor(d, body)[0])
	begin, end := -1, -1
	for i, t := range toks {
		if t.kind == tWord && up(t) == "BEGIN" && begin < 0 {
			begin = i
		}
		if t.kind == tWord && up(t) == "END" {
			end = i
		}
	}
	if begin < 0 {
		return body
	}
	lo := toks[begin].end
	hi := len(body)
	if end > begin {
		hi = toks[end].start
	}
	return body[lo:hi]
}

func stripDollar(s string) string {
	i := strings.IndexByte(s[1:], '$')
	if i < 0 {
		return ""
	}
	tag := s[:i+2] // $...$
	body := s[len(tag):]
	return strings.TrimSuffix(body, tag)
}

func hasWord(toks []token, kw string) bool {
	for _, t := range toks {
		if t.kind == tWord && eqFold(t.text, kw) {
			return true
		}
	}
	return false
}

func skipParenGroup(toks []token, idx int) int {
	if idx >= len(toks) || toks[idx].kind != tPunct || toks[idx].text != "(" {
		return idx
	}
	depth := 0
	for i := idx; i < len(toks); i++ {
		if toks[i].kind == tPunct && toks[i].text == "(" {
			depth++
		} else if toks[i].kind == tPunct && toks[i].text == ")" {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(toks)
}

func normalizeTokens(toks []token, src string, maxLen int, stripLiterals bool) string {
	if len(toks) == 0 {
		return ""
	}
	lo, hi := toks[0].start, toks[len(toks)-1].end
	if !stripLiterals {
		// Common path: no per-token builder — collapse the source slice directly.
		return truncate(collapseWS(src[lo:hi]), maxLen)
	}
	var b strings.Builder
	pos := lo
	for _, t := range toks {
		if t.kind == tString || t.kind == tNum {
			b.WriteString(src[pos:t.start])
			b.WriteByte('?')
			pos = t.end
		}
	}
	b.WriteString(src[pos:hi])
	return truncate(collapseWS(b.String()), maxLen)
}

func collapseWS(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inWS, started := false, false
	for i := 0; i < len(s); i++ {
		if isSpace(s[i]) {
			inWS = true
			continue
		}
		if inWS && started {
			b.WriteByte(' ')
		}
		b.WriteByte(s[i])
		inWS = false
		started = true
	}
	return b.String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	cut := s[:maxLen]
	for len(cut) > 0 && cut[len(cut)-1]&0xC0 == 0x80 {
		cut = cut[:len(cut)-1]
	}
	return cut
}
