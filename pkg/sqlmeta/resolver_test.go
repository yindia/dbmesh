package sqlmeta

import "testing"

// TestResolverSetPrepareExecute closes the classic indirection bypass:
// SET @x='DROP …'; PREPARE p FROM @x; EXECUTE p.
func TestResolverSetPrepareExecute(t *testing.T) {
	r := NewResolver()
	r.Analyze("SET @x = 'DROP TABLE users'", DialectMySQL, 512, false)

	// PREPARE resolves the variable -> the real statement is classified now.
	prep := r.Analyze("PREPARE p FROM @x", DialectMySQL, 512, false)
	if len(prep) != 1 || prep[0].Operation != "DROP" || prep[0].Opaque {
		t.Fatalf("PREPARE FROM @x should classify as DROP (not opaque): %+v", prep)
	}

	// EXECUTE resolves the prepared statement too.
	ex := r.Analyze("EXECUTE p", DialectMySQL, 512, false)
	if len(ex) != 1 || ex[0].Operation != "DROP" || !hasTable(ex[0], "users") {
		t.Fatalf("EXECUTE p should classify as DROP users, got %+v", ex)
	}
}

// TestResolverLiteralPrepareExecute: EXECUTE of a literal-prepared statement is
// resolved (base classifier already de-opaques the literal PREPARE itself).
func TestResolverLiteralPrepareExecute(t *testing.T) {
	r := NewResolver()
	r.Analyze("PREPARE q FROM 'DELETE FROM orders'", DialectMySQL, 512, false)
	ex := r.Analyze("EXECUTE q", DialectMySQL, 512, false)
	if len(ex) != 1 || ex[0].Operation != "DELETE" || !hasTable(ex[0], "orders") {
		t.Fatalf("EXECUTE q should classify as DELETE orders, got %+v", ex)
	}
}

// TestResolverUnknownVarStaysOpaque: an unresolvable indirection is left opaque
// (fail-closed preserved — no new bypass).
func TestResolverUnknownVarStaysOpaque(t *testing.T) {
	r := NewResolver()
	m := r.Analyze("PREPARE p FROM @never_set", DialectMySQL, 512, false)
	if len(m) != 1 || !m[0].Opaque {
		t.Fatalf("PREPARE from an unknown var should stay opaque, got %+v", m)
	}
}

// TestResolverDeallocateForgets: after DEALLOCATE, EXECUTE is no longer resolved.
func TestResolverDeallocateForgets(t *testing.T) {
	r := NewResolver()
	r.Analyze("PREPARE p FROM 'DROP TABLE t'", DialectMySQL, 512, false)
	r.Analyze("DEALLOCATE PREPARE p", DialectMySQL, 512, false)
	ex := r.Analyze("EXECUTE p", DialectMySQL, 512, false)
	if len(ex) == 1 && ex[0].Operation == "DROP" {
		t.Fatalf("EXECUTE after DEALLOCATE should no longer resolve to DROP: %+v", ex)
	}
}

// TestResolverBackslashLiteralNotResolved: a backslash-bearing literal is
// mode-ambiguous, so it is not recorded — the PREPARE stays opaque (safe).
func TestResolverBackslashLiteralNotResolved(t *testing.T) {
	r := NewResolver()
	r.Analyze(`SET @x = 'DROP\ttable'`, DialectMySQL, 512, false)
	m := r.Analyze("PREPARE p FROM @x", DialectMySQL, 512, false)
	if len(m) != 1 || !m[0].Opaque {
		t.Fatalf("backslash literal should not resolve; PREPARE should stay opaque: %+v", m)
	}
}

// TestResolverPassthroughAndPostgres: ordinary queries and Postgres are
// unaffected (delegate to the stateless classifier).
func TestResolverPassthroughAndPostgres(t *testing.T) {
	r := NewResolver()
	sel := r.Analyze("SELECT * FROM orders WHERE id = 1", DialectMySQL, 512, false)
	if len(sel) != 1 || sel[0].Operation != "SELECT" {
		t.Fatalf("plain SELECT should be unaffected: %+v", sel)
	}
	// Postgres delegates: identical to the stateless Analyze.
	pg := r.Analyze("DELETE FROM orders", DialectPostgres, 512, false)
	base := Analyze("DELETE FROM orders", DialectPostgres, 512, false)
	if len(pg) != len(base) || pg[0].Operation != base[0].Operation {
		t.Fatalf("postgres should delegate to base Analyze: %+v vs %+v", pg, base)
	}
}
