package sqlmeta

import (
	"fmt"
	"testing"
)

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
	if len(ex) != 1 || ex[0].Operation != "EXECUTE" || !ex[0].Opaque {
		t.Fatalf("EXECUTE after DEALLOCATE should be opaque EXECUTE (not resolved): %+v", ex)
	}
}

// TestResolverExecuteUnknownIsOpaque: EXECUTE of a statement never prepared (that
// the filter observed) must be opaque — otherwise op=EXECUTE opaque=false is a
// silent bypass under fail_mode=open (PREPARE p FROM @unknown allowed, then EXECUTE p).
func TestResolverExecuteUnknownIsOpaque(t *testing.T) {
	r := NewResolver()
	m := r.Analyze("EXECUTE never_prepared", DialectMySQL, 512, false)
	if len(m) != 1 || m[0].Operation != "EXECUTE" || !m[0].Opaque {
		t.Fatalf("EXECUTE of an unknown prepared stmt should be opaque EXECUTE, got %+v", m)
	}
}

// TestResolverStateCapped: the per-connection maps must not grow without bound
// (memory-DoS guard), while still tracking up to the cap.
func TestResolverStateCapped(t *testing.T) {
	r := NewResolver()
	for i := 0; i < maxTrackedVars+500; i++ {
		r.Analyze(fmt.Sprintf("SET @v%d = 'x'", i), DialectMySQL, 512, false)
	}
	if len(r.vars) > maxTrackedVars {
		t.Errorf("vars grew past cap: %d > %d", len(r.vars), maxTrackedVars)
	}
	for i := 0; i < maxTrackedPrepared+500; i++ {
		r.Analyze(fmt.Sprintf("PREPARE p%d FROM 'SELECT 1'", i), DialectMySQL, 512, false)
	}
	if len(r.prepared) > maxTrackedPrepared {
		t.Errorf("prepared grew past cap: %d > %d", len(r.prepared), maxTrackedPrepared)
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
