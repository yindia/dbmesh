package rules

import (
	"testing"

	"github.com/yindia/envoy-sql-filter/pkg/charset"
	"github.com/yindia/envoy-sql-filter/pkg/sqlmeta"
)

// TestLatin1IdentifierMatchesUTF8Rule proves the charset fix: a non-ASCII table
// name sent by a latin1 client matches a UTF-8 rule string only after the filter
// transcodes it to UTF-8 (what cmd/filter does before Evaluate).
func TestLatin1IdentifierMatchesUTF8Rule(t *testing.T) {
	// Rule denies the table "café" written in UTF-8 (é = 0xC3 0xA9).
	cfg := mustParse(t, `{"rules":[{"name":"deny_cafe","action":"deny","match":{"tables":["café"]}}]}`)

	// Wire bytes from a latin1/cp1252 client: é is a single byte 0xE9.
	wire := "SELECT * FROM caf\xe9"

	// Precondition: without transcoding, the latin1 bytes do NOT match the UTF-8 rule.
	raw := sqlmeta.Analyze(wire, sqlmeta.DialectMySQL, 512, false)
	if got := cfg.Evaluate(raw[0], "", ""); !got.Allowed() {
		t.Fatalf("precondition failed: raw latin1 bytes unexpectedly matched the UTF-8 rule")
	}

	// With transcoding (the filter's behavior), the identifier matches.
	utf8sql := charset.ToUTF8String(charset.CP1252, wire)
	meta := sqlmeta.Analyze(utf8sql, sqlmeta.DialectMySQL, 512, false)
	got := cfg.Evaluate(meta[0], "", "")
	if got.Allowed() || got.Rule != "deny_cafe" {
		t.Fatalf("transcoded latin1 table should match UTF-8 rule; got verdict=%s rule=%q", got.Verdict, got.Rule)
	}
}

// TestUTF8ClientUnaffected confirms the common UTF-8/ASCII path is unchanged.
func TestUTF8ClientUnaffected(t *testing.T) {
	cfg := mustParse(t, `{"rules":[{"name":"deny_cafe","action":"deny","match":{"tables":["café"]}}]}`)
	// A UTF-8 client sends é as 0xC3 0xA9; passthrough leaves it unchanged.
	utf8sql := charset.ToUTF8String(charset.UTF8, "DELETE FROM café WHERE id=1")
	meta := sqlmeta.Analyze(utf8sql, sqlmeta.DialectMySQL, 512, false)
	if got := cfg.Evaluate(meta[0], "", ""); got.Allowed() {
		t.Fatalf("utf8 client should still match; got allow")
	}
}
