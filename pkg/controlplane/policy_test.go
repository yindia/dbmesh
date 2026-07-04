package controlplane

import (
	"testing"

	cloudv1 "github.com/yindia/dbmesh/pkg/gen/cloud/v1"
)

func TestParsePolicyYAML(t *testing.T) {
	const doc = `
default_action: allow
fail_mode: open
deny_mode: close
strip_literals: true
max_query_len: 512
log_level: warn
rules:
  - name: deny_ddl
    action: deny
    match:
      operation: [DROP, TRUNCATE, ALTER]
  - name: deny_unbounded_delete
    action: deny
    match:
      operation: [DELETE]
      has_where: false
  - name: block_reporting_writes
    action: deny
    match:
      db_user: [reporting]
      operation: [INSERT, UPDATE, DELETE]
`
	p, err := ParsePolicyYAML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if p.GetDefaultAction() != cloudv1.Action_ACTION_ALLOW ||
		p.GetFailMode() != cloudv1.FailMode_FAIL_MODE_OPEN ||
		p.GetDenyMode() != cloudv1.DenyMode_DENY_MODE_CLOSE ||
		p.GetLogLevel() != cloudv1.LogLevel_LOG_LEVEL_WARN {
		t.Fatalf("posture: %+v", p)
	}
	if !p.GetStripLiterals() || p.GetMaxQueryLen() != 512 {
		t.Fatalf("settings: strip=%v maxlen=%d", p.GetStripLiterals(), p.GetMaxQueryLen())
	}
	if len(p.GetRules()) != 3 {
		t.Fatalf("rules = %d, want 3", len(p.GetRules()))
	}
	// has_where=false round-trips (not dropped as a zero value).
	if hw := p.GetRules()[1].GetMatch(); hw.HasWhere == nil || hw.GetHasWhere() != false {
		t.Fatalf("has_where not preserved: %+v", hw)
	}
	if got := p.GetRules()[2].GetMatch().GetDbUser(); len(got) != 1 || got[0] != "reporting" {
		t.Fatalf("db_user: %v", got)
	}
}

func TestParsePolicyYAMLDefaults(t *testing.T) {
	// Omitted posture defaults to allow/open/close/info so the served policy is
	// always complete (the filter rejects unspecified posture).
	p, err := ParsePolicyYAML([]byte("rules:\n  - name: r\n    action: deny\n    match: {operation: [DROP]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.GetDefaultAction() != cloudv1.Action_ACTION_ALLOW ||
		p.GetFailMode() != cloudv1.FailMode_FAIL_MODE_OPEN ||
		p.GetDenyMode() != cloudv1.DenyMode_DENY_MODE_CLOSE ||
		p.GetLogLevel() != cloudv1.LogLevel_LOG_LEVEL_INFO {
		t.Fatalf("defaults not applied: %+v", p)
	}
}

func TestParsePolicyYAMLErrors(t *testing.T) {
	bad := []string{
		"rules:\n  - action: deny\n    match: {operation: [DROP]}\n",                                                                 // no name
		"rules:\n  - name: r\n    action: nope\n    match: {tables: [t]}\n",                                                          // bad action
		"rules:\n  - name: r\n    action: deny\n    match: {}\n",                                                                     // empty match
		"rules:\n  - name: a\n    action: deny\n    match: {tables: [t]}\n  - name: a\n    action: deny\n    match: {tables: [u]}\n", // dup name
		": not yaml : :",
	}
	for _, d := range bad {
		if _, err := ParsePolicyYAML([]byte(d)); err == nil {
			t.Errorf("expected error for: %q", d)
		}
	}
}

func TestParsePolicySetPerDatabase(t *testing.T) {
	const doc = `
databases:
  mysql:
    rules:
      - name: deny_ddl
        action: deny
        match: {operation: [DROP]}
  postgres:
    default_action: deny
    rules:
      - name: deny_ddl
        action: deny
        match: {operation: [DROP]}
      - name: block_reporting_writes
        action: deny
        match: {db_user: [reporting], operation: [INSERT]}
`
	ps, err := ParsePolicySet([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if ps.Databases() != 2 {
		t.Fatalf("databases = %d, want 2", ps.Databases())
	}
	my := ps.For(cloudv1.Protocol_PROTOCOL_MYSQL)
	pg := ps.For(cloudv1.Protocol_PROTOCOL_POSTGRES)
	if my == nil || pg == nil {
		t.Fatalf("missing per-protocol policy: mysql=%v postgres=%v", my, pg)
	}
	// The two databases carry different rule sets and posture.
	if len(my.GetRules()) != 1 || len(pg.GetRules()) != 2 {
		t.Fatalf("rules: mysql=%d postgres=%d, want 1 and 2", len(my.GetRules()), len(pg.GetRules()))
	}
	if my.GetProtocol() != cloudv1.Protocol_PROTOCOL_MYSQL ||
		pg.GetProtocol() != cloudv1.Protocol_PROTOCOL_POSTGRES {
		t.Fatalf("protocol not set per database: mysql=%s postgres=%s", my.GetProtocol(), pg.GetProtocol())
	}
	if my.GetDefaultAction() != cloudv1.Action_ACTION_ALLOW ||
		pg.GetDefaultAction() != cloudv1.Action_ACTION_DENY {
		t.Fatalf("per-database posture not applied: mysql=%s postgres=%s", my.GetDefaultAction(), pg.GetDefaultAction())
	}
}

func TestParsePolicySetFlatAppliesToAll(t *testing.T) {
	// A flat document (no databases:) is the fallback for every protocol.
	ps, err := ParsePolicySet([]byte("rules:\n  - name: r\n    action: deny\n    match: {operation: [DROP]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ps.Databases() != 0 {
		t.Fatalf("flat doc should have 0 per-database policies, got %d", ps.Databases())
	}
	my := ps.For(cloudv1.Protocol_PROTOCOL_MYSQL)
	pg := ps.For(cloudv1.Protocol_PROTOCOL_POSTGRES)
	if my == nil || pg == nil || my != pg {
		t.Fatalf("flat doc should return the same fallback for all protocols")
	}
}

func TestParsePolicySetDefaultFallback(t *testing.T) {
	const doc = `
default:
  default_action: deny
  rules:
    - name: r
      action: deny
      match: {operation: [DROP]}
databases:
  mysql:
    rules:
      - name: r
        action: deny
        match: {operation: [DROP]}
`
	ps, err := ParsePolicySet([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	// mysql has a specific entry; postgres falls back to default:.
	if ps.For(cloudv1.Protocol_PROTOCOL_MYSQL) == nil {
		t.Fatal("mysql policy missing")
	}
	pg := ps.For(cloudv1.Protocol_PROTOCOL_POSTGRES)
	if pg == nil || pg.GetDefaultAction() != cloudv1.Action_ACTION_DENY {
		t.Fatalf("postgres should use default: fallback, got %v", pg)
	}
}

func TestParsePolicySetErrors(t *testing.T) {
	bad := []string{
		"databases:\n  oracle:\n    rules:\n      - name: r\n        action: deny\n        match: {operation: [DROP]}\n",                                                                       // unknown protocol
		"rules:\n  - name: r\n    action: deny\n    match: {operation: [DROP]}\ndatabases:\n  mysql:\n    rules:\n      - name: r\n        action: deny\n        match: {operation: [DROP]}\n", // both forms
	}
	for _, d := range bad {
		if _, err := ParsePolicySet([]byte(d)); err == nil {
			t.Errorf("expected error for: %q", d)
		}
	}
}
