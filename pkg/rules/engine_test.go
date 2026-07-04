package rules

import (
	"testing"

	"github.com/yindia/envoy-sql-filter/pkg/sqlmeta"
)

const exampleConfig = `{
  "rules": [
    {"name": "deny_ddl", "match": {"operation": ["DROP", "TRUNCATE", "ALTER"]}, "action": "deny"},
    {"name": "deny_unbounded_delete", "match": {"operation": ["DELETE"], "has_where": false}, "action": "deny"},
    {"name": "deny_table", "match": {"tables": ["credit_cards"]}, "action": "deny"}
  ],
  "default_action": "allow",
  "fail_mode": "open"
}`

func mustParse(t *testing.T, s string) *Config {
	t.Helper()
	c, err := ParseConfig([]byte(s))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return c
}

func TestEvaluateExampleConfig(t *testing.T) {
	c := mustParse(t, exampleConfig)
	tests := []struct {
		name        string
		m           sqlmeta.Metadata
		wantVerdict string
		wantRule    string
	}{
		{"allowed select", classify("SELECT * FROM orders"), ActionAllow, ""},
		{"allowed insert", classify("INSERT INTO orders VALUES (1)"), ActionAllow, ""},
		{"deny drop", classify("DROP TABLE users"), ActionDeny, "deny_ddl"},
		{"deny truncate", classify("TRUNCATE orders"), ActionDeny, "deny_ddl"},
		{"deny alter", classify("ALTER TABLE users ADD c int"), ActionDeny, "deny_ddl"},
		{"deny unbounded delete", classify("DELETE FROM sessions"), ActionDeny, "deny_unbounded_delete"},
		{"allow bounded delete", classify("DELETE FROM sessions WHERE id=1"), ActionAllow, ""},
		{"deny credit_cards table", classify("SELECT * FROM credit_cards"), ActionDeny, "deny_table"},
		{"deny credit_cards qualified", classify("SELECT * FROM shop.credit_cards"), ActionDeny, "deny_table"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := c.Evaluate(tt.m, "", "")
			if d.Verdict != tt.wantVerdict || d.Rule != tt.wantRule {
				t.Errorf("got (%s,%s), want (%s,%s)", d.Verdict, d.Rule, tt.wantVerdict, tt.wantRule)
			}
		})
	}
}

func classify(sql string) sqlmeta.Metadata {
	return sqlmeta.Classify(sql, sqlmeta.DialectMySQL, 0, false)
}

func TestDefaultDeny(t *testing.T) {
	c := mustParse(t, `{"default_action":"deny","rules":[{"name":"allow_select","match":{"operation":["SELECT"]},"action":"allow"}]}`)
	if d := c.Evaluate(classify("SELECT 1"), "", ""); !d.Allowed() {
		t.Errorf("select should be allowed, got %v", d)
	}
	if d := c.Evaluate(classify("INSERT INTO t VALUES(1)"), "", ""); d.Allowed() {
		t.Errorf("insert should be denied by default, got %v", d)
	}
}

func TestSchemaQualifiedSymmetry(t *testing.T) {
	// Qualified rule must match an unqualified query and vice versa.
	qRule := mustParse(t, `{"rules":[{"name":"deny_cc","match":{"tables":["myschema.credit_cards"]},"action":"deny"}]}`)
	if d := qRule.Evaluate(classify("DELETE FROM credit_cards WHERE id=1"), "", ""); d.Allowed() {
		t.Errorf("qualified rule should match unqualified query, got %v", d)
	}
	uRule := mustParse(t, `{"rules":[{"name":"deny_cc","match":{"tables":["credit_cards"]},"action":"deny"}]}`)
	if d := uRule.Evaluate(classify("SELECT * FROM myschema.credit_cards"), "", ""); d.Allowed() {
		t.Errorf("unqualified rule should match qualified query, got %v", d)
	}
}

func TestUserDatabaseMatching(t *testing.T) {
	// A rule can gate on the connection's user and/or database, combined with the
	// usual SQL conditions (logical AND).
	cfg := mustParse(t, `{
	  "default_action": "allow",
	  "rules": [
	    {"name": "block_reporting_writes", "match": {"db_user": ["reporting"], "operation": ["INSERT","UPDATE","DELETE","DDL"]}, "action": "deny"},
	    {"name": "protect_prod_db",        "match": {"database": ["prod"], "operation": ["DROP","TRUNCATE"]}, "action": "deny"},
	    {"name": "block_user_in_db",       "match": {"db_user": ["temp"], "database": ["analytics"]}, "action": "deny"}
	  ]
	}`)
	tests := []struct {
		name        string
		sql         string
		user        string
		db          string
		wantVerdict string
		wantRule    string
	}{
		{"reporting write denied", "UPDATE t SET x=1 WHERE id=1", "reporting", "shop", ActionDeny, "block_reporting_writes"},
		{"reporting user case-insensitive", "DELETE FROM t WHERE id=1", "REPORTING", "shop", ActionDeny, "block_reporting_writes"},
		{"reporting read allowed", "SELECT * FROM t", "reporting", "shop", ActionAllow, ""},
		{"other user write allowed", "UPDATE t SET x=1 WHERE id=1", "app", "shop", ActionAllow, ""},
		{"drop on prod denied", "DROP TABLE t", "admin", "prod", ActionDeny, "protect_prod_db"},
		{"drop on staging allowed", "DROP TABLE t", "admin", "staging", ActionAllow, ""},
		{"user+db both match", "SELECT 1", "temp", "analytics", ActionDeny, "block_user_in_db"},
		{"user matches db does not", "SELECT 1", "temp", "shop", ActionAllow, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := cfg.Evaluate(classify(tt.sql), tt.user, tt.db)
			if d.Verdict != tt.wantVerdict || d.Rule != tt.wantRule {
				t.Errorf("got (%s,%s), want (%s,%s)", d.Verdict, d.Rule, tt.wantVerdict, tt.wantRule)
			}
		})
	}

	// db_user / database alone are valid match conditions (not "empty").
	if _, err := ParseConfig([]byte(`{"rules":[{"name":"r","action":"deny","match":{"db_user":["x"]}}]}`)); err != nil {
		t.Errorf("db_user-only rule should be valid: %v", err)
	}
	if _, err := ParseConfig([]byte(`{"rules":[{"name":"r","action":"deny","match":{"database":["x"]}}]}`)); err != nil {
		t.Errorf("database-only rule should be valid: %v", err)
	}
}

func TestCombinedMatch(t *testing.T) {
	// A single rule can combine operation + tables + db_user + database (+ has_where).
	// All present conditions are ANDed; each list is ORed internally; an absent
	// field is a wildcard. So any combination is expressible.
	cfg := mustParse(t, `{"default_action":"allow","rules":[
	  {"name":"analyst_cc","match":{
	     "operation":["SELECT"], "tables":["credit_cards"],
	     "db_user":["analyst"], "database":["prod"]
	  },"action":"deny"}
	]}`)
	denied := func(sql, user, db string) bool {
		return !cfg.Evaluate(classify(sql), user, db).Allowed()
	}
	// All four conditions hold -> the rule matches -> deny.
	if !denied("SELECT * FROM credit_cards", "analyst", "prod") {
		t.Error("all conditions match: expected DENY")
	}
	// Flip exactly ONE condition; AND semantics -> no match -> allow.
	if denied("UPDATE credit_cards SET x=1 WHERE id=1", "analyst", "prod") {
		t.Error("operation mismatch should not match")
	}
	if denied("SELECT * FROM orders", "analyst", "prod") {
		t.Error("table mismatch should not match")
	}
	if denied("SELECT * FROM credit_cards", "app", "prod") {
		t.Error("user mismatch should not match")
	}
	if denied("SELECT * FROM credit_cards", "analyst", "staging") {
		t.Error("database mismatch should not match")
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []string{
		`{"default_action":"maybe"}`,
		`{"fail_mode":"halfopen"}`,
		`{"rules":[{"match":{"operation":["X"]},"action":"deny"}]}`,         // no name
		`{"rules":[{"name":"r","action":"nope","match":{"tables":["t"]}}]}`, // bad action
		`{"rules":[{"name":"r","action":"deny","match":{}}]}`,               // empty match
		`{"rules":[{"name":"a","action":"deny","match":{"tables":["t"]}},{"name":"a","action":"deny","match":{"tables":["u"]}}]}`, // dup
		`{not json`,
	}
	for _, s := range bad {
		if _, err := ParseConfig([]byte(s)); err == nil {
			t.Errorf("expected error for config: %s", s)
		}
	}
	// Empty config is valid (allow-all).
	c, err := ParseConfig(nil)
	if err != nil {
		t.Fatalf("empty config should be valid: %v", err)
	}
	if c.DefaultAction != ActionAllow || c.FailMode != FailOpen {
		t.Errorf("unexpected defaults: %+v", c)
	}
	if c.Kinesis.StreamName != "sql-audit" || c.Kinesis.Cluster != "kinesis" {
		t.Errorf("unexpected kinesis defaults: %+v", c.Kinesis)
	}
}
