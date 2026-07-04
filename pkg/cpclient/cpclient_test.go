package cpclient

import (
	"strings"
	"testing"

	"github.com/yindia/envoy-sql-filter/pkg/rules"
	"github.com/yindia/envoy-sql-filter/pkg/sqlmeta"
)

// sampleResp is the Connect (protojson) PolicyResponse the control plane emits —
// camelCase fields, enum value names.
const sampleResp = `{
  "version": "v1",
  "policy": {
    "rules": [
      {"name":"deny_ddl","match":{"operation":["DROP","TRUNCATE","ALTER"]},"action":"ACTION_DENY"},
      {"name":"deny_unbounded_delete","match":{"operation":["DELETE"],"hasWhere":false},"action":"ACTION_DENY"},
      {"name":"deny_table","match":{"tables":["credit_cards"]},"action":"ACTION_DENY"},
      {"name":"block_reporting_writes","match":{"operation":["INSERT","UPDATE","DELETE","DDL"],"dbUser":["reporting"]},"action":"ACTION_DENY"}
    ],
    "defaultAction":"ACTION_ALLOW",
    "failMode":"FAIL_MODE_OPEN",
    "denyMode":"DENY_MODE_CLOSE",
    "protocol":"PROTOCOL_MYSQL",
    "logLevel":"LOG_LEVEL_INFO"
  },
  "created":"2026-07-04T08:46:53Z",
  "sha256":"dummy-v1"
}`

func classify(sql string) sqlmeta.Metadata {
	return sqlmeta.Classify(sql, sqlmeta.DialectMySQL, 0, false)
}

func TestParsePolicy(t *testing.T) {
	cfg, version, err := ParsePolicy([]byte(sampleResp))
	if err != nil {
		t.Fatal(err)
	}
	if version != "v1" {
		t.Errorf("version = %q, want v1", version)
	}
	// The filter fills protocol (and Kinesis) from its bootstrap, then validates.
	cfg.Protocol = "mysql"
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if cfg.DefaultAction != rules.ActionAllow || cfg.FailMode != "open" ||
		cfg.DenyMode != "close" || cfg.LogLevel != "info" {
		t.Fatalf("enum mapping wrong: %+v", cfg)
	}
	if len(cfg.Rules) != 4 {
		t.Fatalf("rules = %d, want 4", len(cfg.Rules))
	}

	// The mapped policy enforces exactly like the equivalent static config.
	if cfg.Evaluate(classify("DROP TABLE t"), "app", "shop").Allowed() {
		t.Error("DROP should be denied")
	}
	if cfg.Evaluate(classify("SELECT * FROM credit_cards"), "app", "shop").Allowed() {
		t.Error("credit_cards should be denied")
	}
	if cfg.Evaluate(classify("DELETE FROM t"), "app", "shop").Allowed() {
		t.Error("unbounded delete should be denied")
	}
	// db_user rule survived the round-trip.
	if cfg.Evaluate(classify("UPDATE t SET x=1 WHERE id=1"), "reporting", "shop").Allowed() {
		t.Error("reporting write should be denied")
	}
	if !cfg.Evaluate(classify("SELECT * FROM orders"), "app", "shop").Allowed() {
		t.Error("normal select should be allowed")
	}
}

func TestParsePolicyErrors(t *testing.T) {
	if _, _, err := ParsePolicy([]byte(`not json`)); err == nil {
		t.Error("expected error on bad JSON")
	}
	if _, _, err := ParsePolicy([]byte(`{"version":"v1"}`)); err == nil {
		t.Error("expected error when policy is missing")
	}
}

func TestBuildFetchRequest(t *testing.T) {
	h, body, err := BuildFetchRequest("controlplane", Node{ID: "filter-1", Protocol: "mysql", Cluster: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	hm := map[string]string{}
	for _, kv := range h {
		hm[kv[0]] = kv[1]
	}
	if hm[":method"] != "POST" || hm[":path"] != FetchPolicyPath || hm["content-type"] != "application/json" {
		t.Errorf("headers = %v", hm)
	}
	if !strings.Contains(string(body), `"protocol":"PROTOCOL_MYSQL"`) || !strings.Contains(string(body), `"id":"filter-1"`) {
		t.Errorf("body = %s", body)
	}
}
