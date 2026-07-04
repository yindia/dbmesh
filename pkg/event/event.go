// Package event defines the JSON event record emitted for every intercepted
// query and helpers to serialize it.
package event

import (
	"encoding/json"
	"time"
)

// Protocol identifies the wire protocol an event originated from.
const (
	ProtocolMySQL    = "mysql"
	ProtocolPostgres = "postgres"
)

// Verdict values.
const (
	VerdictAllow = "allow"
	VerdictDeny  = "deny"
)

// Event is a single enforcement/telemetry record. Field names and JSON tags
// are the audit event schema published to Kinesis.
type Event struct {
	// TS is the capture time; formatted to the timestamp field at marshal time
	// (JSON), which runs in the async flush — keeping time formatting off the
	// hot path. Not serialized directly.
	TS           time.Time `json:"-"`
	Timestamp    string    `json:"timestamp"`
	ConnectionID string    `json:"connection_id"`
	DBProtocol   string    `json:"db_protocol"`
	DBUser       string    `json:"db_user"`
	Database     string    `json:"database"`
	// Charset is the connection's client charset (canonical name). Identifiers are
	// transcoded from it to UTF-8 before matching; omitted when UTF-8/ASCII.
	Charset        string   `json:"charset,omitempty"`
	Source         string   `json:"source"`
	Operation      string   `json:"operation"`
	Tables         []string `json:"tables"`
	HasWhere       bool     `json:"has_where"`
	QueryTruncated string   `json:"query_truncated"`
	Verdict        string   `json:"verdict"`
	// RuleMatched is the name of the rule that decided the verdict, or null
	// when the default action applied.
	RuleMatched *string `json:"rule_matched"`
}

// JSON marshals the event. The RFC3339 timestamp is formatted here (at flush,
// off the hot path) from TS. Tables is normalized to a non-nil slice so the
// field is always a JSON array.
func (e Event) JSON() ([]byte, error) {
	if e.Timestamp == "" && !e.TS.IsZero() {
		e.Timestamp = e.TS.UTC().Format(time.RFC3339)
	}
	if e.Tables == nil {
		e.Tables = []string{}
	}
	return json.Marshal(e)
}
