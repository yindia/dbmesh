// Package rules holds the plugin configuration schema, validation, and the
// enforcement decision engine.
package rules

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Action / mode constants.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"

	FailOpen   = "open"
	FailClosed = "closed"
)

// Match expresses the conditions of a rule. A nil/empty field is a wildcard.
// All present fields must match (logical AND).
type Match struct {
	// Operation matches against both the specific verb (DROP) and the coarse
	// category (DDL), case-insensitively.
	Operation []string `json:"operation,omitempty"`
	// Tables matches if any referenced table (or its unqualified name) equals
	// any listed value, case-insensitively.
	Tables []string `json:"tables,omitempty"`
	// HasWhere, when non-nil, must equal the query's WHERE presence.
	HasWhere *bool `json:"has_where,omitempty"`
	// DBUser matches if the connection's authenticated user equals any listed
	// value, case-insensitively (from the MySQL handshake / Postgres startup).
	DBUser []string `json:"db_user,omitempty"`
	// Database matches if the query's current database/schema equals any listed
	// value, case-insensitively (MySQL: initial db or the last COM_INIT_DB/USE;
	// Postgres: the startup database).
	Database []string `json:"database,omitempty"`
}

func (m Match) empty() bool {
	return len(m.Operation) == 0 && len(m.Tables) == 0 && m.HasWhere == nil &&
		len(m.DBUser) == 0 && len(m.Database) == 0
}

// Rule is a single named enforcement rule.
type Rule struct {
	Name   string `json:"name"`
	Match  Match  `json:"match"`
	Action string `json:"action"`
}

// KinesisConfig configures the eventing sink reached via DispatchHttpCall.
// Events are buffered off the data path and flushed in batches by a timer.
type KinesisConfig struct {
	// Disabled turns off eventing entirely. Eventing is ON by default.
	Disabled   bool   `json:"disabled"`
	Cluster    string `json:"cluster"`
	StreamName string `json:"stream_name"`
	Region     string `json:"region"`
	Host       string `json:"host"`
	TimeoutMs  uint32 `json:"timeout_ms"`
	// SigV4 credentials. Empty access/secret default to the LocalStack dummy
	// "test" (which LocalStack accepts and real AWS validates). Provide real
	// values — ideally injected, not hardcoded — for a production sink.
	AccessKey    string `json:"access_key"`
	SecretKey    string `json:"secret_key"`
	SessionToken string `json:"session_token"`
	// FlushIntervalMs is the batch flush timer period (default 200).
	FlushIntervalMs uint32 `json:"flush_interval_ms"`
	// MaxRecordsPerBatch caps records per PutRecords call (default/max 500).
	MaxRecordsPerBatch int `json:"max_records_per_batch"`
	// MaxBufferedEvents bounds memory when the sink is slow/down; excess events
	// are dropped and counted (default 10000).
	MaxBufferedEvents int `json:"max_buffered_events"`
}

// Config is the full plugin configuration parsed at OnPluginStart.
type Config struct {
	Rules         []Rule        `json:"rules"`
	DefaultAction string        `json:"default_action"`
	FailMode      string        `json:"fail_mode"`
	Kinesis       KinesisConfig `json:"kinesis"`
	MaxQueryLen   int           `json:"max_query_len"`
	StripLiterals bool          `json:"strip_literals"`
	// DenyMode controls how a denied query is delivered to the client:
	//   "close"   (default) drop the query and terminate the connection
	//   "rewrite" drop the query and substitute a deterministically-failing
	//             read so the client gets a clean protocol error naming the
	//             rule while the connection stays usable
	// The "ideal" mode — filter-synthesized ERR/ErrorResponse injected straight
	// to the client — is ABI-blocked in the network-filter read path.
	DenyMode string `json:"deny_mode"`

	// Protocol selects the wire parser: "mysql" or "postgres". Set per listener.
	Protocol string `json:"protocol"`

	// LogLevel is the minimum severity the filter emits on the data path:
	// trace|debug|info|warn|error|critical (default "info"). This SDK exposes no
	// host GetLogLevel, so gating is done in-filter and can drift from Envoy's own
	// --log-level; keep them consistent. Raising this (e.g. to "warn") skips the
	// Sprintf + WASM↔host crossing for dropped messages — a hot-path tail win.
	LogLevel string `json:"log_level"`

	// GCOnFlush forces a GC in the async OnTick flush (default true) so the
	// TinyGo stop-the-world mark-sweep folds into the timer instead of being
	// charged to an unlucky data-path query — the main p99 lever.
	GCOnFlush *bool `json:"gc_on_flush"`

	// ControlPlane, when enabled, makes the filter pull its policy (rules +
	// enforcement behavior) from a control plane instead of relying solely on
	// this static config. The static config is the bootstrap; Kinesis + Protocol
	// are always kept local. See ControlPlaneConfig.
	ControlPlane ControlPlaneConfig `json:"control_plane"`
}

// ControlPlaneConfig configures pulling policy from a control plane. Because the
// proxy-wasm ABI offers only DispatchHttpCall (no gRPC streaming), the filter
// POLLS the RuleService FetchPolicy method over the Connect protocol (HTTP+JSON)
// on a timer — the WASM-feasible equivalent of a push watch.
type ControlPlaneConfig struct {
	// Enabled turns on control-plane policy pulls.
	Enabled bool `json:"enabled"`
	// Cluster is the Envoy cluster name that routes to the control plane.
	Cluster string `json:"cluster"`
	// Authority is the :authority header (control-plane host); defaults to Cluster.
	Authority string `json:"authority"`
	// PollIntervalMs is how often to re-fetch the policy (default 10000).
	PollIntervalMs uint32 `json:"poll_interval_ms"`
	// NodeID identifies this instance to the control plane (for selectors/logs).
	NodeID string `json:"node_id"`
	// TimeoutMs bounds each FetchPolicy call (default 2000).
	TimeoutMs uint32 `json:"timeout_ms"`
}

// FailClosedMode reports whether parse failures should deny.
func (c *Config) FailClosedMode() bool { return c.FailMode == FailClosed }

// HasStaticPolicy reports whether this config can enforce on its own — it carries
// explicit rules or a deny-by-default posture. When true, the filter has a real
// policy to enforce without (or before) a control plane, so it never needs to
// hard-deny for lack of one.
func (c *Config) HasStaticPolicy() bool {
	return len(c.Rules) > 0 || c.DefaultAction == ActionDeny
}

// RulesSource names where enforcement rules come from, for startup logging:
//   - "static"        — this config's rules only; no control plane (independent)
//   - "control-plane" — rules pulled from the control plane; no static fallback
//   - "hybrid"        — static rules bootstrap and act as the fallback, and the
//     control plane overrides them once it delivers a policy
func (c *Config) RulesSource() string {
	if !c.ControlPlane.Enabled {
		return "static"
	}
	if c.HasStaticPolicy() {
		return "hybrid"
	}
	return "control-plane"
}

// Normalize applies defaults and validates the config. Exported so a policy
// assembled from a control-plane response can be validated the same way as one
// parsed from static JSON.
func (c *Config) Normalize() error { return c.applyDefaultsAndValidate() }

// logLevelOrder maps severity names to proxy-wasm ordering (higher = more severe).
var logLevelOrder = map[string]uint32{
	"trace": 0, "debug": 1, "info": 2, "warn": 3, "error": 4, "critical": 5,
}

// LogThreshold returns the minimum severity (proxy-wasm ordering) to emit.
func (c *Config) LogThreshold() uint32 { return logLevelOrder[c.LogLevel] }

// GCEnabled reports whether to force GC on the async flush (default true).
func (c *Config) GCEnabled() bool { return c.GCOnFlush == nil || *c.GCOnFlush }

// ParseConfig unmarshals and validates raw plugin configuration, filling in
// defaults. An empty configuration is valid (allow-all, eventing disabled).
func ParseConfig(raw []byte) (*Config, error) {
	c := &Config{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, c); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
	}
	if err := c.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	if c.DefaultAction == "" {
		c.DefaultAction = ActionAllow
	}
	if c.DefaultAction != ActionAllow && c.DefaultAction != ActionDeny {
		return fmt.Errorf("default_action must be %q or %q, got %q", ActionAllow, ActionDeny, c.DefaultAction)
	}

	if c.FailMode == "" {
		c.FailMode = FailOpen
	}
	if c.FailMode != FailOpen && c.FailMode != FailClosed {
		return fmt.Errorf("fail_mode must be %q or %q, got %q", FailOpen, FailClosed, c.FailMode)
	}

	if c.DenyMode == "" {
		c.DenyMode = "close"
	}
	if c.DenyMode != "close" && c.DenyMode != "rewrite" {
		return fmt.Errorf("deny_mode must be \"close\" or \"rewrite\", got %q", c.DenyMode)
	}

	switch c.Protocol {
	case "", "mysql", "postgres":
		// empty is allowed for unit tests; main enforces presence at start.
	default:
		return fmt.Errorf("protocol must be \"mysql\" or \"postgres\", got %q", c.Protocol)
	}

	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if _, ok := logLevelOrder[c.LogLevel]; !ok {
		return fmt.Errorf("log_level must be one of trace|debug|info|warn|error|critical, got %q", c.LogLevel)
	}

	names := map[string]struct{}{}
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Name == "" {
			return fmt.Errorf("rules[%d]: name is required", i)
		}
		if _, dup := names[r.Name]; dup {
			return fmt.Errorf("duplicate rule name %q", r.Name)
		}
		names[r.Name] = struct{}{}
		if r.Action != ActionAllow && r.Action != ActionDeny {
			return fmt.Errorf("rules[%d] (%s): action must be %q or %q, got %q", i, r.Name, ActionAllow, ActionDeny, r.Action)
		}
		if r.Match.empty() {
			return fmt.Errorf("rules[%d] (%s): match must specify at least one condition", i, r.Name)
		}
	}

	if c.MaxQueryLen < 0 {
		return fmt.Errorf("max_query_len must be >= 0, got %d", c.MaxQueryLen)
	}
	if c.MaxQueryLen == 0 {
		c.MaxQueryLen = 512
	}

	// Kinesis defaults. Eventing is enabled by default unless explicitly off.
	k := &c.Kinesis
	if k.Cluster == "" {
		k.Cluster = "kinesis"
	}
	if k.StreamName == "" {
		k.StreamName = "sql-audit"
	}
	if k.Region == "" {
		k.Region = "us-east-1"
	}
	if k.Host == "" {
		k.Host = "localstack:4566"
	}
	if k.TimeoutMs == 0 {
		k.TimeoutMs = 1000
	}
	if k.FlushIntervalMs == 0 {
		k.FlushIntervalMs = 200
	}
	if k.MaxRecordsPerBatch <= 0 || k.MaxRecordsPerBatch > 500 {
		k.MaxRecordsPerBatch = 500 // Kinesis PutRecords hard limit
	}
	if k.MaxBufferedEvents <= 0 {
		k.MaxBufferedEvents = 10000
	}

	// Control-plane defaults + validation.
	cp := &c.ControlPlane
	if cp.Enabled {
		if cp.Cluster == "" {
			cp.Cluster = "controlplane"
		}
		if cp.Authority == "" {
			cp.Authority = cp.Cluster
		}
		if cp.PollIntervalMs == 0 {
			cp.PollIntervalMs = 10000
		}
		if cp.TimeoutMs == 0 {
			cp.TimeoutMs = 2000
		}
	}
	return nil
}
