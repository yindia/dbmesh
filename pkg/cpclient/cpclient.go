// Package cpclient talks to the SQL-filter control plane from inside the wasm
// filter. The proxy-wasm ABI exposes only DispatchHttpCall (no gRPC, no
// streaming), so it calls RuleService.FetchPolicy over the Connect protocol — a
// plain HTTP POST with a JSON body — and parses the JSON response with
// encoding/json. The generated protobuf types are NOT used: protobuf-go relies
// on reflection/unsafe and does not compile under TinyGo, so the wire messages
// are mapped by hand into the filter's own rules.Config.
package cpclient

import (
	"encoding/json"
	"fmt"

	"github.com/yindia/envoy-sql-filter/pkg/rules"
)

// FetchPolicyPath is the Connect RPC path for RuleService.FetchPolicy.
const FetchPolicyPath = "/sqlfilter.cloud.v1.RuleService/FetchPolicy"

// Node identifies this filter instance to the control plane.
type Node struct {
	ID       string
	Cluster  string
	Protocol string // "mysql" | "postgres"
	Labels   map[string]string
}

// BuildFetchRequest returns the DispatchHttpCall headers and body for a
// Connect-protocol unary FetchPolicy call. authority is the control-plane host
// (the :authority header).
func BuildFetchRequest(authority string, node Node) (headers [][2]string, body []byte, err error) {
	body, err = json.Marshal(fetchReq{Node: wireNode{
		ID:       node.ID,
		Cluster:  node.Cluster,
		Protocol: protocolEnum(node.Protocol),
		Labels:   node.Labels,
	}})
	if err != nil {
		return nil, nil, err
	}
	headers = [][2]string{
		{":method", "POST"},
		{":path", FetchPolicyPath},
		{":authority", authority},
		{"content-type", "application/json"},
	}
	return headers, body, nil
}

// ParsePolicy parses a Connect JSON PolicyResponse body into a validated
// *rules.Config and its snapshot version. Kinesis and Protocol are deliberately
// NOT set (they stay local to the deployment) — the caller assigns them from its
// bootstrap config and then applies. Validation mirrors static-config parsing.
func ParsePolicy(body []byte) (*rules.Config, string, error) {
	var resp wireResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, "", fmt.Errorf("decode policy response: %w", err)
	}
	if resp.Policy == nil {
		return nil, "", fmt.Errorf("policy response has no policy")
	}
	p := resp.Policy
	// A security policy must state its posture explicitly. protojson omits
	// UNSPECIFIED enums, so an empty value here means the control plane did not
	// set the field — reject rather than silently defaulting permissive.
	if p.DefaultAction == "" {
		return nil, "", fmt.Errorf("policy missing default_action")
	}
	if p.FailMode == "" {
		return nil, "", fmt.Errorf("policy missing fail_mode")
	}
	c := &rules.Config{
		DefaultAction: actionStr(p.DefaultAction),
		FailMode:      failModeStr(p.FailMode),
		DenyMode:      denyModeStr(p.DenyMode),
		LogLevel:      logLevelStr(p.LogLevel),
		MaxQueryLen:   p.MaxQueryLen,
		StripLiterals: p.StripLiterals,
		GCOnFlush:     p.GCOnFlush,
	}
	for _, wr := range p.Rules {
		c.Rules = append(c.Rules, rules.Rule{
			Name:   wr.Name,
			Action: actionStr(wr.Action),
			Match: rules.Match{
				Operation: wr.Match.Operation,
				Tables:    wr.Match.Tables,
				HasWhere:  wr.Match.HasWhere,
				DBUser:    wr.Match.DbUser,
				Database:  wr.Match.Database,
			},
		})
	}
	return c, resp.Version, nil
}

// ---- Connect JSON wire types (protojson: camelCase fields, enum value names) ----

type fetchReq struct {
	Node wireNode `json:"node"`
}

type wireNode struct {
	ID       string            `json:"id,omitempty"`
	Cluster  string            `json:"cluster,omitempty"`
	Protocol string            `json:"protocol,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
}

type wireResp struct {
	Version string      `json:"version"`
	Policy  *wirePolicy `json:"policy"`
}

type wirePolicy struct {
	Rules         []wireRule `json:"rules"`
	DefaultAction string     `json:"defaultAction"`
	FailMode      string     `json:"failMode"`
	DenyMode      string     `json:"denyMode"`
	Protocol      string     `json:"protocol"`
	MaxQueryLen   int        `json:"maxQueryLen"`
	StripLiterals bool       `json:"stripLiterals"`
	LogLevel      string     `json:"logLevel"`
	GCOnFlush     *bool      `json:"gcOnFlush"`
}

type wireRule struct {
	Name   string    `json:"name"`
	Match  wireMatch `json:"match"`
	Action string    `json:"action"`
}

type wireMatch struct {
	Operation []string `json:"operation"`
	Tables    []string `json:"tables"`
	HasWhere  *bool    `json:"hasWhere"`
	DbUser    []string `json:"dbUser"`
	Database  []string `json:"database"`
}

// ---- enum <-> config string translation ----
// Unspecified/empty maps to "" so rules.Config.Normalize() applies its defaults.

func actionStr(v string) string {
	switch v {
	case "ACTION_ALLOW":
		return rules.ActionAllow
	case "ACTION_DENY":
		return rules.ActionDeny
	}
	return ""
}

func failModeStr(v string) string {
	switch v {
	case "FAIL_MODE_OPEN":
		return rules.FailOpen
	case "FAIL_MODE_CLOSED":
		return rules.FailClosed
	}
	return ""
}

func denyModeStr(v string) string {
	switch v {
	case "DENY_MODE_CLOSE":
		return "close"
	case "DENY_MODE_REWRITE":
		return "rewrite"
	}
	return ""
}

func logLevelStr(v string) string {
	switch v {
	case "LOG_LEVEL_TRACE":
		return "trace"
	case "LOG_LEVEL_DEBUG":
		return "debug"
	case "LOG_LEVEL_INFO":
		return "info"
	case "LOG_LEVEL_WARN":
		return "warn"
	case "LOG_LEVEL_ERROR":
		return "error"
	case "LOG_LEVEL_CRITICAL":
		return "critical"
	}
	return ""
}

func protocolEnum(p string) string {
	switch p {
	case "mysql":
		return "PROTOCOL_MYSQL"
	case "postgres":
		return "PROTOCOL_POSTGRES"
	}
	return "PROTOCOL_UNSPECIFIED"
}
