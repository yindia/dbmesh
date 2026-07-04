package controlplane

import (
	"fmt"
	"os"

	cloudv1 "github.com/yindia/dbmesh/pkg/gen/cloud/v1"
	"gopkg.in/yaml.v3"
)

// PolicySet is the resolved control-plane policy: per-protocol (per-database)
// policies plus an optional fallback for protocols without a specific entry.
type PolicySet struct {
	byProtocol map[cloudv1.Protocol]*cloudv1.Policy
	fallback   *cloudv1.Policy
}

// For returns the policy for protocol, or the fallback (which may be nil).
func (ps *PolicySet) For(protocol cloudv1.Protocol) *cloudv1.Policy {
	if p, ok := ps.byProtocol[protocol]; ok {
		return p
	}
	return ps.fallback
}

// Databases returns the number of protocol-specific policies configured.
func (ps *PolicySet) Databases() int { return len(ps.byProtocol) }

// LoadPolicyFile reads and parses a YAML rules file into a PolicySet.
func LoadPolicyFile(path string) (*PolicySet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules file: %w", err)
	}
	return ParsePolicySet(raw)
}

// policyFile is the top-level rules document. It supports either a single flat
// policy (the whole document, applied to every protocol) OR per-protocol
// policies under `databases:` (keyed by "mysql"/"postgres") with an optional
// `default:` fallback for protocols not listed.
type policyFile struct {
	Databases  map[string]yamlPolicy `yaml:"databases"`
	Default    *yamlPolicy           `yaml:"default"`
	yamlPolicy `yaml:",inline"`      // flat form
}

// ParsePolicySet parses a rules document (flat or per-database) into a PolicySet.
func ParsePolicySet(raw []byte) (*PolicySet, error) {
	var f policyFile
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse rules yaml: %w", err)
	}
	ps := &PolicySet{byProtocol: map[cloudv1.Protocol]*cloudv1.Policy{}}

	// Flat form: the whole document is one policy applied to every protocol.
	if len(f.Databases) == 0 && f.Default == nil {
		p, err := f.yamlPolicy.toProto()
		if err != nil {
			return nil, err
		}
		ps.fallback = p
		return ps, nil
	}
	if len(f.yamlPolicy.Rules) > 0 {
		return nil, fmt.Errorf("rules yaml: use top-level rules OR databases:, not both")
	}
	for name, yp := range f.Databases {
		proto, err := protocolFromName(name)
		if err != nil {
			return nil, err
		}
		p, err := yp.toProto()
		if err != nil {
			return nil, fmt.Errorf("databases.%s: %w", name, err)
		}
		p.Protocol = proto
		ps.byProtocol[proto] = p
	}
	if f.Default != nil {
		p, err := f.Default.toProto()
		if err != nil {
			return nil, fmt.Errorf("default: %w", err)
		}
		ps.fallback = p
	}
	return ps, nil
}

// ParsePolicyYAML parses a single flat policy document into a cloudv1.Policy.
// Enum-typed fields use the filter's config strings (allow/deny, open/closed,
// close/rewrite, trace…critical); posture fields default the same way the filter
// would (allow / open / close / info) so the returned policy is always complete.
func ParsePolicyYAML(raw []byte) (*cloudv1.Policy, error) {
	var y yamlPolicy
	if err := yaml.Unmarshal(raw, &y); err != nil {
		return nil, fmt.Errorf("parse rules yaml: %w", err)
	}
	return y.toProto()
}

func protocolFromName(name string) (cloudv1.Protocol, error) {
	switch name {
	case "mysql":
		return cloudv1.Protocol_PROTOCOL_MYSQL, nil
	case "postgres":
		return cloudv1.Protocol_PROTOCOL_POSTGRES, nil
	}
	return cloudv1.Protocol_PROTOCOL_UNSPECIFIED,
		fmt.Errorf("unknown database %q under databases: (want \"mysql\" or \"postgres\")", name)
}

type yamlPolicy struct {
	DefaultAction string     `yaml:"default_action"`
	FailMode      string     `yaml:"fail_mode"`
	DenyMode      string     `yaml:"deny_mode"`
	LogLevel      string     `yaml:"log_level"`
	StripLiterals bool       `yaml:"strip_literals"`
	MaxQueryLen   int        `yaml:"max_query_len"`
	Rules         []yamlRule `yaml:"rules"`
}

type yamlRule struct {
	Name   string    `yaml:"name"`
	Action string    `yaml:"action"`
	Match  yamlMatch `yaml:"match"`
}

type yamlMatch struct {
	Operation []string `yaml:"operation"`
	Tables    []string `yaml:"tables"`
	HasWhere  *bool    `yaml:"has_where"`
	DBUser    []string `yaml:"db_user"`
	Database  []string `yaml:"database"`
}

func (y yamlPolicy) toProto() (*cloudv1.Policy, error) {
	p := &cloudv1.Policy{
		DefaultAction: actionEnum(y.DefaultAction),
		FailMode:      failModeEnum(y.FailMode),
		DenyMode:      denyModeEnum(y.DenyMode),
		LogLevel:      logLevelEnum(y.LogLevel),
		StripLiterals: y.StripLiterals,
		MaxQueryLen:   uint32(y.MaxQueryLen),
	}
	// Default the posture (matches the filter's own defaults) so the served
	// policy is always complete — the filter rejects unspecified posture.
	if p.DefaultAction == cloudv1.Action_ACTION_UNSPECIFIED {
		p.DefaultAction = cloudv1.Action_ACTION_ALLOW
	}
	if p.FailMode == cloudv1.FailMode_FAIL_MODE_UNSPECIFIED {
		p.FailMode = cloudv1.FailMode_FAIL_MODE_OPEN
	}
	if p.DenyMode == cloudv1.DenyMode_DENY_MODE_UNSPECIFIED {
		p.DenyMode = cloudv1.DenyMode_DENY_MODE_CLOSE
	}
	if p.LogLevel == cloudv1.LogLevel_LOG_LEVEL_UNSPECIFIED {
		p.LogLevel = cloudv1.LogLevel_LOG_LEVEL_INFO
	}

	names := map[string]bool{}
	for i, r := range y.Rules {
		if r.Name == "" {
			return nil, fmt.Errorf("rules[%d]: name is required", i)
		}
		if names[r.Name] {
			return nil, fmt.Errorf("duplicate rule name %q", r.Name)
		}
		names[r.Name] = true
		a := actionEnum(r.Action)
		if a == cloudv1.Action_ACTION_UNSPECIFIED {
			return nil, fmt.Errorf("rules[%d] (%s): action must be \"allow\" or \"deny\", got %q", i, r.Name, r.Action)
		}
		m := r.Match
		if len(m.Operation) == 0 && len(m.Tables) == 0 && m.HasWhere == nil &&
			len(m.DBUser) == 0 && len(m.Database) == 0 {
			return nil, fmt.Errorf("rules[%d] (%s): match must specify at least one condition", i, r.Name)
		}
		p.Rules = append(p.Rules, &cloudv1.Rule{
			Name:   r.Name,
			Action: a,
			Match: &cloudv1.Match{
				Operation: m.Operation,
				Tables:    m.Tables,
				HasWhere:  m.HasWhere,
				DbUser:    m.DBUser,
				Database:  m.Database,
			},
		})
	}
	return p, nil
}

// ---- string -> proto enum ----

func actionEnum(s string) cloudv1.Action {
	switch s {
	case "allow":
		return cloudv1.Action_ACTION_ALLOW
	case "deny":
		return cloudv1.Action_ACTION_DENY
	}
	return cloudv1.Action_ACTION_UNSPECIFIED
}

func failModeEnum(s string) cloudv1.FailMode {
	switch s {
	case "open":
		return cloudv1.FailMode_FAIL_MODE_OPEN
	case "closed":
		return cloudv1.FailMode_FAIL_MODE_CLOSED
	}
	return cloudv1.FailMode_FAIL_MODE_UNSPECIFIED
}

func denyModeEnum(s string) cloudv1.DenyMode {
	switch s {
	case "close":
		return cloudv1.DenyMode_DENY_MODE_CLOSE
	case "rewrite":
		return cloudv1.DenyMode_DENY_MODE_REWRITE
	}
	return cloudv1.DenyMode_DENY_MODE_UNSPECIFIED
}

func logLevelEnum(s string) cloudv1.LogLevel {
	switch s {
	case "trace":
		return cloudv1.LogLevel_LOG_LEVEL_TRACE
	case "debug":
		return cloudv1.LogLevel_LOG_LEVEL_DEBUG
	case "info":
		return cloudv1.LogLevel_LOG_LEVEL_INFO
	case "warn":
		return cloudv1.LogLevel_LOG_LEVEL_WARN
	case "error":
		return cloudv1.LogLevel_LOG_LEVEL_ERROR
	case "critical":
		return cloudv1.LogLevel_LOG_LEVEL_CRITICAL
	}
	return cloudv1.LogLevel_LOG_LEVEL_UNSPECIFIED
}
