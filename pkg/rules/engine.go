package rules

import (
	"strings"

	"github.com/yindia/envoy-sql-filter/pkg/sqlmeta"
)

// Decision is the outcome of evaluating a query against the configuration.
type Decision struct {
	Verdict string // ActionAllow or ActionDeny
	// Rule is the name of the matched rule, or "" when the default applied.
	Rule string
}

// Allowed reports whether the decision permits the query.
func (d Decision) Allowed() bool { return d.Verdict == ActionAllow }

// Evaluate returns the enforcement decision for one statement. user and
// database are the connection identity (authenticated user, current database),
// so rules can match on WHO runs the query and WHERE. Rules are evaluated in
// order; the first match wins. If no rule matches, the configured default action
// applies.
func (c *Config) Evaluate(m sqlmeta.Metadata, user, database string) Decision {
	for i := range c.Rules {
		r := &c.Rules[i]
		if matches(r.Match, m, user, database) {
			return Decision{Verdict: r.Action, Rule: r.Name}
		}
	}
	return Decision{Verdict: c.DefaultAction, Rule: ""}
}

func matches(match Match, m sqlmeta.Metadata, user, database string) bool {
	if len(match.Operation) > 0 && !matchOperation(match.Operation, m) {
		return false
	}
	if len(match.Tables) > 0 && !matchTables(match.Tables, m.Tables) {
		return false
	}
	if match.HasWhere != nil && *match.HasWhere != m.HasWhere {
		return false
	}
	if len(match.DBUser) > 0 && !matchEqualFold(match.DBUser, user) {
		return false
	}
	if len(match.Database) > 0 && !matchEqualFold(match.Database, database) {
		return false
	}
	return true
}

// matchEqualFold reports whether have equals any listed value, case-insensitively.
func matchEqualFold(want []string, have string) bool {
	for _, w := range want {
		if strings.EqualFold(w, have) {
			return true
		}
	}
	return false
}

// matchOperation matches the rule list against the specific verb and category.
func matchOperation(want []string, m sqlmeta.Metadata) bool {
	for _, w := range want {
		if strings.EqualFold(w, m.Operation) || strings.EqualFold(w, m.Category) {
			return true
		}
	}
	return false
}

// matchTables matches if any queried table equals a listed value,
// case-insensitively, comparing both the qualified (schema.table) and
// unqualified forms on BOTH sides so a schema-qualified rule matches an
// unqualified query and vice versa.
func matchTables(want, have []string) bool {
	for _, h := range have {
		hl := strings.ToLower(h)
		hu := unqualify(hl)
		for _, w := range want {
			wl := strings.ToLower(w)
			wu := unqualify(wl)
			if wl == hl || wl == hu || wu == hl || wu == hu {
				return true
			}
		}
	}
	return false
}

func unqualify(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}
