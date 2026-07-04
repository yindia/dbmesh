package rules

import "testing"

// TestRulesSource covers the three deployment modes: static-only, control-plane
// only, and hybrid (static rules + control plane).
func TestRulesSource(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
		// hasStatic is whether the config can enforce on its own (rules or a
		// deny-by-default posture), which decides fail-closed startup behavior.
		hasStatic bool
	}{
		{
			name:      "static only (no control plane)",
			cfg:       `{"rules":[{"name":"r","action":"deny","match":{"operation":["DROP"]}}]}`,
			want:      "static",
			hasStatic: true,
		},
		{
			name:      "static only via default_action=deny, no rules",
			cfg:       `{"default_action":"deny"}`,
			want:      "static",
			hasStatic: true,
		},
		{
			name:      "control-plane only (no static rules)",
			cfg:       `{"control_plane":{"enabled":true}}`,
			want:      "control-plane",
			hasStatic: false,
		},
		{
			name:      "hybrid (static rules + control plane)",
			cfg:       `{"rules":[{"name":"r","action":"deny","match":{"operation":["DROP"]}}],"control_plane":{"enabled":true}}`,
			want:      "hybrid",
			hasStatic: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustParse(t, tc.cfg)
			if got := c.RulesSource(); got != tc.want {
				t.Errorf("RulesSource() = %q, want %q", got, tc.want)
			}
			if got := c.HasStaticPolicy(); got != tc.hasStatic {
				t.Errorf("HasStaticPolicy() = %v, want %v", got, tc.hasStatic)
			}
		})
	}
}

// TestHasStaticPolicyAllowNoRules confirms an empty allow-all config is NOT a
// static policy: with a control plane and fail_mode=closed, the filter should
// hard-deny until the first policy rather than silently allow everything.
func TestHasStaticPolicyAllowNoRules(t *testing.T) {
	c := mustParse(t, `{"default_action":"allow"}`)
	if c.HasStaticPolicy() {
		t.Fatal("empty allow-all config should not count as a static policy")
	}
}
