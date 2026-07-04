// Package controlplane implements the sqlfilter.cloud.v1.RuleService — the
// control-plane side of the rule-push contract in idl/cloud/v1/policy.proto. It
// speaks the Connect, gRPC, and gRPC-Web protocols and, for now, returns dummy
// policy data. Wiring it to real rule storage is future work.
package controlplane

import (
	"context"
	"fmt"
	"log"
	"time"

	"connectrpc.com/connect"
	cloudv1 "github.com/yindia/dbmesh/pkg/gen/cloud/v1"
	"github.com/yindia/dbmesh/pkg/gen/cloud/v1/cloudv1connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Server implements cloudv1connect.RuleServiceHandler. It serves per-protocol
// policies loaded from YAML (WithPolicies) or, if none is set, a built-in dummy
// policy, and bumps the version on a timer so the WatchPolicy push channel is
// observable.
type Server struct {
	cloudv1connect.UnimplementedRuleServiceHandler
	// watchInterval is how often WatchPolicy pushes a fresh (version-bumped)
	// snapshot in lieu of a real change feed.
	watchInterval time.Duration
	// policies holds per-database (per-protocol) policies; nil falls back to the
	// built-in dummy policy for every protocol.
	policies *PolicySet
}

// NewServer returns a RuleService server serving the built-in dummy policy.
func NewServer() *Server {
	return &Server{watchInterval: 15 * time.Second}
}

// WithPolicies makes the server serve the given per-protocol PolicySet (e.g.
// loaded from YAML) instead of the built-in dummy. The protocol field is set
// per request.
func (s *Server) WithPolicies(ps *PolicySet) *Server {
	s.policies = ps
	return s
}

// FetchPolicy returns the current policy snapshot once.
func (s *Server) FetchPolicy(
	_ context.Context, req *connect.Request[cloudv1.FetchPolicyRequest],
) (*connect.Response[cloudv1.PolicyResponse], error) {
	node := req.Msg.GetNode()
	log.Printf("FetchPolicy: node=%s protocol=%s", nodeID(node), node.GetProtocol())
	return connect.NewResponse(s.snapshot("v1", node.GetProtocol())), nil
}

// WatchPolicy pushes the current snapshot immediately, then a new one on each
// change (here: a timer-driven version bump).
func (s *Server) WatchPolicy(
	ctx context.Context, req *connect.Request[cloudv1.WatchPolicyRequest],
	stream *connect.ServerStream[cloudv1.PolicyResponse],
) error {
	node := req.Msg.GetNode()
	log.Printf("WatchPolicy: node=%s protocol=%s subscribed", nodeID(node), node.GetProtocol())

	rev := 1
	if err := stream.Send(s.snapshot(fmt.Sprintf("v%d", rev), node.GetProtocol())); err != nil {
		return err
	}
	ticker := time.NewTicker(s.watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("WatchPolicy: node=%s disconnected", nodeID(node))
			return nil
		case <-ticker.C:
			rev++
			if err := stream.Send(s.snapshot(fmt.Sprintf("v%d", rev), node.GetProtocol())); err != nil {
				return err
			}
			log.Printf("WatchPolicy: node=%s pushed v%d", nodeID(node), rev)
		}
	}
}

// AckPolicy records the data plane's ACK/NACK of a pushed version.
func (s *Server) AckPolicy(
	_ context.Context, req *connect.Request[cloudv1.AckPolicyRequest],
) (*connect.Response[cloudv1.AckPolicyResponse], error) {
	m := req.Msg
	if m.GetAccepted() {
		log.Printf("AckPolicy: node=%s ACK version=%s", nodeID(m.GetNode()), m.GetVersion())
	} else {
		log.Printf("AckPolicy: node=%s NACK version=%s error=%q", nodeID(m.GetNode()), m.GetVersion(), m.GetError())
	}
	return connect.NewResponse(&cloudv1.AckPolicyResponse{}), nil
}

// snapshot builds a versioned PolicyResponse for the requesting protocol.
func (s *Server) snapshot(version string, protocol cloudv1.Protocol) *cloudv1.PolicyResponse {
	return &cloudv1.PolicyResponse{
		Version: version,
		Policy:  s.policyFor(protocol),
		Created: timestamppb.Now(),
		Sha256:  "dummy-" + version, // a real CP would hash the canonical policy
	}
}

// policyFor returns the served policy scoped to protocol: the protocol-specific
// policy if one is configured, else the PolicySet fallback, else the built-in
// dummy. A loaded policy is cloned so the per-request Protocol field never races
// across requests.
func (s *Server) policyFor(protocol cloudv1.Protocol) *cloudv1.Policy {
	if s.policies != nil {
		if base := s.policies.For(protocol); base != nil {
			p := proto.Clone(base).(*cloudv1.Policy)
			p.Protocol = protocol
			return p
		}
	}
	return dummyPolicy(protocol)
}

// dummyPolicy returns the same enforcement policy the filter previously carried
// statically in envoy.yaml — identical rules for MySQL and Postgres — so pulling
// from the control plane is behavior-preserving. protocol echoes the requester.
func dummyPolicy(protocol cloudv1.Protocol) *cloudv1.Policy {
	hasWhere := false
	return &cloudv1.Policy{
		DefaultAction: cloudv1.Action_ACTION_ALLOW,
		FailMode:      cloudv1.FailMode_FAIL_MODE_OPEN,
		DenyMode:      cloudv1.DenyMode_DENY_MODE_CLOSE,
		Protocol:      protocol,
		LogLevel:      cloudv1.LogLevel_LOG_LEVEL_INFO,
		StripLiterals: true,
		MaxQueryLen:   512,
		Rules: []*cloudv1.Rule{
			{
				Name:   "deny_ddl",
				Action: cloudv1.Action_ACTION_DENY,
				Match:  &cloudv1.Match{Operation: []string{"DROP", "TRUNCATE", "ALTER"}},
			},
			{
				Name:   "deny_unbounded_delete",
				Action: cloudv1.Action_ACTION_DENY,
				Match:  &cloudv1.Match{Operation: []string{"DELETE"}, HasWhere: &hasWhere},
			},
			{
				Name:   "deny_table",
				Action: cloudv1.Action_ACTION_DENY,
				Match:  &cloudv1.Match{Tables: []string{"credit_cards"}},
			},
		},
	}
}

func nodeID(n *cloudv1.Node) string {
	if n == nil || n.GetId() == "" {
		return "<unknown>"
	}
	return n.GetId()
}
