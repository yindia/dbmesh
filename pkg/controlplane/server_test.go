package controlplane

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	cloudv1 "github.com/yindia/dbmesh/pkg/gen/cloud/v1"
	"github.com/yindia/dbmesh/pkg/gen/cloud/v1/cloudv1connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// h2cClient dials cleartext HTTP/2 so gRPC (which requires HTTP/2) works against
// the h2c test server.
func h2cClient() *http.Client {
	return &http.Client{
		Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		},
	}
}

// The same handler serves Connect, gRPC, and gRPC-Web; exercise all three with
// the generated client (unary Fetch/Ack + server-stream Watch).
func TestRuleServiceAllProtocols(t *testing.T) {
	s := NewServer()
	s.watchInterval = 30 * time.Millisecond // fast pushes for the watch assertion
	srv := httptest.NewServer(h2c.NewHandler(NewHandler(s), &http2.Server{}))
	defer srv.Close()
	client := h2cClient()

	protocols := []struct {
		name string
		opts []connect.ClientOption
	}{
		{"connect", nil},
		{"grpc", []connect.ClientOption{connect.WithGRPC()}},
		{"grpcweb", []connect.ClientOption{connect.WithGRPCWeb()}},
	}
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			c := cloudv1connect.NewRuleServiceClient(client, srv.URL, p.opts...)

			// Unary: FetchPolicy returns the dummy policy.
			resp, err := c.FetchPolicy(context.Background(), connect.NewRequest(&cloudv1.FetchPolicyRequest{
				Node: &cloudv1.Node{Id: "filter-1", Protocol: cloudv1.Protocol_PROTOCOL_MYSQL},
			}))
			if err != nil {
				t.Fatalf("FetchPolicy: %v", err)
			}
			pol := resp.Msg.GetPolicy()
			if resp.Msg.GetVersion() == "" || len(pol.GetRules()) != 3 {
				t.Fatalf("unexpected policy: version=%q rules=%d", resp.Msg.GetVersion(), len(pol.GetRules()))
			}
			// The envoy-parity rules and settings round-trip.
			names := []string{pol.GetRules()[0].GetName(), pol.GetRules()[1].GetName(), pol.GetRules()[2].GetName()}
			want := []string{"deny_ddl", "deny_unbounded_delete", "deny_table"}
			for i := range want {
				if names[i] != want[i] {
					t.Fatalf("rule[%d] = %q, want %q", i, names[i], want[i])
				}
			}
			if !pol.GetStripLiterals() || pol.GetMaxQueryLen() != 512 {
				t.Fatalf("settings: strip=%v maxlen=%d", pol.GetStripLiterals(), pol.GetMaxQueryLen())
			}

			// Unary: AckPolicy.
			if _, err := c.AckPolicy(context.Background(), connect.NewRequest(&cloudv1.AckPolicyRequest{
				Node: &cloudv1.Node{Id: "filter-1"}, Version: resp.Msg.GetVersion(), Accepted: true,
			})); err != nil {
				t.Fatalf("AckPolicy: %v", err)
			}

			// Server-stream: WatchPolicy pushes the initial snapshot + updates.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			stream, err := c.WatchPolicy(ctx, connect.NewRequest(&cloudv1.WatchPolicyRequest{
				Node: &cloudv1.Node{Id: "filter-1"},
			}))
			if err != nil {
				t.Fatalf("WatchPolicy: %v", err)
			}
			seen := 0
			for stream.Receive() {
				if seen++; seen >= 2 { // initial + at least one pushed change
					break
				}
			}
			if seen < 2 {
				t.Fatalf("watch: want >=2 snapshots (initial + push), got %d: %v", seen, stream.Err())
			}
			_ = stream.Close()
		})
	}
}
