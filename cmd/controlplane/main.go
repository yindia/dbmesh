// Command controlplane runs the SQL-filter control-plane RuleService over
// ConnectRPC (Connect + gRPC + gRPC-Web). The service implementation lives in
// pkg/controlplane; this file is just the server bootstrap.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/yindia/envoy-sql-filter/pkg/controlplane"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	rulesFile := flag.String("rules", "", "path to a YAML rules file (default: built-in dummy policy)")
	flag.Parse()

	ruleSrv := controlplane.NewServer()
	if *rulesFile != "" {
		ps, err := controlplane.LoadPolicyFile(*rulesFile)
		if err != nil {
			log.Fatalf("load rules %q: %v", *rulesFile, err)
		}
		ruleSrv = ruleSrv.WithPolicies(ps)
		if n := ps.Databases(); n > 0 {
			log.Printf("serving per-database policies for %d database(s) from %s", n, *rulesFile)
		} else {
			log.Printf("serving one policy (all protocols) from %s", *rulesFile)
		}
	}
	handler := controlplane.NewHandler(ruleSrv)
	// h2c serves cleartext HTTP/2 so gRPC / gRPC-Web clients work without TLS
	// (the connectrpc examples-go pattern). Connect + gRPC-Web also work over
	// HTTP/1.1.
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h2c.NewHandler(handler, &http2.Server{}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("controlplane RuleService listening on %s (Connect + gRPC + gRPC-Web)", *addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}
