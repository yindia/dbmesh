package controlplane

import (
	"net/http"

	"connectrpc.com/grpcreflect"
	"github.com/yindia/dbmesh/pkg/gen/cloud/v1/cloudv1connect"
)

// NewHandler builds the HTTP handler serving RuleService over the Connect, gRPC,
// and gRPC-Web protocols, plus gRPC server reflection so gRPC clients (grpcurl,
// etc.) can discover the service. The caller wraps it in h2c to allow cleartext
// gRPC and serves it.
func NewHandler(s *Server) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(cloudv1connect.NewRuleServiceHandler(s))

	reflector := grpcreflect.NewStaticReflector(cloudv1connect.RuleServiceName)
	mux.Handle(grpcreflect.NewHandlerV1(reflector))
	mux.Handle(grpcreflect.NewHandlerV1Alpha(reflector))
	return mux
}
