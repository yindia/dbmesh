module github.com/yindia/envoy-sql-filter

go 1.25.0

require github.com/proxy-wasm/proxy-wasm-go-sdk v0.0.0-20260105142703-44c7d5847745

require (
	connectrpc.com/connect v1.20.0
	github.com/yindia/dbmesh/pkg/gen v0.0.0-00010101000000-000000000000
	golang.org/x/net v0.30.0
)

require connectrpc.com/grpcreflect v1.3.0

require gopkg.in/yaml.v3 v3.0.1

require (
	golang.org/x/text v0.19.0 // indirect
	google.golang.org/protobuf v1.36.11
)

// The Connect/protobuf types are generated under the dbmesh namespace but
// vendored locally at ./pkg/gen (a nested module). This lets cmd/controlplane
// consume them while keeping the wasm filter's module graph clean.
replace github.com/yindia/dbmesh/pkg/gen => ./pkg/gen
