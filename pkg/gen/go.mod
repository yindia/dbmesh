// The generated protobuf/Connect code is namespaced to github.com/yindia/dbmesh
// (the control-plane module) but physically vendored here. Declaring it as a
// nested module lets this repo consume it via a replace directive in the root
// go.mod, and keeps the generated deps out of the filter's module graph.
module github.com/yindia/dbmesh/pkg/gen

go 1.25.0

require (
	connectrpc.com/connect v1.20.0
	google.golang.org/protobuf v1.36.11
)
