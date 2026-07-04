# Build the SQL-filter control plane (cmd/controlplane). Build context is the
# repo root so the nested pkg/gen module (referenced via a replace directive) is
# available.
FROM golang:1.25 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOFLAGS=-mod=mod go build -trimpath -o /controlplane ./cmd/controlplane

FROM gcr.io/distroless/static-debian12
COPY --from=build /controlplane /controlplane
EXPOSE 8080
# Default addr is :8080; pass -rules <path> via the compose command to serve a
# YAML rules file instead of the built-in dummy policy.
ENTRYPOINT ["/controlplane"]
