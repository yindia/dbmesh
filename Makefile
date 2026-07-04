# SQL enforcement WASM filter — build, run, demo, test.
SHELL := /bin/bash

# APP selects which cmd/<app> to compile (cmd/ holds one package main per binary
# so the module can host multiple apps — filter, a future agent, etc.).
APP          ?= filter
WASM_OUT     := deploy/envoy/sqlfilter.wasm
BIN_DIR      := bin
COMPOSE      := docker compose -f deploy/docker-compose.yaml
TINYGO_IMAGE := tinygo/tinygo:0.39.0
# TinyGo flags: reactor module (c-shared) with minimal WASI imports that Envoy's
# v8 host provides. Standard Go's wasip1 runtime is NOT usable in Envoy (its
# runtime calls poll_oneoff/usleep which the host cannot satisfy).
# Perf: -opt=2 (speed), -scheduler=none (no goroutines on the data path, drops
# coroutine overhead), -no-debug (smaller/faster load).
# NOTE: do NOT add -gc=precise. Tested empirically — with this c-shared reactor +
# -scheduler=none it traps at runtime and resets every connection under load. The
# default (conservative) GC is required; the p99 win comes from cutting
# allocations + forcing GC in OnTick, not from the GC flag.
TINYGO_FLAGS := build -buildmode=c-shared -target=wasi -opt=2 -scheduler=none -no-debug -o

# Load-test knobs (used by `make load` and the load phase of `make demo`).
# LOAD_DENY is the fraction of denied queries; in deny_mode=close each denial
# closes its connection, so a high value is reconnect-bound (real traffic is low).
LOAD_CONCURRENCY ?= 100
LOAD_DURATION    ?= 15s
LOAD_DENY        ?= 0.2

FUZZTIME ?= 30s

.PHONY: help build controlplane test vet up down demo load logs clean integration-test fmt fuzz generate

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Compile cmd/$(APP) to wasm with TinyGo (local tinygo if present, else Docker)
	@if command -v tinygo >/dev/null 2>&1; then \
	  echo "building cmd/$(APP) with local tinygo"; \
	  tinygo $(TINYGO_FLAGS) $(WASM_OUT) ./cmd/$(APP) ; \
	else \
	  echo "building cmd/$(APP) with $(TINYGO_IMAGE) (no local tinygo)"; \
	  docker run --rm -v "$(CURDIR)":/src -w /src -e GOFLAGS=-mod=mod \
	    -v sqlfilter-tinygo-cache:/root/go/pkg/mod \
	    $(TINYGO_IMAGE) tinygo $(TINYGO_FLAGS) /src/$(WASM_OUT) ./cmd/$(APP) ; \
	fi
	@echo "built $(WASM_OUT)"

test: ## Run unit tests (skips generated pkg/gen)
	go test $$(go list ./... 2>/dev/null | grep -v '/pkg/gen')

vet: ## Static analysis (skips generated pkg/gen)
	go vet $$(go list ./... 2>/dev/null | grep -v '/pkg/gen')

fmt: ## Format Go sources
	gofmt -w cmd pkg

generate: ## Regenerate the CJK charset tables (pkg/charset/tables_gen.go) from x/text
	go run ./pkg/charset/internal/gen/gen.go

controlplane: ## Build the native control-plane server (cmd/controlplane) -> bin/
	go build -o $(BIN_DIR)/controlplane ./cmd/controlplane

up: build ## Build wasm and start the full stack
	$(COMPOSE) up -d --build
	@echo "stack up — Envoy admin http://localhost:9901"

down: ## Stop the stack and remove volumes
	$(COMPOSE) down -v

logs: ## Tail Envoy logs (filter output)
	$(COMPOSE) logs -f envoy

demo: ## Run the walkthrough + concurrent load test and read events back
	LOAD_CONCURRENCY=$(LOAD_CONCURRENCY) LOAD_DURATION=$(LOAD_DURATION) bash test/demo.sh

load: ## Concurrent load test through Envoy (LOAD_CONCURRENCY=100 LOAD_DURATION=15s LOAD_DENY=0.2)
	cd test && go run ./loadtest -c $(LOAD_CONCURRENCY) -d $(LOAD_DURATION) -deny $(LOAD_DENY)

integration-test: ## Run the Go integration test against a running stack
	cd test && go test -tags=integration -count=1 -v ./...

fuzz: ## Fuzz the classifier: metamorphic (obfuscation) + panic-safety (FUZZTIME=30s each)
	go test ./pkg/sqlmeta/ -run '^$$' -fuzz FuzzMetamorphic -fuzztime $(FUZZTIME)
	go test ./pkg/sqlmeta/ -run '^$$' -fuzz FuzzAnalyze -fuzztime $(FUZZTIME)

clean: ## Remove build artifacts
	rm -f $(WASM_OUT)
	rm -rf $(BIN_DIR)
