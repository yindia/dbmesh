<div align="center">

# 🛡️ Envoy SQL Enforcement Filter

### A database-aware **SQL firewall** for MySQL & PostgreSQL, built as an Envoy proxy-wasm filter

*Parses the real wire protocols · classifies every query · enforces allow/deny rules · streams audit events — with rules delivered live by a control plane.*

![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)
![TinyGo](https://img.shields.io/badge/TinyGo-0.39-00ACD7?logo=go&logoColor=white)
![proxy-wasm](https://img.shields.io/badge/proxy--wasm-network%20filter-654FF0?logo=webassembly&logoColor=white)
![Envoy](https://img.shields.io/badge/Envoy-1.31%20·%201.33%20·%201.35-AC6199?logo=envoyproxy&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL-8-4479A1?logo=mysql&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![ConnectRPC](https://img.shields.io/badge/ConnectRPC-Connect%20·%20gRPC%20·%20gRPC--Web-00A0E9)
![p99](https://img.shields.io/badge/hot--path%20p99-%3C1ms-3fb950)

</div>

> [!IMPORTANT]
> This is an **enforcement point, not a passive observer**: denied queries never
> reach the database, and the rule that fired is recorded in the audit trail.

The system has two planes:

- 🔬 **Data plane** — the WASM filter inside Envoy (`cmd/filter`). On the hot path
  it parses / classifies / enforces; off the hot path it publishes audit events
  and pulls policy. It enforces rules given **directly in the Envoy config** and/or
  pulled from the control plane, so it runs **standalone** when there is no control
  plane.
- ☁️ **Control plane** *(optional)* — a Go service (`cmd/controlplane`) that serves
  rules (loaded from YAML) via the `RuleService` gRPC/Connect API. When present it
  is the source of truth; when absent the filter uses its static config.

### 📇 At a glance

| | |
|---|---|
| **Type** | Envoy proxy-wasm **network (TCP)** filter |
| **Databases** | MySQL 8 · PostgreSQL 16 (text + binary/extended, prepared statements) |
| **Build** | TinyGo → WebAssembly (WASI reactor) |
| **Rules source** | Static (Envoy config) **and/or** control plane — the filter never hard-depends on the CP |
| **Control plane** | ConnectRPC — **Connect + gRPC + gRPC-Web**, per-database policies |
| **Eventing** | Kinesis `PutRecords` (LocalStack in the demo), async & batched |
| **Observability** | Prometheus + pre-provisioned Grafana dashboard |
| **Hot-path latency** | p50 ~15µs · p95 ~120µs · **p99 <1ms** (100-way load) |
| **Verified on** | Envoy 1.31 / 1.33 / 1.35 |

### ✨ Highlights

- 🛡️ **Inline enforcement** — denied queries are dropped *before* the database.
- 🐬🐘 **Real wire-protocol parsing** — MySQL handshake/`COM_*` and Postgres
  startup/extended protocol, including prepared statements.
- 🧠 **Hardened SQL classifier** — a dialect-aware lexer battle-tested against
  multi-statement, CTE, comment, and `sql_mode` bypass classes (metamorphic fuzzed).
- 🎯 **Expressive rules** — match on operation · tables · `WHERE` presence · DB user
  · database, in any AND/OR combination.
- 🔌 **Standalone or managed** — static rules, control plane, or a resilient hybrid.
- 🗂️ **Per-database policies** — MySQL and Postgres can carry different rule sets.
- 📊 **Audit + metrics** — one event per query to Kinesis, rich `sqlfilter_*` stats.
- ⚡ **Sub-millisecond** hot path — no JSON/log/GC on the query path.

---

## 📑 Table of contents

- [🏗️ Architecture](#architecture)
- [🔄 Request flow](#request-flow)
- [📂 Repository layout](#layout)
- [⚙️ How it is built](#build)
- [🧩 Components](#components)
- [🚀 Quickstart](#quickstart)
- [🎛️ Configuration reference](#config)
- [🧪 Testing](#testing)
- [⚠️ Limitations](#limitations)

---

<a id="architecture"></a>

## 🏗️ Architecture

```mermaid
flowchart LR
  client["mysql / psql<br/>client"]

  subgraph dataplane["Data plane"]
    envoy["Envoy<br/>+ sqlfilter.wasm"]
  end
  db[("MySQL / Postgres")]

  subgraph controlplane["Control plane"]
    cp["controlplane<br/>RuleService"]
    rules[["rules.yaml"]]
  end

  kinesis[("Kinesis<br/>(LocalStack)")]
  prom["Prometheus"]
  graf["Grafana"]

  client -->|"3306 / 5432<br/>plaintext"| envoy
  envoy -->|"allowed SQL (unchanged bytes)"| db
  db -->|"results"| envoy
  envoy -. "denied: drop + close/rewrite" .-> client

  envoy -->|"FetchPolicy poll<br/>(Connect / JSON, DispatchHttpCall)"| cp
  rules --> cp

  envoy -->|"audit events<br/>PutRecords (async)"| kinesis
  envoy -->|"/stats/prometheus"| prom --> graf
```

> [!NOTE]
> The filter's **only** egress from the WASM sandbox is Envoy's `DispatchHttpCall`,
> so both eventing (Kinesis) and policy pull (control plane) go through named Envoy
> clusters. There are **no sockets and no gRPC library** inside the filter.

---

<a id="request-flow"></a>

## 🔄 Request flow

### Query enforcement (hot path)

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant F as Envoy + wasm filter
  participant D as Database
  participant K as Kinesis

  C->>F: SQL over the wire protocol
  Note over F: reassemble packets → parse (handshake/command)<br/>→ classify: operation, tables, has_where<br/>→ extract user + database
  F->>F: evaluate rules (first match wins)
  alt allowed
    F->>D: forward original bytes unchanged
    D-->>C: rows / OK
  else denied (deny_mode=close)
    F--xC: drop the query, close the connection
  else denied (deny_mode=rewrite)
    F->>D: substitute a failing "denied by rule: X" read
    D-->>C: clean rule-named SQL error (connection stays usable)
  end
  F-)K: enqueue audit event (marshalled + flushed in batches by OnTick)
```

The denied query is **always dropped before the DB**. `deny_mode` only decides
how the client is told (see [Deny modes](#deny-modes)).

### Policy distribution (off the hot path)

```mermaid
sequenceDiagram
  autonumber
  participant F as Filter (OnTick timer)
  participant E as Envoy (controlplane cluster)
  participant CP as Control plane
  participant Y as rules.yaml

  Note over F: OnPluginStart parses the static bootstrap config<br/>and arms the timer if control_plane.enabled
  loop every poll_interval_ms
    F->>E: DispatchHttpCall POST /RuleService/FetchPolicy (JSON)
    E->>CP: forward
    CP->>Y: load + convert YAML → Policy
    CP-->>F: PolicyResponse (version + policy, protojson)
    Note over F: parse JSON → rules.Config → validate (Normalize)<br/>apply only if newer + non-empty + valid<br/>keep local Kinesis/Protocol/ControlPlane settings
  end
```

> [!NOTE]
> Because proxy-wasm exposes only `DispatchHttpCall` (no gRPC/streaming) and
> protobuf-go doesn't compile under TinyGo, the filter **polls** `FetchPolicy` over
> the **Connect protocol with JSON** — the WASM-feasible equivalent of a push
> watch. The bidirectional `WatchPolicy` stream is served by the control plane for
> a co-located native agent; see [Limitations](#limitations).

---

<a id="layout"></a>

## 📂 Repository layout

```text
cmd/
  filter/          package main → TinyGo → deploy/envoy/sqlfilter.wasm (the data plane)
  controlplane/    package main → native binary (the control plane server)
pkg/
  sqlmeta/         dialect-aware SQL lexer + classifier (operation/tables/where)
  rules/           config schema, validation, first-match decision engine
  mysql/ postgres/ wire-protocol parsers (handshake, COM_QUERY/PREPARE, Q/P, deny synthesis)
  charset/         client-charset → UTF-8 identifier transcoding (TinyGo-safe)
  kinesis/         PutRecord(s) HTTP request builder for DispatchHttpCall
  event/           audit event schema + JSON marshalling
  cpclient/        control-plane client (builds FetchPolicy request, maps JSON → rules.Config)
  controlplane/    RuleService implementation + YAML policy loader + Connect handler
  gen/             generated protobuf/Connect code (nested module, dbmesh namespace)
idl/cloud/v1/      policy.proto (the control-plane API) + buf config
deploy/
  envoy/           envoy.yaml (two listeners + clusters); built sqlfilter.wasm lands here
  docker-compose.yaml, controlplane.Dockerfile, rules.yaml
  localstack/ prometheus/ grafana/ (init + dashboards)
test/              Go integration suite (separate module) + demo.sh
Makefile           build / controlplane / up / demo / test / fuzz
```

The Go module is `github.com/yindia/envoy-sql-filter`. The generated proto code
under `pkg/gen` is a **nested module** namespaced to `github.com/yindia/dbmesh`,
consumed via a `replace` directive — this keeps the generated dependencies out of
the wasm filter's module graph.

---

<a id="build"></a>

## ⚙️ How it is built (why WASM / TinyGo)

- 📦 **SDK:** [`github.com/proxy-wasm/proxy-wasm-go-sdk`](https://github.com/proxy-wasm/proxy-wasm-go-sdk)
  (the maintained fork of the archived tetratelabs SDK).
- 🔧 The filter is compiled with **TinyGo** as a WASI **reactor**
  (`tinygo build -buildmode=c-shared -target=wasi -opt=2 -scheduler=none -no-debug`).
  Standard Go's `wasip1` runtime compiles but **does not run in Envoy** — it calls
  `poll_oneoff`/`usleep` which Envoy's minimal V8 WASI host can't satisfy, so the
  VM aborts. TinyGo emits only the WASI imports Envoy provides. (`-gc=precise` is
  rejected — it traps at runtime in this reactor; the default conservative GC is
  required.)
- 🚫 **TinyGo cannot compile protobuf-go** (reflection/unsafe), so the filter never
  imports the generated types — it talks to the control plane over **Connect with
  JSON** and parses with `encoding/json`.
- ✅ Unit tests build/run under **standard Go** on the host; only the wasm artifact
  uses TinyGo. The control plane is a normal native Go binary.

---

<a id="components"></a>

## 🧩 Components

### 🔬 Data plane — the WASM filter (`cmd/filter`)

Runs inside Envoy ahead of a `tcp_proxy`. Per query it:

1. **Reassembles** wire packets (length-prefixed framing; pauses on partial
   packets so state only advances on aligned buffers).
2. **Parses** just enough of the protocol to recover the SQL text and identity:
   MySQL handshake (user/db, charset, negotiated capabilities), `COM_QUERY`/
   `COM_STMT_PREPARE`/`COM_INIT_DB`; Postgres startup (user/db/`client_encoding`),
   `Q`/`Parse`. Identifier bytes are transcoded from the connection charset to
   UTF-8 (`pkg/charset`) so non-ASCII names match UTF-8 rules.
3. **Classifies** (`pkg/sqlmeta`): operation + category, referenced tables,
   top-level `WHERE`, normalized/truncated query — via a hardened dialect-aware
   lexer, not a full parser.
4. **Evaluates** rules (`pkg/rules`): first match wins, on SQL shape **and/or**
   connection identity (user/database).
5. **Acts**: allow → forward unchanged; deny → drop before the DB, then deliver
   per `deny_mode`.
6. **Events**: one audit record per query, marshalled + published to Kinesis in
   batches by a timer — never on the hot path.
7. **Pulls policy**: on the same timer, polls the control plane and applies new
   rules (see [Policy distribution](#request-flow)).

> [!TIP]
> Hot-path latency is engineered low (**p50 ~15µs, p95 ~120µs, p99 <1ms** under
> 100-way load): no JSON/logging/GC on the query path, ~10 allocs/query, gated
> logging, and GC folded into the async timer.

### ☁️ Control plane — RuleService (`cmd/controlplane`, `pkg/controlplane`)

A native Go server that owns the rules and serves them over ConnectRPC — the same
endpoint speaks **Connect, gRPC, and gRPC-Web** (h2c for cleartext gRPC), with
gRPC server reflection. Methods (`idl/cloud/v1/policy.proto`):

| Method | Kind | Purpose |
|--------|------|---------|
| `FetchPolicy` | unary | the current policy snapshot — what the filter polls |
| `WatchPolicy` | server-stream | pushes the snapshot then a new one on change (for a co-located native agent) |
| `AckPolicy` | unary | the data plane reports apply/failure (ACK/NACK) |

Rules are loaded from **YAML** (`-rules <path>`, default `deploy/rules.yaml`); if
no file is given it serves a built-in dummy policy. The file supports **multiple
databases** — each protocol gets its own policy — under `databases:`, with an
optional `default:` fallback for protocols not listed:

```yaml
databases:
  mysql:
    default_action: allow
    strip_literals: true
    rules:
      - name: deny_ddl
        action: deny
        match: { operation: [DROP, TRUNCATE, ALTER] }
      - name: deny_unbounded_delete
        action: deny
        match: { operation: [DELETE], has_where: false }
      - name: deny_table
        action: deny
        match: { tables: [credit_cards] }
  postgres:
    default_action: allow
    rules:
      - name: deny_ddl
        action: deny
        match: { operation: [DROP, TRUNCATE, ALTER] }
      # Postgres-only rule — the two databases can carry different policies.
      - name: block_reporting_writes
        action: deny
        match: { db_user: [reporting], operation: [INSERT, UPDATE, DELETE] }

# default:            # optional — applied to any protocol not listed above
#   default_action: deny
#   fail_mode: closed
```

A filter's `FetchPolicy` request carries its `protocol`, and the control plane
returns the matching database's policy (else the `default:` fallback, else the
built-in dummy). A **flat** document (top-level `rules:` with no `databases:`) is
still accepted and applied to every protocol. Edit `deploy/rules.yaml` + restart
the `controlplane` container; filters pick up the change on their next poll.

### 📜 The API (`idl/cloud/v1/policy.proto`)

`buf`-managed. `Policy` mirrors the filter's `rules.Config` field-for-field, so
`Policy → rules.Config` is a mechanical mapping. Regenerate with `buf generate`.

---

<a id="quickstart"></a>

## 🚀 Quickstart

> [!NOTE]
> **Requirements:** Docker + Docker Compose, Go ≥ 1.24 (host unit tests), `python3`
> (demo pretty-printer). TinyGo is **not** required locally — `make build` uses the
> `tinygo/tinygo` Docker image when `tinygo` is absent.

```bash
make build          # 🔨 compile cmd/filter → deploy/envoy/sqlfilter.wasm (TinyGo, via Docker)
make controlplane   # 🏗️  build the native control-plane binary → bin/controlplane
make test           # ✅ unit tests, standard Go on the host (no Docker)
make up             # 🟢 build wasm + start Envoy, MySQL, Postgres, LocalStack, control plane
make demo           # 🎬 allowed + denied queries, prepared stmts, bypass battery, audit events
make load           # 📈 concurrent load test through Envoy
make fuzz           # 🎲 metamorphic + panic fuzzing of the classifier
make down           # 🔴 tear down
```

Verified working against Envoy 1.31/1.33/1.35 with real MySQL 8 and PostgreSQL 16.

Call the control plane directly (it's exposed on `localhost:8080`):

```bash
curl -sS -X POST http://localhost:8080/sqlfilter.cloud.v1.RuleService/FetchPolicy \
  -H 'Content-Type: application/json' \
  -d '{"node":{"id":"cli","protocol":"PROTOCOL_MYSQL"}}'
```

### 📊 Dashboards

`make up` also starts Prometheus (`:9090`) and Grafana (`:3000`, anonymous admin).
The pre-provisioned **"SQL Enforcement Filter"** dashboard covers query rate by
verdict/operation/protocol, denials by rule, connections, deny-delivery mode,
event publishing + buffer depth, filter processing / publish latency percentiles,
error/panic/**policy-pull** rates, and Envoy-native connection/throughput metrics.
Run `make demo` a few times to populate the panels.

---

<a id="config"></a>

## 🎛️ Configuration reference

### Filter (per listener, in `deploy/envoy/envoy.yaml`)

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `protocol` | string | *(required)* | `"mysql"` or `"postgres"` — selects the parser |
| `default_action` | string | `"allow"` | verdict when no rule matches |
| `fail_mode` | string | `"open"` | how uninspectable input (malformed/oversize packet, SQL past the 64 KiB lexer cap, an untranscodable charset identifier, or an unresolved opaque `PREPARE … FROM @var`) is handled: `"open"` forwards it uninspected (the default — **set `"closed"` for untrusted clients** so it's denied). Also gates the pre-policy startup posture (see below) |
| `deny_mode` | string | `"close"` | how a denial is delivered — see [Deny modes](#deny-modes) |
| `log_level` | string | `"info"` | min data-path log severity; gated in-filter *before* formatting/host-call |
| `gc_on_flush` | bool | `true` | force `runtime.GC()` in the async flush (keeps the STW pause off the query path) |
| `max_query_len` | int | `512` | byte cap for `query_truncated` |
| `strip_literals` | bool | `false` | replace string/number literals with `?` (PII hygiene) |
| `rules` | array | `[]` | static rules — the filter's own policy and/or the control-plane bootstrap/fallback |
| `kinesis.*` | object | — | eventing sink (`cluster`, `stream_name`, `region`, `host`, `timeout_ms`, `disabled`, …). Requests are **AWS SigV4-signed**; `access_key`/`secret_key`/`session_token` default to the LocalStack dummy `test`, so set real (ideally injected) credentials for a production sink |
| `control_plane.enabled` | bool | `false` | pull rules from a control plane |
| `control_plane.cluster` | string | `"controlplane"` | Envoy cluster routing to the control plane |
| `control_plane.authority` | string | =`cluster` | `:authority` header (control-plane host) |
| `control_plane.poll_interval_ms` | int | `10000` | how often to re-fetch the policy |
| `control_plane.node_id` | string | `sqlfilter-<proto>` | instance id reported to the control plane |
| `control_plane.timeout_ms` | int | `2000` | per-`FetchPolicy` timeout |

### 🔀 Rules sources — standalone, control plane, or both

Rules come from **static config** (`rules`), a **control plane**, or **both**. The
filter never hard-depends on the control plane; the startup log reports the
resolved `source=`.

| Mode | Config | Behavior |
|------|--------|----------|
| 🧍 **Static** *(independent)* | `rules: [...]`, no `control_plane` | The filter enforces the config's own rules. No polling, no control plane needed. |
| ☁️ **Control-plane** | `control_plane.enabled: true`, `rules: []` | Rules are pulled from the control plane. Before the first policy: `fail_mode: open` allows, `fail_mode: closed` denies (no bypass window). |
| 🔗 **Hybrid** *(demo default)* | `rules: [...]` **and** `control_plane.enabled: true` | Static `rules` enforce immediately at startup and remain the **fallback** if the control plane is unreachable; the control plane **overrides** them once it delivers a policy. |

Guarantees that keep the filter independent:

- ✅ **Static rules always enforce on their own** — even with `control_plane.enabled`
  and `fail_mode: closed`, static rules are treated as a real policy and enforced
  until the control plane overrides them (the hard-deny startup gate only fires for
  a control-plane-*only* deployment with no static fallback).
- 🛟 **Fail-safe on the channel** — any control-plane error (unreachable, bad
  response, stale/older version, rules-less allow-all, unspecified posture) keeps
  the last-good policy; a bad push never disarms the filter.
- 🔒 `protocol`, `kinesis`, and `control_plane` always stay local (the control
  plane owns only rules + enforcement posture, never the deployment wiring).

### 🧾 Rule shape

```json
{"name": "deny_ddl", "match": {"operation": ["DROP","TRUNCATE","ALTER"]}, "action": "deny"}
{"name": "block_reporting_writes", "match": {"db_user": ["reporting"], "operation": ["INSERT","UPDATE","DELETE","DDL"]}, "action": "deny"}
{"name": "protect_prod", "match": {"database": ["prod"], "operation": ["DROP","TRUNCATE"]}, "action": "deny"}
```

A rule matches when **all** present `match` conditions hold (logical **AND**); each
list **OR**s internally. Conditions:

| Condition | Matches |
|-----------|---------|
| `operation` | the specific verb (`DROP`) **and** the coarse category (`SELECT/INSERT/UPDATE/DELETE/DDL/DCL/TCL/OTHER`), case-insensitive |
| `tables` | any referenced table (qualified or unqualified), case-insensitive |
| `has_where` | `true`/`false` — for gating unbounded `UPDATE`/`DELETE` |
| `db_user` | the connection's authenticated user (MySQL handshake / Postgres startup), case-insensitive |
| `database` | the current database/schema (MySQL initial db or last `COM_INIT_DB`/`USE`; Postgres startup db), case-insensitive |

Any combination is expressible (e.g. operation + tables + user in one rule). A rule
must have at least one condition. Config is validated at load; an invalid config
(static or control-plane-sourced) is rejected.

<a id="deny-modes"></a>

### 🚧 Deny modes

A proxy-wasm network filter **cannot write to the client from the read path**, so
the denied query is always dropped (never reaches the DB) and delivery is one of:

- 🔌 `"close"` *(default)* — drop the query and close the connection. **The DB is
  never contacted.** The client sees a connection reset; the rule that fired is
  still in the audit event + `sqlfilter_denials_total` metric.
- ↩️ `"rewrite"` — drop the query and substitute a read-only, deterministically
  failing statement so the client gets a clean, rule-named SQL error and the
  connection stays usable — at the cost of one harmless DB round-trip.

> [!TIP]
> For untrusted clients, invert to an allow-list: `default_action: deny` +
> `fail_mode: closed`, list permitted operations, and put sensitive-table /
> unbounded-write denies first (first match wins).

---

<a id="testing"></a>

## 🧪 Testing

- ✅ **`make test`** — unit tests: packet framing across split buffers, MySQL/PG
  parsing (incl. multi-round auth), SQL classification (table-driven + `TestBypass*`
  regression), rule engine (incl. user/database matching), control-plane RuleService
  over all three protocols, YAML policy loader, `cpclient` JSON→config mapping.
  Replays the saved fuzz crash corpus.
- 🎲 **`make fuzz`** — metamorphic differential fuzzing (`FuzzMetamorphic`) applies
  meaning-preserving obfuscations and asserts the classifier's decision is
  invariant, plus panic-safety fuzzing (`FuzzAnalyze`). 200k+ execs, no violations.
- ⚡ **`go test -bench=. -benchmem ./pkg/sqlmeta/`** — classification benchmarks
  (~1µs/query, ~10 allocs/query).
- 🔗 **`make integration-test`** — end-to-end against the running stack: real
  drivers through Envoy asserting allow/deny, prepared statements, the bypass
  battery, connection reuse, and a concurrent-load test.

---

<a id="limitations"></a>

## ⚠️ Limitations

### Data plane (SQL inspection & sandbox)

- 🔐 **Plaintext, uncompressed only.** Encrypted/compressed payloads are opaque. For
  **MySQL** the filter forces an inspectable transport by stripping `CLIENT_SSL`/
  `CLIENT_COMPRESS`/zstd from the server greeting (the client can't negotiate what the
  server no longer advertises). **Postgres** TLS is client-initiated and the server
  commits before the filter can intervene, so it can't be forced down there; when a
  Postgres connection negotiates TLS/GSSAPI the filter marks the stream **opaque**
  (and denies under `fail_mode: closed`) rather than mis-parsing ciphertext. This is
  enforcement, not decryption — **for end-to-end TLS inspection, terminate it at Envoy.**
- ⏱️ **No hard real-time latency SLA** — TinyGo ships a synchronous stop-the-world GC
  with no pacing knob, so a rare collection can add a tail spike. In practice the hot
  path is **p50 ~15µs / p99 <1ms**, GC is folded into the async timer off the query
  path, and only the p99.9 tail may catch a pause — well inside typical network/DB
  budgets. For a strict ceiling, moving enforcement to a native / `ext_proc` filter
  removes the VM and GC entirely.

### Control-plane integration

- 🔁 **The filter polls, it does not stream-watch.** proxy-wasm exposes only
  `DispatchHttpCall` (no gRPC/streaming), and protobuf-go doesn't compile under
  TinyGo — so the filter polls `FetchPolicy` over Connect+JSON every
  `poll_interval_ms`. The server's `WatchPolicy` push stream is meant for a native
  co-located agent, not the wasm filter directly. Rule changes take effect within
  one poll interval, not instantly.
- 🕳️ **Startup window (control-plane-only deployments).** If rules are delegated
  *entirely* to the control plane (no static `rules`) and it is unreachable at
  startup, the pre-policy window is governed by `fail_mode`: `open` allows, `closed`
  **denies until the first policy lands**. The clean fix is **hybrid** mode — ship
  static `rules` in the Envoy config: they enforce immediately and remain the
  fallback, so there is no open window and the control plane simply overrides them
  when reachable. Additional mitigations: fail-safe on every error, refuse a
  rules-less allow-all push, reject stale (older) versions, and reject a policy with
  unspecified posture — so a bad or missing push never disarms the filter.
- 🔓 **No transport authentication on the policy channel** *(demo assumption)*. The
  control plane is served over plaintext h2c and the filter sends no credential; the
  demo trusts the internal Docker network. A rogue/on-path peer answering on the
  `controlplane` cluster could push a permissive policy. Production hardening: mTLS
  on the cluster + an auth token + verifying a signature over the canonical policy
  against a pinned key (the response already carries a `sha256` field the filter
  does not yet verify).
- 🗄️ **Single-node control plane.** `cmd/controlplane` loads rules from a YAML file
  and has no storage, versioning history, RBAC, or HA. It is the API surface + a
  dummy/file-backed policy source; wiring it to real rule storage, auth, and a
  change feed is future work.

---

<div align="center">

**Built with** 🐹 Go · 🔩 TinyGo · 🕸️ proxy-wasm · 🔗 ConnectRPC · 🐳 Docker Compose

</div>
