// Command sqlfilter is an Envoy proxy-wasm network (TCP) filter that intercepts
// MySQL and PostgreSQL wire traffic, extracts query metadata, enforces
// configurable pass/deny rules, and publishes audit events to Kinesis via
// DispatchHttpCall.
//
// Build: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o sqlfilter.wasm
package main

import (
	"runtime"
	"strconv"
	"time"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"

	"github.com/yindia/envoy-sql-filter/pkg/charset"
	"github.com/yindia/envoy-sql-filter/pkg/cpclient"
	"github.com/yindia/envoy-sql-filter/pkg/event"
	"github.com/yindia/envoy-sql-filter/pkg/kinesis"
	"github.com/yindia/envoy-sql-filter/pkg/mysql"
	"github.com/yindia/envoy-sql-filter/pkg/postgres"
	"github.com/yindia/envoy-sql-filter/pkg/rules"
	"github.com/yindia/envoy-sql-filter/pkg/sqlmeta"
)

// The module is built as a WASI reactor (buildmode=c-shared). In a reactor the
// host runs package initializers (via _initialize) but does NOT call main(), so
// the VM context must be registered from init(), not main().
func init() {
	proxywasm.SetVMContext(&vmContext{})
}

func main() {}

// ---- VM / Plugin contexts ----

type vmContext struct {
	types.DefaultVMContext
}

func (*vmContext) NewPluginContext(uint32) types.PluginContext {
	return &pluginContext{metrics: newMetrics()}
}

type pluginContext struct {
	types.DefaultPluginContext
	config    *rules.Config
	metrics   *metrics
	events    []event.Event // buffered off the data path; marshalled+flushed by OnTick
	sampleCtr uint64        // for 1/N sampling of the self-latency histogram
	logLevel  uint32        // cached severity threshold (see rules.Config.LogThreshold)

	// Control-plane policy pull (see maybePollPolicy / onPolicyResponse).
	bootstrap       *rules.Config // static config; Kinesis + Protocol kept across pulls
	cpNode          cpclient.Node
	lastPolicyFetch time.Time
	policyInFlight  bool
	appliedVersion  string
}

// proxy-wasm log severities (ordering matches rules.logLevelOrder). Used to gate
// data-path logging BEFORE the SDK's unconditional fmt.Sprintf + host crossing.
const (
	lvlDebug = 1
	lvlInfo  = 2
	lvlWarn  = 3
	lvlError = 4
)

// Gated data-path loggers: skip the Sprintf + WASM↔host proxy_log crossing when
// the message severity is below the configured threshold. The ALLOW hot path
// logs nothing; these cover the deny/error/rare paths so they cost a single int
// compare when logging is raised (e.g. prod at "warn").
func (t *tcpContext) logDebugf(f string, a ...any) {
	if lvlDebug >= t.plugin.logLevel {
		proxywasm.LogDebugf(f, a...)
	}
}
func (t *tcpContext) logInfof(f string, a ...any) {
	if lvlInfo >= t.plugin.logLevel {
		proxywasm.LogInfof(f, a...)
	}
}
func (t *tcpContext) logWarnf(f string, a ...any) {
	if lvlWarn >= t.plugin.logLevel {
		proxywasm.LogWarnf(f, a...)
	}
}
func (t *tcpContext) logErrorf(f string, a ...any) {
	if lvlError >= t.plugin.logLevel {
		proxywasm.LogErrorf(f, a...)
	}
}

// latencySampleMask samples the self-latency measurement at 1/(mask+1) of data
// frames — the clock reads + histogram Record are host calls, so timing every
// frame would tax the very path we keep fast. Percentiles stay representative.
const latencySampleMask = 15

func (p *pluginContext) OnPluginStart(int) types.OnPluginStartStatus {
	raw, err := proxywasm.GetPluginConfiguration()
	if err != nil && err != types.ErrorStatusNotFound {
		proxywasm.LogErrorf("failed to read plugin configuration: %v", err)
		return types.OnPluginStartStatusFailed
	}
	cfg, err := rules.ParseConfig(raw)
	if err != nil {
		proxywasm.LogErrorf("invalid plugin configuration: %v", err)
		return types.OnPluginStartStatusFailed
	}
	if cfg.Protocol != "mysql" && cfg.Protocol != "postgres" {
		proxywasm.LogErrorf("configuration must set protocol to \"mysql\" or \"postgres\"")
		return types.OnPluginStartStatusFailed
	}
	p.config = cfg
	p.logLevel = cfg.LogThreshold()
	ruleNames := []string{"default_deny", "parse_error", "uninspectable", "no_policy"}
	for _, r := range cfg.Rules {
		ruleNames = append(ruleNames, r.Name)
	}
	p.metrics.preregister(cfg.Protocol, ruleNames) // baseline counters at 0

	// Control-plane policy pull: the filter fetches its rules from the control
	// plane on a timer (proxy-wasm has no gRPC/streaming — only DispatchHttpCall).
	// The static config is the bootstrap that applies until the first pull lands.
	if cfg.ControlPlane.Enabled {
		p.bootstrap = cfg
		p.cpNode = cpclient.Node{
			ID:       cpNodeID(cfg),
			Protocol: cfg.Protocol,
		}
		proxywasm.LogInfof("control-plane policy pull enabled: cluster=%s authority=%s poll=%dms",
			cfg.ControlPlane.Cluster, cfg.ControlPlane.Authority, cfg.ControlPlane.PollIntervalMs)
	}

	// The timer drives batch eventing, the off-path GC, AND control-plane polling,
	// so run it if any is enabled.
	if !cfg.Kinesis.Disabled || cfg.GCEnabled() || cfg.ControlPlane.Enabled {
		if err := proxywasm.SetTickPeriodMilliSeconds(cfg.Kinesis.FlushIntervalMs); err != nil {
			proxywasm.LogWarnf("could not set timer: %v", err)
		}
	}
	k := cfg.Kinesis
	credsSet := k.AccessKey != "" && k.SecretKey != ""
	proxywasm.LogInfof("sqlfilter started: protocol=%s source=%s rules=%d default=%s fail_mode=%s deny_mode=%s eventing=%v kinesis_host=%s access_key_set=%v",
		cfg.Protocol, cfg.RulesSource(), len(cfg.Rules), cfg.DefaultAction, cfg.FailMode, cfg.DenyMode, !k.Disabled, k.Host, credsSet)
	// Warn loudly when SigV4 would sign with the dummy LocalStack credentials or
	// for the default LocalStack host — silent event loss / 403s in production.
	if !k.Disabled {
		if k.Host == "localstack:4566" {
			proxywasm.LogWarnf("kinesis eventing targets the LocalStack default host (localstack:4566); set kinesis.host + real access_key/secret_key for a production sink")
		} else if !credsSet {
			proxywasm.LogWarnf("kinesis eventing targets %s but no access_key/secret_key set — SigV4 will sign with the dummy \"test\" credentials and real AWS will reject with 403", k.Host)
		}
	}
	return types.OnPluginStartStatusOK
}

// cpNodeID returns the node identity reported to the control plane.
func cpNodeID(cfg *rules.Config) string {
	if cfg.ControlPlane.NodeID != "" {
		return cfg.ControlPlane.NodeID
	}
	return "sqlfilter-" + cfg.Protocol
}

// OnTick flushes buffered events to Kinesis in batches (async), decoupled from
// the connection data path so publishing never adds query latency and events
// survive short-lived connections.
func (p *pluginContext) OnTick() {
	if p.config == nil {
		return
	}
	if len(p.events) > 0 {
		p.flush()
	}
	p.maybePollPolicy()
	// Fold TinyGo's synchronous stop-the-world mark-sweep into this async timer so
	// a data-path query is far less likely to trip a collection mid-flight (the
	// p99 driver). Runs off the hot path; carries fresh heap headroom into the
	// next batch of queries.
	if p.config.GCEnabled() {
		runtime.GC()
	}
}

func (p *pluginContext) flush() {
	n := len(p.events)
	if max := p.config.Kinesis.MaxRecordsPerBatch; n > max {
		n = max
	}
	// Marshal here, OFF the data path: the hot path only appends the event
	// struct, so per-query cost excludes JSON encoding (see emit).
	batch := p.events[:n]
	records := make([]kinesis.Record, 0, n)
	for i := range batch {
		data, err := batch[i].JSON()
		if err != nil {
			p.metrics.publish("marshal_error")
			continue
		}
		records = append(records, kinesis.Record{PartitionKey: batch[i].ConnectionID, Data: data})
	}
	kcfg := p.config.Kinesis
	req, err := kinesis.PutRecords(
		kinesis.Params{
			Host:         kcfg.Host,
			Region:       kcfg.Region,
			StreamName:   kcfg.StreamName,
			AccessKey:    kcfg.AccessKey,
			SecretKey:    kcfg.SecretKey,
			SessionToken: kcfg.SessionToken,
			Time:         time.Now(), // SigV4 x-amz-date; OnTick path, off the hot path
		}, records)
	// Drop the batch from the buffer whether or not dispatch succeeds, to keep
	// memory bounded (telemetry is fail-open). Compact the remainder.
	remaining := len(p.events) - n
	copy(p.events, p.events[n:])
	p.events = p.events[:remaining]
	p.metrics.bufferDepth(remaining)
	if err != nil {
		p.metrics.publish("marshal_error")
		return
	}
	start := time.Now()
	if _, err := proxywasm.DispatchHttpCall(kcfg.Cluster, req.Headers, req.Body, nil, kcfg.TimeoutMs,
		func(int, int, int) { p.onFlushResponse(start, n) }); err != nil {
		p.metrics.publish("dispatch_error")
		proxywasm.LogWarnf("Kinesis flush dispatch failed (%d events dropped): %v", n, err)
	}
}

func (p *pluginContext) onFlushResponse(start time.Time, batchSize int) {
	p.metrics.publishLatency(uint64(time.Since(start).Milliseconds()))
	status := ""
	if hdrs, err := proxywasm.GetHttpCallResponseHeaders(); err == nil {
		for _, h := range hdrs {
			if h[0] == ":status" {
				status = h[1]
				break
			}
		}
	}
	if status == "200" {
		p.metrics.counter("sqlfilter_events_published_total_ok").Increment(uint64(batchSize))
		return
	}
	p.metrics.publish("error")
	proxywasm.LogWarnf("Kinesis PutRecords returned status %q for %d events", status, batchSize)
}

// ---- Control-plane policy pull ----

// maybePollPolicy issues a control-plane FetchPolicy call when polling is enabled
// and the poll interval has elapsed. Runs off the data path (OnTick). proxy-wasm
// has no gRPC/streaming, so this poll is the WASM-feasible form of a push watch.
func (p *pluginContext) maybePollPolicy() {
	cp := p.config.ControlPlane
	if !cp.Enabled || p.policyInFlight {
		return
	}
	if !p.lastPolicyFetch.IsZero() &&
		time.Since(p.lastPolicyFetch) < time.Duration(cp.PollIntervalMs)*time.Millisecond {
		return
	}
	headers, body, err := cpclient.BuildFetchRequest(cp.Authority, p.cpNode)
	if err != nil {
		p.metrics.policyPull("build_error")
		return
	}
	p.lastPolicyFetch = time.Now()
	p.policyInFlight = true
	if _, err := proxywasm.DispatchHttpCall(cp.Cluster, headers, body, nil, cp.TimeoutMs,
		func(_, bodySize, _ int) { p.onPolicyResponse(bodySize) }); err != nil {
		p.policyInFlight = false
		p.metrics.policyPull("dispatch_error")
		proxywasm.LogWarnf("control-plane FetchPolicy dispatch failed: %v", err)
	}
}

// onPolicyResponse applies a FetchPolicy response if it is a new, valid policy.
// Deployment-local settings (Kinesis, Protocol, ControlPlane) are preserved; the
// control plane owns rules + enforcement behavior. Any failure keeps the current
// policy (fail-safe — a bad push never disarms the filter).
func (p *pluginContext) onPolicyResponse(bodySize int) {
	p.policyInFlight = false
	if status := httpStatus(); status != "200" {
		p.metrics.policyPull("error")
		proxywasm.LogWarnf("control-plane FetchPolicy returned status %q", status)
		return
	}
	body, err := proxywasm.GetHttpCallResponseBody(0, bodySize)
	if err != nil {
		p.metrics.policyPull("error")
		return
	}
	cfg, version, err := cpclient.ParsePolicy(body)
	if err != nil {
		p.metrics.policyPull("parse_error")
		proxywasm.LogWarnf("control-plane policy parse failed (keeping current): %v", err)
		return
	}
	if version != "" && version == p.appliedVersion {
		p.metrics.policyPull("unchanged")
		return
	}
	// Anti-rollback: never apply an OLDER snapshot (a CP rollback or a replay by a
	// rogue peer to a weaker policy). Versions like "v3" are compared by trailing
	// integer; non-numeric versions apply on any change.
	if !policyNewer(version, p.appliedVersion) {
		p.metrics.policyPull("stale")
		proxywasm.LogWarnf("control-plane sent non-newer policy version=%s (applied=%s); ignoring", version, p.appliedVersion)
		return
	}
	cfg.Kinesis = p.bootstrap.Kinesis
	cfg.Protocol = p.bootstrap.Protocol
	cfg.ControlPlane = p.bootstrap.ControlPlane
	if err := cfg.Normalize(); err != nil {
		p.metrics.policyPull("invalid")
		proxywasm.LogWarnf("control-plane policy invalid (keeping current): %v", err)
		return
	}
	// Refuse a rules-less allow-all policy: applying it would silently disarm all
	// enforcement. A CP that genuinely wants no enforcement must say so explicitly
	// (default_action=deny is a baseline; an empty allow-all is treated as suspect).
	if len(cfg.Rules) == 0 && cfg.DefaultAction == rules.ActionAllow {
		p.metrics.policyPull("empty")
		proxywasm.LogWarnf("control-plane policy has no rules with default_action=allow; refusing to disarm (keeping current)")
		return
	}
	p.config = cfg
	p.logLevel = cfg.LogThreshold()
	p.appliedVersion = version
	p.metrics.policyPull("applied")
	proxywasm.LogInfof("applied control-plane policy version=%s rules=%d default=%s",
		version, len(cfg.Rules), cfg.DefaultAction)
}

// policyNewer reports whether newV should be applied over appliedV. Empty
// appliedV (no policy yet) is always newer; equal is not; otherwise compare by
// trailing integer when both have one, else apply on any difference.
func policyNewer(newV, appliedV string) bool {
	if appliedV == "" {
		return true
	}
	if newV == appliedV {
		return false
	}
	na, aok := trailingInt(newV)
	nb, bok := trailingInt(appliedV)
	if aok && bok {
		return na > nb
	}
	return true
}

// trailingInt extracts a trailing non-negative integer (e.g. "v12" -> 12).
func trailingInt(s string) (int, bool) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == len(s) {
		return 0, false
	}
	n := 0
	for _, c := range []byte(s[i:]) {
		n = n*10 + int(c-'0')
	}
	return n, true
}

// httpStatus reads the :status header of the current DispatchHttpCall response.
func httpStatus() string {
	hdrs, err := proxywasm.GetHttpCallResponseHeaders()
	if err != nil {
		return ""
	}
	for _, h := range hdrs {
		if h[0] == ":status" {
			return h[1]
		}
	}
	return ""
}

// enqueue buffers an event for the next flush, bounding memory.
func (p *pluginContext) enqueue(ev event.Event) {
	if len(p.events) >= p.config.Kinesis.MaxBufferedEvents {
		p.metrics.publish("dropped_buffer_full")
		return
	}
	p.events = append(p.events, ev)
	// No per-query gauge update here: OnTick refreshes bufferDepth after each
	// flush, so the dashboard stays correct without a host crossing per query.
}

func (p *pluginContext) NewTcpContext(ctxID uint32) types.TcpContext {
	t := &tcpContext{
		id:       ctxID,
		plugin:   p,
		connID:   strconv.FormatUint(uint64(ctxID), 10),
		resolver: sqlmeta.NewResolver(),
	}
	switch p.config.Protocol {
	case "mysql":
		t.my = &mysql.Conn{}
	case "postgres":
		t.pg = &postgres.Conn{}
	}
	return t
}

// ---- Connection context ----

type tcpContext struct {
	types.DefaultTcpContext
	id     uint32
	plugin *pluginContext
	connID string
	source string

	my *mysql.Conn
	pg *postgres.Conn
	// resolver carries per-connection state (MySQL user vars / prepared statements)
	// so PREPARE … FROM @var / EXECUTE resolve to the real statement (Postgres
	// delegates to the stateless classifier).
	resolver *sqlmeta.Resolver
}

func (t *tcpContext) proto() string { return t.plugin.config.Protocol }

// tlsOpaque reports whether the connection negotiated an encrypted transport the
// filter cannot inspect (MySQL client TLS we couldn't strip, or Postgres TLS/GSSAPI).
func (t *tcpContext) tlsOpaque() bool {
	return (t.my != nil && t.my.TLSActive()) || (t.pg != nil && t.pg.TLSActive())
}

func (t *tcpContext) OnNewConnection() types.Action {
	// connection_id property is preferred; fall back to the context id.
	if b, err := proxywasm.GetProperty([]string{"connection_id"}); err == nil && len(b) > 0 {
		t.connID = decodePropUint(b)
	}
	if b, err := proxywasm.GetProperty([]string{"source", "address"}); err == nil && len(b) > 0 {
		t.source = string(b)
	}
	t.plugin.metrics.connection(t.proto())
	t.logDebugf("[%s] new %s connection from %s", t.connID, t.proto(), t.source)
	return types.ActionContinue
}

// OnDownstreamData inspects client->server traffic: this is the enforcement and
// eventing path.
func (t *tcpContext) OnDownstreamData(dataSize int, _ bool) (action types.Action) {
	defer t.recoverHook("OnDownstreamData", &action)
	if dataSize == 0 {
		return types.ActionContinue
	}
	// Only time a sampled fraction of frames — the clock reads + histogram Record
	// are host calls we don't want on every query.
	t.plugin.sampleCtr++
	measure := t.plugin.sampleCtr&latencySampleMask == 0
	var start time.Time
	if measure {
		start = time.Now()
	}
	data, err := proxywasm.GetDownstreamData(0, dataSize)
	if err != nil {
		t.logErrorf("[%s] GetDownstreamData: %v", t.connID, err)
		return types.ActionContinue
	}
	action = t.handleDownstream(data)
	if measure {
		// Latency the filter adds to this data frame (buffer copy + parse +
		// classify + enforce).
		t.plugin.metrics.processLatency(uint64(time.Since(start).Microseconds()))
	}
	return action
}

// OnUpstreamData inspects server->client traffic. For MySQL it strips the
// SSL/compression capabilities from the greeting (forcing an inspectable
// plaintext transport) and tracks auth completion so client auth-phase packets
// are not mis-parsed as commands. For Postgres — where TLS is client-initiated
// and the server commits before the filter can intervene — it detects a
// negotiated TLS/GSSAPI transport and marks the stream opaque (and denies under
// fail_mode=closed) rather than mis-parsing ciphertext.
func (t *tcpContext) OnUpstreamData(dataSize int, _ bool) (action types.Action) {
	defer t.recoverHook("OnUpstreamData", &action)
	if dataSize == 0 {
		return types.ActionContinue
	}
	data, err := proxywasm.GetUpstreamData(0, dataSize)
	if err != nil {
		return types.ActionContinue
	}
	switch t.proto() {
	case "mysql":
		if out, replaced := t.my.ProcessUpstream(data); replaced {
			if err := proxywasm.ReplaceUpstreamData(out); err != nil {
				t.logWarnf("[%s] could not strip server caps: %v", t.connID, err)
			} else {
				t.logInfof("[%s] neutralized MySQL server TLS/compression advertisement", t.connID)
			}
		}
	case "postgres":
		if t.pg.ProcessUpstream(data) {
			// The connection negotiated TLS/GSSAPI; the filter cannot inspect it.
			t.logWarnf("[%s] Postgres negotiated an encrypted transport; stream is opaque to the filter (terminate TLS at Envoy to inspect)", t.connID)
			if t.plugin.config.FailClosedMode() {
				t.plugin.metrics.denial(t.proto(), "uninspectable")
				if err := proxywasm.CloseDownstream(); err != nil {
					// Close failed — the downstream path also fails closed on
					// t.pg.TLSActive() (see handleDownstream), so enforcement holds.
					t.logErrorf("[%s] failed to close TLS-opaque connection: %v", t.connID, err)
				}
			}
		}
	}
	return types.ActionContinue
}

func (t *tcpContext) OnStreamDone() {
	t.logDebugf("[%s] connection closed", t.connID)
}

// ---- Core handling ----

type pquery struct {
	kind     string
	sql      string
	database string
	charset  string // client charset at execution time (for identifier transcoding)
}

func (t *tcpContext) handleDownstream(data []byte) types.Action {
	queries, user, complete, parseErr, pipelined := t.process(data)
	if !complete {
		// Buffer ends on a partial packet: hold until the rest arrives.
		return types.ActionPause
	}

	if parseErr != nil {
		t.plugin.metrics.parseError(t.proto())
		t.logWarnf("[%s] parse error: %v (fail_mode=%s)", t.connID, parseErr, t.plugin.config.FailMode)
		if t.plugin.config.FailClosedMode() {
			return t.deliverDeny("parse_error", pipelined)
		}
		// fail-open: continue with whatever parsed cleanly.
	}

	// An encrypted (TLS/GSSAPI) connection is opaque — the parser yields no queries.
	// Under fail_mode=closed, refuse it here too, so enforcement holds even if the
	// upstream CloseDownstream failed (defense in depth for the "can't inspect it"
	// case; fail_mode=open forwards it, per the plaintext-only limitation).
	if t.plugin.config.FailClosedMode() && t.tlsOpaque() {
		t.plugin.metrics.denial(t.proto(), "uninspectable")
		return t.deliverDeny("uninspectable", pipelined)
	}

	deny := false
	denyRule := ""
	cfg := t.plugin.config
	// Fail-closed startup gate — for a control-plane-ONLY deployment. Before the
	// first policy lands (appliedVersion == ""), cfg is the static bootstrap. If
	// that bootstrap has its own enforceable rules, they ARE the policy and the
	// filter enforces them independently of the control plane (works standalone /
	// survives a CP outage). Only when there is no static policy to fall back on
	// does fail_mode=closed hard-deny rather than allow an open bypass window.
	if cfg.ControlPlane.Enabled && t.plugin.appliedVersion == "" &&
		cfg.FailClosedMode() && !cfg.HasStaticPolicy() {
		t.plugin.metrics.denial(t.proto(), "no_policy")
		t.logWarnf("[%s] no control-plane policy yet and no static rules; denying (fail_mode=closed)", t.connID)
		return t.deliverDeny("no_policy", pipelined)
	}
	// One clock read per frame, shared by every statement's event (a TCP frame's
	// statements share ~the same instant). Formatted to RFC3339 at flush, not here.
	now := time.Now()
	for _, q := range queries {
		// Transcode identifier bytes from the connection charset to UTF-8 so a
		// non-ASCII table/user/database name sent under e.g. latin1 still matches a
		// UTF-8 rule string (and the audit event is valid UTF-8). UTF-8/ASCII — the
		// common case — is a zero-alloc passthrough.
		sql := charset.ToUTF8String(q.charset, q.sql)
		db := charset.ToUTF8String(q.charset, q.database)
		qUser := charset.ToUTF8String(q.charset, user)
		// An identifier under a recognized-but-untabled multibyte charset (EUC-*,
		// GB18030, UCS-2/UTF-16/32) can't be transcoded, so a non-ASCII name can't be
		// reliably matched against UTF-8 rules. Treat it as uninspectable — fails
		// closed under fail_mode=closed rather than silently mismatching (a bypass for
		// non-ASCII rule targets). Covers sql, database, AND user.
		csOpaque := charset.Uninspectable(q.charset, q.sql) ||
			charset.Uninspectable(q.charset, q.database) ||
			charset.Uninspectable(q.charset, user)
		if csOpaque && !cfg.FailClosedMode() {
			// Observability: under fail_mode=open the identifier passes uninspected.
			t.logWarnf("[%s] non-ASCII identifier under uninspectable charset %q passed uninspected (fail_mode=open)", t.connID, q.charset)
		}
		// Analyze splits multi-statement queries so a dangerous statement hidden
		// after a benign one is still evaluated (see edge-case suite). The resolver
		// additionally de-opaques MySQL PREPARE … FROM @var / EXECUTE using
		// per-connection state.
		for _, meta := range t.resolver.Analyze(sql, t.dialect(), cfg.MaxQueryLen, cfg.StripLiterals) {
			dec := cfg.Evaluate(meta, qUser, db)
			// A statement whose executed SQL is not inspectable (hidden PREPARE,
			// oversize, non-transcodable multibyte identifier) fails closed under
			// fail_mode=closed — otherwise a client could smuggle SQL past
			// inspection (e.g. PREPARE p FROM @var).
			if (meta.Opaque || csOpaque) && cfg.FailClosedMode() {
				dec = rules.Decision{Verdict: rules.ActionDeny, Rule: "uninspectable"}
			}
			t.plugin.metrics.query(t.proto(), sqlmeta.MetricOperation(meta.Operation), dec.Verdict)
			t.emit(t.buildEvent(now, qUser, db, q.charset, meta, dec))
			if !dec.Allowed() {
				deny = true
				rule := dec.Rule
				if rule == "" {
					rule = "default_deny"
				}
				denyRule = rule
				t.plugin.metrics.denial(t.proto(), rule)
				// Terse gated log (full table list is in the async audit event);
				// avoids a per-deny %v slice reflection on the hot path.
				t.logInfof("[%s] DENY user=%s db=%s op=%s tables=%d rule=%s",
					t.connID, qUser, db, meta.Operation, len(meta.Tables), rule)
			}
		}
	}

	if deny {
		if denyRule == "" {
			denyRule = "default_deny" // no rule matched; default_action=deny applied
		}
		// Any denied statement drops the entire buffer (fail-closed on the batch).
		return t.deliverDeny(denyRule, pipelined)
	}
	return types.ActionContinue // allow: forward the original buffer unchanged
}

// dialect maps the configured protocol to the lexer dialect.
func (t *tcpContext) dialect() sqlmeta.Dialect {
	if t.proto() == "postgres" {
		return sqlmeta.DialectPostgres
	}
	return sqlmeta.DialectMySQL
}

// process runs the protocol parser and returns extracted queries plus state.
// pipelined reports a Postgres pipelined extended-protocol batch (affects deny
// delivery).
func (t *tcpContext) process(data []byte) (queries []pquery, user string, complete bool, parseErr error, pipelined bool) {
	switch t.proto() {
	case "mysql":
		r := t.my.Process(data)
		if r.SSLRequested {
			t.logWarnf("[%s] MySQL client requested TLS; command stream is opaque to the filter", t.connID)
		}
		for _, q := range r.Queries {
			queries = append(queries, pquery{q.Kind, q.SQL, q.Database, q.Charset})
		}
		return queries, t.my.User(), r.Complete, r.ParseErr, false
	case "postgres":
		r := t.pg.Process(data)
		if r.SSLRequested {
			t.logWarnf("[%s] Postgres client sent SSLRequest; expecting plaintext startup next", t.connID)
		}
		for _, q := range r.Queries {
			queries = append(queries, pquery{q.Kind, q.SQL, q.Database, q.Charset})
		}
		return queries, t.pg.User(), r.Complete, r.ParseErr, r.Pipelined
	}
	return nil, "", true, nil, false
}

// deliverDeny drops the offending query bytes so they never reach upstream, then
// delivers the denial per deny_mode. The proxy-wasm ABI rules out
// filter-synthesized downstream error injection from the read path.
//
// pipelined forces a close even in rewrite mode: the single-statement rewrite
// under-delivers ReadyForQuery for a pipelined Postgres extended-protocol batch,
// which would desync the client. Closing fails the client fast instead.
func (t *tcpContext) deliverDeny(rule string, pipelined bool) types.Action {
	// Rewrite mode: one ReplaceDownstreamData with the substitute (it overwrites
	// the whole buffer, so it also drops the original query — no separate clear).
	if t.plugin.config.DenyMode == "rewrite" && !pipelined {
		var rw []byte
		if t.proto() == "mysql" {
			rw = t.my.RewriteQueryPacket(rule)
		} else {
			rw = postgres.RewriteQuery(rule)
		}
		if err := proxywasm.ReplaceDownstreamData(rw); err != nil {
			t.logErrorf("[%s] rewrite failed, closing: %v", t.connID, err)
			t.plugin.metrics.denyDelivery("close")
			_ = proxywasm.CloseDownstream()
			return types.ActionContinue
		}
		t.plugin.metrics.denyDelivery("rewrite")
		return types.ActionContinue
	}

	// close (or forced close): drop the query bytes and sever the connection.
	if err := proxywasm.ReplaceDownstreamData(nil); err != nil {
		t.logErrorf("[%s] failed to drop denied query, closing: %v", t.connID, err)
	}
	if pipelined {
		t.plugin.metrics.denyDelivery("close_pipelined")
		t.logInfof("[%s] DENY rule=%s: closing (pipelined extended protocol; rewrite would desync)", t.connID, rule)
	} else {
		t.plugin.metrics.denyDelivery("close")
	}
	_ = proxywasm.CloseDownstream()
	return types.ActionContinue
}

// ---- Eventing ----

func (t *tcpContext) buildEvent(now time.Time, user, database, cs string, meta sqlmeta.Metadata, dec rules.Decision) event.Event {
	var rule *string
	if dec.Rule != "" {
		r := dec.Rule
		rule = &r
	}
	reported := cs
	if reported == charset.UTF8 {
		reported = "" // omit the default; only surface non-UTF-8 connections
	}
	return event.Event{
		TS:             now, // formatted to RFC3339 at flush (Event.JSON), off the hot path
		ConnectionID:   t.connID,
		DBProtocol:     t.proto(),
		DBUser:         user,
		Database:       database,
		Charset:        reported,
		Source:         t.source,
		Operation:      meta.Operation,
		Tables:         meta.Tables,
		HasWhere:       meta.HasWhere,
		QueryTruncated: meta.Query,
		Verdict:        dec.Verdict,
		RuleMatched:    rule,
	}
}

// emit buffers the event for asynchronous batch publishing (see OnTick). Hot-path
// work is just a struct append — no JSON marshal, no per-query logging — so
// eventing adds negligible query latency. Marshalling happens at flush time.
// Fail-open for telemetry.
func (t *tcpContext) emit(ev event.Event) {
	if t.plugin.config.Kinesis.Disabled {
		return
	}
	t.plugin.enqueue(ev)
}

// ---- helpers ----

// recoverHook converts a panic in a data-path hook into a counted, logged,
// fail-open continue so a parser bug can never kill the connection.
func (t *tcpContext) recoverHook(hook string, action *types.Action) {
	if r := recover(); r != nil {
		t.plugin.metrics.panic(hook)
		t.logErrorf("[%s] recovered panic in %s: %v", t.connID, hook, r)
		*action = types.ActionContinue
	}
}

// decodePropUint renders an Envoy uint property (little-endian bytes) as decimal.
func decodePropUint(b []byte) string {
	if len(b) == 8 {
		var v uint64
		for i := range 8 {
			v |= uint64(b[i]) << (8 * i)
		}
		return strconv.FormatUint(v, 10)
	}
	return string(b)
}
