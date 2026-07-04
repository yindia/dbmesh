package main

import "github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"

// metrics lazily defines and caches proxy-wasm counters/histograms. Metric
// dimensions are encoded into the metric name (Envoy extracts tags from the
// name). proxy-wasm plugin contexts are single-threaded per worker, so the
// unsynchronized maps are safe.
type metrics struct {
	counters   map[string]proxywasm.MetricCounter
	histograms map[string]proxywasm.MetricHistogram
	gauges     map[string]proxywasm.MetricGauge
	gaugeVals  map[string]int64 // last set value (MetricGauge only exposes Add)
	// queryCtr caches the [allow,deny] counters per bounded operation so the hot
	// path does no string concat and no per-query map build — just one small-key
	// lookup + Increment. Keyed by the (bounded) operation; protocol is constant
	// per plugin and baked into the counter name at resolve time.
	queryCtr map[string][2]proxywasm.MetricCounter
}

func newMetrics() *metrics {
	return &metrics{
		counters:   map[string]proxywasm.MetricCounter{},
		histograms: map[string]proxywasm.MetricHistogram{},
		gauges:     map[string]proxywasm.MetricGauge{},
		gaugeVals:  map[string]int64{},
		queryCtr:   map[string][2]proxywasm.MetricCounter{},
	}
}

func (m *metrics) counter(name string) proxywasm.MetricCounter {
	if c, ok := m.counters[name]; ok {
		return c
	}
	c := proxywasm.DefineCounterMetric(name)
	m.counters[name] = c
	return c
}

func (m *metrics) gauge(name string) proxywasm.MetricGauge {
	if g, ok := m.gauges[name]; ok {
		return g
	}
	g := proxywasm.DefineGaugeMetric(name)
	m.gauges[name] = g
	return g
}

// setGauge sets a gauge to an absolute value via Add (the SDK gauge has no Set).
func (m *metrics) setGauge(name string, val int64) {
	m.gauge(name).Add(val - m.gaugeVals[name])
	m.gaugeVals[name] = val
}

func (m *metrics) histogram(name string) proxywasm.MetricHistogram {
	if h, ok := m.histograms[name]; ok {
		return h
	}
	h := proxywasm.DefineHistogramMetric(name)
	m.histograms[name] = h
	return h
}

// query increments the (protocol, bounded-operation, verdict) counter. The hot
// path avoids the 5-part name concat + per-call map build by caching the
// resolved [allow,deny] counter pair per operation.
func (m *metrics) query(protocol, operation, verdict string) {
	cc, ok := m.queryCtr[operation]
	if !ok {
		cc = [2]proxywasm.MetricCounter{
			m.counter("sqlfilter_queries_total_" + protocol + "_" + operation + "_allow"),
			m.counter("sqlfilter_queries_total_" + protocol + "_" + operation + "_deny"),
		}
		m.queryCtr[operation] = cc
	}
	idx := 0
	if verdict == "deny" {
		idx = 1
	}
	cc[idx].Increment(1)
}

// denial counts denials by the rule that fired (config-bounded cardinality).
func (m *metrics) denial(protocol, rule string) {
	m.counter("sqlfilter_denials_total_" + protocol + "_" + rule).Increment(1)
}

// connection counts accepted connections per protocol.
func (m *metrics) connection(protocol string) {
	m.counter("sqlfilter_connections_total_" + protocol).Increment(1)
}

// denyDelivery counts how a denial was delivered: rewrite | close | close_pipelined.
func (m *metrics) denyDelivery(mode string) {
	m.counter("sqlfilter_deny_delivery_total_" + mode).Increment(1)
}

// bufferDepth reports the current async event-buffer depth.
func (m *metrics) bufferDepth(n int) {
	m.setGauge("sqlfilter_event_buffer_depth", int64(n))
}

func (m *metrics) parseError(protocol string) {
	m.counter("sqlfilter_parse_errors_total_" + protocol).Increment(1)
}

func (m *metrics) panic(hook string) {
	m.counter("sqlfilter_panics_total_" + hook).Increment(1)
}

// preregister defines counters/gauges at zero so their dashboard panels render a
// flat baseline instead of "no data" before the first occurrence. ruleNames are
// the configured rule names (plus the synthetic default_deny / parse_error).
func (m *metrics) preregister(protocol string, ruleNames []string) {
	m.counter("sqlfilter_parse_errors_total_" + protocol)
	m.counter("sqlfilter_panics_total_OnDownstreamData")
	m.counter("sqlfilter_panics_total_OnUpstreamData")
	m.counter("sqlfilter_connections_total_" + protocol)
	for _, mode := range []string{"rewrite", "close", "close_pipelined"} {
		m.counter("sqlfilter_deny_delivery_total_" + mode)
	}
	for _, r := range ruleNames {
		m.counter("sqlfilter_denials_total_" + protocol + "_" + r)
	}
	for _, r := range []string{"applied", "unchanged", "stale", "empty", "error", "parse_error", "invalid", "dispatch_error"} {
		m.counter("sqlfilter_policy_pulls_total_" + r)
	}
	m.setGauge("sqlfilter_event_buffer_depth", 0)
}

func (m *metrics) publish(result string) {
	m.counter("sqlfilter_events_published_total_" + result).Increment(1)
}

// policyPull counts control-plane FetchPolicy outcomes.
func (m *metrics) policyPull(result string) {
	m.counter("sqlfilter_policy_pulls_total_" + result).Increment(1)
}

// processLatency records the wall-clock time the filter spent handling one
// downstream data frame (parse + classify + enforce), i.e. the latency the
// filter adds to a query on the hot path. Microseconds.
func (m *metrics) processLatency(us uint64) {
	m.histogram("sqlfilter_process_latency_us").Record(us)
}

func (m *metrics) publishLatency(ms uint64) {
	m.histogram("sqlfilter_event_publish_latency_ms").Record(ms)
}
