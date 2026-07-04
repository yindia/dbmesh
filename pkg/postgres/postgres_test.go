package postgres

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildStartup(user, db string) []byte {
	var params []byte
	params = append(params, []byte("user")...)
	params = append(params, 0)
	params = append(params, []byte(user)...)
	params = append(params, 0)
	if db != "" {
		params = append(params, []byte("database")...)
		params = append(params, 0)
		params = append(params, []byte(db)...)
		params = append(params, 0)
	}
	params = append(params, 0) // terminator

	total := 4 + 4 + len(params)
	out := binary.BigEndian.AppendUint32(nil, uint32(total))
	out = binary.BigEndian.AppendUint32(out, protocolV3)
	return append(out, params...)
}

func buildQuery(sql string) []byte {
	body := append([]byte(sql), 0)
	out := []byte{msgQuery}
	out = binary.BigEndian.AppendUint32(out, uint32(4+len(body)))
	return append(out, body...)
}

func buildParse(name, sql string) []byte {
	var body []byte
	body = append(body, []byte(name)...)
	body = append(body, 0)
	body = append(body, []byte(sql)...)
	body = append(body, 0)
	body = append(body, 0, 0) // Int16 numParams = 0
	out := []byte{msgParse}
	out = binary.BigEndian.AppendUint32(out, uint32(4+len(body)))
	return append(out, body...)
}

func buildSSLRequest() []byte {
	out := binary.BigEndian.AppendUint32(nil, 8)
	return binary.BigEndian.AppendUint32(out, sslRequestCode)
}

func TestStartupExtraction(t *testing.T) {
	c := &Conn{}
	r := c.Process(buildStartup("alice", "shop"))
	if !r.Complete {
		t.Fatal("startup should be complete")
	}
	if c.User() != "alice" || c.Database() != "shop" {
		t.Fatalf("user=%q db=%q", c.User(), c.Database())
	}
}

func TestStartupDatabaseDefaultsToUser(t *testing.T) {
	c := &Conn{}
	c.Process(buildStartup("bob", ""))
	if c.Database() != "bob" {
		t.Errorf("database default = %q, want bob", c.Database())
	}
}

func TestSSLRequestThenStartup(t *testing.T) {
	c := &Conn{}
	r := c.Process(buildSSLRequest())
	if !r.SSLRequested {
		t.Fatal("expected SSLRequested")
	}
	if c.phase != phaseStartup {
		t.Fatal("should remain in startup phase after SSLRequest")
	}
	// Server answers 'N'; client sends the real (plaintext) startup.
	c.Process(buildStartup("carol", "db"))
	if c.User() != "carol" {
		t.Errorf("user = %q, want carol", c.User())
	}
}

func TestServerTLSGoesOpaque(t *testing.T) {
	c := &Conn{}
	if r := c.Process(buildSSLRequest()); !r.SSLRequested {
		t.Fatal("expected SSLRequested")
	}
	// Server accepts TLS with 'S'. The filter can't force plaintext (the server
	// already committed), so it marks the stream opaque rather than mis-parsing.
	if !c.ProcessUpstream([]byte("S")) {
		t.Fatal("server 'S' should mark the stream opaque")
	}
	// Opaque: subsequent (ciphertext) bytes are not framed or parsed.
	r := c.Process([]byte("\x16\x03\x01 TLS ClientHello, not postgres"))
	if !r.Complete || len(r.Queries) != 0 || r.ParseErr != nil {
		t.Fatalf("opaque stream should be Complete with no queries/errors: %+v", r)
	}
}

func TestServerGSSAPIGoesOpaque(t *testing.T) {
	c := &Conn{}
	gss := binary.BigEndian.AppendUint32(nil, 8)
	gss = binary.BigEndian.AppendUint32(gss, gssEncCode)
	if r := c.Process(gss); !r.SSLRequested {
		t.Fatal("expected SSLRequested for GSSENCRequest")
	}
	if !c.ProcessUpstream([]byte("G")) {
		t.Fatal("server 'G' (GSSAPI accept) should mark the stream opaque")
	}
}

func TestServerDeclinesTLS(t *testing.T) {
	c := &Conn{}
	c.Process(buildSSLRequest())
	if c.ProcessUpstream([]byte("N")) {
		t.Fatal("a declined ('N') reply must not go opaque")
	}
	// Plaintext continues; the real startup is parsed.
	c.Process(buildStartup("erin", "shop"))
	if c.User() != "erin" {
		t.Errorf("user = %q, want erin", c.User())
	}
}

func TestProcessUpstreamNoopWithoutSSLRequest(t *testing.T) {
	c := &Conn{}
	if c.ProcessUpstream([]byte("S")) {
		t.Fatal("ProcessUpstream must be a no-op when no SSLRequest is pending")
	}
}

func TestProcessUpstreamClearsPendingOnUnexpectedByte(t *testing.T) {
	// A non-standard server reply (not S/G/N) must clear sslPending so a later
	// ParameterStatus ('S') message is never misinterpreted as a TLS accept.
	c := &Conn{}
	c.Process(buildSSLRequest())
	if c.ProcessUpstream([]byte("E")) { // e.g. an ErrorResponse preamble byte
		t.Fatal("unexpected reply byte should not go opaque")
	}
	if c.ProcessUpstream([]byte("S")) {
		t.Fatal("sslPending must be cleared after the first reply; a later 'S' must be ignored")
	}
}

func TestSimpleAndParseQueries(t *testing.T) {
	c := &Conn{}
	c.Process(buildStartup("u", "db"))

	r := c.Process(buildQuery("SELECT * FROM orders"))
	if len(r.Queries) != 1 || r.Queries[0].Kind != "query" || r.Queries[0].SQL != "SELECT * FROM orders" {
		t.Fatalf("simple query failed: %+v", r)
	}
	if r.Queries[0].Database != "db" {
		t.Errorf("db snapshot = %q", r.Queries[0].Database)
	}

	r = c.Process(buildParse("stmt1", "INSERT INTO orders VALUES ($1)"))
	if len(r.Queries) != 1 || r.Queries[0].Kind != "parse" || r.Queries[0].SQL != "INSERT INTO orders VALUES ($1)" {
		t.Fatalf("parse message failed: %+v", r)
	}
}

func TestSplitBuffers(t *testing.T) {
	c := &Conn{}
	c.Process(buildStartup("u", "db"))
	full := buildQuery("SELECT * FROM orders WHERE id = 7")

	for splitAt := 1; splitAt < len(full); splitAt++ {
		cc := &Conn{phase: phaseCommand}
		if r := cc.Process(full[:splitAt]); r.Complete {
			t.Fatalf("split@%d should be incomplete", splitAt)
		}
		r := cc.Process(full)
		if !r.Complete || len(r.Queries) != 1 || r.Queries[0].SQL != "SELECT * FROM orders WHERE id = 7" {
			t.Fatalf("split@%d reassembly failed: %+v", splitAt, r)
		}
	}
}

func TestStartupSplitBuffer(t *testing.T) {
	full := buildStartup("dave", "warehouse")
	c := &Conn{}
	if r := c.Process(full[:5]); r.Complete {
		t.Fatal("partial startup should be incomplete")
	}
	c.Process(full)
	if c.User() != "dave" || c.Database() != "warehouse" {
		t.Fatalf("user=%q db=%q", c.User(), c.Database())
	}
}

func TestMultipleMessagesOneBuffer(t *testing.T) {
	c := &Conn{phase: phaseCommand}
	buf := append(buildQuery("SELECT 1"), buildQuery("SELECT 2")...)
	r := c.Process(buf)
	if !r.Complete || len(r.Queries) != 2 {
		t.Fatalf("expected 2 queries, got %+v", r)
	}
}

func buildSync() []byte { return []byte{msgSync, 0, 0, 0, 4} }

func TestPipelinedDetection(t *testing.T) {
	// A single extended cycle (one Sync) is NOT pipelined → rewrite is safe.
	single := &Conn{phase: phaseCommand}
	buf := append(buildParse("s1", "SELECT * FROM credit_cards"), buildSync()...)
	if r := single.Process(buf); r.Pipelined {
		t.Errorf("single Sync should not be flagged pipelined")
	}
	// Two pipelined cycles (two Syncs) → pipelined → caller must close, not rewrite.
	batch := &Conn{phase: phaseCommand}
	var b []byte
	b = append(b, buildParse("s1", "SELECT * FROM credit_cards")...)
	b = append(b, buildSync()...)
	b = append(b, buildParse("s2", "SELECT 1")...)
	b = append(b, buildSync()...)
	if r := batch.Process(b); !r.Pipelined {
		t.Errorf("two Syncs should be flagged pipelined: %+v", r)
	}
}

func TestBufferCap(t *testing.T) {
	c := &Conn{phase: phaseCommand}
	// A partial (incomplete) message under the cap → wait for more.
	small := buildQuery("SELECT 1")
	if r := c.Process(small[:5]); r.Complete {
		t.Fatal("small partial should not be complete")
	}
	// An incomplete buffer over the cap → reported un-inspectable, not buffered.
	huge := make([]byte, maxBuffered+16)
	huge[0] = msgQuery
	// large declared length so it never aligns
	huge[1], huge[2], huge[3], huge[4] = 0x7f, 0xff, 0xff, 0xff
	r := c.Process(huge)
	if !r.Complete || r.ParseErr == nil {
		t.Fatalf("oversize buffer should surface a parse error, got %+v", r)
	}
}

func TestDenyResponse(t *testing.T) {
	resp := DenyResponse("deny_table")

	// First message: ErrorResponse 'E'.
	if resp[0] != 'E' {
		t.Fatalf("expected ErrorResponse, got %c", resp[0])
	}
	eLen := int(binary.BigEndian.Uint32(resp[1:5]))
	eEnd := 1 + eLen
	if eEnd > len(resp) {
		t.Fatalf("ErrorResponse length %d exceeds buffer", eLen)
	}
	efields := resp[5:eEnd]
	if !bytes.Contains(efields, []byte("42501")) {
		t.Errorf("missing SQLSTATE 42501: %q", efields)
	}
	if !bytes.Contains(efields, []byte("deny_table")) {
		t.Errorf("missing rule name: %q", efields)
	}
	if !bytes.Contains(efields, []byte("ERROR")) {
		t.Errorf("missing severity: %q", efields)
	}
	if efields[len(efields)-1] != 0 {
		t.Errorf("ErrorResponse not terminated by zero byte")
	}

	// Second message: ReadyForQuery 'Z'.
	z := resp[eEnd:]
	if len(z) != 6 || z[0] != 'Z' || z[5] != 'I' {
		t.Errorf("bad ReadyForQuery: %v", z)
	}
	if binary.BigEndian.Uint32(z[1:5]) != 5 {
		t.Errorf("ReadyForQuery length != 5")
	}
}
