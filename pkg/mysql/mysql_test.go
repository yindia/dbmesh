package mysql

import (
	"bytes"
	"encoding/binary"
	"testing"
)

const clientProtocol41 = 0x00000200

// buildHandshake constructs a client HandshakeResponse41 packet.
func buildHandshake(user, db string, extraCaps uint32) []byte {
	caps := uint32(clientProtocol41|clientSecureConnection|clientConnectWithDB) | extraCaps
	var p []byte
	var b4 [4]byte
	binary.LittleEndian.PutUint32(b4[:], caps)
	p = append(p, b4[:]...)            // capabilities
	p = append(p, 0, 0, 0, 0)          // max packet
	p = append(p, 0x21)                // charset
	p = append(p, make([]byte, 23)...) // filler
	p = append(p, []byte(user)...)     // username
	p = append(p, 0)
	p = append(p, 0)             // secure-connection auth length = 0
	p = append(p, []byte(db)...) // database
	p = append(p, 0)
	return encodePacket(1, p)
}

func comQueryPacket(sql string, queryAttrs bool) []byte {
	payload := []byte{comQuery}
	if queryAttrs {
		payload = append(payload, 0x00, 0x01) // param_count=0, param_set_count=1
	}
	payload = append(payload, []byte(sql)...)
	return encodePacket(0, payload)
}

func TestHandshakeExtraction(t *testing.T) {
	c := &Conn{}
	res := c.Process(buildHandshake("app_user", "shop", 0))
	if !res.Complete {
		t.Fatal("handshake should be complete")
	}
	if c.User() != "app_user" || c.Database() != "shop" {
		t.Fatalf("user=%q db=%q, want app_user/shop", c.User(), c.Database())
	}
}

// ready returns a Conn past the handshake and auth phases, ready for commands.
func ready(user, db string, extraCaps uint32) *Conn {
	c := &Conn{}
	c.Process(buildHandshake(user, db, extraCaps))
	c.authComplete = true // simulate the server OK (see ProcessUpstream)
	return c
}

func TestCommandParsing(t *testing.T) {
	c := ready("u", "db", 0)

	res := c.Process(comQueryPacket("SELECT * FROM orders", false))
	if len(res.Queries) != 1 || res.Queries[0].Kind != "query" || res.Queries[0].SQL != "SELECT * FROM orders" {
		t.Fatalf("unexpected query result: %+v", res.Queries)
	}
	if res.Queries[0].Database != "db" {
		t.Errorf("database snapshot = %q, want db", res.Queries[0].Database)
	}

	// COM_STMT_PREPARE
	prep := encodePacket(0, append([]byte{comStmtPrepare}, []byte("SELECT ?")...))
	res = c.Process(prep)
	if len(res.Queries) != 1 || res.Queries[0].Kind != "prepare" {
		t.Fatalf("expected prepare, got %+v", res.Queries)
	}

	// COM_INIT_DB updates current database.
	initdb := encodePacket(0, append([]byte{comInitDB}, []byte("analytics")...))
	c.Process(initdb)
	if c.Database() != "analytics" {
		t.Errorf("db after INIT_DB = %q, want analytics", c.Database())
	}

	// Unknown command passes through with no query.
	ping := encodePacket(0, []byte{0x0e})
	if res = c.Process(ping); len(res.Queries) != 0 {
		t.Errorf("ping should yield no queries, got %+v", res.Queries)
	}
}

func TestQueryAttributesPrefix(t *testing.T) {
	c := ready("u", "db", clientQueryAttributes)
	res := c.Process(comQueryPacket("SELECT 1", true))
	if len(res.Queries) != 1 || res.Queries[0].SQL != "SELECT 1" {
		t.Fatalf("query attrs parse failed: %+v (err=%v)", res.Queries, res.ParseErr)
	}
}

// TestSplitBuffers proves cross-segment reassembly: a stream fed one byte at a
// time yields Complete=false until the final byte, then the full query.
func TestSplitBuffers(t *testing.T) {
	full := comQueryPacket("SELECT * FROM orders WHERE id = 42", false)

	for splitAt := 1; splitAt < len(full); splitAt++ {
		c := &Conn{handshakeParsed: true, authComplete: true} // skip handshake for this test
		// First segment: partial -> not complete, no state change.
		if r := c.Process(full[:splitAt]); r.Complete {
			t.Fatalf("split@%d: first segment should be incomplete", splitAt)
		}
		// Host re-presents the cumulative (now full) buffer.
		r := c.Process(full)
		if !r.Complete || len(r.Queries) != 1 || r.Queries[0].SQL != "SELECT * FROM orders WHERE id = 42" {
			t.Fatalf("split@%d: reassembly failed: %+v", splitAt, r)
		}
	}
}

func TestMultiplePacketsOneBuffer(t *testing.T) {
	c := &Conn{handshakeParsed: true, authComplete: true}
	buf := append(comQueryPacket("SELECT 1", false), comQueryPacket("SELECT 2", false)...)
	r := c.Process(buf)
	if !r.Complete || len(r.Queries) != 2 {
		t.Fatalf("expected 2 queries, got %+v", r)
	}
}

// TestQueryAttributesWithParams proves a parameterized COM_QUERY (B14) is
// decoded past its parameters so the trailing SQL is inspected, not bypassed.
func TestQueryAttributesWithParams(t *testing.T) {
	// pc=1, set=1, null-bitmap=0x00, new_params=1, type=LONG(0x03)+flag,
	// name "id", value 4 bytes, then the SQL.
	payload := []byte{comQuery,
		0x01,       // parameter_count = 1
		0x01,       // parameter_set_count = 1
		0x00,       // null bitmap (param not null)
		0x01,       // new_params_bind_flag
		0x03, 0x00, // MYSQL_TYPE_LONG + flag
		0x02, 'i', 'd', // parameter name "id"
		0x2a, 0x00, 0x00, 0x00, // value = 42
	}
	payload = append(payload, []byte("DROP TABLE orders")...)

	sql, ok := extractQuery(payload, clientQueryAttributes)
	if !ok || sql != "DROP TABLE orders" {
		t.Fatalf("extractQuery with params = (%q, %v), want DROP TABLE orders", sql, ok)
	}

	// End-to-end through Conn: the DROP must surface as a query.
	c := ready("u", "db", clientQueryAttributes)
	res := c.Process(encodePacket(0, payload))
	if len(res.Queries) != 1 || res.Queries[0].SQL != "DROP TABLE orders" {
		t.Fatalf("parameterized COM_QUERY not inspected: %+v (err=%v)", res.Queries, res.ParseErr)
	}
}

// TestMultiPacketReassembly proves 16MiB-split packets (M3) are joined and, when
// over the reassembly cap, reported oversize rather than silently ignored.
func TestMultiPacketReassembly(t *testing.T) {
	// One max-length fragment (16MiB) + a small final fragment.
	big := make([]byte, 4+maxPacketLen)
	big[0], big[1], big[2] = 0xFF, 0xFF, 0xFF // length = 0xFFFFFF
	big[3] = 0                                // seq
	tail := encodePacket(1, []byte("x"))
	buf := append(big, tail...)

	pkts, _, aligned := parsePackets(buf)
	if !aligned {
		t.Fatal("complete logical packet should be aligned")
	}
	if len(pkts) != 1 {
		t.Fatalf("continuations should merge into 1 logical packet, got %d", len(pkts))
	}
	if !pkts[0].oversize {
		t.Errorf("16MiB+ logical packet should be flagged oversize")
	}

	// Missing continuation → not aligned (wait for more).
	if _, _, aligned := parsePackets(big); aligned {
		t.Error("a lone max-length fragment must not be treated as complete")
	}
}

func TestDenyPacket(t *testing.T) {
	pkt := DenyPacket("deny_ddl")
	// Header framing.
	length := int(uint32(pkt[0]) | uint32(pkt[1])<<8 | uint32(pkt[2])<<16)
	if length != len(pkt)-4 {
		t.Fatalf("bad length header: %d vs %d", length, len(pkt)-4)
	}
	if pkt[3] != respSeq {
		t.Errorf("seq = %d, want %d", pkt[3], respSeq)
	}
	payload := pkt[4:]
	if payload[0] != 0xFF {
		t.Errorf("not an ERR packet: 0x%02x", payload[0])
	}
	code := binary.LittleEndian.Uint16(payload[1:3])
	if code != denyErrorCode {
		t.Errorf("code = %d, want %d", code, denyErrorCode)
	}
	if payload[3] != '#' || string(payload[4:9]) != denySQLState {
		t.Errorf("bad sqlstate marker: %q", payload[3:9])
	}
	if !bytes.Contains(payload[9:], []byte("deny_ddl")) {
		t.Errorf("message missing rule name: %q", payload[9:])
	}
}

func TestRewriteQueryPacket(t *testing.T) {
	// Without query attributes: payload is 0x03 + SQL.
	plain := &Conn{}
	pkt := plain.RewriteQueryPacket("deny_ddl")
	if pkt[4] != comQuery {
		t.Fatalf("not a COM_QUERY: 0x%02x", pkt[4])
	}
	if !bytes.Contains(pkt[5:], []byte("deny_ddl")) {
		t.Errorf("rewrite SQL missing rule name: %q", pkt[5:])
	}
	if bytes.HasPrefix(pkt[5:], []byte("SELECT")) == false {
		t.Errorf("expected SELECT rewrite, got %q", pkt[5:])
	}

	// With CLIENT_QUERY_ATTRIBUTES: 0x03, param_count=0, param_set_count=1, SQL.
	qa := &Conn{caps: clientQueryAttributes}
	pkt = qa.RewriteQueryPacket("deny_ddl")
	if pkt[5] != 0x00 || pkt[6] != 0x01 {
		t.Fatalf("missing query-attrs prefix: % x", pkt[4:8])
	}
	if !bytes.HasPrefix(pkt[7:], []byte("SELECT")) {
		t.Errorf("SQL should follow the attrs prefix, got %q", pkt[7:])
	}
	// The rewritten query must itself parse back to the same SQL via extractQuery.
	sql, ok := extractQuery(pkt[4:], clientQueryAttributes)
	if !ok || !bytes.Contains([]byte(sql), []byte("deny_ddl")) {
		t.Errorf("round-trip extractQuery failed: ok=%v sql=%q", ok, sql)
	}
}

func TestStripServerCaps(t *testing.T) {
	// Greeting advertising CLIENT_SSL + CLIENT_COMPRESS (lower) and zstd (upper).
	body := []byte{0x0a}
	body = append(body, []byte("8.0.30")...)
	body = append(body, 0)                  // NUL
	body = append(body, 1, 0, 0, 0)         // thread id
	body = append(body, make([]byte, 8)...) // auth-plugin-data-part-1
	body = append(body, 0)                  // filler
	var capLower [2]byte
	binary.LittleEndian.PutUint16(capLower[:], 0x0800|0x0020|clientProtocol41) // SSL|COMPRESS|PROTOCOL_41
	body = append(body, capLower[:]...)
	body = append(body, 0x21) // charset
	body = append(body, 0, 0) // status
	var capUpper [2]byte
	binary.LittleEndian.PutUint16(capUpper[:], 0x0400) // zstd
	body = append(body, capUpper[:]...)
	greeting := encodePacket(0, body)

	out, changed := StripServerCaps(greeting)
	if !changed {
		t.Fatal("expected SSL/compression caps to be stripped")
	}
	obody := out[4:]
	lo := 1 + len("8.0.30") + 1 + 4 + 8 + 1
	lower := binary.LittleEndian.Uint16(obody[lo : lo+2])
	upper := binary.LittleEndian.Uint16(obody[lo+5 : lo+7])
	if lower&0x0800 != 0 || lower&0x0020 != 0 {
		t.Errorf("SSL/COMPRESS still set: 0x%04x", lower)
	}
	if upper&0x0400 != 0 {
		t.Errorf("zstd still set: 0x%04x", upper)
	}
	if lower&clientProtocol41 == 0 {
		t.Errorf("unrelated cap bit lost: 0x%04x", lower)
	}
}

// TestAuthPhaseNotMisparsed proves caching_sha2 full-auth client packets (public
// key request, encrypted password) are not mis-parsed as commands, and that the
// server OK (via ProcessUpstream) opens the command phase.
func TestAuthPhaseNotMisparsed(t *testing.T) {
	c := &Conn{}
	c.Process(buildHandshake("u", "db", 0)) // client handshake response

	// Full-auth extra client packets — must NOT be treated as COM_* commands.
	pubKeyReq := encodePacket(2, []byte{0x02}) // looks like COM_INIT_DB otherwise
	if r := c.Process(pubKeyReq); len(r.Queries) != 0 || c.Database() != "db" {
		t.Fatalf("auth public-key request mis-parsed: queries=%v db=%q", r.Queries, c.Database())
	}
	encPw := encodePacket(4, append([]byte{0x03}, make([]byte, 255)...)) // looks like COM_QUERY otherwise
	if r := c.Process(encPw); len(r.Queries) != 0 {
		t.Fatalf("auth encrypted-password mis-parsed as query: %v", r.Queries)
	}

	// Server OK on the upstream path completes auth.
	okPkt := encodePacket(6, []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00})
	c.greetingSeen = true // greeting already handled
	c.ProcessUpstream(okPkt)
	if !c.authComplete {
		t.Fatal("server OK did not complete auth")
	}

	// Now real commands are enforced.
	if r := c.Process(comQueryPacket("DROP TABLE orders", false)); len(r.Queries) != 1 {
		t.Fatalf("command after auth not parsed: %v", r.Queries)
	}
}
