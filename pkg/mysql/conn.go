package mysql

import (
	"errors"

	"github.com/yindia/envoy-sql-filter/pkg/charset"
)

// Query is a single query-bearing command extracted from the command phase.
type Query struct {
	Kind     string // "query" (COM_QUERY) or "prepare" (COM_STMT_PREPARE)
	SQL      string
	Database string // current database at execution time
	Charset  string // client charset at execution time (for identifier transcoding)
}

// Result is the outcome of processing one downstream buffer.
type Result struct {
	// Complete is false when the buffer ends on a partial packet; the caller
	// should pause and wait for more bytes before acting.
	Complete bool
	Queries  []Query
	// SSLRequested indicates the client began TLS negotiation; subsequent bytes
	// are opaque to the filter.
	SSLRequested bool
	ParseErr     error
}

var (
	errMalformedQuery = errors.New("malformed COM_QUERY payload")
	errOversizePacket = errors.New("packet exceeds reassembly cap; not inspected")
)

// maxAuthPackets bounds how many post-handshake client packets are treated as
// auth-phase data before we assume the (uninspectable) server OK was missed and
// resume command enforcement — so a lost OK can never permanently disable
// enforcement. Real auth needs at most ~3 client packets.
const maxAuthPackets = 5

// Conn tracks the state of a single MySQL connection across data frames.
type Conn struct {
	user            string
	db              string
	charset         string // client charset (from handshake, updated by SET NAMES)
	caps            uint32
	handshakeParsed bool // client HandshakeResponse41 seen
	authComplete    bool // server OK observed (or fallback) — command phase begins
	greetingSeen    bool // server greeting inspected on the upstream path
	authPktCount    int
	sslActive       bool
}

// User returns the authenticated username (empty until handshake parsed).
func (c *Conn) User() string { return c.user }

// TLSActive reports whether the client negotiated TLS (a short SSLRequest we
// could not strip), making the command stream opaque to the filter.
func (c *Conn) TLSActive() bool { return c.sslActive }

// Charset returns the connection's current client charset (canonical name).
func (c *Conn) Charset() string { return c.charset }

// ProcessUpstream inspects server->client data. On the first packet (the
// greeting) it strips the SSL/compression capabilities so the client cannot
// negotiate a transport the filter cannot inspect; it returns replacement bytes
// when modified. It also marks auth complete when the server sends its OK packet
// (header 0x00), so the client's auth-phase packets are not mis-parsed as
// commands.
func (c *Conn) ProcessUpstream(buf []byte) (out []byte, replaced bool) {
	if !c.greetingSeen {
		c.greetingSeen = true
		if stripped, changed := stripServerCaps(buf); changed {
			out, replaced = stripped, true
			buf = stripped
		}
		return out, replaced // the greeting alone; OK arrives on a later frame
	}
	if !c.authComplete {
		if pkts, _, _ := parsePackets(buf); pkts != nil {
			for _, p := range pkts {
				if len(p.payload) > 0 && p.payload[0] == 0x00 { // OK packet
					c.authComplete = true
					break
				}
			}
		}
	}
	return nil, false
}

// Database returns the current default database.
func (c *Conn) Database() string { return c.db }

// Process consumes a downstream (client->server) buffer. When the buffer is not
// boundary-aligned it returns Complete=false and mutates no state, so the caller
// can re-present the grown buffer later without double-processing.
func (c *Conn) Process(buf []byte) Result {
	// Once TLS is active the stream is opaque; never try to frame it.
	if c.sslActive {
		return Result{Complete: true}
	}

	pkts, _, aligned := parsePackets(buf)
	if !aligned {
		return Result{Complete: false}
	}

	res := Result{Complete: true}
	for _, p := range pkts {
		if !c.handshakeParsed {
			h, err := parseHandshakeResponse(p.payload)
			if err != nil {
				res.ParseErr = err
				c.handshakeParsed = true // avoid mis-framing subsequent packets
				continue
			}
			c.caps = h.caps
			if h.sslRequested {
				c.sslActive = true
				res.SSLRequested = true
				return res
			}
			c.user = h.user
			c.db = h.database
			c.charset = charset.MySQLID(h.charsetID)
			c.handshakeParsed = true
			continue
		}

		// Auth phase: the client may send extra packets (caching_sha2 public-key
		// request, encrypted password, auth-switch response) before the server's
		// OK. These are NOT commands — skipping them prevents mis-parsing auth
		// bytes as COM_QUERY/COM_INIT_DB. authComplete is set from the upstream OK
		// (see ProcessUpstream); the counter is a fail-safe if that was missed.
		if !c.authComplete {
			c.authPktCount++
			if c.authPktCount <= maxAuthPackets {
				continue
			}
			c.authComplete = true
		}

		if p.oversize {
			// A 16MiB+ reassembled packet we refused to buffer fully; cannot
			// inspect it, so surface a parse error (fail_mode governs).
			res.ParseErr = errOversizePacket
			continue
		}
		if len(p.payload) == 0 {
			continue
		}
		switch p.payload[0] {
		case comQuery:
			sql, ok := extractQuery(p.payload, c.caps)
			if !ok {
				res.ParseErr = errMalformedQuery
				continue
			}
			// A "SET NAMES"/"SET CHARACTER SET" statement changes how subsequent
			// identifiers are encoded; track it so later queries transcode correctly.
			if cs, ok := charset.FromMySQLSet(sql); ok {
				c.charset = cs
			}
			res.Queries = append(res.Queries, Query{Kind: "query", SQL: sql, Database: c.db, Charset: c.charset})
		case comStmtPrepare:
			res.Queries = append(res.Queries, Query{Kind: "prepare", SQL: string(p.payload[1:]), Database: c.db, Charset: c.charset})
		case comInitDB:
			c.db = string(p.payload[1:])
		default:
			// Other commands pass through untouched.
		}
	}
	return res
}

// extractQuery returns the SQL text from a COM_QUERY payload, accounting for the
// CLIENT_QUERY_ATTRIBUTES prefix negotiated by MySQL 8.0.23+ clients. When
// parameters are present, their definitions and binary values are skipped so the
// trailing SQL is still inspected (closing the parameterized-COM_QUERY bypass).
func extractQuery(payload []byte, caps uint32) (string, bool) {
	body := payload[1:]
	if caps&clientQueryAttributes == 0 {
		return string(body), true
	}

	pc, n, ok := readLenencInt(body)
	if !ok {
		return "", false
	}
	body = body[n:]
	if _, n, ok = readLenencInt(body); !ok { // parameter_set_count (always 1)
		return "", false
	}
	body = body[n:]
	if pc == 0 {
		return string(body), true
	}
	// A parameter count larger than the remaining bytes is impossible (each
	// parameter needs >=1 byte); bound it to avoid overflow / huge allocation
	// on malformed input.
	if pc > uint64(len(body)) {
		return "", false
	}

	nb := int((pc + 7) / 8) // NULL bitmap
	if len(body) < nb+1 {
		return "", false
	}
	nullBitmap := body[:nb]
	newParamsBind := body[nb]
	body = body[nb+1:]
	if newParamsBind != 1 {
		return "", false // values without inline types — cannot locate SQL
	}

	types := make([]byte, pc)
	for i := uint64(0); i < pc; i++ {
		if len(body) < 2 {
			return "", false
		}
		types[i] = body[0] // [1] is the parameter flag
		body = body[2:]
		nl, ln, ok := readLenencInt(body) // parameter name
		if !ok || nl > uint64(len(body)-ln) {
			return "", false
		}
		body = body[ln+int(nl):]
	}
	for i := uint64(0); i < pc; i++ {
		if nullBitmap[i/8]&(1<<(i%8)) != 0 {
			continue // NULL: no value bytes
		}
		skip, ok := binValueLen(types[i], body)
		if !ok || skip < 0 || skip > len(body) {
			return "", false
		}
		body = body[skip:]
	}
	return string(body), true
}

// binValueLen returns the number of bytes a MySQL binary-protocol value of the
// given type occupies at the head of buf.
func binValueLen(typ byte, buf []byte) (int, bool) {
	switch typ {
	case 0x01: // TINY
		return 1, true
	case 0x02, 0x0d: // SHORT, YEAR
		return 2, true
	case 0x03, 0x09: // LONG, INT24
		return 4, true
	case 0x08: // LONGLONG
		return 8, true
	case 0x04: // FLOAT
		return 4, true
	case 0x05: // DOUBLE
		return 8, true
	case 0x06: // NULL
		return 0, true
	case 0x07, 0x0a, 0x0b, 0x0c: // TIMESTAMP, DATE, TIME, DATETIME (1-byte length prefix)
		if len(buf) < 1 {
			return 0, false
		}
		return 1 + int(buf[0]), true
	default: // string/blob/decimal/bit/json/geometry: length-encoded
		v, n, ok := readLenencInt(buf)
		if !ok || v > uint64(len(buf)) { // reject overflow / impossible length
			return 0, false
		}
		return n + int(v), true
	}
}
