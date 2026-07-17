// Package postgres implements a minimal parser of the PostgreSQL v3 frontend
// wire protocol, sufficient to extract the connecting user/database and the SQL
// text of Simple Query ('Q') and Parse ('P') messages, plus synthesis of a
// protocol-level ErrorResponse for enforcement.
//
// Only frontend (client -> server) messages are parsed. Bound parameter values
// (Bind 'B') are not inspected: a value cannot change a statement's operation,
// tables, or WHERE shape, which is what rules match on.
package postgres

import (
	"bytes"
	"encoding/binary"

	"github.com/yindia/envoy-sql-filter/pkg/charset"
)

// Protocol version / request codes carried in the startup message slot.
const (
	protocolV3     = 196608   // 0x00030000
	sslRequestCode = 80877103 // 0x04d2162f
	gssEncCode     = 80877104
	cancelCode     = 80877102
)

// Frontend message type bytes we care about.
const (
	msgQuery = 'Q' // Simple Query
	msgParse = 'P' // Parse (extended protocol)
	msgSync  = 'S' // Sync (ends an extended-protocol cycle)
)

type phase int

const (
	phaseStartup phase = iota
	phaseCommand
)

// Query is a query-bearing message extracted from the stream.
type Query struct {
	Kind     string // "query" (Q) or "parse" (P)
	SQL      string
	Database string
	Charset  string // client_encoding at execution time (for identifier transcoding)
}

// Result is the outcome of processing one downstream buffer.
type Result struct {
	Complete     bool
	Queries      []Query
	SSLRequested bool
	ParseErr     error
	// Pipelined is true when the buffer contains more than one extended-protocol
	// Sync — i.e. a pipelined batch. The single-Query deny rewrite would under-
	// deliver ReadyForQuery and desync such a client, so the caller closes
	// instead (see deny_mode handling in main.go).
	Pipelined bool
}

// Conn tracks a single PostgreSQL connection across data frames.
type Conn struct {
	user       string
	db         string
	charset    string // client_encoding (from startup, updated by SET client_encoding)
	phase      phase
	sslPending bool // client sent SSLRequest; awaiting the server's 'S'/'N' reply
	tlsActive  bool // TLS negotiated and not refused; stream is opaque
}

// User returns the startup user parameter.
func (c *Conn) User() string { return c.user }

// Database returns the startup database parameter (defaults to user).
func (c *Conn) Database() string { return c.db }

// Charset returns the connection's current client_encoding (canonical name).
func (c *Conn) Charset() string { return c.charset }

// TLSActive reports whether the connection negotiated an encrypted (TLS/GSSAPI)
// transport, making the downstream stream opaque to the filter.
func (c *Conn) TLSActive() bool { return c.tlsActive }

// ProcessUpstream inspects the server's reply to a client SSLRequest/GSSENCRequest
// (a single 'S'/'G'/'N' byte). Unlike MySQL — where the filter strips the SSL
// capability from the greeting so the client never negotiates TLS — a Postgres
// client's request has already reached the server by the time the reply arrives,
// and the server commits to TLS on 'S' (GSSAPI on 'G'). Rewriting the reply would
// desync the two sides, so instead the filter marks the stream OPAQUE (it cannot
// inspect encrypted bytes) and returns true so the caller can act (pass through
// opaque, or deny under fail_mode=closed). sslPending is cleared unconditionally
// — only the first reply byte matters — so a later ParameterStatus ('S') is never
// misread.
func (c *Conn) ProcessUpstream(buf []byte) (wentOpaque bool) {
	if !c.sslPending || len(buf) == 0 {
		return false
	}
	c.sslPending = false
	switch buf[0] {
	case 'S', 'G': // server negotiated TLS ('S') or GSSAPI ('G'): opaque from here
		c.tlsActive = true
		return true
	}
	return false // 'N' (declined) or anything else: stay on the plaintext path
}

type pgMsg struct {
	startup bool
	typ     byte
	body    []byte // bytes after the Int32 length field
}

// frame walks buf using a local phase copy without mutating Conn. It returns the
// complete messages and whether buf ends on a message boundary.
func (c *Conn) frame(buf []byte) (msgs []pgMsg, aligned bool) {
	pos := 0
	ph := c.phase
	for pos < len(buf) {
		if ph == phaseStartup {
			if len(buf)-pos < 4 {
				return msgs, false
			}
			total := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
			if total < 8 || len(buf)-pos < total {
				if total < 8 {
					return msgs, true // malformed; stop, treat as aligned to surface parse error path
				}
				return msgs, false
			}
			body := buf[pos+4 : pos+total]
			msgs = append(msgs, pgMsg{startup: true, body: body})
			code := int(binary.BigEndian.Uint32(body[0:4]))
			if code != sslRequestCode && code != gssEncCode && code != cancelCode {
				ph = phaseCommand
			}
			pos += total
			continue
		}
		// Command phase: type(1) + length(4, includes itself).
		if len(buf)-pos < 5 {
			return msgs, false
		}
		length := int(binary.BigEndian.Uint32(buf[pos+1 : pos+5]))
		total := 1 + length
		if length < 4 || len(buf)-pos < total {
			if length < 4 {
				return msgs, true
			}
			return msgs, false
		}
		msgs = append(msgs, pgMsg{typ: buf[pos], body: buf[pos+5 : pos+total]})
		pos += total
	}
	return msgs, true
}

// maxBuffered caps how much of an incomplete message we will hold while waiting
// for the rest, bounding memory against a client that dribbles a huge/partial
// message. Beyond it the input is reported un-inspectable (a parse error governed
// by fail_mode) instead of being buffered indefinitely.
const maxBuffered = 4 << 20 // 4 MiB

// Process consumes a downstream (client->server) buffer. On a non-aligned buffer
// it returns Complete=false and mutates no state.
func (c *Conn) Process(buf []byte) Result {
	if c.tlsActive {
		return Result{Complete: true}
	}
	msgs, aligned := c.frame(buf)
	if !aligned {
		if len(buf) > maxBuffered {
			// Stop buffering; surface a parse error so enforcement (fail_mode)
			// decides rather than accumulating unboundedly.
			return Result{Complete: true, ParseErr: errOversize}
		}
		return Result{Complete: false}
	}

	res := Result{Complete: true}
	syncs := 0
	for _, m := range msgs {
		if m.startup {
			c.handleStartup(m.body, &res)
			continue
		}
		switch m.typ {
		case msgQuery:
			sql := trimNul(m.body)
			// "SET client_encoding"/"SET NAMES" changes how later identifiers are
			// encoded; track it so subsequent queries transcode correctly.
			if cs, ok := charset.FromPGSet(sql); ok {
				c.charset = cs
			}
			res.Queries = append(res.Queries, Query{Kind: "query", SQL: sql, Database: c.db, Charset: c.charset})
		case msgParse:
			if sql, ok := parseParseMsg(m.body); ok {
				res.Queries = append(res.Queries, Query{Kind: "parse", SQL: sql, Database: c.db, Charset: c.charset})
			} else {
				res.ParseErr = errTruncatedParse
			}
		case msgSync:
			syncs++
		default:
			// Bind/Execute/Describe/Terminate etc. pass through untouched.
		}
	}
	res.Pipelined = syncs > 1
	return res
}

func (c *Conn) handleStartup(body []byte, res *Result) {
	if len(body) < 4 {
		res.ParseErr = errShortStartup
		return
	}
	code := int(binary.BigEndian.Uint32(body[0:4]))
	switch code {
	case sslRequestCode, gssEncCode:
		res.SSLRequested = true
		c.sslPending = true // ProcessUpstream refuses the server's TLS acceptance
		return              // stay in startup; the real startup follows in plaintext
	case cancelCode:
		return
	case protocolV3:
		user, db, enc := parseStartupParams(body[4:])
		c.user = user
		if db == "" {
			db = user // PostgreSQL defaults the database to the user name
		}
		c.db = db
		if enc != "" {
			c.charset = charset.FromPGEncoding(enc)
		}
		c.phase = phaseCommand
	default:
		c.phase = phaseCommand // unknown but framed; move on
	}
}

// parseStartupParams reads NUL-delimited key/value pairs terminated by an empty
// key, returning the user, database, and client_encoding parameters.
func parseStartupParams(b []byte) (user, database, encoding string) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			break
		}
		key := string(b[:i])
		b = b[i+1:]
		if key == "" {
			break
		}
		j := bytes.IndexByte(b, 0)
		if j < 0 {
			break
		}
		val := string(b[:j])
		b = b[j+1:]
		switch key {
		case "user":
			user = val
		case "database":
			database = val
		case "client_encoding":
			encoding = val
		}
	}
	return user, database, encoding
}

// parseParseMsg extracts the query string from a Parse ('P') message body:
// destination(NUL) query(NUL) Int16 numParams ...
func parseParseMsg(body []byte) (string, bool) {
	i := bytes.IndexByte(body, 0)
	if i < 0 {
		return "", false
	}
	rest := body[i+1:]
	j := bytes.IndexByte(rest, 0)
	if j < 0 {
		return "", false
	}
	return string(rest[:j]), true
}

func trimNul(b []byte) string {
	if n := len(b); n > 0 && b[n-1] == 0 {
		return string(b[:n-1])
	}
	return string(b)
}
