package postgres

import (
	"encoding/binary"
	"errors"
	"strings"
)

var (
	errShortStartup   = errors.New("startup message too short")
	errTruncatedParse = errors.New("truncated Parse message")
	errOversize       = errors.New("message exceeds buffer cap; not inspected")
)

// denyCode is the SQLSTATE returned on a policy denial: insufficient_privilege.
const denyCode = "42501"

// DenyResponse builds an ErrorResponse ('E') naming the rule, followed by a
// ReadyForQuery ('Z', idle) so the client returns to a usable state and the
// connection is not desynchronized.
func DenyResponse(ruleName string) []byte {
	out := errorResponse("ERROR", denyCode, "denied by rule: "+ruleName)
	return append(out, readyForQuery('I')...)
}

// RewriteQuery builds a Simple Query ('Q') that references a non-existent
// relation named after the rule, so the server returns a clean
// undefined_table error (42P01) to the client while the connection stays
// usable. Used by deny_mode "rewrite"; the statement is read-only and always
// fails before any side effect.
func RewriteQuery(ruleName string) []byte {
	safe := strings.NewReplacer(`"`, "", "\x00", "").Replace(ruleName)
	sql := `SELECT 1 FROM "denied by rule: ` + safe + `"`
	body := append([]byte(sql), 0)
	out := []byte{msgQuery}
	out = binary.BigEndian.AppendUint32(out, uint32(4+len(body)))
	return append(out, body...)
}

// errorResponse builds a PostgreSQL ErrorResponse message.
// Format: 'E' Int32(len) { fieldType byte, value NUL } ... 0
func errorResponse(severity, code, message string) []byte {
	var fields []byte
	appendField := func(t byte, v string) {
		fields = append(fields, t)
		fields = append(fields, []byte(v)...)
		fields = append(fields, 0)
	}
	appendField('S', severity) // localized severity
	appendField('V', severity) // non-localized severity (PG 9.6+)
	appendField('C', code)
	appendField('M', message)
	fields = append(fields, 0) // terminator

	length := 4 + len(fields)
	out := make([]byte, 0, 1+length)
	out = append(out, 'E')
	out = binary.BigEndian.AppendUint32(out, uint32(length))
	out = append(out, fields...)
	return out
}

// readyForQuery builds a ReadyForQuery message with the given transaction
// status indicator ('I' idle, 'T' in transaction, 'E' failed transaction).
func readyForQuery(status byte) []byte {
	out := make([]byte, 0, 6)
	out = append(out, 'Z')
	out = binary.BigEndian.AppendUint32(out, 5)
	out = append(out, status)
	return out
}
