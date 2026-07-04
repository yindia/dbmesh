package mysql

import "strings"

// Deny-response defaults. Error code 1045 / SQLSTATE 28000 mirror MySQL's
// access-denied semantics so standard clients render a clean, familiar error.
const (
	denyErrorCode = 1045
	denySQLState  = "28000"
	// respSeq is the sequence id of a response to a command packet, whose
	// sequence id is 0 in the command phase.
	respSeq = 1
)

// StripServerCaps clears CLIENT_SSL and the compression capabilities
// (CLIENT_COMPRESS, zstd) from a MySQL server greeting so the client cannot
// negotiate a transport the filter cannot inspect. Returns the (possibly
// modified) packet and whether a change was made.
func StripServerCaps(greeting []byte) ([]byte, bool) { return stripServerCaps(greeting) }

// DenyPacket builds a MySQL ERR packet naming the rule that rejected the query.
// It is a valid response to the client's command, so the connection remains
// usable after delivery.
//
// ERR payload: 0xFF, errorCode(2 LE), '#', SQLSTATE(5), message.
func DenyPacket(ruleName string) []byte {
	return errPacket(respSeq, denyErrorCode, denySQLState, "denied by rule: "+ruleName)
}

// RewriteQueryPacket builds a COM_QUERY that references a non-existent table
// named after the rule, so the server returns a clean "table doesn't exist"
// error (ER_NO_SUCH_TABLE, 1146) to the client while the connection stays
// usable. Used by deny_mode "rewrite" where the ABI prevents filter-side error
// injection. The statement is read-only and always fails before any side
// effect. The negotiated CLIENT_QUERY_ATTRIBUTES prefix is honored so MySQL 8
// servers can frame the packet.
func (c *Conn) RewriteQueryPacket(ruleName string) []byte {
	return rewritePacket(ruleName, c.caps&clientQueryAttributes != 0)
}

func rewritePacket(ruleName string, queryAttrs bool) []byte {
	safe := strings.NewReplacer("`", "", "\x00", "").Replace(ruleName)
	sql := "SELECT 1 FROM `denied by rule: " + safe + "`"
	payload := []byte{comQuery}
	if queryAttrs {
		// parameter_count = 0 (lenenc), parameter_set_count = 1 (lenenc)
		payload = append(payload, 0x00, 0x01)
	}
	payload = append(payload, []byte(sql)...)
	return encodePacket(0, payload)
}

func errPacket(seq byte, code uint16, sqlState, msg string) []byte {
	ss := sqlState
	for len(ss) < 5 {
		ss += " "
	}
	ss = ss[:5]

	payload := make([]byte, 0, 3+1+5+len(msg))
	payload = append(payload, 0xFF, byte(code), byte(code>>8))
	payload = append(payload, '#')
	payload = append(payload, ss...)
	payload = append(payload, msg...)
	return encodePacket(seq, payload)
}
