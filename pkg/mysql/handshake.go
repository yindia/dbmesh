package mysql

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// handshakeInfo carries fields extracted from the client's HandshakeResponse41.
type handshakeInfo struct {
	caps         uint32
	charsetID    byte // client charset/collation id (used to transcode identifiers)
	user         string
	database     string
	sslRequested bool // short SSLRequest packet (client will start TLS next)
}

var errShortHandshake = errors.New("handshake response too short")

// parseHandshakeResponse parses a client HandshakeResponse41 (or the short
// SSLRequest sent when the client wants TLS).
//
// Layout: caps(4) maxPacket(4) charset(1) filler(23) user(NUL) auth(...) [db(NUL)].
func parseHandshakeResponse(payload []byte) (handshakeInfo, error) {
	var h handshakeInfo
	if len(payload) < 4 {
		return h, errShortHandshake
	}
	h.caps = binary.LittleEndian.Uint32(payload[0:4])

	// A short (32-byte) packet with CLIENT_SSL set is an SSLRequest: the client
	// will negotiate TLS and send the real response encrypted. We cannot read
	// past this in plaintext.
	if h.caps&clientSSL != 0 && len(payload) <= 32 {
		h.sslRequested = true
		return h, nil
	}

	if len(payload) < 32 {
		return h, errShortHandshake
	}
	h.charsetID = payload[8] // caps(4) maxPacket(4) [charset(1)] filler(23)
	pos := 32                // skip caps(4)+maxPacket(4)+charset(1)+filler(23)

	user, n, ok := readNulString(payload[pos:])
	if !ok {
		return h, errShortHandshake
	}
	h.user = user
	pos += n

	// Auth response, encoded per negotiated capabilities. All length skips are
	// bounds-checked against the remaining payload to stay panic-safe on
	// malformed input (found by fuzzing).
	switch {
	case h.caps&clientPluginAuthLenencData != 0:
		l, ln, ok := readLenencInt(payload[pos:])
		if !ok || l > uint64(len(payload)-pos-ln) {
			return h, errShortHandshake
		}
		pos += ln + int(l)
	case h.caps&clientSecureConnection != 0:
		if pos >= len(payload) {
			return h, errShortHandshake
		}
		l := int(payload[pos])
		if 1+l > len(payload)-pos {
			return h, errShortHandshake
		}
		pos += 1 + l
	default:
		_, n, ok := readNulString(payload[pos:])
		if !ok {
			return h, errShortHandshake
		}
		pos += n
	}

	if h.caps&clientConnectWithDB != 0 && pos >= 0 && pos <= len(payload) {
		if db, _, ok := readNulString(payload[pos:]); ok {
			h.database = db
		}
	}
	return h, nil
}

// readNulString reads a NUL-terminated string, returning it and the number of
// bytes consumed including the terminator.
func readNulString(b []byte) (string, int, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", 0, false
	}
	return string(b[:i]), i + 1, true
}

// stripServerSSL clears the CLIENT_SSL capability bit from a server greeting
// (Protocol::HandshakeV10) so a client cannot negotiate TLS, forcing plaintext
// the filter can inspect. It returns the (possibly modified) greeting packet
// bytes and whether a modification was made. Best-effort: on any parse doubt it
// returns the input unchanged.
//
// Capability bits cleared from the greeting so the client cannot negotiate a
// transport the filter cannot inspect. CLIENT_SSL (0x0800) and CLIENT_COMPRESS
// (0x0020) live in the lower capability word; CLIENT_ZSTD_COMPRESSION_ALGORITHM
// (bit 26) lives in the upper word (0x0400 there).
const (
	capLowerStrip uint16 = 0x0800 | 0x0020 // CLIENT_SSL | CLIENT_COMPRESS
	capUpperStrip uint16 = 0x0400          // CLIENT_ZSTD_COMPRESSION_ALGORITHM
)

// Greeting layout: protoVer(1) serverVersion(NUL) threadID(4) authData1(8)
// filler(1) capLower(2) charset(1) status(2) capUpper(2) ...
func stripServerCaps(pkt []byte) ([]byte, bool) {
	if len(pkt) < 5 || pkt[4] != 0x0a { // header(4) + protocol version 10
		return pkt, false
	}
	body := pkt[4:]
	nulEnd := bytes.IndexByte(body[1:], 0)
	if nulEnd < 0 {
		return pkt, false
	}
	capLowerOff := 1 + (nulEnd + 1) + 4 + 8 + 1 // within body
	if capLowerOff+2 > len(body) {
		return pkt, false
	}
	lower := binary.LittleEndian.Uint16(body[capLowerOff : capLowerOff+2])
	newLower := lower &^ capLowerStrip

	capUpperOff := capLowerOff + 2 + 1 + 2 // after capLower, charset, status
	haveUpper := capUpperOff+2 <= len(body)
	var upper, newUpper uint16
	if haveUpper {
		upper = binary.LittleEndian.Uint16(body[capUpperOff : capUpperOff+2])
		newUpper = upper &^ capUpperStrip
	}

	if newLower == lower && newUpper == upper {
		return pkt, false
	}
	out := make([]byte, len(pkt))
	copy(out, pkt)
	obody := out[4:]
	binary.LittleEndian.PutUint16(obody[capLowerOff:capLowerOff+2], newLower)
	if haveUpper {
		binary.LittleEndian.PutUint16(obody[capUpperOff:capUpperOff+2], newUpper)
	}
	return out, true
}
