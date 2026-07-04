// Package mysql implements a minimal, correct-for-scope parser of the MySQL
// client/server wire protocol, sufficient to extract query text, the connecting
// user/database, and to synthesize protocol-level error responses.
//
// Only client -> server (downstream) command and handshake packets are parsed
// for enforcement. A helper on the upstream path strips the server's CLIENT_SSL
// capability to neutralize TLS negotiation (see docs for the TLS caveat).
package mysql

import "encoding/binary"

// MySQL capability flags (subset relevant to parsing).
const (
	clientConnectWithDB        = 0x00000008
	clientSSL                  = 0x00000800
	clientSecureConnection     = 0x00008000
	clientPluginAuthLenencData = 0x00200000
	clientQueryAttributes      = 0x08000000
)

// Command bytes.
const (
	comQuery       = 0x03
	comStmtPrepare = 0x16
	comInitDB      = 0x02
)

// maxPacketLen is the MySQL maximum single-packet payload; a packet of exactly
// this size signals that the logical packet continues in the next one.
const maxPacketLen = 0xFFFFFF

// maxReassembled caps a reassembled logical packet. Beyond this the packet is
// reported oversize (uninspectable) rather than buffered, bounding memory.
const maxReassembled = 4 << 20 // 4 MiB

// packet is a single logical MySQL protocol packet (16MiB continuations merged).
type packet struct {
	seq      byte
	payload  []byte
	oversize bool // reassembled length exceeded maxReassembled; payload omitted
}

// parsePackets extracts every complete logical packet from buf, merging the
// 16MiB continuation packets MySQL emits for large payloads. aligned reports
// whether buf ends exactly on a (logical) packet boundary; when false the caller
// should buffer more bytes before acting.
func parsePackets(buf []byte) (pkts []packet, consumed int, aligned bool) {
	pos := 0
	for {
		if len(buf)-pos < 4 {
			return pkts, pos, len(buf)-pos == 0 // partial/absent header
		}
		length := packetLen(buf[pos:])
		seq := buf[pos+3]

		if length < maxPacketLen {
			total := 4 + length
			if len(buf)-pos < total {
				return pkts, pos, false // partial payload
			}
			pkts = append(pkts, packet{seq: seq, payload: buf[pos+4 : pos+total]})
			pos += total
			continue
		}

		// 16MiB-split logical packet: concatenate continuations.
		pkt, next, ok := readLogical(buf, pos)
		if !ok {
			return pkts, pos, false // continuation not fully present yet
		}
		pkt.seq = seq
		pkts = append(pkts, pkt)
		pos = next
	}
}

// readLogical reassembles a logical packet starting at a maxPacketLen packet.
// Returns the merged packet, the position after it, and ok=false if the buffer
// does not yet contain the whole logical packet.
func readLogical(buf []byte, pos int) (packet, int, bool) {
	var payload []byte
	oversize := false
	for {
		if len(buf)-pos < 4 {
			return packet{}, pos, false
		}
		length := packetLen(buf[pos:])
		total := 4 + length
		if len(buf)-pos < total {
			return packet{}, pos, false
		}
		if !oversize {
			if len(payload)+length > maxReassembled {
				oversize = true
				payload = nil
			} else {
				payload = append(payload, buf[pos+4:pos+total]...)
			}
		}
		pos += total
		if length < maxPacketLen { // final fragment
			return packet{payload: payload, oversize: oversize}, pos, true
		}
	}
}

func packetLen(b []byte) int {
	return int(uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16)
}

// encodePacket frames a payload with the given sequence id.
func encodePacket(seq byte, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = byte(len(payload))
	out[1] = byte(len(payload) >> 8)
	out[2] = byte(len(payload) >> 16)
	out[3] = seq
	copy(out[4:], payload)
	return out
}

// readLenencInt reads a MySQL length-encoded integer from b, returning the
// value and the number of bytes consumed, or ok=false if truncated.
func readLenencInt(b []byte) (val uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch first := b[0]; {
	case first < 0xfb:
		return uint64(first), 1, true
	case first == 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, true
	case first == 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case first == 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, true
	default:
		// 0xfb (NULL) or 0xff (error/invalid) — treat as unusable here.
		return 0, 1, false
	}
}
