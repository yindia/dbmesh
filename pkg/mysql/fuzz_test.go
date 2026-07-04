package mysql

import "testing"

// FuzzProcess ensures the MySQL parser never panics on arbitrary downstream
// bytes (post-handshake command phase), including malformed framing/packets.
func FuzzProcess(f *testing.F) {
	f.Add(comQueryPacket("SELECT 1", false))
	f.Add(comQueryPacket("DROP TABLE x", true))
	f.Add(encodePacket(0, []byte{comInitDB}))
	f.Add([]byte{0xff, 0xff, 0xff, 0x00})
	f.Add([]byte{0x01, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		c := &Conn{handshakeParsed: true, authComplete: true}
		_ = c.Process(data)
		// Also exercise the handshake + upstream paths.
		c2 := &Conn{}
		_ = c2.Process(data)
		_, _ = c2.ProcessUpstream(data)
	})
}

// FuzzExtractQuery ensures COM_QUERY parameter decoding never panics.
func FuzzExtractQuery(f *testing.F) {
	f.Add([]byte{comQuery, 0x01, 0x01, 0x00, 0x01, 0x03, 0x00, 0x02, 'i', 'd', 1, 2, 3, 4}, uint32(clientQueryAttributes))
	f.Add([]byte{comQuery}, uint32(0))
	f.Fuzz(func(t *testing.T, payload []byte, caps uint32) {
		if len(payload) == 0 {
			return
		}
		_, _ = extractQuery(payload, caps)
	})
}
