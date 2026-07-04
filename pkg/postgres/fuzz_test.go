package postgres

import "testing"

// FuzzProcess ensures the PostgreSQL parser never panics on arbitrary frontend
// bytes, in both the startup and command phases, including malformed framing.
func FuzzProcess(f *testing.F) {
	f.Add(buildStartup("u", "db"))
	f.Add(buildQuery("SELECT 1"))
	f.Add(buildParse("s", "DELETE FROM t"))
	f.Add(buildSSLRequest())
	f.Add([]byte{'Q', 0x00, 0x00, 0x00, 0x01})
	f.Add([]byte{0x00, 0x00, 0x00, 0x08})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		startup := &Conn{}
		_ = startup.Process(data)
		cmd := &Conn{phase: phaseCommand}
		_ = cmd.Process(data)
	})
}
