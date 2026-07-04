package charset

import "sort"

// sbTable maps the high half (0x80–0xFF) of a single-byte charset to runes
// (generated in tables_gen.go). 0x00–0x7F is ASCII identity.
type sbTable struct{ hi [128]rune }

// transcodeSingle converts s from a single-byte charset to UTF-8 (ASCII bytes
// pass through; high bytes map via the table).
func transcodeSingle(t *sbTable, s string) []byte {
	out := make([]byte, 0, len(s)+len(s)/4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x80 {
			out = append(out, c)
			continue
		}
		out = appendRune(out, t.hi[c-0x80])
	}
	return out
}

// cjkTable holds sorted single- and double-byte -> rune mappings for one CJK
// charset (generated in tables_gen.go). Lookups use binary search; lead is the
// set of bytes that begin a double-byte sequence, derived once from dKeys.
type cjkTable struct {
	sKeys []byte
	sVals []rune
	dKeys []uint16
	dVals []rune

	leadReady bool
	lead      [256]bool
}

// ensureLead computes the lead-byte set from the double-byte keys on first use.
// The wasm filter is single-threaded (-scheduler=none), so no locking is needed.
func (t *cjkTable) ensureLead() {
	if t.leadReady {
		return
	}
	for _, k := range t.dKeys {
		t.lead[k>>8] = true
	}
	t.leadReady = true
}

func (t *cjkTable) singleRune(b byte) (rune, bool) {
	i := sort.Search(len(t.sKeys), func(i int) bool { return t.sKeys[i] >= b })
	if i < len(t.sKeys) && t.sKeys[i] == b {
		return t.sVals[i], true
	}
	return 0, false
}

func (t *cjkTable) doubleRune(lead, trail byte) (rune, bool) {
	key := uint16(lead)<<8 | uint16(trail)
	i := sort.Search(len(t.dKeys), func(i int) bool { return t.dKeys[i] >= key })
	if i < len(t.dKeys) && t.dKeys[i] == key {
		return t.dVals[i], true
	}
	return 0, false
}

// transcodeCJK converts s from a double-byte CJK charset (GBK/Big5/Shift-JIS) to
// UTF-8. ASCII bytes pass through; a lead byte consumes the next byte as a
// double-byte pair; an unmappable byte becomes U+FFFD so it can't spoof a UTF-8
// rule identifier. The greedy 2-byte-first walk mirrors the x/text decoder the
// tables were generated from (verified in multibyte_test.go).
func transcodeCJK(t *cjkTable, s string) []byte {
	t.ensureLead()
	out := make([]byte, 0, len(s)+len(s)/2)
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			out = append(out, c)
			i++
			continue
		}
		if t.lead[c] && i+1 < len(s) {
			if r, ok := t.doubleRune(c, s[i+1]); ok {
				out = appendRune(out, r)
				i += 2
				continue
			}
		}
		if r, ok := t.singleRune(c); ok {
			out = appendRune(out, r)
			i++
			continue
		}
		out = appendRune(out, 0xFFFD)
		i++
	}
	return out
}
