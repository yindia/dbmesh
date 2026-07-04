package charset

// These tests verify the generated tables + transcodeCJK against the reference
// golang.org/x/text decoders the tables were generated from. They run on the host
// only (TinyGo never compiles tests), so importing x/text here is fine.

import (
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

var cjkCases = []struct {
	name string
	cs   string
	enc  encoding.Encoding
}{
	{"gbk", GBK, simplifiedchinese.GBK},
	{"big5", BIG5, traditionalchinese.Big5},
	{"sjis", SJIS, japanese.ShiftJIS},
}

// TestCJKAllValidPairsMatchXText is the strong proof: for every lead/trail byte
// pair that x/text decodes to a single real character, transcodeCJK must produce
// the identical UTF-8 — across all ~48k mappings in the three tables.
func TestCJKAllValidPairsMatchXText(t *testing.T) {
	for _, tc := range cjkCases {
		mismatches := 0
		for lead := 0x81; lead <= 0xFE; lead++ {
			for trail := 0x00; trail <= 0xFF; trail++ {
				b := string([]byte{byte(lead), byte(trail)})
				dec, err := tc.enc.NewDecoder().String(b)
				if err != nil {
					continue
				}
				rs := []rune(dec)
				if len(rs) != 1 || rs[0] == 0xFFFD {
					continue // only compare genuine single-char double-byte pairs
				}
				if got := ToUTF8String(tc.cs, b); got != dec {
					if mismatches < 5 {
						t.Errorf("%s pair %02x%02x: got %q, x/text %q", tc.name, lead, trail, got, dec)
					}
					mismatches++
				}
			}
		}
		if mismatches > 0 {
			t.Errorf("%s: %d valid-pair mismatches vs x/text", tc.name, mismatches)
		}
	}
}

// TestSingleByteMatchesXText verifies every high byte (0x80–0xFF) of each
// single-byte charset transcodes identically to the reference charmap decoder.
func TestSingleByteMatchesXText(t *testing.T) {
	cases := []struct {
		cs string
		cm *charmap.Charmap
	}{
		{"latin2", charmap.ISO8859_2}, {"latin5", charmap.ISO8859_9},
		{"latin7", charmap.ISO8859_13}, {"greek", charmap.ISO8859_7},
		{"hebrew", charmap.ISO8859_8}, {"cyrillic", charmap.ISO8859_5},
		{"cp1250", charmap.Windows1250}, {"cp1251", charmap.Windows1251},
		{"cp1256", charmap.Windows1256}, {"cp1257", charmap.Windows1257},
		{"koi8r", charmap.KOI8R}, {"koi8u", charmap.KOI8U},
	}
	for _, tc := range cases {
		for b := 0x80; b <= 0xFF; b++ {
			in := string([]byte{byte(b)})
			want, err := tc.cm.NewDecoder().String(in)
			if err != nil {
				continue // undefined byte; skip
			}
			if got := ToUTF8String(tc.cs, in); got != want {
				t.Errorf("%s byte %#x: got %q, x/text %q", tc.cs, b, got, want)
			}
		}
	}
}

// TestCyrillicIdentifierRoundTrip confirms a real Cyrillic table name under
// Windows-1251 matches after transcoding.
func TestCyrillicIdentifierRoundTrip(t *testing.T) {
	enc, err := charmap.Windows1251.NewEncoder().String("заказы") // "orders" (ru)
	if err != nil {
		t.Fatal(err)
	}
	if got := ToUTF8String("cp1251", enc); got != "заказы" {
		t.Fatalf("cp1251 transcode = %q, want заказы", got)
	}
}

// TestCJKRealIdentifiersRoundTrip encodes realistic CJK identifiers into each
// charset via x/text, then confirms the filter's transcode reproduces exactly
// what x/text decodes back — i.e. mixed ASCII+CJK table names match end to end.
func TestCJKRealIdentifiersRoundTrip(t *testing.T) {
	samples := []string{
		"订单", "用户表", "café_订单", "employees", "user_订单_2024",
		"顧客", "商品マスタ", "テスト", "資料表", "會員",
	}
	for _, tc := range cjkCases {
		for _, s := range samples {
			enc, err := tc.enc.NewEncoder().String(s)
			if err != nil {
				continue // not representable in this charset — skip
			}
			want, err := tc.enc.NewDecoder().String(enc)
			if err != nil {
				continue
			}
			if got := ToUTF8String(tc.cs, enc); got != want {
				t.Errorf("%s %q: transcode=%q, x/text decode=%q", tc.name, s, got, want)
			}
		}
	}
}
