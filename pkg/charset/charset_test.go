package charset

import "testing"

func TestToUTF8String(t *testing.T) {
	cases := []struct {
		name string
		cs   string
		in   string
		want string
	}{
		{"utf8 passthrough", UTF8, "orders", "orders"},
		{"ascii on latin1 is unchanged", CP1252, "orders", "orders"},
		// latin1 é (0xE9) → U+00E9 (0xC3 0xA9)
		{"latin1 e-acute", Latin1, "caf\xe9", "café"},
		{"cp1252 e-acute (0xE9 same as latin1)", CP1252, "caf\xe9", "café"},
		// cp1252 0x80 is the euro sign; latin1 0x80 is the C1 control U+0080
		{"cp1252 euro", CP1252, "p\x80ice", "p€ice"},
		{"latin1 0x80 -> U+0080", Latin1, "p\x80ice", "pice"},
		// GBK is transcoded: 订单 (orders) = 0xB6A9 0xB5A5
		{"gbk orders", GBK, "\xb6\xa9\xb5\xa5", "订单"},
		{"gbk mixed with ascii", GBK, "tbl_\xb6\xa9", "tbl_订"},
		// An untabled/unknown charset passes through unchanged.
		{"unknown passthrough", "iso2022jp", "\xd0\xa5", "\xd0\xa5"},
		{"untabled multibyte passthrough", Multibyte, "\xd0\xa5", "\xd0\xa5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ToUTF8String(tc.cs, tc.in); got != tc.want {
				t.Errorf("ToUTF8String(%q, %q) = %q, want %q", tc.cs, tc.in, got, tc.want)
			}
		})
	}
}

func TestToUTF8NoAllocOnASCII(t *testing.T) {
	// The default hot path (utf8, or any ASCII string) must return the input
	// string identity so no allocation happens.
	s := "select * from orders where id = 1"
	if got := ToUTF8String(UTF8, s); got != s {
		t.Fatalf("utf8 passthrough changed the string")
	}
	if got := ToUTF8String(CP1252, s); got != s {
		t.Fatalf("ascii-on-latin1 should be unchanged")
	}
	if got := ToUTF8String(GBK, s); got != s {
		t.Fatalf("ascii-on-gbk should be unchanged (no transcode for pure ASCII)")
	}
}

func TestMySQLID(t *testing.T) {
	if MySQLID(8) != CP1252 { // latin1_swedish_ci
		t.Errorf("id 8 (latin1) should be cp1252")
	}
	if MySQLID(33) != UTF8 || MySQLID(45) != UTF8 || MySQLID(63) != UTF8 {
		t.Errorf("utf8/utf8mb4/binary should be utf8 passthrough")
	}
	if MySQLID(28) != GBK || MySQLID(87) != GBK || MySQLID(24) != GBK { // gbk, gb2312
		t.Errorf("gbk/gb2312 ids should map to GBK")
	}
	if MySQLID(1) != BIG5 || MySQLID(84) != BIG5 {
		t.Errorf("big5 ids should map to BIG5")
	}
	if MySQLID(13) != SJIS || MySQLID(95) != SJIS { // sjis, cp932
		t.Errorf("sjis/cp932 ids should map to SJIS")
	}
	if MySQLID(19) != Multibyte { // euckr — no table, fail-closed
		t.Errorf("euckr should be the uninspectable multibyte marker")
	}
	// ucs2/utf16/utf32 language-specific collations (102-191) are all multibyte —
	// including the utf32 tail 184-191 (regression: was cut off at 183).
	for _, id := range []byte{102, 120, 128, 170, 184, 191} {
		if MySQLID(id) != Multibyte {
			t.Errorf("collation id %d should be uninspectable multibyte", id)
		}
	}
	// The boundaries must NOT be caught: 192 is utf8_unicode_ci, 224/255 utf8mb4.
	if MySQLID(192) != UTF8 || MySQLID(224) != UTF8 || MySQLID(255) != UTF8 {
		t.Errorf("utf8/utf8mb4 collations (192, 224, 255) must remain utf8 passthrough")
	}
	// Legacy single-byte charsets are transcodable.
	if MySQLID(51) != "cp1251" || MySQLID(9) != "latin2" || MySQLID(7) != "koi8r" || MySQLID(25) != "greek" {
		t.Errorf("single-byte collation ids should map to their charset")
	}
}

func TestFromPGEncodingSingleByte(t *testing.T) {
	want := map[string]string{
		"WIN1251": "cp1251", "WIN1250": "cp1250", "LATIN2": "latin2",
		"ISO_8859_5": "cyrillic", "ISO_8859_7": "greek", "KOI8R": "koi8r",
		"LATIN5": "latin5", "LATIN7": "latin7",
	}
	for enc, cs := range want {
		if got := FromPGEncoding(enc); got != cs {
			t.Errorf("FromPGEncoding(%q) = %q, want %q", enc, got, cs)
		}
	}
}

func TestFromPGEncoding(t *testing.T) {
	for _, v := range []string{"LATIN1", "iso-8859-1"} {
		if FromPGEncoding(v) != Latin1 {
			t.Errorf("%q should be latin1", v)
		}
	}
	if FromPGEncoding("WIN1252") != CP1252 {
		t.Errorf("WIN1252 should be cp1252")
	}
	for _, v := range []string{"UTF8", "utf-8", "SQL_ASCII"} {
		if FromPGEncoding(v) != UTF8 {
			t.Errorf("%q should be utf8", v)
		}
	}
	if FromPGEncoding("GBK") != GBK || FromPGEncoding("BIG5") != BIG5 || FromPGEncoding("SJIS") != SJIS {
		t.Errorf("GBK/BIG5/SJIS should map to their transcodable charsets")
	}
	for _, v := range []string{"EUC_JP", "GB18030", "EUC_KR"} {
		if FromPGEncoding(v) != Multibyte {
			t.Errorf("%q should be the uninspectable multibyte marker", v)
		}
	}
}

func TestUninspectable(t *testing.T) {
	// Untabled multibyte charset + non-ASCII identifier bytes -> uninspectable.
	if !Uninspectable(Multibyte, "SELECT * FROM \xe8\xae\xa2\xe5\x8d\x95") {
		t.Error("non-ASCII under an untabled multibyte charset should be uninspectable")
	}
	// All-ASCII is always inspectable, even under a multibyte charset.
	if Uninspectable(Multibyte, "SELECT * FROM orders") {
		t.Error("all-ASCII input must be inspectable under any charset")
	}
	// Transcodable charsets (latin1/utf8/gbk) are handled by transcoding, not flagged.
	if Uninspectable(Latin1, "caf\xe9") || Uninspectable(UTF8, "café") || Uninspectable(GBK, "\xb6\xa9") {
		t.Error("transcodable charsets must not be flagged uninspectable")
	}
}

func TestFromMySQLSet(t *testing.T) {
	cases := []struct {
		sql  string
		want string
		ok   bool
	}{
		{"SET NAMES latin1", CP1252, true},
		{"SET NAMES 'utf8mb4'", UTF8, true},
		{"set names utf8", UTF8, true},
		{"SET NAMES gbk", GBK, true},
		{"SET CHARACTER SET latin1", CP1252, true},
		{"SELECT 1", "", false},
		{"SET autocommit=1", "", false},
	}
	for _, tc := range cases {
		got, ok := FromMySQLSet(tc.sql)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("FromMySQLSet(%q) = (%q,%v), want (%q,%v)", tc.sql, got, ok, tc.want, tc.ok)
		}
	}
}

func TestFromPGSet(t *testing.T) {
	cases := []struct {
		sql  string
		want string
		ok   bool
	}{
		{"SET client_encoding TO 'LATIN1'", Latin1, true},
		{"SET client_encoding = 'UTF8'", UTF8, true},
		{"SET NAMES 'latin1'", Latin1, true},
		{"SELECT 1", "", false},
	}
	for _, tc := range cases {
		got, ok := FromPGSet(tc.sql)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("FromPGSet(%q) = (%q,%v), want (%q,%v)", tc.sql, got, ok, tc.want, tc.ok)
		}
	}
}
