// Package charset transcodes MySQL/PostgreSQL identifier bytes from a
// connection's declared client charset into UTF-8, so table/user/database names
// sent under a non-UTF-8 charset still match UTF-8 rule strings.
//
// It is intentionally tiny and TinyGo-safe (no golang.org/x/text, which does not
// compile under TinyGo). Only single-byte Latin charsets need transcoding:
// UTF-8/ASCII pass through unchanged, and multibyte charsets (gbk, big5, sjis…)
// pass through best-effort. Passthrough is not a security regression — the
// dangerous multibyte backslash-smuggling case is handled by the MySQL sql_mode
// fail-closed double-lexing in package sqlmeta.
package charset

import "strings"

// Canonical charset names used internally.
const (
	UTF8   = "utf8"   // includes utf8mb4 / ascii / binary — all ASCII-superset UTF-8
	Latin1 = "latin1" // ISO-8859-1: 0x80–0xFF map to U+0080–U+00FF
	CP1252 = "cp1252" // Windows-1252 — MySQL's "latin1" is actually this
	GBK    = "gbk"    // GBK / GB2312 (transcoded via tables_gen.go)
	BIG5   = "big5"   // Big5 (transcoded)
	SJIS   = "sjis"   // Shift-JIS / CP932 (transcoded)
	// Multibyte marks a recognized multibyte charset we do NOT have tables for
	// (EUC-*, GB18030, UCS-2/UTF-16/32): non-ASCII under it is uninspectable.
	Multibyte = "multibyte"
)

// sbTables routes a canonical single-byte charset name to its generated table.
var sbTables = map[string]*sbTable{
	"latin2": sbLatin2, "latin5": sbLatin5, "latin7": sbLatin7,
	"greek": sbGreek, "hebrew": sbHebrew, "cyrillic": sbCyrillic,
	"cp1250": sbCP1250, "cp1251": sbCP1251, "cp1256": sbCP1256, "cp1257": sbCP1257,
	"koi8r": sbKOI8R, "koi8u": sbKOI8U,
}

// passthrough reports charsets left byte-for-byte: already UTF-8/ASCII, or a
// recognized multibyte charset we don't transcode.
func passthrough(name string) bool {
	switch name {
	case Latin1, CP1252, GBK, BIG5, SJIS:
		return false // transcodable
	}
	return sbTables[name] == nil
}

// Uninspectable reports that identifiers in s cannot be reliably matched under
// this charset — true only for a multibyte charset we don't transcode when s
// actually contains non-ASCII bytes. Such input should be treated as
// uninspectable (governed by fail_mode) rather than silently mismatched against
// UTF-8 rule strings. All-ASCII input under any charset is always inspectable.
func Uninspectable(name, s string) bool {
	return name == Multibyte && !isASCII(s)
}

// ToUTF8String returns s transcoded from the named charset to UTF-8. For a
// pass-through charset OR an all-ASCII string it returns s unchanged with no
// allocation — so the default (UTF-8/ASCII) hot path costs only a byte scan.
func ToUTF8String(name, s string) string {
	if passthrough(name) || isASCII(s) {
		return s
	}
	switch name {
	case GBK:
		return string(transcodeCJK(gbkTable, s))
	case BIG5:
		return string(transcodeCJK(big5Table, s))
	case SJIS:
		return string(transcodeCJK(sjisTable, s))
	}
	if t := sbTables[name]; t != nil {
		return string(transcodeSingle(t, s))
	}
	return string(transcode(name, s)) // latin1 / cp1252
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func transcode(name, s string) []byte {
	out := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x80 {
			out = append(out, c)
			continue
		}
		r := rune(c) // ISO-8859-1 identity for 0x80–0xFF
		if name == CP1252 && c < 0xA0 {
			if m := cp1252[c-0x80]; m != 0 {
				r = m
			}
		}
		out = appendRune(out, r)
	}
	return out
}

func appendRune(dst []byte, r rune) []byte {
	switch {
	case r < 0x80:
		return append(dst, byte(r))
	case r < 0x800:
		return append(dst, byte(0xC0|r>>6), byte(0x80|r&0x3F))
	case r < 0x10000:
		return append(dst, byte(0xE0|r>>12), byte(0x80|(r>>6)&0x3F), byte(0x80|r&0x3F))
	default: // supplementary plane (U+10000–U+10FFFF): 4-byte UTF-8
		return append(dst, byte(0xF0|r>>18), byte(0x80|(r>>12)&0x3F),
			byte(0x80|(r>>6)&0x3F), byte(0x80|r&0x3F))
	}
}

// cp1252 maps Windows-1252 bytes 0x80–0x9F to Unicode (0xA0–0xFF equal Latin-1,
// handled by the rune(c) identity). A 0 entry is an undefined slot → Latin-1
// identity fallback.
var cp1252 = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, // 80–87
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0, // 88–8F
	0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, // 90–97 (90 undefined→identity)
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178, // 98–9F
}

// mysqlMultibyte is the set of MySQL charset/collation ids for multibyte charsets
// we recognize but have NO transcoding table for (EUC-*, GB18030, UCS-2/UTF-16/32)
// — non-ASCII identifiers under them are flagged uninspectable (fail_mode). The
// table-backed charsets (GBK/Big5/Shift-JIS) are handled by MySQLID's switch.
var mysqlMultibyte = map[byte]bool{
	12: true, 91: true, // ujis (euc-jp)
	19: true, 85: true, // euckr
	97: true, 98: true, // eucjpms
	248: true, 249: true, 250: true, // gb18030
	35: true, 90: true, // ucs2
	54: true, 55: true, 101: true, // utf16
	56: true, 62: true, // utf16le
	60: true, 61: true, 160: true, // utf32
}

// MySQLID maps a MySQL charset/collation id (the handshake charset byte) to a
// canonical name: latin1 family -> cp1252; GBK/GB2312/Big5/Shift-JIS/CP932 ->
// their transcodable charset; other recognized multibyte -> the uninspectable
// marker; everything else (utf8/utf8mb4/ascii/binary) -> utf8 passthrough.
func MySQLID(id byte) string {
	switch id {
	case 5, 8, 15, 31, 47, 48, 49, 94: // latin1_* collations
		return CP1252
	case 28, 87, 24, 86: // gbk, gb2312 (subset with GBK-compatible layout)
		return GBK
	case 1, 84: // big5
		return BIG5
	case 13, 88, 95, 96: // sjis, cp932 (MS Shift-JIS)
		return SJIS
	// Legacy single-byte charsets (stable MySQL collation ids; none overlap
	// utf8/utf8mb4/latin1/CJK — verified).
	case 2, 9, 21, 27, 77: // latin2 (ISO-8859-2)
		return "latin2"
	case 30, 78: // latin5 (ISO-8859-9, Turkish)
		return "latin5"
	case 20, 41, 42, 79: // latin7 (ISO-8859-13, Baltic)
		return "latin7"
	case 25, 70: // greek (ISO-8859-7)
		return "greek"
	case 16, 71: // hebrew (ISO-8859-8)
		return "hebrew"
	case 7, 74: // koi8r
		return "koi8r"
	case 22, 75: // koi8u
		return "koi8u"
	case 26, 34, 44, 66, 99: // cp1250
		return "cp1250"
	case 14, 23, 50, 51, 52: // cp1251
		return "cp1251"
	case 57, 67: // cp1256
		return "cp1256"
	case 29, 58, 59: // cp1257
		return "cp1257"
	}
	// utf16 (102-127), ucs2 (128-159), utf32 (161-183) language-specific unicode
	// collations — all multibyte, no transcode table. (utf8/utf8mb4 collations live
	// outside this range: 33/45/46/76/83/192-215/223-247/255.)
	if (id >= 102 && id <= 159) || (id >= 161 && id <= 183) {
		return Multibyte
	}
	if mysqlMultibyte[id] {
		return Multibyte
	}
	return UTF8
}

// FromPGEncoding maps a PostgreSQL client_encoding value to a canonical name.
func FromPGEncoding(v string) string {
	switch strings.ToUpper(v) {
	case "LATIN1", "ISO8859-1", "ISO-8859-1", "ISO88591":
		return Latin1
	case "WIN1252", "WINDOWS-1252", "CP1252":
		return CP1252
	case "GBK":
		return GBK
	case "BIG5":
		return BIG5
	case "SJIS", "SHIFT_JIS_2004":
		return SJIS
	case "LATIN2", "ISO8859-2", "ISO_8859_2":
		return "latin2"
	case "LATIN5", "ISO8859-9", "ISO_8859_9":
		return "latin5"
	case "LATIN7", "ISO8859-13", "ISO_8859_13":
		return "latin7"
	case "ISO_8859_5", "ISO8859-5":
		return "cyrillic"
	case "ISO_8859_7", "ISO8859-7":
		return "greek"
	case "ISO_8859_8", "ISO8859-8":
		return "hebrew"
	case "WIN1250", "WINDOWS-1250", "CP1250":
		return "cp1250"
	case "WIN1251", "WINDOWS-1251", "CP1251":
		return "cp1251"
	case "WIN1256", "WINDOWS-1256", "CP1256":
		return "cp1256"
	case "WIN1257", "WINDOWS-1257", "CP1257":
		return "cp1257"
	case "KOI8R", "KOI8-R", "KOI8":
		return "koi8r"
	case "KOI8U", "KOI8-U":
		return "koi8u"
	case "EUC_CN", "EUC_JP", "EUC_JIS_2004", "EUC_KR", "EUC_TW",
		"GB18030", "JOHAB", "UHC", "MULE_INTERNAL":
		return Multibyte
	default:
		return UTF8 // UTF8, SQL_ASCII, and single-byte charsets without a table
	}
}

// mysqlName maps a MySQL charset *name* (from SET NAMES / SET CHARACTER SET) to a
// canonical name.
func mysqlName(name string) string {
	switch strings.ToLower(name) {
	case "latin1":
		return CP1252
	case "gbk", "gb2312":
		return GBK
	case "big5":
		return BIG5
	case "sjis", "cp932":
		return SJIS
	case "latin2":
		return "latin2"
	case "latin5":
		return "latin5"
	case "latin7":
		return "latin7"
	case "greek":
		return "greek"
	case "hebrew":
		return "hebrew"
	case "cp1250":
		return "cp1250"
	case "cp1251":
		return "cp1251"
	case "cp1256":
		return "cp1256"
	case "cp1257":
		return "cp1257"
	case "koi8r":
		return "koi8r"
	case "koi8u":
		return "koi8u"
	case "ujis", "eucjpms", "euckr", "gb18030", "ucs2", "utf16", "utf16le", "utf32":
		return Multibyte
	}
	return UTF8
}

// FromMySQLSet recognizes "SET NAMES <cs>" and "SET CHARACTER SET <cs>" and
// returns the resulting canonical charset. ok is false when sql is not one of
// these (leave the current charset unchanged).
func FromMySQLSet(sql string) (string, bool) {
	f := strings.Fields(sql)
	if len(f) < 3 || !strings.EqualFold(f[0], "SET") {
		return "", false
	}
	if strings.EqualFold(f[1], "NAMES") {
		return mysqlName(unquote(f[2])), true
	}
	if strings.EqualFold(f[1], "CHARACTER") && len(f) >= 4 && strings.EqualFold(f[2], "SET") {
		return mysqlName(unquote(f[3])), true
	}
	return "", false
}

// FromPGSet recognizes "SET client_encoding [TO|=] <enc>" and "SET NAMES <enc>"
// (space-separated forms). ok is false when sql is not one of these.
func FromPGSet(sql string) (string, bool) {
	f := strings.Fields(sql)
	if len(f) < 3 || !strings.EqualFold(f[0], "SET") {
		return "", false
	}
	if strings.EqualFold(f[1], "NAMES") {
		return FromPGEncoding(unquote(f[2])), true
	}
	if strings.EqualFold(f[1], "CLIENT_ENCODING") && len(f) >= 4 &&
		(strings.EqualFold(f[2], "TO") || f[2] == "=") {
		return FromPGEncoding(unquote(f[3])), true
	}
	return "", false
}

// unquote strips surrounding quotes and trailing statement punctuation.
func unquote(s string) string {
	s = strings.TrimRight(s, ";, \t")
	s = strings.Trim(s, "'\"`")
	return s
}
