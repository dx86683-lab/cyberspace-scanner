package crawler

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/encoding/unicode"
)

// trimTrailingIncompleteUTF8 strips up to 3 trailing truncated UTF-8 continuation bytes
// (common when HTTP response bodies are capped at 128 KiB mid-character).
func trimTrailingIncompleteUTF8(b []byte) []byte {
	n := len(b)
	for drop := 1; drop <= 3 && drop < n; drop++ {
		if utf8.Valid(b[:n-drop]) {
			return b[:n-drop]
		}
	}
	return b
}

// decodeSafe decodes raw with enc, retrying after stripping 1-3 truncated trailing bytes
// when a CJK multi-byte sequence was split at a 128 KiB LimitReader boundary.
func decodeSafe(enc encoding.Encoding, raw []byte) ([]byte, bool) {
	if dec, err := enc.NewDecoder().Bytes(raw); err == nil && utf8.Valid(dec) {
		return dec, true
	}
	for drop := 1; drop <= 3 && drop < len(raw); drop++ {
		if dec, err := enc.NewDecoder().Bytes(raw[:len(raw)-drop]); err == nil && utf8.Valid(dec) {
			return dec, true
		}
	}
	return nil, false
}

// DecodeHTMLToUTF8 detects the character encoding from HTTP Content-Type, HTML <meta> tags,
// BOM, and GB18030 byte heuristics, and decodes non-UTF-8 pages cleanly into UTF-8 while safely
// handling truncated 128 KiB multi-byte boundaries (preventing UTF-8->GB18030 mojibake).
func DecodeHTMLToUTF8(contentType string, raw []byte) ([]byte, string) {
	if len(raw) == 0 {
		return raw, "utf-8"
	}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		raw = raw[3:]
	}
	if bytes.HasPrefix(raw, []byte{0xff, 0xfe}) {
		if dec, ok := decodeSafe(unicode.UTF16(unicode.LittleEndian, unicode.UseBOM), raw); ok {
			return dec, "utf-16le"
		}
	}
	if bytes.HasPrefix(raw, []byte{0xfe, 0xff}) {
		if dec, ok := decodeSafe(unicode.UTF16(unicode.BigEndian, unicode.UseBOM), raw); ok {
			return dec, "utf-16be"
		}
	}

	declared := detectDeclaredCharset(contentType, raw)
	if declared != "" && declared != "utf-8" && declared != "utf8" {
		if enc := lookupEncoding(declared); enc != nil {
			if dec, ok := decodeSafe(enc, raw); ok {
				return dec, declared
			}
		}
	}

	// Check UTF-8 validity AFTER trimming up to 3 trailing truncated bytes from LimitReader cap.
	trimmed := trimTrailingIncompleteUTF8(raw)
	if utf8.Valid(trimmed) {
		if declared == "" {
			declared = "utf-8"
		}
		return trimmed, declared
	}

	// If explicitly declared UTF-8 with minor invalid bytes, sanitize via ToValidUTF8 rather than mangling as GB18030.
	if declared == "utf-8" {
		return bytes.ToValidUTF8(trimmed, []byte("\ufffd")), "utf-8"
	}

	// Heuristic fallback for undeclared Chinese GBK/GB18030 pages.
	if looksLikeGB18030(raw) {
		if dec, ok := decodeSafe(simplifiedchinese.GB18030, raw); ok {
			return dec, "gb18030"
		}
	}
	if dec, ok := decodeSafe(charmap.Windows1252, raw); ok {
		return dec, "windows-1252"
	}
	return bytes.ToValidUTF8(trimmed, []byte("\ufffd")), "utf-8"
}

func detectDeclaredCharset(contentType string, body []byte) string {
	if m := reMetaCharset.FindStringSubmatch(contentType); len(m) > 1 {
		return normalizeCharsetName(m[1])
	}
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	// Only inspect actual <meta ...> tags so JS/URL query strings containing "charset=" don't mislead detection.
	for _, tag := range reMetaTag.FindAll(head, 32) {
		if m := reMetaCharset.FindSubmatch(tag); len(m) > 1 {
			return normalizeCharsetName(string(m[1]))
		}
	}
	return ""
}

func normalizeCharsetName(cs string) string {
	s := strings.ToLower(strings.TrimSpace(cs))
	s = strings.Trim(s, `"' ;`)
	switch s {
	case "utf8", "utf-8":
		return "utf-8"
	case "gb2312", "gbk", "x-gbk", "cp936", "ms936", "csgb2312":
		return "gbk"
	case "gb18030", "gb-18030":
		return "gb18030"
	case "big5", "big-5", "csbig5", "cp950":
		return "big5"
	case "shift_jis", "shift-jis", "sjis", "ms932", "cp932", "x-sjis":
		return "shift_jis"
	case "euc-jp", "eucjp":
		return "euc-jp"
	case "euc-kr", "euckr", "ks_c_5601-1987", "cp949":
		return "euc-kr"
	case "iso-8859-1", "latin1", "latin-1", "windows-1252", "cp1252":
		return "windows-1252"
	}
	return s
}

func lookupEncoding(name string) encoding.Encoding {
	switch name {
	case "gbk", "gb18030":
		return simplifiedchinese.GB18030
	case "big5":
		return traditionalchinese.Big5
	case "shift_jis":
		return japanese.ShiftJIS
	case "euc-jp":
		return japanese.EUCJP
	case "euc-kr":
		return korean.EUCKR
	case "windows-1252":
		return charmap.Windows1252
	default:
		return nil
	}
}

func looksLikeGB18030(raw []byte) bool {
	limit := len(raw)
	if limit > 8192 {
		limit = 8192
	}
	highPairs := 0
	badHigh := 0
	for i := 0; i < limit; i++ {
		b := raw[i]
		if b < 0x80 {
			continue
		}
		if b >= 0x81 && b <= 0xfe && i+1 < limit {
			b2 := raw[i+1]
			if (b2 >= 0x40 && b2 <= 0x7e) || (b2 >= 0x80 && b2 <= 0xfe) {
				highPairs++
				i++
				continue
			}
		}
		badHigh++
	}
	return highPairs >= 2 && highPairs > badHigh*2
}
