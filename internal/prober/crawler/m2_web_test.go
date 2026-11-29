package crawler

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestDecodeHTMLToUTF8GBKAndHeuristic(t *testing.T) {
	src := "<html><head><meta charset='gb2312'><title>政务安全运维管理平台</title></head><body>京ICP备2024012345号-1</body></html>"
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(src))
	if err != nil {
		t.Fatalf("encode gbk: %v", err)
	}

	// Declared meta charset=gb2312
	dec, cs := DecodeHTMLToUTF8("text/html", gbkBytes)
	if cs != "gbk" {
		t.Fatalf("charset = %q, want gbk", cs)
	}
	if title := ExtractTitle(dec); title != "政务安全运维管理平台" {
		t.Fatalf("decoded title = %q, want 政务安全运维管理平台", title)
	}
	if icp := ExtractICP(dec); icp != "京ICP备2024012345号-1" {
		t.Fatalf("extracted ICP = %q, want 京ICP备2024012345号-1", icp)
	}

	// Undeclared GBK heuristic detection (no header, no meta tag)
	undeclared := "<html><title>中国电网工控网关登录系统</title></html>"
	rawUndec, _ := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(undeclared))
	dec2, cs2 := DecodeHTMLToUTF8("", rawUndec)
	if cs2 != "gb18030" {
		t.Fatalf("heuristic charset = %q, want gb18030", cs2)
	}
	if title := ExtractTitle(dec2); title != "中国电网工控网关登录系统" {
		t.Fatalf("heuristic title = %q", title)
	}
}

func TestDOMSimHashAndFaviconPHashSimilarity(t *testing.T) {
	pageA := []byte(`<html><head><title>Admin Login</title></head><body><div class="login-box"><form id="auth"><input name="csrf" value="111111"/><input name="user"/><button>Sign In</button></form></div><footer>Corp v1.0</footer></body></html>`)
	pageB := []byte(`<html><head><title>Admin Login</title></head><body><div class="login-box"><form id="auth"><input name="csrf" value="999999"/><input name="user"/><button>Sign In</button></form></div><footer>Corp v1.1</footer></body></html>`)
	pageDiff := []byte(`<html><body><table><tr><td>Completely unrelated catalog listing 1 2 3 4 5 6 7 8 9</td></tr></table><ul><li>alpha</li><li>beta</li><li>gamma</li></ul></body></html>`)

	hA := ComputeDOMSimHash(pageA)
	hB := ComputeDOMSimHash(pageB)
	hD := ComputeDOMSimHash(pageDiff)
	if len(hA) != 16 || len(hB) != 16 {
		t.Fatalf("invalid simhash length: %q %q", hA, hB)
	}
	dSame := HammingDistanceHex(hA, hB)
	dDiff := HammingDistanceHex(hA, hD)
	if dSame < 0 || dSame > 6 {
		t.Fatalf("similar pages should have small SimHash Hamming distance, got %d (A=%s B=%s)", dSame, hA, hB)
	}
	if dDiff <= dSame {
		t.Fatalf("unrelated page should have larger Hamming distance: same=%d diff=%d", dSame, dDiff)
	}

	// Generate two visually identical gradient PNG favicons at 16x16 and 32x32
	makeGradPNG := func(size int) []byte {
		im := image.NewNRGBA(image.Rect(0, 0, size, size))
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				v := uint8((x * 255) / size)
				if y >= size/2 {
					v = 255 - v
				}
				im.SetNRGBA(x, y, color.NRGBA{R: v, G: v, B: v, A: 255})
			}
		}
		var b bytes.Buffer
		_ = png.Encode(&b, im)
		return b.Bytes()
	}
	p16 := ComputeFaviconPHash(makeGradPNG(16))
	p32 := ComputeFaviconPHash(makeGradPNG(32))
	if len(p16) != 16 || len(p32) != 16 {
		t.Fatalf("invalid favicon phash: %q %q", p16, p32)
	}
	if dist := HammingDistanceHex(p16, p32); dist < 0 || dist > 4 {
		t.Fatalf("resized identical favicons should have pHash distance <= 4, got %d (%s vs %s)", dist, p16, p32)
	}
}
