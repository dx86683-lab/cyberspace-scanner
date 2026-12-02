package crawler

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math/bits"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reICPMain   = regexp.MustCompile(`([京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]ICP[备证]\d{6,10}号(?:-\d+)?|[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-Z]\d-\d{6,10})`)
	rePSBRecord = regexp.MustCompile(`([京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]公网安备\s*\d{10,16}号)`)
	reDOMToken  = regexp.MustCompile(`(?is)<(/?[a-z][a-z0-9]*)([^>]*)>`)
	reAttrClass = regexp.MustCompile(`(?is)\b(?:id|class)=["']([^"']{1,64})["']`)
	reStripTag  = regexp.MustCompile(`(?is)<(?:script|style)[^>]*>.*?</(?:script|style)>|<[^>]+>`)
)

// ExtractICP extracts Chinese MIIT ICP license or Public Security filing numbers from UTF-8 HTML.
func ExtractICP(bodyUTF8 []byte) string {
	if len(bodyUTF8) == 0 {
		return ""
	}
	// ICP footers typically sit at the tail of the page; scan up to 64 KiB cleanly.
	sample := bodyUTF8
	if len(sample) > 65536 {
		// Check both head (first 16 KiB) and tail (last 48 KiB)
		joined := make([]byte, 0, 65536)
		joined = append(joined, sample[:16384]...)
		joined = append(joined, '\n')
		joined = append(joined, sample[len(sample)-49151:]...)
		sample = joined
	}
	if m := reICPMain.FindSubmatch(sample); len(m) > 1 {
		return strings.TrimSpace(string(m[1]))
	}
	if m := rePSBRecord.FindSubmatch(sample); len(m) > 1 {
		return strings.Join(strings.Fields(string(m[1])), "")
	}
	return ""
}

// ComputeDOMSimHash computes a 64-bit fuzzy structural SimHash (16-char hex) combining
// HTML tag bigrams, structural id/class tokens, and normalized visible text shingles.
// Pages sharing the same framework/phishing kit/template have small Hamming distance (<= 6).
func ComputeDOMSimHash(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sample := body
	if len(sample) > 65536 {
		sample = sample[:65536]
	}

	var weights [64]int
	featureCount := 0
	addFeature := func(tok string, w int) {
		v := sipHash24Str(tok)
		for bit := 0; bit < 64; bit++ {
			if (v & (uint64(1) << bit)) != 0 {
				weights[bit] += w
			} else {
				weights[bit] -= w
			}
		}
		featureCount++
	}

	// 1. Structural tag bigrams + id/class names (weight 3)
	matches := reDOMToken.FindAllSubmatch(sample, 512)
	prevTag := ""
	for _, m := range matches {
		tag := strings.ToLower(string(m[1]))
		if prevTag != "" {
			addFeature("t:"+prevTag+">"+tag, 3)
		}
		prevTag = tag
		if len(m[2]) > 0 {
			if cm := reAttrClass.FindSubmatch(m[2]); len(cm) > 1 {
				for _, cls := range strings.Fields(strings.ToLower(string(cm[1]))) {
					if len(cls) >= 2 && len(cls) <= 32 {
						addFeature("c:"+cls, 2)
					}
				}
			}
		}
	}

	// 2. Visible text 3-word shingles (weight 1)
	plain := reStripTag.ReplaceAll(sample, []byte(" "))
	words := strings.Fields(strings.ToLower(string(plain)))
	if len(words) > 256 {
		words = words[:256]
	}
	for i := 0; i+2 < len(words); i++ {
		addFeature("w:"+words[i]+" "+words[i+1]+" "+words[i+2], 1)
	}

	if featureCount == 0 {
		return ""
	}
	var hash uint64
	for bit := 0; bit < 64; bit++ {
		if weights[bit] > 0 {
			hash |= uint64(1) << bit
		}
	}
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], hash)
	return hex.EncodeToString(out[:])
}

// ComputeFaviconPHash computes a 64-bit perceptual difference hash (dHash, 16-char hex)
// for PNG, JPEG, GIF, and Windows ICO favicons for visual icon similarity clustering.
func ComputeFaviconPHash(rawIcon []byte) string {
	if len(rawIcon) < 8 {
		return ""
	}
	img, err := decodeIconImage(rawIcon)
	if err != nil || img == nil {
		return ""
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return ""
	}

	// Downsample into a 9x8 luminance grid using area-averaged sampling (pure Go, 0 external deps).
	var grid [8][9]uint32
	for gy := 0; gy < 8; gy++ {
		y0 := b.Min.Y + (gy*h)/8
		y1 := b.Min.Y + ((gy+1)*h)/8
		if y1 <= y0 {
			y1 = y0 + 1
		}
		if y1 > b.Max.Y {
			y1 = b.Max.Y
		}
		for gx := 0; gx < 9; gx++ {
			x0 := b.Min.X + (gx*w)/9
			x1 := b.Min.X + ((gx+1)*w)/9
			if x1 <= x0 {
				x1 = x0 + 1
			}
			if x1 > b.Max.X {
				x1 = b.Max.X
			}
			var sum uint64
			var cnt uint64
			for y := y0; y < y1; y++ {
				for x := x0; x < x1; x++ {
					r, g, bl, _ := img.At(x, y).RGBA()
					// ITU-R BT.601 luminance
					lum := (299*uint64(r) + 587*uint64(g) + 114*uint64(bl)) / 1000
					sum += lum
					cnt++
				}
			}
			if cnt > 0 {
				grid[gy][gx] = uint32(sum / cnt)
			}
		}
	}

	var dhash uint64
	bit := 0
	for gy := 0; gy < 8; gy++ {
		for gx := 0; gx < 8; gx++ {
			if grid[gy][gx] > grid[gy][gx+1] {
				dhash |= uint64(1) << bit
			}
			bit++
		}
	}
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], dhash)
	return hex.EncodeToString(out[:])
}

// HammingDistanceHex returns the bit-level Hamming distance between two 16-char hex 64-bit hashes (-1 on error).
func HammingDistanceHex(a, b string) int {
	va, err1 := strconv.ParseUint(strings.TrimSpace(a), 16, 64)
	vb, err2 := strconv.ParseUint(strings.TrimSpace(b), 16, 64)
	if err1 != nil || err2 != nil {
		return -1
	}
	return bits.OnesCount64(va ^ vb)
}

// sipHash24Str computes a deterministic 64-bit SipHash-2-4 digest with superior bit-avalanche
// compared to FNV-1a for short HTML tag bigram tokens in DOM SimHash.
func sipHash24Str(s string) uint64 {
	const (
		k0 uint64 = 0x736f6d6570736575 ^ 0x0706050403020100
		k1 uint64 = 0x646f72616e646f6d ^ 0x0f0e0d0c0b0a0908
		k2 uint64 = 0x6c7967656e657261 ^ 0x0706050403020100
		k3 uint64 = 0x7465646279746573 ^ 0x0f0e0d0c0b0a0908
	)
	v0, v1, v2, v3 := k0, k1, k2, k3
	sipRound := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13) ^ v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16) ^ v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21) ^ v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17) ^ v2
		v2 = bits.RotateLeft64(v2, 32)
	}
	n := len(s)
	i := 0
	for ; i+8 <= n; i += 8 {
		m := uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24 |
			uint64(s[i+4])<<32 | uint64(s[i+5])<<40 | uint64(s[i+6])<<48 | uint64(s[i+7])<<56
		v3 ^= m
		sipRound()
		sipRound()
		v0 ^= m
	}
	b := uint64(n) << 56
	for rem := n - i - 1; rem >= 0; rem-- {
		b |= uint64(s[i+rem]) << (uint(rem) * 8)
	}
	v3 ^= b
	sipRound()
	sipRound()
	v0 ^= b
	v2 ^= 0xff
	sipRound()
	sipRound()
	sipRound()
	sipRound()
	return v0 ^ v1 ^ v2 ^ v3
}

const (
	maxIconDim    = 1024
	maxIconPixels = 1024 * 1024
)

func safeDecodeImage(raw []byte) (image.Image, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxIconDim || cfg.Height > maxIconDim ||
		int64(cfg.Width)*int64(cfg.Height) > maxIconPixels {
		return nil, fmt.Errorf("icon dimensions %dx%d exceed safety cap", cfg.Width, cfg.Height)
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	return img, err
}

func decodeIconImage(raw []byte) (image.Image, error) {
	// Standard PNG / JPEG / GIF first (guarded by DecodeConfig against decompression bombs)
	if img, err := safeDecodeImage(raw); err == nil {
		return img, nil
	}
	// Windows ICO container: 00 00 01 00 <count:u16le>
	if len(raw) >= 22 && raw[0] == 0x00 && raw[1] == 0x00 && raw[2] == 0x01 && raw[3] == 0x00 {
		count := int(binary.LittleEndian.Uint16(raw[4:6]))
		if count > 32 {
			count = 32
		}
		var bestImg image.Image
		bestArea := 0
		for i := 0; i < count; i++ {
			ent := 6 + i*16
			if ent+16 > len(raw) {
				break
			}
			imgSize := int(binary.LittleEndian.Uint32(raw[ent+8 : ent+12]))
			imgOff := int(binary.LittleEndian.Uint32(raw[ent+12 : ent+16]))
			if imgOff < 0 || imgSize <= 0 || imgOff+imgSize > len(raw) {
				continue
			}
			payload := raw[imgOff : imgOff+imgSize]
			var cand image.Image
			if bytes.HasPrefix(payload, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
				if im, err := safeDecodeImage(payload); err == nil {
					cand = im
				}
			} else if im := decodeICODIB(payload); im != nil {
				cand = im
			}
			if cand != nil {
				area := cand.Bounds().Dx() * cand.Bounds().Dy()
				if area > bestArea {
					bestArea = area
					bestImg = cand
				}
			}
		}
		if bestImg != nil {
			return bestImg, nil
		}
	}
	return nil, fmt.Errorf("unsupported icon format")
}

// decodeICODIB decodes 24-bit and 32-bit uncompressed BITMAPINFOHEADER DIB frames inside .ico files.
func decodeICODIB(dib []byte) image.Image {
	if len(dib) < 40 {
		return nil
	}
	hdrSize := int(binary.LittleEndian.Uint32(dib[0:4]))
	if hdrSize < 40 || hdrSize > len(dib) {
		return nil
	}
	w := int(int32(binary.LittleEndian.Uint32(dib[4:8])))
	hFull := int(int32(binary.LittleEndian.Uint32(dib[8:12])))
	bpp := int(binary.LittleEndian.Uint16(dib[14:16]))
	compression := binary.LittleEndian.Uint32(dib[16:20])
	if w <= 0 || w > 512 || hFull <= 0 || hFull > 1024 || compression != 0 {
		return nil
	}
	h := hFull / 2 // ICO DIB height includes XOR + AND masks
	if h <= 0 {
		h = hFull
	}
	if bpp != 24 && bpp != 32 {
		return nil
	}
	bytesPerPixel := bpp / 8
	rowStride := ((w*bytesPerPixel + 3) / 4) * 4
	if hdrSize+rowStride*h > len(dib) {
		return nil
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		// DIB rows are stored bottom-up
		rowOff := hdrSize + (h-1-y)*rowStride
		for x := 0; x < w; x++ {
			px := rowOff + x*bytesPerPixel
			b, g, r := dib[px], dib[px+1], dib[px+2]
			a := uint8(255)
			if bpp == 32 {
				a = dib[px+3]
			}
			img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
		}
	}
	return img
}

// FetchFaviconHashes discovers the favicon from HTML (or /favicon.ico) and returns both
// MurmurHash3-32 icon_hash AND 64-bit perceptual FaviconPHash in one fetch.
func FetchFaviconHashes(ctx context.Context, client *http.Client, baseURL string, body []byte) (mmh3Hash, phash string) {
	raw := fetchFaviconRaw(ctx, client, baseURL, body)
	if len(raw) == 0 {
		return "", ""
	}
	return ComputeFaviconHash(raw), ComputeFaviconPHash(raw)
}

// CaptureScreenshot calls an optional external CDP/Playwright screenshot sidecar endpoint
// (e.g. POST {"url":"https://..."} -> {"path":"/data/shots/abc.png"}). Disabled when endpoint is empty.
func CaptureScreenshot(ctx context.Context, endpoint, targetURL string, timeout time.Duration) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" || targetURL == "" {
		return ""
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	payload, _ := json.Marshal(map[string]string{"url": targetURL})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	var out struct {
		Path string `json:"path"`
	}
	if json.Unmarshal(raw, &out) == nil {
		return strings.TrimSpace(out.Path)
	}
	return ""
}
