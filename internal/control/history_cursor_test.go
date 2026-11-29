package control

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func TestCursorSearchNextAndHistoryTimeline(t *testing.T) {
	srv, err := NewSearchServer("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewSearchServer: %v", err)
	}
	defer srv.Close()

	t1 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 27, 11, 0, 0, 0, time.UTC)
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.10", Port: 443, Transport: "tcp", Protocol: "https",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, Title: "Portal v1", Server: "nginx/1.24.0", ICP: "京ICP备12345678号"},
		ProbedAt: t1,
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.10", Port: 443, Transport: "tcp", Protocol: "https",
		HTTP:     &schema.HTTPInfo{StatusCode: 200, Title: "Portal v2", Server: "nginx/1.26.2", ICP: "京ICP备12345678号"},
		ProbedAt: t2,
	})
	srv.UpsertAsset(&schema.AssetRecord{
		IP: "198.51.100.11", Port: 22, Transport: "tcp", Protocol: "ssh",
		SSH:      &schema.SSHInfo{HASSH: "e42184b06d45385a906f0803d04c83da"},
		ProbedAt: t2,
	})

	h := srv.Handler()

	// 1. /api/v1/search/next with qbase64 + fields projection + cursor pagination
	qb := base64.StdEncoding.EncodeToString([]byte(`port>=22`))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/search/next?qbase64="+qb+"&size=1&fields=ip,port,protocol,title,icp,hassh", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/search/next page1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp1 struct {
		Error   bool       `json:"error"`
		Size    int        `json:"size"`
		Next    string     `json:"next"`
		Results [][]string `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode page1: %v", err)
	}
	if resp1.Error || resp1.Size != 2 || len(resp1.Results) != 1 || resp1.Next == "" {
		t.Fatalf("unexpected page1: %+v", resp1)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/search/next?qbase64="+qb+"&size=1&fields=ip,port,protocol,title,icp,hassh&next="+resp1.Next, nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var resp2 struct {
		Error   bool       `json:"error"`
		Next    string     `json:"next"`
		Results [][]string `json:"results"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
	if resp2.Error || len(resp2.Results) != 1 || resp2.Next != "" {
		t.Fatalf("unexpected page2: %+v", resp2)
	}

	// 2. /api/v1/history/{ip} with consecutive field-level diff
	hreq := httptest.NewRequest(http.MethodGet, "/api/v1/history/198.51.100.10?port=443", nil)
	hrec := httptest.NewRecorder()
	h.ServeHTTP(hrec, hreq)
	if hrec.Code != http.StatusOK {
		t.Fatalf("/history status=%d body=%s", hrec.Code, hrec.Body.String())
	}
	var hresp struct {
		Count int `json:"count"`
		Diffs []struct {
			Changes []struct {
				Field string `json:"field"`
				Old   string `json:"old"`
				New   string `json:"new"`
			} `json:"changes"`
		} `json:"diffs"`
	}
	if err := json.Unmarshal(hrec.Body.Bytes(), &hresp); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if hresp.Count != 2 || len(hresp.Diffs) != 1 || len(hresp.Diffs[0].Changes) < 2 {
		t.Fatalf("expected 2 snapshots and >=2 field changes (title+server), got %+v", hresp)
	}
}
