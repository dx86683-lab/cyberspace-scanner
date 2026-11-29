package dsl

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

func largeScaleRulePackPath() string {
	return os.Getenv("CFS_BENCH_RULE_PACK")
}

func TestLargeScaleRulePackLoadMemoryAndAccuracy(t *testing.T) {
	packPath := largeScaleRulePackPath()
	if packPath == "" {
		t.Skip("optional CFS_BENCH_RULE_PACK not set, skipping external scale test")
	}
	if _, err := os.Stat(packPath); err != nil {
		t.Skipf("optional large-scale rule pack not present (%s), skipping scale test", packPath)
	}

	runtime.GC()
	var mBefore runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	t0 := time.Now()
	eng, err := LoadRulesPaths("../../templates/fingerprints", packPath)
	if err != nil {
		t.Fatalf("LoadRulesPaths failed: %v", err)
	}
	totalDur := time.Since(t0)

	runtime.GC()
	var mAfter runtime.MemStats
	runtime.ReadMemStats(&mAfter)

	heapDeltaMB := float64(int64(mAfter.HeapAlloc)-int64(mBefore.HeapAlloc)) / (1024 * 1024)
	t.Logf("Loaded+Built %d rules in %v | HeapDelta: %.1f MB (Total HeapAlloc: %.1f MB)",
		eng.RuleCount(), totalDur, heapDeltaMB, float64(mAfter.HeapAlloc)/(1024*1024))
	t.Logf("Index stats: unanchored=%d | bodyAC=%d states (stride=%d) | titleAC=%d states (stride=%d) | serverAC=%d states (stride=%d) | headersAC=%d states (stride=%d) | bannerAC=%d states (stride=%d) | certAC=%d states (stride=%d)",
		len(eng.unanchored),
		len(eng.bodyAC.outLen), eng.bodyAC.stride,
		len(eng.titleAC.outLen), eng.titleAC.stride,
		len(eng.serverAC.outLen), eng.serverAC.stride,
		len(eng.headersAC.outLen), eng.headersAC.stride,
		len(eng.bannerAC.outLen), eng.bannerAC.stride,
		len(eng.certAC.outLen), eng.certAC.stride,
	)

	samples := []struct {
		name string
		rec  schema.AssetRecord
	}{
		{
			name: "Nginx+HTTP",
			rec: schema.AssetRecord{
				Protocol: "http", Port: 80,
				Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>",
				HTTP:   &schema.HTTPInfo{StatusCode: 200, Title: "Welcome to nginx!", Server: "nginx/1.24.0", Headers: map[string]string{"Server": "nginx/1.24.0", "Content-Type": "text/html"}, BodyPreview: "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"},
			},
		},
		{
			name: "OpenSSH",
			rec: schema.AssetRecord{
				Protocol: "ssh", Port: 22,
				Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
			},
		},
		{
			name: "Redis",
			rec: schema.AssetRecord{
				Protocol: "redis", Port: 6379,
				Banner: "-NOAUTH Authentication required.\r\nredis_version:7.2.4\r\n",
			},
		},
		{
			name: "Jenkins",
			rec: schema.AssetRecord{
				Protocol: "http", Port: 8080,
				Banner: "HTTP/1.1 403 Forbidden\r\nX-Jenkins: 2.426.3\r\nX-Hudson: 1.395\r\nServer: Jetty(10.0.18)\r\n\r\n<title>Sign in [Jenkins]</title>",
				HTTP:   &schema.HTTPInfo{StatusCode: 403, Title: "Sign in [Jenkins]", Server: "Jetty(10.0.18)", Headers: map[string]string{"X-Jenkins": "2.426.3", "X-Hudson": "1.395", "Server": "Jetty(10.0.18)"}, BodyPreview: "<title>Sign in [Jenkins]</title>"},
			},
		},
		{
			name: "Hikvision",
			rec: schema.AssetRecord{
				Protocol: "http", Port: 80,
				Banner: "HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n<script src=\"/doc/script/lib/seajs/config/sea-config.js\"></script><title>Login</title>",
				HTTP:   &schema.HTTPInfo{StatusCode: 200, Title: "Login", Server: "App-webs/", Headers: map[string]string{"Server": "App-webs/"}, BodyPreview: "<script src=\"/doc/script/lib/seajs/config/sea-config.js\"></script><title>Login</title>"},
			},
		},
	}

	for _, s := range samples {
		tMatch := time.Now()
		matches := eng.Match(&s.rec)
		dur := time.Since(tMatch)
		var names []string
		for _, m := range matches {
			if m.Version != "" {
				names = append(names, m.Product+"@"+m.Version)
			} else {
				names = append(names, m.Product)
			}
		}
		t.Logf("[%s] matched %d products in %v: %v", s.name, len(matches), dur, names)
		if len(matches) == 0 {
			t.Errorf("[%s] expected at least 1 match, got 0", s.name)
		}
	}
}

func BenchmarkLargeScaleRulePackMatch(b *testing.B) {
	packPath := largeScaleRulePackPath()
	if packPath == "" {
		b.Skip("optional CFS_BENCH_RULE_PACK not set")
	}
	if _, err := os.Stat(packPath); err != nil {
		b.Skipf("optional large-scale rule pack not present (%s)", packPath)
	}
	eng, err := LoadRulesPaths("../../templates/fingerprints", packPath)
	if err != nil {
		b.Fatalf("LoadRulesPaths: %v", err)
	}

	rec := &schema.AssetRecord{
		Protocol: "http", Port: 80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>",
		HTTP:   &schema.HTTPInfo{StatusCode: 200, Title: "Welcome to nginx!", Server: "nginx/1.24.0", Headers: map[string]string{"Server": "nginx/1.24.0", "Content-Type": "text/html"}, BodyPreview: "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Match(rec)
	}
}

func BenchmarkOSS8kMatchHTTP(b *testing.B) {
	eng, err := LoadDir("../../templates/fingerprints")
	if err != nil {
		b.Fatalf("LoadDir: %v", err)
	}
	rec := &schema.AssetRecord{
		Protocol: "http", Port: 80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>",
		HTTP:   &schema.HTTPInfo{StatusCode: 200, Title: "Welcome to nginx!", Server: "nginx/1.24.0", Headers: map[string]string{"Server": "nginx/1.24.0", "Content-Type": "text/html"}, BodyPreview: "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Match(rec)
	}
}

func BenchmarkOSS8kMatchHTTPParallel(b *testing.B) {
	eng, err := LoadDir("../../templates/fingerprints")
	if err != nil {
		b.Fatalf("LoadDir: %v", err)
	}
	rec := &schema.AssetRecord{
		Protocol: "http", Port: 80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>",
		HTTP:   &schema.HTTPInfo{StatusCode: 200, Title: "Welcome to nginx!", Server: "nginx/1.24.0", Headers: map[string]string{"Server": "nginx/1.24.0", "Content-Type": "text/html"}, BodyPreview: "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = eng.Match(rec)
		}
	})
}

func BenchmarkCombined46kMatchHTTPParallel(b *testing.B) {
	packPath := largeScaleRulePackPath()
	if packPath == "" {
		b.Skip("optional CFS_BENCH_RULE_PACK not set")
	}
	if _, err := os.Stat(packPath); err != nil {
		b.Skipf("optional large-scale rule pack not present (%s)", packPath)
	}
	eng, err := LoadRulesPaths("../../templates/fingerprints", packPath)
	if err != nil {
		b.Fatalf("LoadRulesPaths: %v", err)
	}
	rec := &schema.AssetRecord{
		Protocol: "http", Port: 80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>",
		HTTP:   &schema.HTTPInfo{StatusCode: 200, Title: "Welcome to nginx!", Server: "nginx/1.24.0", Headers: map[string]string{"Server": "nginx/1.24.0", "Content-Type": "text/html"}, BodyPreview: "<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = eng.Match(rec)
		}
	})
}

func BenchmarkCombined46kMatchBannerParallel(b *testing.B) {
	packPath := largeScaleRulePackPath()
	if packPath == "" {
		b.Skip("optional CFS_BENCH_RULE_PACK not set")
	}
	if _, err := os.Stat(packPath); err != nil {
		b.Skipf("optional large-scale rule pack not present (%s)", packPath)
	}
	eng, err := LoadRulesPaths("../../templates/fingerprints", packPath)
	if err != nil {
		b.Fatalf("LoadRulesPaths: %v", err)
	}
	rec := &schema.AssetRecord{
		Protocol: "ssh", Port: 22,
		Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = eng.Match(rec)
		}
	})
}
