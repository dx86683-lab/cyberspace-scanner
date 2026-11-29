package tests

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/internal/control"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/dsl"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/storage"
)

func startMockTCPServer(t *testing.T, handler func(net.Conn)) (uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	return port, func() { _ = ln.Close() }
}

func TestEndToEndAllInOnePipeline(t *testing.T) {
	// 1. Mock HTTP server on non-standard ephemeral port (verifies LZR + HTTPProbe + YAML DSL).
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.26.2")
		_, _ = fmt.Fprint(w, "<html><head><title>Cyberspace Portal</title></head><body>ok</body></html>")
	}))
	defer httpSrv.Close()
	httpPort := uint16(httpSrv.Listener.Addr().(*net.TCPAddr).Port)

	// 2. Mock SSH server on non-standard ephemeral port.
	sshPort, stopSSH := startMockTCPServer(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
	})
	defer stopSSH()

	// 3. Mock Redis server on non-standard ephemeral port (responds to INFO server).
	redisPort, stopRedis := startMockTCPServer(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		if strings.Contains(strings.ToUpper(string(buf[:n])), "INFO") {
			_, _ = c.Write([]byte("$32\r\n# Server\r\nredis_version:7.2.4\r\n"))
		} else {
			_, _ = c.Write([]byte("-ERR unknown command\r\n"))
		}
	})
	defer stopRedis()

	eng, err := dsl.LoadDir("../templates/fingerprints")
	if err != nil {
		t.Fatalf("load templates: %v", err)
	}

	tmpDir := t.TempDir()
	assetPath := filepath.Join(tmpDir, "assets.jsonl")
	eventPath := filepath.Join(tmpDir, "events.jsonl")
	store, err := storage.NewLiteStore(assetPath, eventPath)
	if err != nil {
		t.Fatalf("NewLiteStore: %v", err)
	}

	task := &schema.ScanTask{
		TaskID:  "e2e-test-1",
		Targets: []string{"127.0.0.1"},
		Ports:   []uint16{httpPort, sshPort, redisPort},
		Profile: schema.ProfileIntranet,
		RatePPS: 500,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := control.RunAllInOne(ctx, control.PipelineConfig{
		DiscoveryWorkers: 8,
		ProberWorkers:    8,
		ConnectTimeout:   1 * time.Second,
		ProbeTimeout:     2 * time.Second,
		DSLEngine:        eng,
		Store:            store,
	}, []*schema.ScanTask{task}); err != nil {
		t.Fatalf("RunAllInOne failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// Read back JSONL assets and verify all 3 non-standard ports were classified & fingerprinted.
	f, err := os.Open(assetPath)
	if err != nil {
		t.Fatalf("open assets.jsonl: %v", err)
	}
	defer func() { _ = f.Close() }()

	byPort := make(map[uint16]schema.AssetRecord)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec schema.AssetRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal asset: %v", err)
		}
		byPort[rec.Port] = rec
	}

	if len(byPort) != 3 {
		t.Fatalf("expected 3 assets, got %d: %+v", len(byPort), byPort)
	}

	httpRec := byPort[httpPort]
	if httpRec.Protocol != "http" || httpRec.HTTP == nil || httpRec.HTTP.Title != "Cyberspace Portal" {
		t.Fatalf("unexpected HTTP record: %+v", httpRec)
	}
	if len(httpRec.Fingerprints) != 1 || httpRec.Fingerprints[0].Product != "Nginx" || httpRec.Fingerprints[0].Version != "1.26.2" {
		t.Fatalf("unexpected HTTP fingerprint: %+v", httpRec.Fingerprints)
	}

	sshRec := byPort[sshPort]
	if sshRec.Protocol != "ssh" || len(sshRec.Fingerprints) != 1 || sshRec.Fingerprints[0].Version != "9.6p1" {
		t.Fatalf("unexpected SSH record: %+v", sshRec)
	}

	redisRec := byPort[redisPort]
	if redisRec.Protocol != "redis" || len(redisRec.Fingerprints) != 1 || redisRec.Fingerprints[0].Version != "7.2.4" {
		t.Fatalf("unexpected Redis record: %+v", redisRec)
	}
}
