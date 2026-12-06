package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func setupBenchFixture(b *testing.B) (*LANAuth, *CodexI18n, *Discoverer, *Proxy, http.Handler, *httptest.Server, string) {
	b.Helper()
	umDir := b.TempDir()
	codexDir := b.TempDir()

	writeFile := func(base, rel, content string) {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			b.Fatal(err)
		}
	}

	var exactB strings.Builder
	exactB.WriteString("{")
	for i := 0; i < 1500; i++ {
		if i > 0 {
			exactB.WriteByte(',')
		}
		fmt.Fprintf(&exactB, `"Menu Item %d":"菜单项 %d"`, i, i)
	}
	exactB.WriteString("}")

	var patB strings.Builder
	patB.WriteString("[")
	for i := 0; i < 40; i++ {
		if i > 0 {
			patB.WriteByte(',')
		}
		fmt.Fprintf(&patB, `{"source":"^Step %d (\\\\d+)$","flags":"","replace":"第 %d 步 $1","hint":"Step %d"}`, i, i, i)
	}
	patB.WriteString("]")

	writeFile(umDir, "host-i18n/state.json", `{"schemaVersion":1,"locale":"zh-CN","depth":"deep"}`)
	writeFile(umDir, "host-i18n/packs/zh-CN.json", fmt.Sprintf(`{"schemaVersion":1,"locale":"zh-CN","version":"1.0.0","base":{"exact":%s,"patterns":%s},"modes":{"light":{"exact":{},"patterns":[]},"deep":{"exact":{"Debug":"调试"},"patterns":[]}}}`, exactB.String(), patB.String()))

	writeFile(codexDir, "core/i18n.json", exactB.String())
	writeFile(codexDir, "core/runtime/00-head.js", "((boot)=>{")
	writeFile(codexDir, "core/runtime/60-i18n-engine.js", "window.__dict=boot.i18nDict;")
	writeFile(codexDir, "core/runtime/90-tail.js", "})(__AG_BOOT_PAYLOAD__);")

	upstreamHTML := `<!DOCTYPE html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><link rel="preconnect" href="https://fonts.googleapis.com" crossorigin><link rel="icon" href="data:image/svg+xml,gift"><script>window.__APP_CONFIG__={"csrfToken":"old-csrf"};</script></head><body><div id="root"><div class="h-[100dvh]"></div></div></body></html>`
	upstreamCSS := `@import url('https://fonts.googleapis.com/css2?family=Inter'); body{margin:0;background:#fff;}`

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(upstreamHTML))
		case "/compiled_tailwind.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			_, _ = w.Write([]byte(upstreamCSS))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	b.Cleanup(ts.Close)

	pu, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(pu.Port())

	auth := NewLANAuth(b.TempDir(), false)
	code, _, err := auth.NewPairCode()
	if err != nil {
		b.Fatal(err)
	}
	tok, ok := auth.consumePairCode(code, "bench-iphone")
	if !ok {
		b.Fatal("consumePairCode failed")
	}

	codex := NewI18nProvider(codexDir, umDir, "auto")
	disc := NewDiscoverer(nil)
	disc.setCurrent(&Upstream{PID: 1234, Port: port, CSRFToken: "tok-123", Version: "1.0.0"})
	proxy := NewProxy(disc, codex)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /__agy_lan/codex-i18n.js", codex.ServeJS)
	mux.Handle("/", proxy)
	handler := auth.Middleware(mux)

	return auth, codex, disc, proxy, handler, ts, tok
}

func BenchmarkAuthMiddleware_TrustLAN(b *testing.B) {
	auth := NewLANAuth(b.TempDir(), true)
	h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/api", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func BenchmarkAuthMiddleware_PairedCookie(b *testing.B) {
	auth := NewLANAuth(b.TempDir(), false)
	code, _, _ := auth.NewPairCode()
	tok, _ := auth.consumePairCode(code, "iphone")
	h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/api", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func BenchmarkCodexI18nBundle_Hit(b *testing.B) {
	_, codex, _, _, _, _, _ := setupBenchFixture(b)
	_ = codex.Bundle()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if bdl := codex.Bundle(); bdl == nil {
			b.Fatal("nil bundle")
		}
	}
}

func BenchmarkCodexI18nBundle_Cold(b *testing.B) {
	_, codex, _, _, _, _, _ := setupBenchFixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		codex.mu.Lock()
		codex.cached = nil
		codex.mu.Unlock()
		if bdl := codex.Bundle(); bdl == nil {
			b.Fatal("nil bundle")
		}
	}
}

func BenchmarkServeIndex(b *testing.B) {
	_, _, _, _, handler, _, tok := setupBenchFixture(b)
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Encoding", "gzip")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("expected 200, got %d", rec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}

func BenchmarkServeCodexJS(b *testing.B) {
	_, _, _, _, handler, _, tok := setupBenchFixture(b)
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/__agy_lan/codex-i18n.js", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Accept-Encoding", "gzip")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("expected 200, got %d", rec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}

func BenchmarkServeStaticAsset(b *testing.B) {
	_, _, _, _, handler, _, tok := setupBenchFixture(b)
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/compiled_tailwind.css", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Accept-Encoding", "gzip")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("expected 200, got %d", rec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}

func BenchmarkTransformOfficialHTML(b *testing.B) {
	raw := strings.Repeat(`<meta name="x" content="y">`, 20) + `<!DOCTYPE html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><link rel="preconnect" href="https://fonts.googleapis.com" crossorigin><link rel="icon" type="image/svg+xml" href="data:image/svg+xml,gift"><link rel="apple-touch-icon" href="/icon.png"><script>window.__APP_CONFIG__={"csrfToken":"old-csrf"};</script></head><body><div id="root"></div></body></html>`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := transformOfficialHTML(raw, "new-csrf-token", "abc12345", "zh-CN")
		if len(out) == 0 {
			b.Fatal("empty")
		}
	}
}

func BenchmarkReverseProxyHTTP(b *testing.B) {
	_, _, _, _, handler, _, tok := setupBenchFixture(b)
	body := []byte(`{"id":"1"}`)
	req := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:58900/exa.language_server_pb.LanguageServerService/GetStatus", bytes.NewReader(body))
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Origin", "http://192.168.1.10:58900")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})

	// Warm connection
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := req.Clone(req.Context())
		r.Body = io.NopCloser(bytes.NewReader(body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			b.Fatalf("status %d", w.Code)
		}
	}
}

func BenchmarkDiscovererCurrent(b *testing.B) {
	disc := NewDiscoverer(nil)
	disc.setCurrent(&Upstream{PID: 1234, Port: 4433, CSRFToken: "tok", Version: "1.0.0"})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if u := disc.Current(); u == nil {
			b.Fatal("nil")
		}
	}
}
