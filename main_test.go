package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLANAuthBoundaryAndPairing(t *testing.T) {
	dir := t.TempDir()
	auth := NewLANAuth(dir, false)
	h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Public IP blocked
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/", nil)
	req.RemoteAddr = "8.8.8.8:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("public IP expected 403, got %d", rec.Code)
	}

	// 2. Spoofed proxy header blocked even from LAN IP
	req = httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("proxied LAN request expected 403, got %d", rec.Code)
	}

	// 3. Unpaired LAN rejected when trust_lan=false
	req = httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/api", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unpaired LAN expected 401, got %d", rec.Code)
	}

	// 4. Pair with one-time 6-digit code -> cookie grants LAN access
	code, _, err := auth.NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	pairReq := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:58900/__ag_lan/pair", strings.NewReader(`{"code":"`+code+`"}`))
	pairReq.RemoteAddr = "192.168.1.50:12345"
	pairReq.Header.Set("Origin", "http://192.168.1.10:58900")
	pairRec := httptest.NewRecorder()
	auth.HandlePair(pairRec, pairReq)
	if pairRec.Code != http.StatusOK {
		t.Fatalf("pair expected 200, got %d: %s", pairRec.Code, pairRec.Body.String())
	}
	cookies := pairRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	authedReq := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/api", nil)
	authedReq.RemoteAddr = "192.168.1.50:12345"
	authedReq.AddCookie(cookies[0])
	authedRec := httptest.NewRecorder()
	h.ServeHTTP(authedRec, authedReq)
	if authedRec.Code != http.StatusOK {
		t.Fatalf("paired LAN expected 200, got %d", authedRec.Code)
	}

	// 5. Cross-origin POST rejected even with valid cookie
	csrfReq := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:58900/api", nil)
	csrfReq.RemoteAddr = "192.168.1.50:12345"
	csrfReq.Header.Set("Origin", "http://evil.example")
	csrfReq.AddCookie(cookies[0])
	csrfRec := httptest.NewRecorder()
	h.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST expected 403, got %d", csrfRec.Code)
	}

	// 6. Trust LAN mode allows unpaired private LAN
	if err := auth.SetTrustLAN(true); err != nil {
		t.Fatal(err)
	}
	lanReq := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:58900/api", nil)
	lanReq.RemoteAddr = "192.168.1.51:12345"
	lanRec := httptest.NewRecorder()
	h.ServeHTTP(lanRec, lanReq)
	if lanRec.Code != http.StatusOK {
		t.Fatalf("trust LAN expected 200, got %d", lanRec.Code)
	}

	// 7. Persisted mode survives restart even if AG_LAN_TRUST_LAN env is set
	if err := auth.SetTrustLAN(false); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AG_LAN_TRUST_LAN", "1")
	reloaded := NewLANAuth(dir, true)
	if reloaded.TrustLAN() {
		t.Fatal("expected persisted trust_lan=false to win across restart")
	}

	// 8. 5 wrong pairing attempts invalidate the active code immediately
	code2, _, err := reloaded.NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if code2 == wrong {
		wrong = "999999"
	}
	for i := 0; i < maxPairAttempts; i++ {
		if _, ok := reloaded.consumePairCode(wrong, "attacker"); ok {
			t.Fatal("wrong code must fail")
		}
	}
	if _, ok := reloaded.consumePairCode(code2, "late"); ok {
		t.Fatal("active code must be invalidated after max failed attempts")
	}

	// 9. ListDevices and RevokeDevice manage individual paired devices cleanly
	code3, _, err := reloaded.NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.consumePairCode(code3, "iPhone-Safari"); !ok {
		t.Fatal("expected pair to succeed")
	}
	devs := reloaded.ListDevices()
	if len(devs) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(devs))
	}
	var targetID string
	for _, d := range devs {
		if d.Label == "iPhone-Safari" {
			targetID = d.ID
		}
	}
	if targetID == "" {
		t.Fatal("expected iPhone-Safari device in list")
	}
	if n, err := reloaded.RevokeDevice(targetID[:6]); err != nil || n != 1 {
		t.Fatalf("expected revoke 1, got n=%d err=%v", n, err)
	}
	if reloaded.PairedCount() != 1 {
		t.Fatalf("expected 1 remaining device, got %d", reloaded.PairedCount())
	}
	if n, err := reloaded.RevokeDevice("all"); err != nil || n != 1 || reloaded.PairedCount() != 0 {
		t.Fatalf("expected revoke all to clear remaining device, got n=%d err=%v count=%d", n, err, reloaded.PairedCount())
	}
}

func TestCodexI18nHotReloadAndGzip(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("core/i18n.json", `{"General":"常规设置"}`)
	mustWrite("user/i18n.override.json", `{"_comment":"ignore","General":"通用"}`)
	mustWrite("core/runtime/00-head.js", "((boot)=>{")
	mustWrite("core/runtime/60-i18n-engine.js", "window.__dict=boot.i18nDict;")
	mustWrite("core/runtime/90-tail.js", "})(__AG_BOOT_PAYLOAD__);")
	mustWrite("user/custom.js", "// empty placeholder\n")

	c := NewCodexI18n(dir)
	b1 := c.Bundle()
	if b1.dictCount != 1 || b1.hasCustomJS {
		t.Fatalf("unexpected initial bundle: count=%d hasCustom=%v", b1.dictCount, b1.hasCustomJS)
	}
	if !strings.Contains(string(b1.rawBytes), `"General":"通用"`) {
		t.Fatalf("override not applied: %s", string(b1.rawBytes))
	}

	// Simulate codex-theme upgrade updating i18n.json
	time.Sleep(10 * time.Millisecond)
	mustWrite("core/i18n.json", `{"General":"常规设置","Models":"模型配置"}`)
	b2 := c.Bundle()
	if b2.etag == b1.etag || b2.dictCount != 2 {
		t.Fatalf("expected hot reload on i18n.json update, got count=%d etag=%s", b2.dictCount, b2.etag)
	}

	// Verify gzip ServeJS response
	req := httptest.NewRequest(http.MethodGet, "/__ag_lan/codex-i18n.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	c.ServeJS(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip 200, got %d enc=%s", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(gr)
	if !strings.Contains(string(out), `"Models":"模型配置"`) {
		t.Fatalf("gzipped body missing new key")
	}
}

func TestTransformOfficialHTML(t *testing.T) {
	raw := `<!DOCTYPE html><html lang="en"><head><link rel="preconnect" href="https://fonts.googleapis.com" crossorigin><script>window.__APP_CONFIG__={"csrfToken":"old"};</script></head><body></body></html>`
	out := string(transformOfficialHTML(raw, "new-tok", "abc123"))
	if strings.Contains(out, "fonts.googleapis.com\" crossorigin") {
		t.Fatal("preconnect link should be stripped")
	}
	if !strings.Contains(out, `"csrfToken":"new-tok"`) {
		t.Fatal("csrfToken not updated")
	}
	if !strings.Contains(out, `/__ag_lan/codex-i18n.js?v=abc123`) {
		t.Fatal("codex-i18n.js not injected")
	}
	if !strings.Contains(out, `<html lang="zh-CN">`) {
		t.Fatal("html lang not updated")
	}
}
