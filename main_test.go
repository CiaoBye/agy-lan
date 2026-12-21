package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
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
	pairReq := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:58900/__agy_lan/pair", strings.NewReader(`{"code":"`+code+`"}`))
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

	// 7. Persisted mode survives restart even if AGY_LAN_TRUST_LAN env is set
	if err := auth.SetTrustLAN(false); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGY_LAN_TRUST_LAN", "1")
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
	req := httptest.NewRequest(http.MethodGet, "/__agy_lan/codex-i18n.js", nil)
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
	raw := `<!DOCTYPE html><html lang="en"><head>
<link rel="preconnect" href="https://fonts.googleapis.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<link
  rel="icon"
  type="image/svg+xml"
  href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🎁</text></svg>"
/>
<script>window.__APP_CONFIG__={"csrfToken":"old"};</script></head><body></body></html>`
	out := string(transformOfficialHTML(raw, "new-tok", "abc123", "zh-CN"))
	if strings.Contains(out, "fonts.googleapis.com\" crossorigin") || strings.Contains(out, "css2?family=Inter") {
		t.Fatal("preconnect and google fonts stylesheet links should be stripped")
	}
	if strings.Contains(out, "🎁") {
		t.Fatal("upstream gift emoji favicon should be stripped")
	}
	if !strings.Contains(out, `href="/__agy_lan/favicon.svg"`) || !strings.Contains(out, `href="/__agy_lan/apple-touch-icon.png"`) {
		t.Fatal("official Antigravity favicon links not injected")
	}
	if !strings.Contains(out, `"csrfToken":"new-tok"`) {
		t.Fatal("csrfToken not updated")
	}
	if !strings.Contains(out, `/__agy_lan/codex-i18n.js?v=abc123`) {
		t.Fatal("codex-i18n.js not injected")
	}
	if !strings.Contains(out, `<html lang="zh-CN">`) {
		t.Fatal("html lang not updated")
	}

	// Empty htmlLang keeps original lang="en"
	outEn := string(transformOfficialHTML(raw, "new-tok", "abc123", ""))
	if !strings.Contains(outEn, `<html lang="en">`) {
		t.Fatal("html lang should stay en when no i18n locale is active")
	}

	// Verify embedded favicon endpoints
	svgRec := httptest.NewRecorder()
	serveFaviconSVG(svgRec, httptest.NewRequest(http.MethodGet, "/__agy_lan/favicon.svg", nil))
	if svgRec.Code != http.StatusOK || !strings.Contains(svgRec.Header().Get("Content-Type"), "image/svg+xml") || !strings.Contains(svgRec.Body.String(), "<svg") {
		t.Fatalf("unexpected favicon.svg response: code=%d ct=%s", svgRec.Code, svgRec.Header().Get("Content-Type"))
	}

	pngRec := httptest.NewRecorder()
	serveAppleTouchIconPNG(pngRec, httptest.NewRequest(http.MethodGet, "/__agy_lan/apple-touch-icon.png", nil))
	if pngRec.Code != http.StatusOK || pngRec.Header().Get("Content-Type") != "image/png" || pngRec.Body.Len() < 1000 {
		t.Fatalf("unexpected apple-touch-icon.png response: code=%d ct=%s len=%d", pngRec.Code, pngRec.Header().Get("Content-Type"), pngRec.Body.Len())
	}

	// Verify iOS PWA standalone class injection (independent of @media display-mode), viewport-fit=cover injection/dedup, and focusout reset
	for _, want := range []string{
		`agy-ios-pwa`,
		`navigator.standalone===true`,
		`html.agy-ios-pwa, html.agy-ios-pwa body`,
		"100lvh !important",
		`html.agy-ios-pwa #root, html.agy-ios-pwa #root .h-\[100dvh\]`,
		`:is(.p-2, .pb-4, .pb-6):has([data-testid="agent-input-box"][style*="safe-area-inset-bottom"])`,
		`max(12px, calc(env(safe-area-inset-bottom) - 6px))`,
		`[data-sidebar-row-id] { touch-action: pan-y; }`,
		`document.removeEventListener("touchmove",onMove,true)`,
		`[data-sidebar-row-id]`,
		`focusout`,
		`scrollTo(0,0)`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("transformed HTML missing PWA/iOS adaptation fragment %q", want)
		}
	}
	if strings.Contains(out, "overscroll-behavior-y: contain") {
		t.Fatal("must not override official overscroll-y-none on autoscroll-viewport")
	}
	if strings.Contains(out, "@media (display-mode: standalone)") {
		t.Fatal("iOS PWA CSS must not rely on @media (display-mode: standalone) which fails for apple-mobile-web-app-capable web clips")
	}
	if idxScript, idxStyle := strings.Index(out, `classList.add("agy-ios-pwa")`), strings.Index(out, `html.agy-ios-pwa, html.agy-ios-pwa body`); idxScript < 0 || idxStyle < 0 || idxScript > idxStyle {
		t.Fatalf("expected agy-ios-pwa class script before PWA style block (script=%d style=%d)", idxScript, idxStyle)
	}
	vpMissing := `<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"></head><body></body></html>`
	outVP := string(transformOfficialHTML(vpMissing, "", "", ""))
	if !strings.Contains(outVP, `content="width=device-width,initial-scale=1, viewport-fit=cover"`) {
		t.Fatalf("expected viewport-fit=cover to be appended, got %s", outVP)
	}
	vpPresent := `<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"></head><body></body></html>`
	outCovered := string(transformOfficialHTML(vpPresent, "", "", ""))
	if strings.Count(outCovered, "viewport-fit") != 1 {
		t.Fatalf("expected existing viewport-fit not to be duplicated, got %s", outCovered)
	}
}

func TestUpdaterCheckVerifyAndReplace(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho agy-lan-v1.3.0\n")
	sumBytes := sha256.Sum256(newBin)
	validHash := hex.EncodeToString(sumBytes[:])

	var currentTag atomic.Value
	currentTag.Store("v1.3.0")
	var corruptHash atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := currentTag.Load().(string)
		switch r.URL.Path {
		case "/CiaoBye/agy-lan/releases/latest":
			http.Redirect(w, r, "/CiaoBye/agy-lan/releases/tag/"+tag, http.StatusFound)
		case fmt.Sprintf("/CiaoBye/agy-lan/releases/download/%s/SHA256SUMS.txt", tag):
			h := validHash
			if corruptHash.Load() {
				h = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  agy-lan-darwin-arm64\n", h)
		case fmt.Sprintf("/CiaoBye/agy-lan/releases/download/%s/agy-lan-darwin-arm64", tag):
			_, _ = w.Write(newBin)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	binDir := t.TempDir()
	exePath := filepath.Join(binDir, "agy-lan")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	pluginDir := t.TempDir()
	manifestPath := filepath.Join(pluginDir, "plugin.json")
	if err := os.WriteFile(manifestPath, []byte(`{"name":"agy-lan","displayName":"agy-lan","version":"1.2.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var activeWS atomic.Int64
	var restarted atomic.Bool
	mkUpdater := func(curVer string) *Updater {
		return NewUpdater(UpdaterConfig{
			CurrentVersion: curVer,
			Repo:           "CiaoBye/agy-lan",
			Mode:           "auto",
			PluginDir:      pluginDir,
			ExePath:        exePath,
			BaseURL:        srv.URL,
			GOOS:           "darwin",
			GOARCH:         "arm64",
			HTTPClient:     srv.Client(),
			ActiveCount:    activeWS.Load,
			OnRestart:      func() { restarted.Store(true) },
		})
	}

	// 1. Downgrade is refused
	currentTag.Store("v1.1.0")
	res, err := mkUpdater("1.2.0").CheckOnly(context.Background())
	if err != nil || res.UpdateAvailable {
		t.Fatalf("downgrade should not be available: res=%+v err=%v", res, err)
	}

	// 2. Prerelease tag is rejected
	currentTag.Store("v1.3.0-rc1")
	if _, err := mkUpdater("1.2.0").CheckOnly(context.Background()); err == nil {
		t.Fatal("expected prerelease tag to be rejected")
	}

	// 3. SHA-256 mismatch aborts without overwriting existing binary
	currentTag.Store("v1.3.0")
	corruptHash.Store(true)
	if _, err := mkUpdater("1.2.0").CheckAndApply(context.Background(), false); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	if got, _ := os.ReadFile(exePath); string(got) != "old-binary" {
		t.Fatalf("binary must remain unchanged on checksum mismatch, got %q", string(got))
	}

	// 4. Valid upgrade replaces binary, syncs plugin.json, and defers restart while WS active
	corruptHash.Store(false)
	activeWS.Store(1)
	u := mkUpdater("1.2.0")
	defer u.Stop()
	res, err = u.CheckAndApply(context.Background(), false)
	if err != nil || !res.Updated || res.Restarting {
		t.Fatalf("expected deferred update when WS active, got res=%+v err=%v", res, err)
	}
	if got, _ := os.ReadFile(exePath); string(got) != string(newBin) {
		t.Fatalf("expected replaced binary, got %q", string(got))
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["version"] != "1.3.0" {
		t.Fatalf("expected plugin.json version=1.3.0, got %v", manifest["version"])
	}
	if restarted.Load() {
		t.Fatal("should not restart immediately while WS connection is active")
	}

	// 5. Windows binary replacement renames current to .old and CleanupOldBinary removes it
	winExe := filepath.Join(t.TempDir(), "agy-lan.exe")
	winTmp := filepath.Join(filepath.Dir(winExe), ".tmp-new")
	_ = os.WriteFile(winExe, []byte("old-win"), 0o644)
	_ = os.WriteFile(winTmp, []byte("new-win"), 0o644)
	if err := replaceBinary(winTmp, winExe, "windows"); err != nil {
		t.Fatalf("windows replaceBinary failed: %v", err)
	}
	if got, _ := os.ReadFile(winExe); string(got) != "new-win" {
		t.Fatalf("expected new-win, got %q", string(got))
	}
	if _, err := os.Stat(winExe + ".old"); err != nil {
		t.Fatalf("expected .old backup on windows: %v", err)
	}
	wu := NewUpdater(UpdaterConfig{ExePath: winExe})
	wu.CleanupOldBinary()
	if _, err := os.Stat(winExe + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .old to be cleaned up")
	}

	// 6. syncPluginSkill writes embedded SKILL.md only when plugin.json exists
	emptyDir := t.TempDir()
	if err := syncPluginSkill(emptyDir); err != nil {
		t.Fatalf("syncPluginSkill on empty dir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(emptyDir, "skills", "agy-lan", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatal("should not create SKILL.md when plugin.json does not exist")
	}
	if err := syncPluginSkill(pluginDir); err != nil {
		t.Fatalf("syncPluginSkill on installed plugin dir failed: %v", err)
	}
	skillBytes, err := os.ReadFile(filepath.Join(pluginDir, "skills", "agy-lan", "SKILL.md"))
	if err != nil || !strings.Contains(string(skillBytes), "name: agy-lan") {
		t.Fatalf("expected synced SKILL.md with frontmatter, err=%v", err)
	}
}

func TestUsageMonitorHostI18nAutoAndHotReload(t *testing.T) {
	t.Setenv("ANTIGRAVITY_GEMINI_DIR", t.TempDir())
	t.Setenv("AGY_LAN_USAGE_MONITOR_DIR", "")
	t.Setenv("USAGE_MONITOR_DATA_DIR", "")
	umDir := t.TempDir()
	codexDir := t.TempDir()

	mustWrite := func(base, rel, content string) {
		full := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Prepare codex-theme fallback
	mustWrite(codexDir, "core/i18n.json", `{"General":"Codex常规"}`)
	mustWrite(codexDir, "core/runtime/00-head.js", "((boot)=>{")
	mustWrite(codexDir, "core/runtime/60-i18n-engine.js", "window.__dict=boot.i18nDict;")
	mustWrite(codexDir, "core/runtime/90-tail.js", "})(__AG_BOOT_PAYLOAD__);")

	// Prepare usage-monitor host-i18n pack (initially locale="off")
	mustWrite(umDir, "host-i18n/state.json", `{"schemaVersion":1,"locale":"off","depth":"light"}`)
	mustWrite(umDir, "host-i18n/packs/zh-CN.json", `{
		"schemaVersion": 1,
		"locale": "zh-CN",
		"version": "1.0.0",
		"base": {
			"exact": {"Settings": "设置"},
			"patterns": [{"source": "^(\\d+) files changed$", "flags": "", "replace": "已更改 $1 个文件", "hint": "files changed"}]
		},
		"modes": {
			"light": {"exact": {"Run": "运行"}, "patterns": []},
			"deep": {"exact": {"Run": "立即运行", "Debug": "调试"}, "patterns": [{"source": "^Step (\\d+)$", "flags": "", "replace": "第 $1 步"}]}
		}
	}`)

	p := NewI18nProvider(codexDir, umDir, "auto")

	// 1. usage-monitor is "off" -> auto falls back to codex-theme
	b1 := p.Bundle()
	if b1.source != "codex-theme" || b1.dictCount != 1 {
		t.Fatalf("expected fallback to codex-theme when usage-monitor is off, got source=%s count=%d", b1.source, b1.dictCount)
	}

	// 2. Enable usage-monitor zh-CN (light) -> hot-reloads to usage-monitor
	time.Sleep(10 * time.Millisecond)
	mustWrite(umDir, "host-i18n/state.json", `{"schemaVersion":1,"locale":"zh-CN","depth":"light"}`)
	b2 := p.Bundle()
	if b2.source != "usage-monitor" || b2.locale != "zh-CN" || b2.depth != "light" || b2.dictCount != 2 || b2.patternCount != 1 {
		t.Fatalf("expected usage-monitor light bundle, got source=%s locale=%s depth=%s exact=%d pat=%d",
			b2.source, b2.locale, b2.depth, b2.dictCount, b2.patternCount)
	}
	if !strings.Contains(string(b2.rawBytes), `"Run":"运行"`) || !strings.Contains(string(b2.rawBytes), `"source":"^(\\d+) files changed$"`) || !strings.Contains(string(b2.rawBytes), `"replace":"已更改 $1 个文件"`) {
		t.Fatalf("light translation or lowercase pattern payload missing in usage-monitor bundle")
	}

	// 3. Switch depth to deep -> hot-reloads with deep exact + pattern
	time.Sleep(10 * time.Millisecond)
	mustWrite(umDir, "host-i18n/state.json", `{"schemaVersion":1,"locale":"zh-CN","depth":"deep"}`)
	b3 := p.Bundle()
	if b3.etag == b2.etag || b3.depth != "deep" || b3.dictCount != 3 || b3.patternCount != 2 {
		t.Fatalf("expected deep hot-reload, got depth=%s exact=%d pat=%d", b3.depth, b3.dictCount, b3.patternCount)
	}
	if !strings.Contains(string(b3.rawBytes), `"Run":"立即运行"`) {
		t.Fatalf("deep override missing in bundle")
	}

	// 4. Explicit source preference "codex-theme" overrides active usage-monitor
	pCodex := NewI18nProvider(codexDir, umDir, "codex-theme")
	if b := pCodex.Bundle(); b.source != "codex-theme" {
		t.Fatalf("expected explicit codex-theme, got %s", b.source)
	}

	// 5. Explicit source preference "off" disables all i18n
	pOff := NewI18nProvider(codexDir, umDir, "off")
	if b := pOff.Bundle(); b.source != "none" || b.locale != "" {
		t.Fatalf("expected none when off, got source=%s locale=%s", b.source, b.locale)
	}

	// 6. usage-monitor-only user (no codex-theme installed) works cleanly
	pUMOnly := NewI18nProvider(filepath.Join(t.TempDir(), "missing"), umDir, "auto")
	if b := pUMOnly.Bundle(); b.source != "usage-monitor" || b.locale != "zh-CN" {
		t.Fatalf("expected usage-monitor only to work, got source=%s locale=%s", b.source, b.locale)
	}
}

func TestRelayWebSocketAgainstHTTP2Upstream(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	upSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><head></head><body>ok</body></html>`))
		case "/connect-websocket":
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Logf("upstream ws upgrade failed (proto=%s): %v", r.Proto, err)
				return
			}
			defer c.Close()
			mt, msg, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(mt, msg)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	upSrv.EnableHTTP2 = true
	upSrv.StartTLS()
	defer upSrv.Close()

	pu, _ := url.Parse(upSrv.URL)
	port, _ := strconv.Atoi(pu.Port())

	disc := NewDiscoverer(nil)
	disc.setCurrent(&Upstream{PID: 1, Port: port, CSRFToken: "tok-ws", Version: "2.38.0"})
	proxy := NewProxy(disc, NewI18nProvider(t.TempDir(), "", "off"))

	// Trigger HTTP/2 transport initialization via an upstream GET (e.g. serveIndex),
	// matching real startup where HTTP traffic shares or precedes WebSocket upgrades.
	idxRec := httptest.NewRecorder()
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:58900/", nil)
	proxy.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("expected index 200, got %d: %s", idxRec.Code, idxRec.Body.String())
	}

	gwSrv := httptest.NewServer(proxy)
	defer gwSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(gwSrv.URL, "http") + "/connect-websocket"
	hdr := http.Header{"Origin": {gwSrv.URL}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("gateway ws dial failed: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping-mendel")); err != nil {
		t.Fatalf("ws write failed: %v", err)
	}
	_, got, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("ws read failed (expected relayed echo, got close/error): %v", err)
	}
	if string(got) != "ping-mendel" {
		t.Fatalf("expected echoed message %q, got %q", "ping-mendel", string(got))
	}
}

func TestPatchOfficialMainJS(t *testing.T) {
	// Representative minified snippet covering decoy markers + both sidebar touch-drag gating and hN auto-scroll
	sample := []byte(
		`if(n?.type==="sidebar-agent")break;var decoy={scrollToBottomThreshold:100};` +
			`var rw=(0,F.useCallback)(Hb=>{if(!na&&Hb.type==="row")return Jr(Hb);if(!na&&a==="sidebar"&&Hb.type==="sidebar-agent"){return null}});` +
			`var hN=({threshold:a=25,smoothScroll:b=!1,scrollToBottomThreshold:h=100}={})=>{` +
			`var O=()=>{var Z=q.current;if(Z){var V=Z.scrollHeight,X=Math.max(0,V-Z.clientHeight);b?Z.scrollTo({top:V,behavior:"smooth"}):Z.scrollTo({top:V,behavior:"instant"});V=Z.scrollTop;v.current=V;u.current=X;}};` +
			`var V=()=>{var X=q.current;if(X){var Y=X.scrollTop,U=Math.max(0,X.scrollHeight-X.clientHeight),aa=U-Y<=a,ba=U<u.current&&Y>=U-1,ca=Y-v.current,da=nYb(X),ha=!1;` +
			`if(ca<0&&t.current&&!ba&&!da){ha=X.clientWidth;var fa=ha!==x.current;x.current=ha;if(ha=fa||U<u.current)(fa=dN())&&fa.y?(ha=fa.target,ha=ha instanceof Node&&!lYb(X,ha)?fa.source==="key"&&ha.contains(X):!0):ha=!1,ha=!ha}` +
			`fa=U-u.current;fa=da||ca>0&&fa>0&&ca<=fa+1||ca<0&&fa<0&&ca>=fa-1;var ea=t.current;y.current===null||ca===0||ba||fa||(y.current=null);` +
			`ca<0&&!ba&&!ha&&!da?(t.current=!1,gN.delete(X)):ca>0&&aa&&!K.current&&!fa&&(t.current=!0);ea!==t.current&&(M(),G.current?.(t.current));v.current=Y;u.current=U}};};`,
	)

	patched := string(patchOfficialMainJS(sample))
	for _, want := range []string{
		`if(Hb.type==="row")return Jr(Hb);`,
		`var _p0=Math.min(v.current,Z.scrollTop),_t0=performance.now();`,
		`behavior:"instant"});if(!b){Math.abs(Z.scrollTop-X)>1&&(Z.scrollTop=X);`,
		`(Math.abs(Z.scrollTop-X)>1||(_p0<=1&&X>1))&&typeof requestAnimationFrame==="function"&&requestAnimationFrame(()=>{if(Z.isConnected&&t.current&&!K.current)`,
		`V=Math.max(0,Math.min(X,Z.scrollTop));v.current=V;u.current=X;`,
		`var U=Math.max(0,X.scrollHeight-X.clientHeight),Y=Math.max(0,Math.min(U,X.scrollTop)),`,
		`if(ha=fa||U<u.current)`,
		`ca<-0.5&&!ba&&!ha&&!da?(t.current=!1,gN.delete(X)):ca>0&&aa&&!K.current&&(!fa||(!da&&!!(dN()?.y)))&&(t.current=!0)`,
		`if(!(t.current&&!ba&&!ha&&!da&&ca<0&&ca>=-0.5))v.current=Y;`,
	} {
		if !strings.Contains(patched, want) {
			t.Fatalf("patched main.js missing expected fragment %q\ngot: %s", want, patched)
		}
	}
	if strings.Contains(patched, `if(!na&&Hb.type==="row")`) {
		t.Fatalf("sidebar row touch gate should be removed")
	}

	// Unrelated JS should pass through untouched
	unchanged := []byte(`console.log("hello world");`)
	if got := string(patchOfficialMainJS(unchanged)); got != string(unchanged) {
		t.Fatalf("expected unrelated JS unchanged, got %q", got)
	}

	// Representative 2.41.x IM hook shape with input guard + S(W);T(W); before v.current=W;
	sample241 := []byte(
		`var IM=({threshold:a=25,smoothScroll:b=!1,scrollToBottomThreshold:h=100}={})=>{` +
			`var N=(0,H.useCallback)((Z=!1)=>{var Y=r.current;if(Y){var U=Y.scrollHeight,X=Math.max(0,U-Y.clientHeight),W=Math.min(v.current,Y.scrollTop);b?Y.scrollTo({top:U,`+"\n"+`behavior:"smooth"}):Y.scrollTo({top:U,behavior:"instant"});U=Y.scrollTop;v.current=U;x.current=X;}},[b]);` +
			`var U=()=>{var X=r.current;if(X){var W=X.scrollTop,ba=Math.max(0,X.scrollHeight-X.clientHeight),ea=ba-W<=a,aa=ba<x.current&&W>=ba-1,pa=W-v.current,ja=LZb(X),na=!1;` +
			`if(pa<0&&u.current&&!aa&&!ja){na=X.clientWidth;var la=na!==y.current;y.current=na;if(na=la||ba<x.current)(la=EM())&&la.y?(na=la.target,na=na instanceof Node&&!JZb(X,na)?la.source==="key"&&na.contains(X):!0):na=!1,na=!na}` +
			`la=ba-x.current;la=ja||pa>0&&la>0&&pa<=la+1||pa<0&&la<0&&pa>=la-1;var ca=u.current;` +
			`pa<0&&!aa&&!na&&!ja?(u.current=!1,HM.delete(X)):pa>0&&ea&&!L.current&&!la&&(u.current=!0);` +
			`ca!==u.current&&(M(),F.current?.(u.current));!na||ea||L.current||(N(!0),W=X.scrollTop);S(W);T(W);v.current=W;x.current=ba}};};`,
	)
	patched241 := string(patchOfficialMainJS(sample241))
	for _, want := range []string{
		`var _p0=Math.min(v.current,Y.scrollTop),_t0=performance.now();`,
		`behavior:"instant"});if(!b){Math.abs(Y.scrollTop-X)>1&&(Y.scrollTop=X);`,
		`(Math.abs(Y.scrollTop-X)>1||(_p0<=1&&X>1))&&typeof requestAnimationFrame==="function"&&requestAnimationFrame(()=>{if(Y.isConnected&&u.current&&!L.current)`,
		`U=Math.max(0,Math.min(X,Y.scrollTop));v.current=U;x.current=X;`,
		`var ba=Math.max(0,X.scrollHeight-X.clientHeight),W=Math.max(0,Math.min(ba,X.scrollTop)),`,
		`if(na=la||ba<x.current)`,
		`pa<-0.5&&!aa&&!na&&!ja?(u.current=!1,HM.delete(X)):pa>0&&ea&&!L.current&&(!la||(!ja&&!!(EM()?.y)))&&(u.current=!0)`,
		`;if(!(u.current&&!aa&&!na&&!ja&&pa<0&&pa>=-0.5))v.current=W;x.current=ba`,
	} {
		if !strings.Contains(patched241, want) {
			t.Fatalf("patched 2.41.x main.js missing expected fragment %q\ngot: %s", want, patched241)
		}
	}

	// Representative 2.42.x nO hook shape with lO(el,max) clamp helper + clientHeight growth guard + scroll listener
	sample242 := []byte(
		`var nO=({threshold:a=25,smoothScroll:b=!1,scrollToBottomThreshold:h=100}={})=>{` +
			`var Q=(0,H.useCallback)((V=!1)=>{var Y=r.current;if(Y){var W=Y.scrollHeight,ba=Y.clientHeight,ca=Math.max(0,W-ba),aa=Math.min(v.current,` + "\n" +
			`lO(Y,ca));b?Y.scrollTo({top:W,behavior:"smooth"}):Y.scrollTo({top:W,behavior:"instant"});W=lO(Y,ca);v.current=W;x.current=ca;A.current=ba;}},[b]);` +
			`var W=()=>{var ba=r.current;if(ba){var ca=ba.clientHeight,aa=Math.max(0,ba.scrollHeight-ca),fa=lO(ba,aa),ka=aa-fa<=a,ja=aa<x.current&&fa>=aa-1,ma=fa-v.current,va=$1b(ba),la=!1;` +
			`if(ma<0&&u.current&&!ja&&!va){var ha=ba.clientWidth;la=ha!==y.current;y.current=ha;ha=ca>A.current;if(la=la||` + "\n" +
			`ha||aa<x.current)(ha=iO())&&ha.y?(la=ha.target,la=la instanceof Node&&!X1b(ba,la)?ha.source==="key"&&la.contains(ba):!0):la=!1,la=!la}` +
			`ha=aa-x.current;ha=va||ma>0&&ha>0&&ma<=ha+1||ma<0&&ha<0&&ma>=ha-1;var da=u.current;C.current===null||ma===0||ja||ha||(C.current=null);` +
			`ma<0&&!ja&&!la&&!va?(u.current=!1,mO.delete(ba)):ma>0&&ka&&!K.current&&!ha&&(u.current=!0);` +
			`da!==u.current&&(N(),I.current?.(u.current));!la||ka||K.current||(Q(!0),fa=lO(ba,aa));T(fa);U(fa);v.current=fa;x.current=aa;A.current=ca}};` +
			`V.addEventListener("scroll",` + "\n" + `W,{passive:!0});return()=>{V.removeEventListener("scroll",W);Y()}};`,
	)
	patched242 := string(patchOfficialMainJS(sample242))
	for _, want := range []string{
		`var _p0=Math.min(v.current,Y.scrollTop),_t0=performance.now();`,
		`behavior:"instant"});if(!b){Math.abs(Y.scrollTop-ca)>1&&(Y.scrollTop=ca);`,
		`(Math.abs(Y.scrollTop-ca)>1||(_p0<=1&&ca>1))&&typeof requestAnimationFrame==="function"&&requestAnimationFrame(()=>{if(Y.isConnected&&u.current&&!K.current)`,
		`W=Math.max(0,Math.min(ca,Y.scrollTop));v.current=W;x.current=ca;A.current=ba;`,
		`if(la=la||`,
		`ma<-0.5&&!ja&&!la&&!va?(u.current=!1,mO.delete(ba)):ma>0&&ka&&!K.current&&(!ha||(!va&&!!(iO()?.y)))&&(u.current=!0)`,
		`;if(!(u.current&&!ja&&!la&&!va&&ma<0&&ma>=-0.5))v.current=fa;x.current=aa;A.current=ca`,
		`document.addEventListener("visibilitychange",_vis);window.addEventListener("pageshow",_vis);`,
		`Math.abs(V.scrollTop-Math.max(0,V.scrollHeight-V.clientHeight))>2&&Q(!0)`,
		`document.removeEventListener("visibilitychange",_vis);window.removeEventListener("pageshow",_vis);V.removeEventListener("scroll",W);Y()`,
	} {
		if !strings.Contains(patched242, want) {
			t.Fatalf("patched 2.42.x main.js missing expected fragment %q\ngot: %s", want, patched242)
		}
	}
}

func TestDiscovererHTTPFallbackAndSchemeSwitch(t *testing.T) {
	const tok = "tok-http-242"
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	httpUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><script>window.__APP_CONFIG__={"csrfToken":""};</script></head><body>ok-http</body></html>`))
		case "/exa.language_server_pb.LanguageServerService/GetStatus":
			if r.Header.Get("x-codeium-csrf-token") != tok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case "/connect-websocket":
			if r.Header.Get("x-codeium-csrf-token") != tok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			if mt, msg, err := c.ReadMessage(); err == nil {
				_ = c.WriteMessage(mt, msg)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpUp.Close()

	pu, _ := url.Parse(httpUp.URL)
	httpPort, _ := strconv.Atoi(pu.Port())

	daemonDir := t.TempDir()
	daemonFile := filepath.Join(daemonDir, fmt.Sprintf("hub_%d.json", httpPort))
	if err := os.WriteFile(daemonFile, []byte(fmt.Sprintf(`{"pid":42,"httpsPort":0,"httpPort":%d,"lsVersion":"2.42.0","csrfToken":%q}`, httpPort, tok)), 0o600); err != nil {
		t.Fatal(err)
	}

	var changes atomic.Int64
	disc := NewDiscoverer(func(*Upstream) { changes.Add(1) })
	disc.daemonDirs = []string{daemonDir}
	up := disc.Scan()
	if up == nil || up.Scheme != "http" || up.Port != httpPort || up.BaseURL() != fmt.Sprintf("http://127.0.0.1:%d", httpPort) || up.wsScheme() != "ws" {
		t.Fatalf("expected HTTP upstream fallback, got %+v", up)
	}

	// Verify scheme change on the same port triggers onChange (preventing stale HTTPS/HTTP cache)
	before := changes.Load()
	disc.setCurrent(&Upstream{PID: 42, Port: httpPort, Scheme: "https", CSRFToken: tok})
	if changes.Load() != before+1 {
		t.Fatalf("expected onChange on scheme switch for same port")
	}
	disc.setCurrent(up)

	// Verify proxy serves HTML, RPC, and ws:// WebSocket against HTTP-only upstream
	proxy := NewProxy(disc, NewI18nProvider(t.TempDir(), "", "off"))
	idxRec := httptest.NewRecorder()
	proxy.ServeHTTP(idxRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:58900/", nil))
	if idxRec.Code != http.StatusOK || !strings.Contains(idxRec.Body.String(), "ok-http") || !strings.Contains(idxRec.Body.String(), `"csrfToken":"`+tok+`"`) {
		t.Fatalf("unexpected HTTP upstream index response: code=%d body=%s", idxRec.Code, idxRec.Body.String())
	}

	gwSrv := httptest.NewServer(proxy)
	defer gwSrv.Close()

	rpcResp, err := http.Post(gwSrv.URL+"/exa.language_server_pb.LanguageServerService/GetStatus", "application/json", strings.NewReader("{}"))
	if err != nil || rpcResp.StatusCode != http.StatusOK {
		t.Fatalf("expected proxied HTTP RPC 200, err=%v resp=%v", err, rpcResp)
	}
	_ = rpcResp.Body.Close()

	wsURL := "ws" + strings.TrimPrefix(gwSrv.URL, "http") + "/connect-websocket"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Origin": {gwSrv.URL}})
	if err != nil {
		t.Fatalf("gateway ws dial to HTTP upstream failed: %v", err)
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping-http-242")); err != nil {
		t.Fatalf("ws write failed: %v", err)
	}
	if _, got, err := conn.ReadMessage(); err != nil || string(got) != "ping-http-242" {
		t.Fatalf("expected ws echo ping-http-242, got %q err=%v", string(got), err)
	}

	// Verify HTTPS is preferred when both httpsPort and httpPort are valid
	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<script>window.__APP_CONFIG__={};</script>`))
		case "/exa.language_server_pb.LanguageServerService/GetStatus":
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer tlsUp.Close()
	tu, _ := url.Parse(tlsUp.URL)
	tlsPort, _ := strconv.Atoi(tu.Port())
	if err := os.WriteFile(daemonFile, []byte(fmt.Sprintf(`{"pid":42,"httpsPort":%d,"httpPort":%d,"lsVersion":"2.38.0","csrfToken":%q}`, tlsPort, httpPort, tok)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := disc.Scan(); got == nil || got.Scheme != "https" || got.Port != tlsPort {
		t.Fatalf("expected HTTPS preferred when both ports valid, got %+v", got)
	}
}
