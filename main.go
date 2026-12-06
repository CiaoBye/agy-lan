package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.2.3"

const (
	sessionCookieName = "agy_lan_session"
	maxPairAttempts   = 5
)

var (
	//go:embed assets/favicon.svg
	antigravityFaviconSVG []byte
	//go:embed assets/apple-touch-icon.png
	antigravityAppleTouchIconPNG []byte
	//go:embed plugin/skills/agy-lan/SKILL.md
	embeddedSkillMD []byte
	proxyHeaderKeys = [...]string{"X-Forwarded-For", "X-Real-Ip", "Forwarded", "Cf-Connecting-Ip", "True-Client-Ip"}
	hdrGzip         = []string{"gzip"}
	hdrVaryEnc      = []string{"Accept-Encoding"}
	hdrJSON         = []string{"application/json"}
	hdrNoStore      = []string{"no-store"}
	hdrHTML         = []string{"text/html; charset=utf-8"}
	hdrNoCache      = []string{"no-cache"}
	hdrCacheDay     = []string{"public, max-age=86400"}
	hdrFavLen       = []string{strconv.Itoa(len(antigravityFaviconSVG))}
	hdrAppleLen     = []string{strconv.Itoa(len(antigravityAppleTouchIconPNG))}
)

func orStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
func envOr(key, def string) string { return orStr(strings.TrimSpace(os.Getenv(key)), def) }
func homeJoin(elems ...string) string {
	if home, _ := os.UserHomeDir(); home != "" {
		return filepath.Join(append([]string{home}, elems...)...)
	}
	return ""
}
func serveFaviconSVG(w http.ResponseWriter, r *http.Request) {
	serveCachedResponse(w, r, []string{"image/svg+xml"}, hdrCacheDay, nil, nil, antigravityFaviconSVG, nil, hdrFavLen)
}
func serveAppleTouchIconPNG(w http.ResponseWriter, r *http.Request) {
	serveCachedResponse(w, r, []string{"image/png"}, hdrCacheDay, nil, nil, antigravityAppleTouchIconPNG, nil, hdrAppleLen)
}

func serveCachedResponse(w http.ResponseWriter, r *http.Request, ct, cc, etag []string, gz, raw []byte, gzLen, rawLen []string) {
	h := w.Header()
	if len(etag) > 0 && firstHeader(r, "If-None-Match") == etag[0] {
		h["ETag"], h["Cache-Control"] = etag, cc
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h["Content-Type"], h["Cache-Control"] = ct, cc
	if len(etag) > 0 {
		h["ETag"], h["Vary"] = etag, hdrVaryEnc
	}
	body, clen := raw, rawLen
	if len(gz) > 0 && (len(raw) == 0 || strings.Contains(firstHeader(r, "Accept-Encoding"), "gzip")) {
		h["Content-Encoding"], body, clen = hdrGzip, gz, gzLen
	}
	h["Content-Length"] = clen
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dst+".tmp", data, perm); err != nil {
		return err
	}
	return os.Rename(dst+".tmp", dst)
}

func syncPluginSkill(pluginDir string) error {
	if strings.TrimSpace(pluginDir) == "" || len(embeddedSkillMD) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "plugin.json")); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	dst := filepath.Join(pluginDir, "skills", "agy-lan", "SKILL.md")
	if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, embeddedSkillMD) {
		return nil
	}
	return writeFileAtomic(dst, embeddedSkillMD, 0o644)
}

func readJSONFile(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}), dst)
}

func writeJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'), perm)
}

func httpDoRead(ctx context.Context, client *http.Client, method, urlStr string, body io.Reader, hdrs map[string]string, limit int64) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, urlStr, body)
	if err != nil {
		return 0, nil, nil, err
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, resp.Header, data, err
}

func detectLANIPv4() string {
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if addrs, _ := ifc.Addrs(); ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagLoopback == 0 {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.To4().IsPrivate() {
					return n.IP.To4().String()
				}
			}
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header()["Content-Type"] = hdrJSON
	_ = json.NewEncoder(w).Encode(v)
}

func postJSON[Req any](mux *http.ServeMux, pattern string, fn func(*http.Request, Req) (any, int, error)) {
	mux.HandleFunc("POST "+pattern, func(w http.ResponseWriter, r *http.Request) {
		var req Req
		if r.Body != nil {
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
				http.Error(w, "invalid json", http.StatusBadRequest)
				return
			}
		}
		if res, code, err := fn(r, req); err != nil {
			http.Error(w, err.Error(), code)
		} else {
			writeJSON(w, res)
		}
	})
}

type PairedDevice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type LANAuth struct {
	statePath string
	trustLAN  atomic.Bool
	fastToks  atomic.Pointer[map[string]struct{}]
	mu        sync.RWMutex
	state     struct {
		TrustLAN      bool              `json:"trust_lan"`
		SessionHashes map[string]string `json:"session_hashes,omitempty"`
	}
	pairCode string
	pairExp  time.Time
	pairFail int
}

func NewLANAuth(dataDir string, defaultTrustLAN bool) *LANAuth {
	trust := defaultTrustLAN
	if raw := strings.ToLower(envOr("AGY_LAN_TRUST_LAN", "")); raw != "" {
		trust = raw == "1" || raw == "true" || raw == "yes"
	}
	a := &LANAuth{statePath: filepath.Join(dataDir, "auth_state.json")}
	a.state.TrustLAN = trust
	_ = readJSONFile(a.statePath, &a.state)
	if a.state.SessionHashes == nil {
		a.state.SessionHashes = make(map[string]string)
	}
	a.trustLAN.Store(a.state.TrustLAN)
	return a
}

func (a *LANAuth) saveLocked() error { return writeJSONFile(a.statePath, a.state, 0o600) }
func (a *LANAuth) TrustLAN() bool    { return a.trustLAN.Load() }
func (a *LANAuth) PairedCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.state.SessionHashes)
}
func (a *LANAuth) SetTrustLAN(v bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.TrustLAN = v
	a.trustLAN.Store(v)
	return a.saveLocked()
}

func (a *LANAuth) ListDevices() []PairedDevice {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]PairedDevice, 0, len(a.state.SessionHashes))
	for h, label := range a.state.SessionHashes {
		out = append(out, PairedDevice{h[:min(12, len(h))], label})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (a *LANAuth) RevokeDevice(prefix string) (int, error) {
	p := strings.ToLower(strings.TrimSpace(prefix))
	if p == "" {
		return 0, fmt.Errorf("请指定设备 ID 前缀或 all")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fastToks.Store(nil)
	if p == "all" {
		if n := len(a.state.SessionHashes); n > 0 {
			a.state.SessionHashes = make(map[string]string)
			return n, a.saveLocked()
		}
		return 0, nil
	}
	if len(p) < 4 {
		return 0, fmt.Errorf("设备 ID 前缀至少 4 位")
	}
	match, count := "", 0
	for h := range a.state.SessionHashes {
		if strings.HasPrefix(h, p) {
			match, count = h, count+1
		}
	}
	if count != 1 {
		return 0, fmt.Errorf("匹配到 %d 个设备 (前缀 %s)", count, p)
	}
	delete(a.state.SessionHashes, match)
	return 1, a.saveLocked()
}

func (a *LANAuth) NewPairCode() (string, time.Time, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", time.Time{}, err
	}
	code, exp := fmt.Sprintf("%06d", n.Int64()), time.Now().Add(5*time.Minute)
	a.mu.Lock()
	a.pairCode, a.pairExp, a.pairFail = code, exp, 0
	a.mu.Unlock()
	return code, exp, nil
}

func (a *LANAuth) consumePairCode(provided, label string) (string, bool) {
	clean := strings.TrimSpace(provided)
	a.mu.Lock()
	defer a.mu.Unlock()
	if clean == "" || a.pairCode == "" || time.Now().After(a.pairExp) {
		a.pairCode = ""
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(a.pairCode), []byte(clean)) != 1 {
		if a.pairFail++; a.pairFail >= maxPairAttempts {
			a.pairCode = ""
		}
		return "", false
	}
	a.pairCode = ""
	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return "", false
	}
	tok := hex.EncodeToString(rawTok[:])
	sum := sha256.Sum256([]byte(tok))
	a.state.SessionHashes[hex.EncodeToString(sum[:])] = orStr(label, time.Now().Format("2006-01-02 15:04"))
	_ = a.saveLocked()
	return tok, true
}

func (a *LANAuth) hasValidCookie(r *http.Request) bool {
	var val string
	for _, h := range r.Header["Cookie"] {
		for s := h; s != "" && val == ""; {
			var part string
			part, s, _ = strings.Cut(s, ";")
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.TrimSpace(k) == sessionCookieName {
				val = strings.TrimSpace(v)
			}
		}
	}
	if val == "" || len(val) > 128 {
		return false
	}
	if m := a.fastToks.Load(); m != nil {
		if _, ok := (*m)[val]; ok {
			return true
		}
	}
	var buf [128]byte
	sum := sha256.Sum256(buf[:copy(buf[:], val)])
	key := hex.EncodeToString(sum[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.state.SessionHashes[key]; !ok {
		return false
	}
	next := make(map[string]struct{}, 8)
	if prev := a.fastToks.Load(); prev != nil && len(*prev) < 64 {
		next = maps.Clone(*prev)
	}
	next[val] = struct{}{}
	a.fastToks.Store(&next)
	return true
}

func firstHeader(r *http.Request, key string) string {
	if vv := r.Header[key]; len(vv) > 0 {
		return vv[0]
	}
	return ""
}

func isSameOrigin(r *http.Request) bool {
	if origin := strings.TrimSpace(firstHeader(r, "Origin")); origin != "" {
		u, err := url.Parse(origin)
		return err == nil && strings.EqualFold(u.Host, r.Host)
	}
	sfs := strings.ToLower(strings.TrimSpace(firstHeader(r, "Sec-Fetch-Site")))
	return sfs == "" || sfs == "same-origin" || sfs == "none"
}

func (a *LANAuth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := strings.TrimSpace(r.RemoteAddr)
		var addr netip.Addr
		if ap, err := netip.ParseAddrPort(s); err == nil {
			addr = ap.Addr().Unmap()
		} else if a0, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			addr = a0.Unmap()
		}
		for _, k := range proxyHeaderKeys {
			if strings.TrimSpace(firstHeader(r, k)) != "" {
				addr = netip.Addr{}
				break
			}
		}
		if !addr.IsValid() || (!addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast()) {
			http.Error(w, "forbidden: private LAN access only", http.StatusForbidden)
			return
		}
		switch p := r.URL.Path; {
		case strings.HasPrefix(p, "/__agy_lan/admin/"):
			if !addr.IsLoopback() {
				http.Error(w, "forbidden: loopback only", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		case p == "/__agy_lan/healthz" || p == "/__agy_lan/login" || p == "/__agy_lan/pair" || p == "/__agy_lan/favicon.svg" || p == "/__agy_lan/apple-touch-icon.png" || p == "/favicon.svg" || p == "/favicon.ico" || p == "/apple-touch-icon.png":
			next.ServeHTTP(w, r)
		case (strings.EqualFold(firstHeader(r, "Upgrade"), "websocket") || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions)) && !isSameOrigin(r):
			http.Error(w, "forbidden: cross-origin request rejected", http.StatusForbidden)
		case addr.IsLoopback() || a.trustLAN.Load() || a.hasValidCookie(r):
			next.ServeHTTP(w, r)
		case r.Method == http.MethodGet && strings.Contains(firstHeader(r, "Accept"), "text/html"):
			http.Redirect(w, r, "/__agy_lan/login", http.StatusFound)
		default:
			http.Error(w, "unauthorized: pairing required", http.StatusUnauthorized)
		}
	})
}

func (a *LANAuth) HandleLoginPage(w http.ResponseWriter, _ *http.Request) {
	w.Header()["Content-Type"], w.Header()["Cache-Control"] = hdrHTML, hdrNoStore
	_, _ = w.Write([]byte(loginPageHTML))
}

func (a *LANAuth) HandlePair(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code, Label string }
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	} else if !isSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
	} else if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
	} else if tok, ok := a.consumePairCode(req.Code, req.Label); !ok {
		http.Error(w, "配对码无效或已过期", http.StatusUnauthorized)
	} else {
		http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: tok, Path: "/", MaxAge: 90 * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		writeJSON(w, map[string]bool{"ok": true})
	}
}

func main() {
	defPort := 58900
	if p, err := strconv.Atoi(envOr("AGY_LAN_PORT", "")); err == nil && p > 0 && p <= 65535 {
		defPort = p
	}
	if len(os.Args) > 1 && runCLI(defPort, os.Args[1], os.Args[2:]) {
		return
	}
	port := flag.Int("port", defPort, "LAN HTTP/WebSocket listen port")
	trustLAN := flag.Bool("trust-lan", true, "Allow passwordless access from private LAN (can toggle via 'agy-lan mode')")
	codexDir := flag.String("codex-dir", defaultCodexDir(), "Path to antigravity-codex-theme directory")
	usageMonitorDir := flag.String("usage-monitor-dir", "", "Path to usage-monitor data or host-i18n directory (auto-detected if empty)")
	i18nSource := flag.String("i18n-source", defaultI18nSource(), "Host i18n source: auto, usage-monitor, codex-theme, or off")
	autoUpdate := flag.String("auto-update", defaultAutoUpdateMode(), "Auto-update mode: auto, notify, or off")
	dataDir := flag.String("data-dir", envOr("AGY_LAN_DATA_DIR", envOr("ANTIGRAVITY_EXECUTABLE_DATA_DIR", homeJoin(".config", "agy-lan"))), "Data directory for pairing state")
	flag.Parse()

	auth, codex, disc := NewLANAuth(*dataDir, *trustLAN), NewI18nProvider(*codexDir, *usageMonitorDir, *i18nSource), NewDiscoverer(nil)
	proxy := NewProxy(disc, codex)
	disc.onChange = proxy.OnUpstreamChange
	disc.Start(5 * time.Second)
	defer disc.Stop()

	restartCh := make(chan struct{}, 1)
	updater := NewUpdater(UpdaterConfig{Mode: *autoUpdate, ActiveCount: proxy.ActiveWS, OnRestart: func() {
		select {
		case restartCh <- struct{}{}:
		default:
		}
	}})
	updater.Start()
	defer updater.Stop()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /__agy_lan/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "version": version})
	})
	mux.HandleFunc("GET /__agy_lan/favicon.svg", serveFaviconSVG)
	mux.HandleFunc("GET /favicon.svg", serveFaviconSVG)
	mux.HandleFunc("GET /__agy_lan/apple-touch-icon.png", serveAppleTouchIconPNG)
	mux.HandleFunc("GET /favicon.ico", serveAppleTouchIconPNG)
	mux.HandleFunc("GET /apple-touch-icon.png", serveAppleTouchIconPNG)
	mux.HandleFunc("GET /__agy_lan/login", auth.HandleLoginPage)
	mux.HandleFunc("POST /__agy_lan/pair", auth.HandlePair)
	mux.HandleFunc("GET /__agy_lan/i18n.js", codex.ServeJS)
	mux.HandleFunc("GET /__agy_lan/codex-i18n.js", codex.ServeJS)
	mux.HandleFunc("/__agy_lan/worker-proxy/", codex.ServeWorkerProxy)
	mux.HandleFunc("/__agy_lan/worker-proxy", codex.ServeWorkerProxy)
	mux.HandleFunc("GET /__agy_lan/admin/devices", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"devices": auth.ListDevices()})
	})
	mux.HandleFunc("GET /__agy_lan/admin/status", func(w http.ResponseWriter, _ *http.Request) {
		u, cb, up := disc.Current(), codex.Bundle(), updater.Status()
		writeJSON(w, map[string]any{
			"version": version, "port": *port, "lan_ip": detectLANIPv4(), "trust_lan": auth.TrustLAN(), "paired_count": auth.PairedCount(),
			"connected": u != nil, "upstream": u, "active_ws": proxy.ActiveWS(), "i18n_source": cb.source, "i18n_locale": cb.locale,
			"i18n_depth": cb.depth, "i18n_entries": cb.dictCount, "i18n_patterns": cb.patternCount, "custom_js": cb.hasCustomJS,
			"codex_etag": cb.etag, "worker_origin": cb.workerOrigin != "", "auto_update": up.Mode, "latest_version": up.LatestVersion,
			"update_available": up.UpdateAvailable, "pending_restart": up.PendingRestart, "last_update_check": up.LastCheck, "last_update_error": up.LastError,
		})
	})
	postJSON(mux, "/__agy_lan/admin/pair-code", func(_ *http.Request, _ struct{}) (any, int, error) {
		code, exp, err := auth.NewPairCode()
		return map[string]any{"code": code, "expires_at": exp.Format(time.RFC3339), "lan_url": fmt.Sprintf("http://%s:%d", detectLANIPv4(), *port)}, 500, err
	})
	postJSON(mux, "/__agy_lan/admin/mode", func(_ *http.Request, req map[string]bool) (any, int, error) {
		return map[string]any{"trust_lan": req["trust_lan"]}, 500, auth.SetTrustLAN(req["trust_lan"])
	})
	postJSON(mux, "/__agy_lan/admin/revoke", func(_ *http.Request, req map[string]string) (any, int, error) {
		n, err := auth.RevokeDevice(req["id"])
		return map[string]any{"revoked": n, "paired_count": auth.PairedCount()}, 400, err
	})
	postJSON(mux, "/__agy_lan/admin/update", func(r *http.Request, req map[string]bool) (any, int, error) {
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		res, err := updater.runCheck(ctx, !req["check_only"], true)
		return res, 502, err
	})
	mux.Handle("/", proxy)

	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", *port))
	if err != nil {
		log.Fatalf("[agy-lan] failed to listen on 0.0.0.0:%d: %v", *port, err)
	}
	srv, cb := &http.Server{Handler: auth.Middleware(mux), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10, IdleTimeout: 120 * time.Second}, codex.Bundle()
	log.Printf("[agy-lan] v%s listening on http://%s:%d (trust_lan=%v, auto_update=%s, i18n=%s locale=%s exact=%d patterns=%d, custom_js=%v)",
		version, detectLANIPv4(), *port, auth.TrustLAN(), updater.Status().Mode, cb.source, cb.locale, cb.dictCount, cb.patternCount, cb.hasCustomJS)

	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[agy-lan] serve error: %v", err)
		}
	}()
	select {
	case <-stopCh:
		log.Printf("[agy-lan] shutting down...")
	case <-restartCh:
		log.Printf("[agy-lan] restarting to activate updated binary...")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func runCLI(port int, cmd string, args []string) bool {
	cli := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 90 * time.Second}
	call := func(path string, bodyObj, dst any) error {
		method, hdrs, r := http.MethodGet, map[string]string(nil), io.Reader(nil)
		if bodyObj != nil {
			b, _ := json.Marshal(bodyObj)
			method, hdrs, r = http.MethodPost, map[string]string{"Content-Type": "application/json"}, bytes.NewReader(b)
		}
		code, _, raw, err := httpDoRead(context.Background(), cli, method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), r, hdrs, 1<<20)
		if err == nil && code != http.StatusOK {
			return fmt.Errorf("%s", strings.TrimSpace(string(raw)))
		}
		if err != nil || dst == nil {
			return err
		}
		if s, ok := dst.(*string); ok {
			*s = strings.TrimSpace(string(raw))
			return nil
		}
		return json.Unmarshal(raw, dst)
	}
	fail := func(err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "操作失败 (端口 %d): %v\n", port, err)
			os.Exit(1)
		}
	}
	arg0 := ""
	if len(args) > 0 {
		arg0 = strings.TrimSpace(args[0])
	}
	switch cmd {
	case "pair":
		var out map[string]string
		fail(call("/__agy_lan/admin/pair-code", struct{}{}, &out))
		fmt.Printf("局域网地址: %s\n登录配对页: %s/__agy_lan/login\n6位配对码:  %s (5分钟有效)\n", out["lan_url"], out["lan_url"], out["code"])
	case "status":
		var raw string
		fail(call("/__agy_lan/admin/status", nil, &raw))
		fmt.Println(raw)
	case "mode":
		trust, ok := map[string]bool{"trust": true, "lan": true, "open": true, "pair": false, "strict": false}[strings.ToLower(arg0)]
		if !ok {
			fmt.Fprintln(os.Stderr, "用法: agy-lan mode [trust|pair]")
			os.Exit(2)
		}
		fail(call("/__agy_lan/admin/mode", map[string]bool{"trust_lan": trust}, nil))
		fmt.Println(map[bool]string{true: "已切换为：家庭私网免密模式 (trust_lan=true)", false: "已切换为：严格配对模式 (trust_lan=false，仅已配对设备可访问)"}[trust])
	case "devices":
		var out struct{ Devices []PairedDevice }
		fail(call("/__agy_lan/admin/devices", nil, &out))
		if len(out.Devices) == 0 {
			fmt.Println("当前暂无已配对设备")
			return true
		}
		fmt.Printf("已配对设备 (%d):\n", len(out.Devices))
		for _, d := range out.Devices {
			fmt.Printf("  %s  %s\n", d.ID, d.Label)
		}
	case "revoke":
		if arg0 == "" {
			fmt.Fprintln(os.Stderr, "用法: agy-lan revoke <设备ID前缀|all>")
			os.Exit(2)
		}
		var out map[string]int
		fail(call("/__agy_lan/admin/revoke", map[string]string{"id": arg0}, &out))
		fmt.Printf("已撤销 %d 台设备，当前剩余已配对设备: %d\n", out["revoked"], out["paired_count"])
	case "update":
		chk := arg0 == "--check" || arg0 == "-c" || arg0 == "check"
		var out UpdateResult
		if call("/__agy_lan/admin/update", map[string]bool{"check_only": chk}, &out) != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			var err error
			out, err = NewUpdater(UpdaterConfig{Mode: "auto"}).runCheck(ctx, !chk, false)
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "检查/更新失败: %v\n", err)
				os.Exit(1)
			}
		}
		fmt.Println(out.Message)
	case "skill":
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-o" || args[i] == "--output" {
				if err := writeFileAtomic(args[i+1], embeddedSkillMD, 0o644); err != nil {
					fmt.Fprintf(os.Stderr, "写入 SKILL.md 失败: %v\n", err)
					os.Exit(1)
				}
				return true
			}
		}
		_, _ = os.Stdout.Write(embeddedSkillMD)
	case "version", "-v", "--version":
		fmt.Println("agy-lan", version)
	default:
		return false
	}
	return true
}

const loginPageHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"/><link rel="icon" type="image/svg+xml" href="/__agy_lan/favicon.svg" sizes="any"/><link rel="icon" type="image/png" sizes="180x180" href="/__agy_lan/apple-touch-icon.png"/><link rel="apple-touch-icon" sizes="180x180" href="/__agy_lan/apple-touch-icon.png"/><title>Antigravity 局域网配对</title><style>:root{color-scheme:dark light}body{margin:0;min-height:100dvh;display:grid;place-items:center;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;background:#0d0d0f;color:#f4f4f5;padding:24px}.card{width:100%;max-width:340px;background:#18181b;border:1px solid #27272a;border-radius:16px;padding:24px;box-sizing:border-box}h1{margin:0 0 8px;font-size:18px;font-weight:600}p{margin:0 0 18px;font-size:13px;color:#a1a1aa;line-height:1.5}input{width:100%;box-sizing:border-box;font-size:22px;letter-spacing:6px;text-align:center;padding:12px;border-radius:10px;border:1px solid #3f3f46;background:#09090b;color:#fff;outline:none}input:focus{border-color:#60a5fa}button{width:100%;margin-top:14px;padding:12px;border:none;border-radius:10px;background:#2563eb;color:#fff;font-size:15px;font-weight:600;cursor:pointer}button:disabled{opacity:.5}.err{margin-top:10px;font-size:13px;color:#f87171;min-height:18px;text-align:center}</style></head><body><div class="card"><h1>Antigravity 局域网配对</h1><p>在电脑终端运行 <code>agy-lan pair</code> 获取 6 位配对码，验证一次后浏览器会长期记住登录状态。</p><form id="f"><input id="c" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000" required autofocus/><button id="b" type="submit">连接</button><div id="e" class="err"></div></form></div><script>document.getElementById('f').addEventListener('submit',async ev=>{ev.preventDefault();const b=document.getElementById('b'),e=document.getElementById('e');b.disabled=true;e.textContent='';try{const r=await fetch('/__agy_lan/pair',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:document.getElementById('c').value.trim(),label:navigator.userAgent.slice(0,48)})});if(!r.ok){e.textContent=await r.text()||'配对失败';b.disabled=false;return;}location.replace('/');}catch(_){e.textContent='网络错误';b.disabled=false;}});</script></body></html>`
