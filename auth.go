package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "agy_lan_session"
	sessionMaxAgeSec  = 90 * 24 * 3600
	pairCodeTTL       = 5 * time.Minute
	maxPairAttempts   = 5
)

type persistedAuthState struct {
	TrustLAN      bool              `json:"trust_lan"`
	SessionHashes map[string]string `json:"session_hashes,omitempty"` // sha256(token) -> label
}

type PairedDevice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type pairingEntry struct {
	code     string
	expires  time.Time
	failures int
}

// LANAuth enforces private-LAN-only access, optional home passwordless mode,
// and persistent device pairing cookies with same-origin CSRF checks.
type LANAuth struct {
	statePath string

	mu       sync.RWMutex
	state    persistedAuthState
	pairCode *pairingEntry
}

func NewLANAuth(dataDir string, defaultTrustLAN bool) *LANAuth {
	a := &LANAuth{
		statePath: filepath.Join(dataDir, "auth_state.json"),
		state: persistedAuthState{
			TrustLAN:      defaultTrustLAN,
			SessionHashes: make(map[string]string),
		},
	}
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("AGY_LAN_TRUST_LAN"))); raw != "" {
		a.state.TrustLAN = raw == "1" || raw == "true" || raw == "yes"
	}
	// Persisted user choice (from `agy-lan mode`) wins across restarts.
	a.load()
	return a
}

func (a *LANAuth) load() {
	raw, err := os.ReadFile(a.statePath)
	if err != nil {
		return
	}
	var st persistedAuthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if st.SessionHashes == nil {
		st.SessionHashes = make(map[string]string)
	}
	a.state = st
}

func (a *LANAuth) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(a.statePath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.statePath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.statePath)
}

func (a *LANAuth) TrustLAN() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state.TrustLAN
}

func (a *LANAuth) SetTrustLAN(v bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.TrustLAN = v
	return a.saveLocked()
}

func (a *LANAuth) PairedCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.state.SessionHashes)
}

func (a *LANAuth) ListDevices() []PairedDevice {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]PairedDevice, 0, len(a.state.SessionHashes))
	for h, label := range a.state.SessionHashes {
		id := h
		if len(id) > 12 {
			id = id[:12]
		}
		out = append(out, PairedDevice{ID: id, Label: label})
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

	if p == "all" {
		n := len(a.state.SessionHashes)
		if n == 0 {
			return 0, nil
		}
		a.state.SessionHashes = make(map[string]string)
		return n, a.saveLocked()
	}
	if len(p) < 4 {
		return 0, fmt.Errorf("设备 ID 前缀至少 4 位")
	}

	var matched []string
	for h := range a.state.SessionHashes {
		if strings.HasPrefix(h, p) {
			matched = append(matched, h)
		}
	}
	if len(matched) == 0 {
		return 0, fmt.Errorf("未找到匹配的设备 ID: %s", p)
	}
	if len(matched) > 1 {
		return 0, fmt.Errorf("前缀 %s 匹配到 %d 个设备，请提供更长前缀", p, len(matched))
	}
	delete(a.state.SessionHashes, matched[0])
	return 1, a.saveLocked()
}

// NewPairCode generates a 6-digit single-use pairing code valid for 5 minutes.
func (a *LANAuth) NewPairCode() (string, time.Time, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", time.Time{}, err
	}
	code := fmt.Sprintf("%06d", n.Int64())
	exp := time.Now().Add(pairCodeTTL)

	a.mu.Lock()
	a.pairCode = &pairingEntry{code: code, expires: exp}
	a.mu.Unlock()
	return code, exp, nil
}

func (a *LANAuth) consumePairCode(provided, label string) (string, bool) {
	clean := strings.TrimSpace(provided)
	if clean == "" {
		return "", false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pairCode == nil || time.Now().After(a.pairCode.expires) {
		a.pairCode = nil
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(a.pairCode.code), []byte(clean)) != 1 {
		a.pairCode.failures++
		if a.pairCode.failures >= maxPairAttempts {
			a.pairCode = nil
		}
		return "", false
	}
	a.pairCode = nil

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", false
	}
	tok := hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(tok))
	if label == "" {
		label = time.Now().Format("2006-01-02 15:04")
	}
	a.state.SessionHashes[hex.EncodeToString(sum[:])] = label
	_ = a.saveLocked()
	return tok, true
}

func (a *LANAuth) hasValidCookie(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(c.Value)))
	h := hex.EncodeToString(sum[:])

	a.mu.RLock()
	_, ok := a.state.SessionHashes[h]
	a.mu.RUnlock()
	return ok
}

func isLoopbackIP(ip net.IP) bool {
	return ip != nil && ip.IsLoopback()
}

func isPrivateOrLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func remoteIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

func hasProxyHeaders(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP", "True-Client-IP"} {
		if strings.TrimSpace(r.Header.Get(h)) != "" {
			return true
		}
	}
	return false
}

func isSameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		return sfs == "" || sfs == "same-origin" || sfs == "none"
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func isStateChanging(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func (a *LANAuth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := remoteIP(r)
		if !isPrivateOrLoopbackIP(ip) || hasProxyHeaders(r) {
			http.Error(w, "forbidden: private LAN access only", http.StatusForbidden)
			return
		}

		// Localhost admin / control endpoints
		if strings.HasPrefix(r.URL.Path, "/__agy_lan/admin/") {
			if !isLoopbackIP(ip) {
				http.Error(w, "forbidden: loopback only", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// Health, pairing & static icon endpoints
		switch r.URL.Path {
		case "/__agy_lan/healthz", "/__agy_lan/login", "/__agy_lan/pair",
			"/__agy_lan/favicon.svg", "/__agy_lan/apple-touch-icon.png",
			"/favicon.svg", "/favicon.ico", "/apple-touch-icon.png":
			next.ServeHTTP(w, r)
			return
		}

		// Same-origin protection on writes and WebSocket upgrades
		isWS := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
		if (isWS || isStateChanging(r.Method)) && !isSameOrigin(r) {
			http.Error(w, "forbidden: cross-origin request rejected", http.StatusForbidden)
			return
		}

		if isLoopbackIP(ip) || a.TrustLAN() || a.hasValidCookie(r) {
			next.ServeHTTP(w, r)
			return
		}

		if strings.Contains(r.Header.Get("Accept"), "text/html") && r.Method == http.MethodGet {
			http.Redirect(w, r, "/__agy_lan/login", http.StatusFound)
			return
		}
		http.Error(w, "unauthorized: pairing required", http.StatusUnauthorized)
	})
}

func (a *LANAuth) HandleLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(loginPageHTML))
}

func (a *LANAuth) HandlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !isSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		Code  string `json:"code"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	tok, ok := a.consumePairCode(req.Code, req.Label)
	if !ok {
		http.Error(w, "配对码无效或已过期", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   sessionMaxAgeSec,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

const loginPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<link rel="icon" type="image/svg+xml" href="/__agy_lan/favicon.svg" sizes="any" />
<link rel="icon" type="image/png" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" />
<link rel="apple-touch-icon" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" />
<title>Antigravity 局域网配对</title>
<style>
  :root { color-scheme: dark light; }
  body { margin:0; min-height:100dvh; display:grid; place-items:center; font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif; background:#0d0d0f; color:#f4f4f5; padding:24px; }
  .card { width:100%; max-width:340px; background:#18181b; border:1px solid #27272a; border-radius:16px; padding:24px; box-sizing:border-box; }
  h1 { margin:0 0 8px; font-size:18px; font-weight:600; }
  p { margin:0 0 18px; font-size:13px; color:#a1a1aa; line-height:1.5; }
  input { width:100%; box-sizing:border-box; font-size:22px; letter-spacing:6px; text-align:center; padding:12px; border-radius:10px; border:1px solid #3f3f46; background:#09090b; color:#fff; outline:none; }
  input:focus { border-color:#60a5fa; }
  button { width:100%; margin-top:14px; padding:12px; border:none; border-radius:10px; background:#2563eb; color:#fff; font-size:15px; font-weight:600; cursor:pointer; }
  button:disabled { opacity:.5; }
  .err { margin-top:10px; font-size:13px; color:#f87171; min-height:18px; text-align:center; }
</style>
</head>
<body>
<div class="card">
  <h1>Antigravity 局域网配对</h1>
  <p>在电脑终端运行 <code>agy-lan pair</code> 获取 6 位配对码，验证一次后浏览器会长期记住登录状态。</p>
  <form id="f">
    <input id="c" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000" required autofocus />
    <button id="b" type="submit">连接</button>
    <div id="e" class="err"></div>
  </form>
</div>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = document.getElementById('b'), err = document.getElementById('e');
  btn.disabled = true; err.textContent = '';
  try {
    const r = await fetch('/__agy_lan/pair', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: document.getElementById('c').value.trim(), label: navigator.userAgent.slice(0, 48) })
    });
    if (!r.ok) { err.textContent = await r.text() || '配对失败'; btn.disabled = false; return; }
    location.replace('/');
  } catch (e) { err.textContent = '网络错误'; btn.disabled = false; }
});
</script>
</body>
</html>`
