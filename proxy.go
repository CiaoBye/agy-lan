package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type Upstream struct {
	PID       int    `json:"pid"`
	Port      int    `json:"port"`
	Scheme    string `json:"scheme,omitempty"`
	CSRFToken string `json:"-"`
	Version   string `json:"version,omitempty"`
	Source    string `json:"source,omitempty"`
}

func (u *Upstream) scheme() string {
	if u.Scheme == "http" {
		return "http"
	}
	return "https"
}
func (u *Upstream) wsScheme() string {
	if u.scheme() == "http" {
		return "ws"
	}
	return "wss"
}
func (u *Upstream) BaseURL() string { return fmt.Sprintf("%s://127.0.0.1:%d", u.scheme(), u.Port) }

type Discoverer struct {
	daemonDirs []string
	client     *http.Client
	onChange   func(*Upstream)
	cur        atomic.Pointer[Upstream]
	scanMu     sync.Mutex
	stopCh     chan struct{}
	once       sync.Once
}

var (
	hdrNoCacheRev          = []string{"no-cache, no-store, must-revalidate"}
	reGoogleFonts          = regexp.MustCompile(`@import\s+url\(\s*(?:'https://fonts\.googleapis\.com/[^'\r\n]*'|"https://fonts\.googleapis\.com/[^"\r\n]*"|https://fonts\.googleapis\.com/[^)\s\r\n]*)\s*\)\s*;?`)
	reValidRPCPath         = regexp.MustCompile(`^/exa\.language_server_pb\.[A-Za-z0-9_.]+/[A-Za-z0-9_]+$`)
	reSidebarRowTouchGate  = regexp.MustCompile(`if\(!([A-Za-z_$][\w$]*)&&([A-Za-z_$][\w$]*)\.type==="row"\)return ([A-Za-z_$][\w$]*)\(([A-Za-z_$][\w$]*)\);`)
	reAutoScrollVars        = regexp.MustCompile(`var ([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*)\.scrollTop,\s*([A-Za-z_$][\w$]*)=Math\.max\(0,\s*([A-Za-z_$][\w$]*)\.scrollHeight-([A-Za-z_$][\w$]*)\.clientHeight\),`)
	reAutoScrollVarsClamped = regexp.MustCompile(`([A-Za-z_$][\w$]*)=Math\.max\(0,\s*([A-Za-z_$][\w$]*)\.scrollHeight-[A-Za-z_$][\w$]*\),\s*([A-Za-z_$][\w$]*)=[A-Za-z_$][\w$]*\(([A-Za-z_$][\w$]*),\s*([A-Za-z_$][\w$]*)\),`)
	reAutoScrollInputGuard  = regexp.MustCompile(`if\(([A-Za-z_$][\w$]*)=[A-Za-z_$][\w$]*\|\|\s*(?:[A-Za-z_$][\w$]*\|\|\s*)*[A-Za-z_$][\w$]*<[A-Za-z_$][\w$]*\.current\)\(([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*)\(\)\)&&([A-Za-z_$][\w$]*)\.y\?\(([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*)\.target,([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*) instanceof Node&&!([A-Za-z_$][\w$]*)\(([A-Za-z_$][\w$]*),([A-Za-z_$][\w$]*)\)\?([A-Za-z_$][\w$]*)\.source==="key"&&([A-Za-z_$][\w$]*)\.contains\(([A-Za-z_$][\w$]*)\):!0\):([A-Za-z_$][\w$]*)=!1,([A-Za-z_$][\w$]*)=!([A-Za-z_$][\w$]*)`)
	reAutoScrollToggle      = regexp.MustCompile(`([A-Za-z_$][\w$]*)<0&&!([A-Za-z_$][\w$]*)&&!([A-Za-z_$][\w$]*)&&!([A-Za-z_$][\w$]*)\?\(([A-Za-z_$][\w$]*)\.current=!1,\s*([A-Za-z_$][\w$]*)\.delete\(([A-Za-z_$][\w$]*)\)\):([A-Za-z_$][\w$]*)>0&&([A-Za-z_$][\w$]*)&&!([A-Za-z_$][\w$]*)\.current&&!([A-Za-z_$][\w$]*)&&\(([A-Za-z_$][\w$]*)\.current=!0\)`)
	reAutoScrollSnapClamp   = regexp.MustCompile(`([A-Za-z_$][\w$]*)\?[A-Za-z_$][\w$]*\.scrollTo\(\{top:\s*[A-Za-z_$][\w$]*,\s*behavior:"smooth"\}\):\s*[A-Za-z_$][\w$]*\.scrollTo\(\{top:\s*[A-Za-z_$][\w$]*,\s*behavior:"instant"\}\);([A-Za-z_$][\w$]*)=(?:([A-Za-z_$][\w$]*)\.scrollTop|[A-Za-z_$][\w$]*\(([A-Za-z_$][\w$]*),\s*([A-Za-z_$][\w$]*)\));([A-Za-z_$][\w$]*)\.current=([A-Za-z_$][\w$]*);([A-Za-z_$][\w$]*)\.current=([A-Za-z_$][\w$]*);`)
	reAutoScrollSnapFn      = regexp.MustCompile(`([A-Za-z_$][\w$]*)=(?:\(0,\s*[A-Za-z_$][\w$]*\.useCallback\)\()?\((?:[A-Za-z_$][\w$]*=!1)?\)=>\{`)
	reAutoScrollListener    = regexp.MustCompile(`([A-Za-z_$][\w$]*)\.addEventListener\("scroll",\s*([A-Za-z_$][\w$]*),\s*\{passive:!0\}\);return\(\)=>\{([A-Za-z_$][\w$]*)\.removeEventListener\("scroll",\s*([A-Za-z_$][\w$]*)\);([A-Za-z_$][\w$]*)\(\)\}`)
	staticCachePath        = map[string]bool{"/main.js": true, "/jetbox.css": true, "/compiled_tailwind.css": true, "/prism_bundle.js": true, "/diff_worker.js": true, "/audio_processor.js": true, "/icon.png": true}
	muxBufPool             = sync.Pool{New: func() any { return make([]byte, 32*1024) }}
)

func newLoopbackTransport(maxIdle, maxPerHost int, idle time.Duration) *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true, MaxIdleConns: maxIdle, MaxIdleConnsPerHost: maxPerHost, IdleConnTimeout: idle, DisableCompression: true}
}

func NewDiscoverer(onChange func(*Upstream)) *Discoverer {
	var dirs []string
	for _, d := range []string{envOr("AGY_LAN_DAEMON_DIR", ""), homeJoin(".gemini", "antigravity", "daemon"), homeJoin(".gemini", "antigravity-cli", "daemon")} {
		if d != "" {
			dirs = append(dirs, d)
		}
	}
	return &Discoverer{daemonDirs: dirs, onChange: onChange, stopCh: make(chan struct{}), client: &http.Client{Timeout: 2 * time.Second, Transport: newLoopbackTransport(16, 8, 60*time.Second)}}
}

func (d *Discoverer) Current() *Upstream { return d.cur.Load() }
func (d *Discoverer) Stop()              { d.once.Do(func() { close(d.stopCh) }) }

func (d *Discoverer) Start(interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	d.Scan()
	go func() {
		for t := time.NewTicker(interval); ; {
			select {
			case <-d.stopCh:
				t.Stop()
				return
			case <-t.C:
				d.Scan()
			}
		}
	}()
}

func (d *Discoverer) Scan() *Upstream {
	d.scanMu.Lock()
	defer d.scanMu.Unlock()
	type cand struct {
		path, name string
		rank       int
		modTime    time.Time
	}
	var cands []cand
	for rank, dir := range d.daemonDirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if n := e.Name(); strings.HasSuffix(n, ".json") && (strings.HasPrefix(n, "hub_") || strings.HasPrefix(n, "ls_")) {
				p := filepath.Join(dir, n)
				if info, err := os.Stat(p); err == nil && !info.IsDir() {
					cands = append(cands, cand{p, n, rank, info.ModTime()})
				}
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		ah, bh := a.name[0] == 'h', b.name[0] == 'h'
		return a.rank < b.rank || (a.rank == b.rank && ((ah && !bh) || (ah == bh && a.modTime.After(b.modTime))))
	})
	for _, c := range cands {
		var df struct {
			PID, HTTPSPort, HTTPPort int
			LSVersion, CSRFToken     string
		}
		if readJSONFile(c.path, &df) == nil {
			for _, ep := range [2]struct {
				scheme string
				port   int
			}{{"https", df.HTTPSPort}, {"http", df.HTTPPort}} {
				if ep.port > 0 && ep.port <= 65535 && d.verifyInstance(ep.scheme, ep.port, df.CSRFToken) {
					up := &Upstream{PID: df.PID, Port: ep.port, Scheme: ep.scheme, CSRFToken: df.CSRFToken, Version: df.LSVersion, Source: c.name}
					d.setCurrent(up)
					return up
				}
			}
		}
	}
	if curr := d.cur.Load(); curr != nil && d.verifyInstance(curr.scheme(), curr.Port, curr.CSRFToken) {
		return curr
	}
	d.setCurrent(nil)
	return nil
}

func (d *Discoverer) setCurrent(next *Upstream) {
	if prev := d.cur.Load(); (prev == nil) == (next == nil) && (prev == nil || (prev.Port == next.Port && prev.scheme() == next.scheme() && prev.CSRFToken == next.CSRFToken && prev.PID == next.PID)) {
		return
	}
	d.cur.Store(next)
	if next != nil {
		log.Printf("[agy-lan] connected to Antigravity %s (pid=%d %s)", next.Version, next.PID, next.BaseURL())
	} else {
		log.Printf("[agy-lan] waiting for Antigravity desktop instance...")
	}
	if d.onChange != nil {
		d.onChange(next)
	}
}

func (d *Discoverer) verifyInstance(scheme string, port int, token string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	okCh := make(chan bool, 2)
	probe := func(method, u string, body io.Reader, hdrs map[string]string, marker []byte) {
		code, _, data, err := httpDoRead(ctx, d.client, method, u, body, hdrs, 4096)
		okCh <- err == nil && code == http.StatusOK && (len(marker) == 0 || bytes.Contains(data, marker))
	}
	base := fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)
	go probe(http.MethodPost, base+"/exa.language_server_pb.LanguageServerService/GetStatus", bytes.NewBufferString("{}"), map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1", "x-codeium-csrf-token": token}, nil)
	go probe(http.MethodGet, base+"/", nil, nil, []byte("__APP_CONFIG__"))
	return <-okCh && <-okCh
}

type cachedAsset struct {
	ct, etag, rawLen, gzLen []string
	raw, gz                 []byte
}
type indexCacheEntry struct {
	scheme                    string
	port                      int
	token                     string
	bundle                    *i18nBundle
	rawHTML, gzipHTML         []byte
	rawLen, gzLen, csrfCookie []string
}
type rpCache struct {
	scheme string
	port   int
	token  string
	rp     *httputil.ReverseProxy
}
type Proxy struct {
	disc        *Discoverer
	codex       *CodexI18n
	transport   *http.Transport
	httpClient  *http.Client
	muxClient   *http.Client
	wsUpgrader  websocket.Upgrader
	wsDialer    websocket.Dialer
	activeWS    atomic.Int64
	indexPtr    atomic.Pointer[indexCacheEntry]
	rpPtr       atomic.Pointer[rpCache]
	cacheMu     sync.RWMutex
	cacheScheme string
	cachePort   int
	cacheToken  string
	assets      map[string]*cachedAsset
	inflight    map[string]chan struct{}
}

func NewProxy(disc *Discoverer, codex *CodexI18n) *Proxy {
	tr := newLoopbackTransport(64, 32, 90*time.Second)
	return &Proxy{
		disc: disc, codex: codex, transport: tr, httpClient: &http.Client{Transport: tr, Timeout: 20 * time.Second}, muxClient: &http.Client{Transport: tr},
		wsUpgrader: websocket.Upgrader{ReadBufferSize: 8192, WriteBufferSize: 8192, EnableCompression: true, CheckOrigin: isSameOrigin},
		wsDialer:   websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}, HandshakeTimeout: 10 * time.Second, EnableCompression: true},
		assets:     make(map[string]*cachedAsset), inflight: make(map[string]chan struct{}),
	}
}

func (p *Proxy) ActiveWS() int64 { return p.activeWS.Load() }

func (p *Proxy) OnUpstreamChange(u *Upstream) {
	p.indexPtr.Store(nil)
	p.rpPtr.Store(nil)
	p.cacheMu.Lock()
	p.cacheScheme, p.cachePort, p.cacheToken, p.assets = "", 0, "", make(map[string]*cachedAsset)
	p.cacheMu.Unlock()
	if u != nil && u.Port > 0 {
		go p.codex.Bundle()
		for path := range staticCachePath {
			go p.fetchAndCacheAsset(context.Background(), u, path)
		}
	}
}

func setUpstreamHeaders(h http.Header, u *Upstream) {
	h.Set("Origin", u.BaseURL())
	if u.CSRFToken != "" {
		h.Set("x-codeium-csrf-token", u.CSRFToken)
		h.Set("Cookie", "csrfToken="+u.CSRFToken)
	}
}

func (p *Proxy) getUpstream() *Upstream {
	if u := p.disc.Current(); u != nil {
		return u
	}
	return p.disc.Scan()
}

func (p *Proxy) upGet(ctx context.Context, u *Upstream, path string, limit int64) (int, http.Header, []byte, error) {
	var hdrs map[string]string
	if u.CSRFToken != "" {
		hdrs = map[string]string{"x-codeium-csrf-token": u.CSRFToken}
	}
	return httpDoRead(ctx, p.httpClient, http.MethodGet, u.BaseURL()+path, nil, hdrs, limit)
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__agy_lan/rpc-mux":
		p.handleRPCMux(w, r)
		return
	case "/onboarding":
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}
	u := p.getUpstream()
	if u == nil {
		if r.Method == http.MethodGet && strings.Contains(firstHeader(r, "Accept"), "text/html") {
			w.Header()["Content-Type"], w.Header()["Cache-Control"] = hdrHTML, hdrNoStore
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(waitingSplashHTML))
			return
		}
		http.Error(w, "Antigravity desktop instance not connected", http.StatusServiceUnavailable)
		return
	}
	if strings.EqualFold(firstHeader(r, "Upgrade"), "websocket") {
		p.relayWebSocket(w, r, u)
		return
	}
	if path := r.URL.Path; r.Method == http.MethodGet || r.Method == http.MethodHead {
		if staticCachePath[path] || strings.HasPrefix(path, "/symbols-icons/") {
			a, err := p.fetchAndCacheAsset(r.Context(), u, path)
			if err != nil {
				http.Error(w, "asset fetch error: "+err.Error(), http.StatusBadGateway)
				return
			}
			cc := hdrCacheDay
			if path == "/main.js" {
				cc = hdrNoCache
			}
			serveCachedResponse(w, r, a.ct, cc, a.etag, a.gz, a.raw, a.gzLen, a.rawLen)
			return
		}
		if path == "/" || (strings.Contains(firstHeader(r, "Accept"), "text/html") && !strings.HasPrefix(path, "/exa.")) {
			p.serveIndex(w, r, u)
			return
		}
	}
	p.getReverseProxy(u).ServeHTTP(w, r)
}

func (p *Proxy) getReverseProxy(u *Upstream) *httputil.ReverseProxy {
	sc := u.scheme()
	if cur := p.rpPtr.Load(); cur != nil && cur.scheme == sc && cur.port == u.Port && cur.token == u.CSRFToken {
		return cur.rp
	}
	base, tok := u.BaseURL(), u.CSRFToken
	originSlice, csrfSlice, cookieSlice := []string{base}, []string{tok}, []string{"csrfToken=" + tok}
	target, _ := url.Parse(base)
	rp := &httputil.ReverseProxy{
		Transport: p.transport, FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme, req.URL.Host, req.Host = target.Scheme, target.Host, target.Host
			req.Header["Origin"] = originSlice
			delete(req.Header, "Cookie")
			if tok != "" {
				req.Header["X-Codeium-Csrf-Token"], req.Header["Cookie"] = csrfSlice, cookieSlice
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			go p.disc.Scan()
			http.Error(rw, "upstream proxy error: "+err.Error(), http.StatusBadGateway)
		},
	}
	p.rpPtr.Store(&rpCache{sc, u.Port, u.CSRFToken, rp})
	return rp
}

func (p *Proxy) serveIndex(w http.ResponseWriter, r *http.Request, u *Upstream) {
	sc := u.scheme()
	cb, idx := p.codex.Bundle(), p.indexPtr.Load()
	if idx == nil || idx.scheme != sc || idx.port != u.Port || idx.token != u.CSRFToken || idx.bundle != cb {
		_, _, body, err := p.upGet(r.Context(), u, "/", 4<<20)
		if err != nil {
			go p.disc.Scan()
			http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
			return
		}
		raw := transformOfficialHTML(string(body), u.CSRFToken, strings.Trim(strings.TrimPrefix(cb.etag, "W/"), `"`), cb.locale)
		gz := gzipCompress(raw)
		var cookie []string
		if u.CSRFToken != "" {
			cookie = []string{"csrfToken=" + u.CSRFToken + "; Path=/; SameSite=Lax"}
		}
		idx = &indexCacheEntry{sc, u.Port, u.CSRFToken, cb, raw, gz, []string{strconv.Itoa(len(raw))}, []string{strconv.Itoa(len(gz))}, cookie}
		p.indexPtr.Store(idx)
	}
	if len(idx.csrfCookie) > 0 {
		w.Header()["Set-Cookie"] = idx.csrfCookie
	}
	serveCachedResponse(w, r, hdrHTML, hdrNoCacheRev, nil, idx.gzipHTML, idx.rawHTML, idx.gzLen, idx.rawLen)
}

func findTagEnd(s string, start int) int {
	for i, q := start, byte(0); i < len(s); i++ {
		if q != 0 && s[i] == q {
			q = 0
		} else if q == 0 && (s[i] == '"' || s[i] == '\'') {
			q = s[i]
		} else if q == 0 && s[i] == '>' {
			return i + 1
		}
	}
	return -1
}

const (
	htmlInjectHead = `    <link rel="icon" type="image/svg+xml" href="/__agy_lan/favicon.svg" sizes="any" /><link rel="icon" type="image/png" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" /><link rel="apple-touch-icon" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" /><meta name="apple-mobile-web-app-capable" content="yes" /><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" /><meta name="apple-mobile-web-app-title" content="Antigravity" />` + "\n" +
		`    <script>` + injectedBootstrapJS + `</script>` + "\n" +
		`    <style>html, body { touch-action: manipulation; } [data-sidebar-row-id] { touch-action: pan-y; } html.agy-ios-pwa, html.agy-ios-pwa body { height: 100% !important; height: 100lvh !important; min-height: 100lvh !important; background-color: var(--background, transparent); } html.agy-ios-pwa #root, html.agy-ios-pwa #root .h-\[100dvh\] { height: 100% !important; min-height: 100% !important; } html.agy-ios-pwa :is(.p-2, .pb-4, .pb-6):has([data-testid="agent-input-box"][style*="safe-area-inset-bottom"]) { padding-bottom: 0 !important; } html.agy-ios-pwa [data-testid="agent-input-box"][style*="safe-area-inset-bottom"] { padding-bottom: max(12px, calc(env(safe-area-inset-bottom) - 6px)) !important; }</style>` + "\n" +
		`    <script src="/__agy_lan/codex-i18n.js?v=`
	htmlInjectTail = `" defer></script>` + "\n"
)

func transformOfficialHTML(htmlStr, csrfToken, codexTag, htmlLang string) []byte {
	var out bytes.Buffer
	out.Grow(len(htmlStr) + len(htmlInjectHead) + len(codexTag) + len(htmlInjectTail) + 64)
	injected, wantCSRF, wantLang := false, csrfToken != "", strings.TrimSpace(htmlLang) != ""
	for i := 0; i < len(htmlStr); {
		segEnd := len(htmlStr)
		if rel := strings.IndexByte(htmlStr[i:], '<'); rel >= 0 {
			segEnd = i + rel
		}
		if segEnd > i {
			s := htmlStr[i:segEnd]
			if wantCSRF {
				if ci := strings.Index(s, `"csrfToken":"`); ci >= 0 {
					if ve := strings.IndexByte(s[ci+13:], '"'); ve >= 0 {
						out.WriteString(s[:ci+12])
						out.WriteString(strconv.Quote(csrfToken))
						s, wantCSRF = s[ci+14+ve:], false
					}
				}
			}
			out.WriteString(s)
			if i = segEnd; i == len(htmlStr) {
				break
			}
		}
		if i+5 < len(htmlStr) {
			switch c1 := htmlStr[i+1] | 32; {
			case wantLang && c1 == 'h' && strings.HasPrefix(htmlStr[i:], `<html lang="en">`):
				out.WriteString(`<html lang=` + strconv.Quote(htmlLang) + `>`)
				i, wantLang = i+16, false
				continue
			case c1 == 'l' && strings.EqualFold(htmlStr[i:i+5], "<link") && htmlStr[i+5] <= ' ':
				if end := findTagEnd(htmlStr, i+5); end > 0 {
					tl := strings.ToLower(htmlStr[i:end])
					if ((strings.Contains(tl, `rel="preconnect"`) || strings.Contains(tl, `rel='preconnect'`) || strings.Contains(tl, `rel="stylesheet"`) || strings.Contains(tl, `rel='stylesheet'`)) && (strings.Contains(tl, "fonts.") || strings.Contains(tl, "gstatic.com") || strings.Contains(tl, "googleapis.com"))) ||
						strings.Contains(tl, `rel="icon"`) || strings.Contains(tl, `rel='icon'`) || strings.Contains(tl, `rel="shortcut icon"`) || strings.Contains(tl, `rel='shortcut icon'`) || strings.Contains(tl, `rel="apple-touch-icon`) || strings.Contains(tl, `rel='apple-touch-icon`) {
						for i = end; i < len(htmlStr) && htmlStr[i] <= ' '; i++ {
						}
						continue
					}
				}
			case c1 == 'm' && strings.EqualFold(htmlStr[i:i+5], "<meta") && htmlStr[i+5] <= ' ':
				if end := findTagEnd(htmlStr, i+5); end > 0 && (strings.Contains(htmlStr[i:end], "viewport") || strings.Contains(htmlStr[i:end], "VIEWPORT")) {
					tag, tl := htmlStr[i:end], strings.ToLower(htmlStr[i:end])
					if (strings.Contains(tl, `name="viewport"`) || strings.Contains(tl, `name='viewport'`)) && !strings.Contains(tl, "viewport-fit") {
						if ci := strings.Index(tl, "content="); ci >= 0 && ci+9 < len(tag) && (tag[ci+8] == '"' || tag[ci+8] == '\'') {
							if ce := strings.IndexByte(tag[ci+9:], tag[ci+8]); ce >= 0 {
								out.WriteString(tag[:ci+9+ce])
								out.WriteString(", viewport-fit=cover")
								out.WriteString(tag[ci+9+ce:])
								i = end
								continue
							}
						}
					}
				}
			case !injected && c1 == '/' && i+7 <= len(htmlStr) && strings.EqualFold(htmlStr[i:i+7], "</head>"):
				out.WriteString(htmlInjectHead)
				out.WriteString(codexTag)
				out.WriteString(htmlInjectTail)
				injected = true
			}
		}
		out.WriteByte('<')
		i++
	}
	if !injected {
		return append([]byte(htmlInjectHead+codexTag+htmlInjectTail), out.Bytes()...)
	}
	return out.Bytes()
}

func (p *Proxy) fetchAndCacheAsset(ctx context.Context, u *Upstream, path string) (*cachedAsset, error) {
	sc := u.scheme()
	for {
		p.cacheMu.RLock()
		var a *cachedAsset
		if p.cacheScheme == sc && p.cachePort == u.Port && p.cacheToken == u.CSRFToken {
			a = p.assets[path]
		}
		p.cacheMu.RUnlock()
		if a != nil {
			return a, nil
		}
		p.cacheMu.Lock()
		if p.cacheScheme != sc || p.cachePort != u.Port || p.cacheToken != u.CSRFToken {
			p.cacheScheme, p.cachePort, p.cacheToken, p.assets = sc, u.Port, u.CSRFToken, make(map[string]*cachedAsset)
		} else if a = p.assets[path]; a != nil {
			p.cacheMu.Unlock()
			return a, nil
		}
		if ch := p.inflight[path]; ch != nil {
			p.cacheMu.Unlock()
			<-ch
			continue
		}
		ch := make(chan struct{})
		p.inflight[path] = ch
		p.cacheMu.Unlock()

		code, hdr, raw, err := p.upGet(ctx, u, path, 48<<20)
		var asset *cachedAsset
		if err == nil && code != http.StatusOK {
			err = fmt.Errorf("upstream status %d", code)
		} else if err == nil {
			if (strings.HasSuffix(path, ".css") || path == "/main.js") && bytes.Contains(raw, []byte("fonts.googleapis.com")) {
				raw = reGoogleFonts.ReplaceAll(raw, nil)
			}
			if path == "/main.js" {
				raw = patchOfficialMainJS(raw)
			}
			ct := hdr.Get("Content-Type")
			if ct == "" {
				ct = "application/octet-stream"
				if strings.HasSuffix(path, ".js") {
					ct = "application/javascript; charset=utf-8"
				} else if strings.HasSuffix(path, ".css") {
					ct = "text/css; charset=utf-8"
				}
			}
			sum, gz := sha256.Sum256(raw), gzipCompress(raw)
			asset = &cachedAsset{[]string{ct}, []string{`W/"` + hex.EncodeToString(sum[:8]) + `"`}, []string{strconv.Itoa(len(raw))}, []string{strconv.Itoa(len(gz))}, raw, gz}
		}
		p.cacheMu.Lock()
		delete(p.inflight, path)
		if err == nil && p.cacheScheme == sc && p.cachePort == u.Port && p.cacheToken == u.CSRFToken && len(p.assets) < 128 {
			p.assets[path] = asset
		}
		close(ch)
		p.cacheMu.Unlock()
		return asset, err
	}
}

func (p *Proxy) relayWebSocket(w http.ResponseWriter, r *http.Request, u *Upstream) {
	cc, err := p.wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	p.activeWS.Add(1)
	defer func() { p.activeWS.Add(-1); cc.Close() }()
	hdr := make(http.Header, 4)
	setUpstreamHeaders(hdr, u)
	if proto := r.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
		hdr.Set("Sec-WebSocket-Protocol", proto)
	}
	uc, _, err := p.wsDialer.DialContext(r.Context(), fmt.Sprintf("%s://127.0.0.1:%d%s", u.wsScheme(), u.Port, r.URL.RequestURI()), hdr)
	if err != nil {
		log.Printf("[agy-lan] upstream ws dial failed (%s): %v", r.URL.Path, err)
		return
	}
	defer uc.Close()
	errCh := make(chan struct{}, 2)
	pump := func(dst, src *websocket.Conn) {
		for {
			if mt, data, err := src.ReadMessage(); err != nil || dst.WriteMessage(mt, data) != nil {
				errCh <- struct{}{}
				return
			}
		}
	}
	go pump(uc, cc)
	go pump(cc, uc)
	<-errCh
}

func (p *Proxy) handleRPCMux(w http.ResponseWriter, r *http.Request) {
	conn, err := p.wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	p.activeWS.Add(1)
	defer func() { p.activeWS.Add(-1); conn.Close() }()
	conn.SetReadLimit(4 << 20)

	var writeMu, streamsMu sync.Mutex
	writeWS := func(mt int, typ byte, id uint32, pl []byte) error {
		if mt == websocket.BinaryMessage {
			f := make([]byte, 5+len(pl))
			f[0] = typ
			binary.BigEndian.PutUint32(f[1:5], id)
			copy(f[5:], pl)
			pl = f
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteMessage(mt, pl)
	}

	ctx, cancelAll := context.WithCancel(r.Context())
	defer cancelAll()
	streams := make(map[uint32]context.CancelFunc)
	go func() {
		for t := time.NewTicker(25 * time.Second); ; {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				if writeWS(websocket.PingMessage, 0, 0, nil) != nil {
					t.Stop()
					cancelAll()
					return
				}
			}
		}
	}()

	forward := func(sCtx context.Context, sid uint32, up *Upstream, path string, reqHdrs map[string]string, reqBody []byte, sCancel context.CancelFunc) {
		defer func() { sCancel(); streamsMu.Lock(); delete(streams, sid); streamsMu.Unlock() }()
		sendErr := func(e error) {
			if sCtx.Err() == nil {
				_ = writeWS(websocket.BinaryMessage, 7, sid, []byte(e.Error()))
			}
		}
		req, err := http.NewRequestWithContext(sCtx, http.MethodPost, up.BaseURL()+path, bytes.NewReader(reqBody))
		if err != nil {
			sendErr(err)
			return
		}
		for k, v := range reqHdrs {
			if lk := strings.ToLower(k); lk != "host" && lk != "origin" && lk != "cookie" && lk != "content-length" && lk != "connection" {
				req.Header.Set(k, v)
			}
		}
		setUpstreamHeaders(req.Header, up)
		resp, err := p.muxClient.Do(req)
		if err != nil {
			sendErr(err)
			return
		}
		defer resp.Body.Close()
		hdrs := make(map[string]string, len(resp.Header))
		for k, vv := range resp.Header {
			if lk := strings.ToLower(k); lk != "content-length" && lk != "content-encoding" && lk != "transfer-encoding" && lk != "connection" && lk != "set-cookie" {
				hdrs[k] = strings.Join(vv, ", ")
			}
		}
		if hb, _ := json.Marshal(map[string]any{"status": resp.StatusCode, "headers": hdrs}); writeWS(websocket.BinaryMessage, 4, sid, hb) != nil {
			return
		}
		buf := muxBufPool.Get().([]byte)
		defer muxBufPool.Put(buf)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 && writeWS(websocket.BinaryMessage, 5, sid, buf[:n]) != nil {
				return
			}
			if rerr == io.EOF {
				_ = writeWS(websocket.BinaryMessage, 6, sid, nil)
				return
			} else if rerr != nil {
				sendErr(rerr)
				return
			}
		}
	}

	for {
		mt, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if mt != websocket.BinaryMessage || len(data) < 5 {
			continue
		}
		switch typ, id, payload := data[0], binary.BigEndian.Uint32(data[1:5]), data[5:]; typ {
		case 3:
			streamsMu.Lock()
			if cfn, ok := streams[id]; ok {
				cfn()
				delete(streams, id)
			}
			streamsMu.Unlock()
		case 1:
			var meta struct {
				Path    string            `json:"path"`
				Headers map[string]string `json:"headers"`
			}
			errMsg := "invalid rpc frame"
			if len(payload) >= 4 {
				if ml := binary.BigEndian.Uint32(payload[:4]); ml <= uint32(len(payload)-4) && json.Unmarshal(payload[4:4+ml], &meta) == nil && reValidRPCPath.MatchString(meta.Path) {
					if u := p.getUpstream(); u == nil {
						errMsg = "upstream unavailable"
					} else {
						streamsMu.Lock()
						if len(streams) < 64 {
							sCtx, sCancel := context.WithCancel(ctx)
							streams[id] = sCancel
							streamsMu.Unlock()
							go forward(sCtx, id, u, meta.Path, meta.Headers, append([]byte(nil), payload[4+ml:]...), sCancel)
							continue
						}
						streamsMu.Unlock()
						errMsg = "too many streams"
					}
				}
			}
			_ = writeWS(websocket.BinaryMessage, 7, id, []byte(errMsg))
		}
	}
}

const waitingSplashHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/__agy_lan/favicon.svg" sizes="any"/><link rel="icon" type="image/png" sizes="180x180" href="/__agy_lan/apple-touch-icon.png"/><link rel="apple-touch-icon" sizes="180x180" href="/__agy_lan/apple-touch-icon.png"/><meta http-equiv="refresh" content="3"><title>Antigravity 局域网</title><style>body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#0d0d0f;color:#e4e4e7;font-family:-apple-system,sans-serif;text-align:center;padding:24px}</style></head><body><div><h3>正在连接本机 Antigravity…</h3><p style="color:#a1a1aa;font-size:14px">请确认电脑上的 Antigravity 桌面应用已启动，页面将自动刷新。</p></div></body></html>`

func patchOfficialMainJS(raw []byte) []byte {
	// 1. Re-enable sidebar conversation row drag handler on touch devices (iPadOS).
	// Touch gesture routing in injectedBootstrapJS ensures vertical touch stays native scroll
	// while rightward drag bridges cleanly to the official pointer drag & @mention drop flow.
	sidebarMarker := []byte(`.type==="sidebar-agent"`)
	for searchFrom := 0; searchFrom < len(raw); {
		rel := bytes.Index(raw[searchFrom:], sidebarMarker)
		if rel < 0 {
			break
		}
		anchor := searchFrom + rel
		winStart := max(0, anchor-180)
		win := raw[winStart:anchor]
		if m := reSidebarRowTouchGate.FindSubmatchIndex(win); m != nil {
			itemVar, getRowVar, argVar := win[m[4]:m[5]], win[m[6]:m[7]], win[m[8]:m[9]]
			if bytes.Equal(itemVar, argVar) {
				rep := fmt.Sprintf(`if(%s.type==="row")return %s(%s);`, itemVar, getRowVar, itemVar)
				raw = replaceSlice(raw, winStart+m[0], winStart+m[1], []byte(rep))
				break
			}
		}
		searchFrom = anchor + len(sidebarMarker)
	}

	// 2. Harden official auto-scroll hook against iOS/iPadOS elastic bounce and Retina subpixel jitter,
	// without swallowing slow 120Hz upward scrolling or falsely re-engaging on unrelated touches.
	scrollMarker := []byte(`scrollToBottomThreshold:`)
	for searchFrom := 0; searchFrom < len(raw); {
		rel := bytes.Index(raw[searchFrom:], scrollMarker)
		if rel < 0 {
			break
		}
		anchor := searchFrom + rel
		winEnd := min(len(raw), anchor+5000)
		win := append([]byte(nil), raw[anchor:winEnd]...)
		changed := false
		// Capture follow/disable refs, mark-map, and input/contains helpers from official hook
		// without broadening the official shrink/resize input guard onto normal upward scrolling.
		var tVar, kVar, hmVar, inputFn, containsFn, snapFn string
		if m := reAutoScrollToggle.FindSubmatchIndex(win); m != nil {
			tVar = string(win[m[10]:m[11]])
			hmVar = string(win[m[12]:m[13]])
			kVar = string(win[m[20]:m[21]])
		}
		if gm := reAutoScrollInputGuard.FindSubmatchIndex(win); gm != nil {
			naVar := win[gm[2]:gm[3]]
			laVar := win[gm[4]:gm[5]]
			if bytes.Equal(laVar, win[gm[8]:gm[9]]) && bytes.Equal(naVar, win[gm[10]:gm[11]]) && bytes.Equal(laVar, win[gm[12]:gm[13]]) &&
				bytes.Equal(naVar, win[gm[14]:gm[15]]) && bytes.Equal(naVar, win[gm[16]:gm[17]]) &&
				bytes.Equal(naVar, win[gm[22]:gm[23]]) && bytes.Equal(win[gm[20]:gm[21]], win[gm[28]:gm[29]]) &&
				bytes.Equal(laVar, win[gm[24]:gm[25]]) && bytes.Equal(naVar, win[gm[26]:gm[27]]) &&
				bytes.Equal(naVar, win[gm[30]:gm[31]]) && bytes.Equal(naVar, win[gm[32]:gm[33]]) && bytes.Equal(naVar, win[gm[34]:gm[35]]) {
				inputFn = string(win[gm[6]:gm[7]])
				containsFn = string(win[gm[18]:gm[19]])
			}
		}
		if m := reAutoScrollSnapClamp.FindSubmatchIndex(win); m != nil {
			if fnMatches := reAutoScrollSnapFn.FindAllSubmatchIndex(win[max(0, m[0]-260):m[0]], -1); len(fnMatches) > 0 {
				last := fnMatches[len(fnMatches)-1]
				base := max(0, m[0]-260)
				snapFn = string(win[base+last[2] : base+last[3]])
			}
			smoothVar, vVar, prevVar, vVar2, uVar, maxVar := win[m[2]:m[3]], win[m[4]:m[5]], win[m[12]:m[13]], win[m[14]:m[15]], win[m[16]:m[17]], win[m[18]:m[19]]
			var zVar []byte
			clampedOK := true
			if m[6] >= 0 {
				zVar = win[m[6]:m[7]]
			} else if m[8] >= 0 && m[10] >= 0 {
				zVar = win[m[8]:m[9]]
				clampedOK = bytes.Equal(win[m[10]:m[11]], maxVar)
			}
			if bytes.Equal(vVar, vVar2) && len(zVar) > 0 && clampedOK {
				prefixEnd := bytes.Index(win[m[0]:m[1]], []byte(`behavior:"instant"});`)) + len(`behavior:"instant"});`)
				prefix := win[m[0] : m[0]+prefixEnd]
				preSnap, fallback := "", ""
				if tVar != "" && kVar != "" && inputFn != "" && containsFn != "" && hmVar != "" {
					preSnap = fmt.Sprintf(`var _p0=Math.min(%s.current,%s.scrollTop),_t0=performance.now();`, prevVar, zVar)
					fallback = fmt.Sprintf(`if(!%s){Math.abs(%s.scrollTop-%s)>1&&(%s.scrollTop=%s);(Math.abs(%s.scrollTop-%s)>1||(_p0<=1&&%s>1))&&typeof requestAnimationFrame==="function"&&requestAnimationFrame(()=>{if(%s.isConnected&&%s.current&&!%s.current){var _e=%s();if(!(_e&&_e.y&&_e.at>_t0&&(_e.target instanceof Node&&!%s(%s,_e.target)?_e.source==="key"&&_e.target.contains(%s):!0))){var _m=Math.max(0,%s.scrollHeight-%s.clientHeight);if(Math.abs(%s.scrollTop-_m)>1){var _p=Math.min(%s.current,%s.scrollTop);%s.scrollTo({top:%s.scrollHeight,behavior:"instant"});Math.abs(%s.scrollTop-_m)>1&&(%s.scrollTop=_m);var _n=Math.max(0,Math.min(_m,%s.scrollTop));%s.current=_n;%s.current=_m;_m>_p+.5&&%s.set(%s,{minTop:_p,targetTop:_n!==_p?_n:_m,smooth:!1,markedAt:performance.now()})}}}})}`,
						smoothVar, zVar, maxVar, zVar, maxVar, zVar, maxVar, maxVar,
						zVar, tVar, kVar, inputFn, containsFn, zVar, zVar,
						zVar, zVar, zVar, prevVar, zVar, zVar, zVar, zVar, zVar, zVar, prevVar, uVar, hmVar, zVar)
				}
				rep := fmt.Sprintf(`%s%s%s%s=Math.max(0,Math.min(%s,%s.scrollTop));%s.current=%s;%s.current=%s;`, preSnap, prefix, fallback, vVar, maxVar, zVar, prevVar, vVar, uVar, maxVar)
				win = replaceSlice(win, m[0], m[1], []byte(rep))
				changed = true
			}
		}
		var yVar []byte
		if m := reAutoScrollVars.FindSubmatchIndex(win); m != nil {
			yVar = append([]byte(nil), win[m[2]:m[3]]...)
			xVar, uVar, xVar2, xVar3 := win[m[4]:m[5]], win[m[6]:m[7]], win[m[8]:m[9]], win[m[10]:m[11]]
			if bytes.Equal(xVar, xVar2) && bytes.Equal(xVar, xVar3) {
				rep := fmt.Sprintf(`var %s=Math.max(0,%s.scrollHeight-%s.clientHeight),%s=Math.max(0,Math.min(%s,%s.scrollTop)),`, uVar, xVar, xVar, yVar, uVar, xVar)
				win = replaceSlice(win, m[0], m[1], []byte(rep))
				changed = true
			}
		} else if m := reAutoScrollVarsClamped.FindSubmatchIndex(win); m != nil {
			maxVar, elVar, topVar, elArg, maxArg := win[m[2]:m[3]], win[m[4]:m[5]], win[m[6]:m[7]], win[m[8]:m[9]], win[m[10]:m[11]]
			if bytes.Equal(elVar, elArg) && bytes.Equal(maxVar, maxArg) {
				yVar = append([]byte(nil), topVar...)
			}
		}
		if m := reAutoScrollToggle.FindSubmatchIndex(win); m != nil {
			ca, ba, ha, da, tVarB, gN, xVar, ca2, aa, kVarB, fa, tVar2 := win[m[2]:m[3]], win[m[4]:m[5]], win[m[6]:m[7]], win[m[8]:m[9]], win[m[10]:m[11]], win[m[12]:m[13]], win[m[14]:m[15]], win[m[16]:m[17]], win[m[18]:m[19]], win[m[20]:m[21]], win[m[22]:m[23]], win[m[24]:m[25]]
			if bytes.Equal(ca, ca2) && bytes.Equal(tVarB, tVar2) {
				caCopy := append([]byte(nil), ca...)
				baCopy := append([]byte(nil), ba...)
				haCopy := append([]byte(nil), ha...)
				daCopy := append([]byte(nil), da...)
				tCopy := append([]byte(nil), tVarB...)
				reengageCond := fmt.Sprintf(`!%s`, fa)
				if inputFn != "" {
					reengageCond = fmt.Sprintf(`(!%s||(!%s&&!!(%s()?.y)))`, fa, da, inputFn)
				}
				rep := fmt.Sprintf(`%s<-0.5&&!%s&&!%s&&!%s?(%s.current=!1,%s.delete(%s)):%s>0&&%s&&!%s.current&&%s&&(%s.current=!0)`,
					ca, ba, ha, da, tVarB, gN, xVar, ca, aa, kVarB, reengageCond, tVarB)
				toggleEnd := m[0] + len(rep)
				win = replaceSlice(win, m[0], m[1], []byte(rep))
				changed = true
				if len(yVar) > 0 && toggleEnd < len(win) {
					rePrevAssign := regexp.MustCompile(`([;)])([A-Za-z_$][\w$]*)\.current=` + regexp.QuoteMeta(string(yVar)) + `;`)
					if pm := rePrevAssign.FindSubmatchIndex(win[toggleEnd:]); pm != nil {
						sep, vVar := win[toggleEnd+pm[2]:toggleEnd+pm[3]], win[toggleEnd+pm[4]:toggleEnd+pm[5]]
						prevRep := fmt.Sprintf(`%sif(!(%s.current&&!%s&&!%s&&!%s&&%s<0&&%s>=-0.5))%s.current=%s;`,
							sep, tCopy, baCopy, haCopy, daCopy, caCopy, caCopy, vVar, yVar)
						win = replaceSlice(win, toggleEnd+pm[0], toggleEnd+pm[1], []byte(prevRep))
					}
				}
			}
		}
		if snapFn != "" && tVar != "" && kVar != "" && inputFn != "" && containsFn != "" {
			if lm := reAutoScrollListener.FindSubmatchIndex(win); lm != nil {
				el1, fn1, el2, fn2, cleanupFn := win[lm[2]:lm[3]], win[lm[4]:lm[5]], win[lm[6]:lm[7]], win[lm[8]:lm[9]], win[lm[10]:lm[11]]
				if bytes.Equal(el1, el2) && bytes.Equal(fn1, fn2) {
					visRep := fmt.Sprintf(`%s.addEventListener("scroll",%s,{passive:!0});var _vtm=0,_vis=()=>{if(document.visibilityState!=="hidden"&&%s.current&&!%s.current){clearTimeout(_vtm);var _vt=performance.now(),_run=n=>{if(!%s.isConnected||!%s.current||%s.current)return;var _e=%s();if(_e&&_e.y&&_e.at>_vt&&(_e.target instanceof Node&&!%s(%s,_e.target)?_e.source==="key"&&_e.target.contains(%s):!0))return;Math.abs(%s.scrollTop-Math.max(0,%s.scrollHeight-%s.clientHeight))>2&&%s(!0);if(n>0)_vtm=setTimeout(()=>_run(n-1),180)};_run(2)}};document.addEventListener("visibilitychange",_vis);window.addEventListener("pageshow",_vis);return()=>{clearTimeout(_vtm);document.removeEventListener("visibilitychange",_vis);window.removeEventListener("pageshow",_vis);%s.removeEventListener("scroll",%s);%s()}`,
						el1, fn1, tVar, kVar, el1, tVar, kVar, inputFn, containsFn, el1, el1, el1, el1, el1, snapFn, el2, fn2, cleanupFn)
					win = replaceSlice(win, lm[0], lm[1], []byte(visRep))
					changed = true
				}
			}
		}
		if changed {
			raw = replaceSlice(raw, anchor, winEnd, win)
			break
		}
		searchFrom = anchor + len(scrollMarker)
	}
	return raw
}

func replaceSlice(src []byte, start, end int, rep []byte) []byte {
	out := make([]byte, 0, len(src)-(end-start)+len(rep))
	out = append(out, src[:start]...)
	out = append(out, rep...)
	out = append(out, src[end:]...)
	return out
}

const injectedBootstrapJS = `(()=>{if(typeof crypto!=="undefined"&&typeof crypto.randomUUID!=="function"&&typeof crypto.getRandomValues==="function")try{crypto.randomUUID=()=>([1e7]+-1e3+-4e3+-8e3+-1e11).replace(/[018]/g,c=>(c^crypto.getRandomValues(new Uint8Array(1))[0]&15>>c/4).toString(16));}catch(_){}if(location.pathname==="/onboarding")location.replace("/");const gp=fn=>function(s,u,url){return fn(s,u,typeof url==="string"&&url.includes("/onboarding")?"/":url);};history.pushState=gp(history.pushState.bind(history));history.replaceState=gp(history.replaceState.bind(history));const ua=navigator.userAgent||"",isIOS=/iphone|ipad|ipod/i.test(ua)||(/macintosh/i.test(ua)&&navigator.maxTouchPoints>1),isStandalone=navigator.standalone===true||!!window.matchMedia?.("(display-mode: standalone)").matches;if(navigator.standalone===true||(isIOS&&isStandalone))document.documentElement.classList.add("agy-ios-pwa");if(isStandalone)addEventListener("focusout",()=>setTimeout(()=>{const ae=document.activeElement;if(!ae||(ae.tagName!=="INPUT"&&ae.tagName!=="TEXTAREA"&&!ae.isContentEditable))scrollTo(0,0);},80),true);if(typeof PointerEvent!=="undefined"&&(navigator.maxTouchPoints>0||"ontouchstart"in window||isIOS)){const synth=new WeakSet(),noDrag='[data-no-drag],button,input,textarea,[contenteditable="true"]';let drag=null,supUntil=0,bound=false;const emit=(tgt,type,x,y,btns)=>{const ev=new PointerEvent(type,{bubbles:true,cancelable:true,composed:true,pointerId:1,pointerType:"mouse",isPrimary:true,button:0,buttons:btns,clientX:x,clientY:y});synth.add(ev);tgt.dispatchEvent(ev);},ft=(list,id)=>{for(let i=0;i<list.length;i++)if(list[i].identifier===id)return list[i];return null;},onMove=e=>{if(!drag)return;const t=ft(e.touches,drag.id);if(!t)return;const x=t.clientX,y=t.clientY;drag.lx=x;drag.ly=y;if(drag.mode==="pending"){const dx=x-drag.x0,dy=y-drag.y0,adx=Math.abs(dx),ady=Math.abs(dy);if(ady>=12&&ady>adx*1.45){reset();return;}if(dx<=-10&&adx>=ady*1.2){reset();return;}if(dx>=12&&dx>=ady*0.75){if(e.cancelable)e.preventDefault();drag.mode="drag";try{window.getSelection()?.removeAllRanges();}catch(_){}emit(drag.row,"pointerdown",drag.x0,drag.y0,1);emit(document.body||window,"pointermove",x,y,1);}return;}if(drag.mode==="drag"){if(e.cancelable)e.preventDefault();emit(document.body||window,"pointermove",x,y,1);}},endT=cancel=>e=>{if(!drag)return;const t=ft(e.changedTouches,drag.id);if(!t)return;const d=drag;reset();if(d.mode==="drag"){if(!cancel&&e.cancelable)e.preventDefault();supUntil=Date.now()+250;emit(document.body||window,cancel?"pointercancel":"pointerup",t.clientX,t.clientY,0);}},onEnd=endT(false),onCancel=endT(true),reset=()=>{drag=null;if(bound){bound=false;document.removeEventListener("touchmove",onMove,true);document.removeEventListener("touchend",onEnd,true);document.removeEventListener("touchcancel",onCancel,true);}};document.addEventListener("pointerdown",e=>{if(e.pointerType==="touch"&&!synth.has(e)&&e.target?.closest?.("[data-sidebar-row-id]")&&!e.target?.closest?.(noDrag))e.stopImmediatePropagation();},true);const eat=e=>{if(drag?.mode==="drag"||Date.now()<supUntil){e.preventDefault();e.stopPropagation();}};document.addEventListener("click",eat,true);document.addEventListener("contextmenu",eat,true);document.addEventListener("touchstart",e=>{if(e.touches.length!==1){if(drag?.mode==="drag"){emit(document.body||window,"pointercancel",drag.lx,drag.ly,0);supUntil=Date.now()+250;}reset();return;}const t=e.touches[0],el=e.target,row=el?.closest?.("[data-sidebar-row-id]");if(!row||el?.closest?.(noDrag)||document.querySelector('[role="menu"]')){reset();return;}drag={row,id:t.identifier,x0:t.clientX,y0:t.clientY,lx:t.clientX,ly:t.clientY,mode:"pending"};if(!bound){bound=true;document.addEventListener("touchmove",onMove,{capture:true,passive:false});document.addEventListener("touchend",onEnd,{capture:true,passive:false});document.addEventListener("touchcancel",onCancel,{capture:true,passive:true});}},{capture:true,passive:true});}const blocked=["play.google.com","fonts.googleapis.com","fonts.gstatic.com"],rawFetch=fetch.bind(window);if(navigator.sendBeacon){const rb=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=(u,d)=>(typeof u==="string"&&blocked.some(b=>u.includes(b)))?true:rb(u,d);}const STREAM_RE=/\/exa\.language_server_pb\.[\w.]+\/\w*(Subscribe|Watch|Stream)\w*$/,enc=new TextEncoder(),dec=new TextDecoder(),streams=new Map();let sock=null,sp=null,nextId=1,brokenUntil=0;const frame=(t,id,p)=>{const o=new Uint8Array(5+(p?p.length:0));o[0]=t;new DataView(o.buffer).setUint32(1,id);if(p&&p.length)o.set(p,5);return o;},conn=()=>(sock&&sock.readyState===1)?Promise.resolve(sock):(sp||(sp=new Promise((res,rej)=>{let ok=false;const ws=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/__agy_lan/rpc-mux");ws.binaryType="arraybuffer";ws.onopen=()=>{ok=true;sock=ws;res(ws);};ws.onmessage=ev=>{const b=new Uint8Array(ev.data);if(b.length<5)return;const t=b[0],id=new DataView(b.buffer,b.byteOffset).getUint32(1),s=streams.get(id);if(!s)return;const pl=b.subarray(5);if(t===4)s.head(JSON.parse(dec.decode(pl)));else if(t===5)s.chunk(pl.slice());else if(t===6){streams.delete(id);s.end();}else if(t===7){streams.delete(id);s.fail(new TypeError(dec.decode(pl)));}};ws.onerror=()=>{if(!ok)rej(new Error("mux error"));};ws.onclose=()=>{if(sock===ws)sock=null;sp=null;if(!ok){rej(new Error("mux closed"));return;}for(const s of streams.values())s.fail(new TypeError("network error"));streams.clear();};}))),readBody=async(i,n)=>{const r=typeof Request!=="undefined"&&i instanceof Request,b=n&&n.body!==undefined?n.body:null;if(b===null)return r?new Uint8Array(await i.clone().arrayBuffer()):new Uint8Array(0);if(typeof b==="string")return enc.encode(b);if(b instanceof ArrayBuffer)return new Uint8Array(b);if(ArrayBuffer.isView(b))return new Uint8Array(b.buffer,b.byteOffset,b.byteLength).slice();return new Uint8Array(await new Response(b).arrayBuffer());},muxFetch=(ws,path,hdrs,bytes,sig)=>new Promise((res,rej)=>{const id=nextId++;let ctrl=null,done=false;const body=new ReadableStream({start(c){ctrl=c;},cancel(){if(!done){done=true;streams.delete(id);try{ws.send(frame(3,id));}catch(_){}}}});streams.set(id,{head(h){res(new Response((h.status===101||h.status===204||h.status===205||h.status===304)?null:body,{status:h.status,headers:h.headers||{}}));},chunk(b){try{ctrl.enqueue(b);}catch(_){}},end(){done=true;try{ctrl.close();}catch(_){}},fail(e){done=true;rej(e);try{ctrl.error(e);}catch(_){}}});if(sig){const ab=()=>{if(done)return;done=true;streams.delete(id);try{ws.send(frame(3,id));}catch(_){}const e=new DOMException("Aborted","AbortError");rej(e);try{ctrl.error(e);}catch(_){}};if(sig.aborted){ab();return;}sig.addEventListener("abort",ab,{once:true});}const meta=enc.encode(JSON.stringify({path,headers:hdrs})),out=new Uint8Array(9+meta.length+bytes.length),dv=new DataView(out.buffer);out[0]=1;dv.setUint32(1,id);dv.setUint32(5,meta.length);out.set(meta,9);out.set(bytes,9+meta.length);try{ws.send(out);}catch(e){streams.delete(id);rej(e);}});window.fetch=async function(i,n){const u=typeof i==="string"?i:(i&&i.url||"");if(u&&blocked.some(b=>u.includes(b)))return new Response("{}",{status:200,headers:{"Content-Type":"application/json"}});try{const r=typeof Request!=="undefined"&&i instanceof Request,m=String((n&&n.method)||(r&&i.method)||"GET").toUpperCase(),url=new URL(u,location.href);if(m==="POST"&&url.origin===location.origin&&STREAM_RE.test(url.pathname)&&Date.now()>=brokenUntil&&typeof WebSocket!=="undefined"){const hdrs={};new Headers((n&&n.headers)||(r?i.headers:undefined)).forEach((v,k)=>{hdrs[k]=v;});return await muxFetch(await conn(),url.pathname,hdrs,await readBody(i,n),(n&&n.signal)||(r?i.signal:undefined));}}catch(_){brokenUntil=Date.now()+3000;}return rawFetch(i,n);};})();`
