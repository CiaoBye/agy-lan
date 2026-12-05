package main

import (
	"bytes"
	"compress/gzip"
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
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var (
	reAppCSRF        = regexp.MustCompile(`"csrfToken":"[^"]*"`)
	rePreconnect     = regexp.MustCompile(`(?s)<link\s+rel="preconnect"\s+href="https?://(?:fonts\.|[a-z0-9-]+\.)?(?:gstatic|googleapis)\.com[^"]*"\s*(?:crossorigin)?\s*/?>\s*`)
	reUpstreamIcon   = regexp.MustCompile(`(?is)<link\b(?:[^>"']|"[^"]*"|'[^']*')*\brel=["'](?:shortcut\s+)?icon["'](?:[^>"']|"[^"]*"|'[^']*')*>\s*`)
	reAppleTouchIcon = regexp.MustCompile(`(?is)<link\b(?:[^>"']|"[^"]*"|'[^']*')*\brel=["']apple-touch-icon(?:-precomposed)?["'](?:[^>"']|"[^"]*"|'[^']*')*>\s*`)
	reGoogleFonts    = regexp.MustCompile(`@import\s+url\(\s*(?:'https://fonts\.googleapis\.com/[^'\r\n]*'|"https://fonts\.googleapis\.com/[^"\r\n]*"|https://fonts\.googleapis\.com/[^)\s\r\n]*)\s*\)\s*;?`)
	reValidRPCPath   = regexp.MustCompile(`^/exa\.language_server_pb\.[A-Za-z0-9_.]+/[A-Za-z0-9_]+$`)
	staticCachePath = map[string]bool{
		"/main.js":              true,
		"/jetbox.css":           true,
		"/compiled_tailwind.css": true,
		"/prism_bundle.js":      true,
		"/diff_worker.js":       true,
		"/audio_processor.js":   true,
		"/icon.png":             true,
	}
)

type cachedAsset struct {
	contentType string
	etag        string
	gzipBody    []byte
}

// Proxy serves the official Antigravity Web UI over LAN with codex-theme live i18n,
// gzip asset caching, WebSocket relay, and single-WS streaming RPC multiplexing.
type Proxy struct {
	disc  *Discoverer
	codex *CodexI18n

	transport  *http.Transport
	httpClient *http.Client
	wsUpgrader websocket.Upgrader
	activeWS   atomic.Int64

	cacheMu     sync.RWMutex
	cachePort   int
	cacheToken  string
	assets      map[string]*cachedAsset
	indexKey    string
	indexHTML   []byte
}

func NewProxy(disc *Discoverer, codex *CodexI18n) *Proxy {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}
	return &Proxy{
		disc:       disc,
		codex:      codex,
		transport:  tr,
		httpClient: &http.Client{Transport: tr, Timeout: 20 * time.Second},
		wsUpgrader: websocket.Upgrader{
			ReadBufferSize:    8192,
			WriteBufferSize:   8192,
			EnableCompression: true,
			CheckOrigin: func(r *http.Request) bool {
				return isSameOrigin(r)
			},
		},
		assets: make(map[string]*cachedAsset),
	}
}

func (p *Proxy) ActiveWS() int64 {
	return p.activeWS.Load()
}

func (p *Proxy) OnUpstreamChange(u *Upstream) {
	p.cacheMu.Lock()
	p.cachePort = 0
	p.cacheToken = ""
	p.assets = make(map[string]*cachedAsset)
	p.indexKey = ""
	p.indexHTML = nil
	p.cacheMu.Unlock()

	if u != nil {
		go p.prewarmMainJS(u)
	}
}

func (p *Proxy) prewarmMainJS(u *Upstream) {
	if u == nil || u.Port <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := p.fetchAndCacheAsset(ctx, u, "/main.js"); err == nil {
		log.Printf("[agy-lan] pre-warmed /main.js gzip cache")
	}
}

func (p *Proxy) getUpstream() *Upstream {
	u := p.disc.Current()
	if u != nil {
		return u
	}
	return p.disc.Scan()
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if path == "/__agy_lan/rpc-mux" {
		p.handleRPCMux(w, r)
		return
	}

	if path == "/onboarding" {
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}

	u := p.getUpstream()
	if u == nil {
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(waitingSplashHTML))
			return
		}
		http.Error(w, "Antigravity desktop instance not connected", http.StatusServiceUnavailable)
		return
	}

	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		p.relayWebSocket(w, r, u)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if path == "/" || (strings.Contains(r.Header.Get("Accept"), "text/html") &&
			!strings.HasPrefix(path, "/exa.") && !strings.HasPrefix(path, "/symbols-icons/") && !staticCachePath[path]) {
			p.serveIndex(w, r, u)
			return
		}
		if staticCachePath[path] || strings.HasPrefix(path, "/symbols-icons/") {
			p.serveStaticAsset(w, r, u, path)
			return
		}
	}

	p.reverseProxyHTTP(w, r, u)
}

func (p *Proxy) serveIndex(w http.ResponseWriter, r *http.Request, u *Upstream) {
	cb := p.codex.Bundle()
	codexTag := strings.Trim(strings.TrimPrefix(cb.etag, "W/"), `"`)
	wantKey := fmt.Sprintf("%d|%s|%s|%s", u.Port, u.CSRFToken, codexTag, cb.locale)

	p.cacheMu.RLock()
	if p.indexKey == wantKey && len(p.indexHTML) > 0 {
		htmlBytes := p.indexHTML
		p.cacheMu.RUnlock()
		p.writeIndexResponse(w, r, u.CSRFToken, htmlBytes)
		return
	}
	p.cacheMu.RUnlock()

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u.BaseURL()+"/", nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if u.CSRFToken != "" {
		req.Header.Set("x-codeium-csrf-token", u.CSRFToken)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		go p.disc.Scan()
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	htmlBytes := transformOfficialHTML(string(body), u.CSRFToken, codexTag, cb.locale)
	p.cacheMu.Lock()
	p.indexKey = wantKey
	p.indexHTML = htmlBytes
	p.cacheMu.Unlock()

	p.writeIndexResponse(w, r, u.CSRFToken, htmlBytes)
}

func (p *Proxy) writeIndexResponse(w http.ResponseWriter, r *http.Request, csrfToken string, htmlBytes []byte) {
	if csrfToken != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     "csrfToken",
			Value:    csrfToken,
			Path:     "/",
			SameSite: http.SameSiteLaxMode,
		})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Content-Length", strconv.Itoa(len(htmlBytes)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(htmlBytes)
	}
}

func transformOfficialHTML(htmlStr, csrfToken, codexTag, htmlLang string) []byte {
	if csrfToken != "" {
		htmlStr = reAppCSRF.ReplaceAllString(htmlStr, fmt.Sprintf(`"csrfToken":%q`, csrfToken))
	}
	if strings.TrimSpace(htmlLang) != "" {
		htmlStr = strings.Replace(htmlStr, `<html lang="en">`, fmt.Sprintf(`<html lang=%q>`, htmlLang), 1)
	}
	htmlStr = rePreconnect.ReplaceAllString(htmlStr, "")
	htmlStr = reUpstreamIcon.ReplaceAllString(htmlStr, "")
	htmlStr = reAppleTouchIcon.ReplaceAllString(htmlStr, "")

	inject := fmt.Sprintf(`    <link rel="icon" type="image/svg+xml" href="/__agy_lan/favicon.svg" sizes="any" />
    <link rel="icon" type="image/png" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" />
    <link rel="apple-touch-icon" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" />
    <meta name="apple-mobile-web-app-capable" content="yes" />
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
    <meta name="apple-mobile-web-app-title" content="Antigravity" />
    <style>html, body { touch-action: manipulation; }</style>
    <script>%s</script>
    <script src="/__agy_lan/codex-i18n.js?v=%s" defer></script>
`, injectedBootstrapJS, codexTag)

	if strings.Contains(htmlStr, "</head>") {
		htmlStr = strings.Replace(htmlStr, "</head>", inject+"</head>", 1)
	} else {
		htmlStr = inject + htmlStr
	}
	return []byte(htmlStr)
}

func (p *Proxy) serveStaticAsset(w http.ResponseWriter, r *http.Request, u *Upstream, path string) {
	asset, err := p.fetchAndCacheAsset(r.Context(), u, path)
	if err != nil {
		http.Error(w, "asset fetch error: "+err.Error(), http.StatusBadGateway)
		return
	}

	cc := "public, max-age=86400"
	if path == "/main.js" {
		cc = "no-cache"
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == asset.etag {
		w.Header().Set("ETag", asset.etag)
		w.Header().Set("Cache-Control", cc)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", asset.contentType)
	w.Header().Set("ETag", asset.etag)
	w.Header().Set("Cache-Control", cc)
	w.Header().Set("Vary", "Accept-Encoding")

	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(asset.gzipBody)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(asset.gzipBody)
		}
		return
	}

	// Rare fallback for clients without gzip: decompress on the fly so we never keep both copies in RAM.
	gr, err := gzip.NewReader(bytes.NewReader(asset.gzipBody))
	if err != nil {
		http.Error(w, "gunzip error", http.StatusInternalServerError)
		return
	}
	defer gr.Close()
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, gr)
	}
}

func (p *Proxy) fetchAndCacheAsset(ctx context.Context, u *Upstream, path string) (*cachedAsset, error) {
	p.cacheMu.RLock()
	if p.cachePort == u.Port && p.cacheToken == u.CSRFToken {
		if a := p.assets[path]; a != nil {
			p.cacheMu.RUnlock()
			return a, nil
		}
	}
	p.cacheMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.BaseURL()+path, nil)
	if err != nil {
		return nil, err
	}
	if u.CSRFToken != "" {
		req.Header.Set("x-codeium-csrf-token", u.CSRFToken)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 48<<20))
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, ".css") || path == "/main.js" {
		raw = reGoogleFonts.ReplaceAll(raw, nil)
	}

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		switch {
		case strings.HasSuffix(path, ".js"):
			ct = "application/javascript; charset=utf-8"
		case strings.HasSuffix(path, ".css"):
			ct = "text/css; charset=utf-8"
		default:
			ct = "application/octet-stream"
		}
	}

	sum := sha256.Sum256(raw)
	var gz bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	_, _ = gw.Write(raw)
	_ = gw.Close()

	asset := &cachedAsset{
		contentType: ct,
		etag:        fmt.Sprintf(`W/"%s"`, hex.EncodeToString(sum[:8])),
		gzipBody:    gz.Bytes(),
	}

	p.cacheMu.Lock()
	if p.cachePort != u.Port || p.cacheToken != u.CSRFToken {
		p.cachePort = u.Port
		p.cacheToken = u.CSRFToken
		p.assets = make(map[string]*cachedAsset)
	}
	if len(p.assets) < 128 {
		p.assets[path] = asset
	}
	p.cacheMu.Unlock()
	return asset, nil
}

func (p *Proxy) reverseProxyHTTP(w http.ResponseWriter, r *http.Request, u *Upstream) {
	target, _ := url.Parse(u.BaseURL())
	rp := &httputil.ReverseProxy{
		Transport:     p.transport,
		FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
			req.Header.Set("Origin", target.String())
			if u.CSRFToken != "" {
				req.Header.Set("x-codeium-csrf-token", u.CSRFToken)
			}
			req.Header.Del("Cookie")
			if u.CSRFToken != "" {
				req.Header.Set("Cookie", "csrfToken="+u.CSRFToken)
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			go p.disc.Scan()
			http.Error(rw, "upstream proxy error: "+err.Error(), http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

func (p *Proxy) relayWebSocket(w http.ResponseWriter, r *http.Request, u *Upstream) {
	clientConn, err := p.wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	p.activeWS.Add(1)
	defer p.activeWS.Add(-1)
	defer clientConn.Close()

	dialer := websocket.Dialer{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout:  10 * time.Second,
		EnableCompression: true,
	}
	hdr := http.Header{}
	hdr.Set("Origin", u.BaseURL())
	if u.CSRFToken != "" {
		hdr.Set("x-codeium-csrf-token", u.CSRFToken)
		hdr.Set("Cookie", "csrfToken="+u.CSRFToken)
	}
	if proto := r.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
		hdr.Set("Sec-WebSocket-Protocol", proto)
	}

	upstreamURL := fmt.Sprintf("wss://127.0.0.1:%d%s", u.Port, r.URL.RequestURI())
	upstreamConn, _, err := dialer.DialContext(r.Context(), upstreamURL, hdr)
	if err != nil {
		return
	}
	defer upstreamConn.Close()

	errCh := make(chan error, 2)
	pump := func(dst, src *websocket.Conn) {
		for {
			mt, data, err := src.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if err := dst.WriteMessage(mt, data); err != nil {
				errCh <- err
				return
			}
		}
	}
	go pump(upstreamConn, clientConn)
	go pump(clientConn, upstreamConn)
	<-errCh
}

// Single-WebSocket RPC multiplexer for long-lived Subscribe*/Watch*/*Stream calls
// so HTTP/1.1 browsers (especially iOS Safari) never exhaust their 6-connection host limit.
const (
	muxOpen   byte = 1
	muxCancel byte = 3
	muxHead   byte = 4
	muxChunk  byte = 5
	muxEnd    byte = 6
	muxErr    byte = 7
)

type muxMeta struct {
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
}

func (p *Proxy) handleRPCMux(w http.ResponseWriter, r *http.Request) {
	conn, err := p.wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	p.activeWS.Add(1)
	defer p.activeWS.Add(-1)
	defer conn.Close()
	conn.SetReadLimit(4 << 20)

	var writeMu sync.Mutex
	sendFrame := func(typ byte, id uint32, payload []byte) error {
		var hdr [5]byte
		hdr[0] = typ
		binary.BigEndian.PutUint32(hdr[1:5], id)
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		mw, err := conn.NextWriter(websocket.BinaryMessage)
		if err != nil {
			return err
		}
		if _, err := mw.Write(hdr[:]); err != nil {
			_ = mw.Close()
			return err
		}
		if len(payload) > 0 {
			if _, err := mw.Write(payload); err != nil {
				_ = mw.Close()
				return err
			}
		}
		return mw.Close()
	}

	ctx, cancelAll := context.WithCancel(r.Context())
	defer cancelAll()

	var streamsMu sync.Mutex
	streams := make(map[uint32]context.CancelFunc)
	defer func() {
		streamsMu.Lock()
		for _, fn := range streams {
			fn()
		}
		streamsMu.Unlock()
	}()

	// Keepalive pings
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				err := conn.WriteMessage(websocket.PingMessage, nil)
				writeMu.Unlock()
				if err != nil {
					cancelAll()
					return
				}
			}
		}
	}()

	streamClient := &http.Client{Transport: p.transport}

	for {
		mt, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if mt != websocket.BinaryMessage || len(data) < 5 {
			continue
		}
		typ := data[0]
		id := binary.BigEndian.Uint32(data[1:5])
		payload := data[5:]

		switch typ {
		case muxCancel:
			streamsMu.Lock()
			if cfn, ok := streams[id]; ok {
				cfn()
				delete(streams, id)
			}
			streamsMu.Unlock()

		case muxOpen:
			if len(payload) < 4 {
				_ = sendFrame(muxErr, id, []byte("bad frame"))
				continue
			}
			metaLen := binary.BigEndian.Uint32(payload[:4])
			if int(4+metaLen) > len(payload) {
				_ = sendFrame(muxErr, id, []byte("bad meta"))
				continue
			}
			var meta muxMeta
			if err := json.Unmarshal(payload[4:4+metaLen], &meta); err != nil || !reValidRPCPath.MatchString(meta.Path) {
				_ = sendFrame(muxErr, id, []byte("invalid rpc path"))
				continue
			}
			bodyBytes := append([]byte(nil), payload[4+metaLen:]...)

			u := p.getUpstream()
			if u == nil {
				_ = sendFrame(muxErr, id, []byte("upstream unavailable"))
				continue
			}

			sCtx, sCancel := context.WithCancel(ctx)
			streamsMu.Lock()
			if len(streams) >= 64 {
				streamsMu.Unlock()
				sCancel()
				_ = sendFrame(muxErr, id, []byte("too many streams"))
				continue
			}
			streams[id] = sCancel
			streamsMu.Unlock()

			go func(streamID uint32, up *Upstream, m muxMeta, reqBody []byte, sc context.Context, cancelFn context.CancelFunc) {
				defer func() {
					cancelFn()
					streamsMu.Lock()
					delete(streams, streamID)
					streamsMu.Unlock()
				}()

				req, err := http.NewRequestWithContext(sc, http.MethodPost, up.BaseURL()+m.Path, bytes.NewReader(reqBody))
				if err != nil {
					_ = sendFrame(muxErr, streamID, []byte(err.Error()))
					return
				}
				for k, v := range m.Headers {
					switch strings.ToLower(k) {
					case "host", "origin", "cookie", "content-length", "connection":
						continue
					}
					req.Header.Set(k, v)
				}
				req.Header.Set("Origin", up.BaseURL())
				if up.CSRFToken != "" {
					req.Header.Set("x-codeium-csrf-token", up.CSRFToken)
					req.Header.Set("Cookie", "csrfToken="+up.CSRFToken)
				}

				resp, err := streamClient.Do(req)
				if err != nil {
					if sc.Err() == nil {
						_ = sendFrame(muxErr, streamID, []byte(err.Error()))
					}
					return
				}
				defer resp.Body.Close()

				hdrs := make(map[string]string, len(resp.Header))
				for k, vv := range resp.Header {
					switch strings.ToLower(k) {
					case "content-length", "content-encoding", "transfer-encoding", "connection", "set-cookie":
						continue
					}
					hdrs[k] = strings.Join(vv, ", ")
				}
				headBytes, _ := json.Marshal(map[string]any{"status": resp.StatusCode, "headers": hdrs})
				if err := sendFrame(muxHead, streamID, headBytes); err != nil {
					return
				}

				buf := make([]byte, 32*1024)
				for {
					n, rerr := resp.Body.Read(buf)
					if n > 0 {
						if err := sendFrame(muxChunk, streamID, buf[:n]); err != nil {
							return
						}
					}
					if rerr != nil {
						if rerr == io.EOF {
							_ = sendFrame(muxEnd, streamID, nil)
						} else if sc.Err() == nil {
							_ = sendFrame(muxErr, streamID, []byte(rerr.Error()))
						}
						return
					}
				}
			}(id, u, meta, bodyBytes, sCtx, sCancel)
		}
	}
}

const waitingSplashHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/__agy_lan/favicon.svg" sizes="any" />
<link rel="icon" type="image/png" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" />
<link rel="apple-touch-icon" sizes="180x180" href="/__agy_lan/apple-touch-icon.png" />
<meta http-equiv="refresh" content="3"><title>Antigravity 局域网</title>
<style>body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#0d0d0f;color:#e4e4e7;font-family:-apple-system,sans-serif;text-align:center;padding:24px}</style>
</head><body><div><h3>正在连接本机 Antigravity…</h3><p style="color:#a1a1aa;font-size:14px">请确认电脑上的 Antigravity 桌面应用已启动，页面将自动刷新。</p></div></body></html>`

const injectedBootstrapJS = `(() => {
  if (location.pathname === "/onboarding") {
    location.replace("/");
  }
  const origPush = history.pushState.bind(history);
  const origReplace = history.replaceState.bind(history);
  const guardPath = (fn) => function(state, unused, url) {
    if (typeof url === "string" && url.includes("/onboarding")) return fn(state, unused, "/");
    return fn(state, unused, url);
  };
  history.pushState = guardPath(origPush);
  history.replaceState = guardPath(origReplace);

  // Fast-stub blocked telemetry/font hosts so mobile browsers never stall 30s.
  const blocked = ["play.google.com", "fonts.googleapis.com", "fonts.gstatic.com"];
  const rawFetch = window.fetch.bind(window);
  if (navigator.sendBeacon) {
    const rawBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function(url, data) {
      if (typeof url === "string" && blocked.some((b) => url.includes(b))) return true;
      return rawBeacon(url, data);
    };
  }

  // Multiplex long-lived streaming RPCs over one WebSocket to avoid HTTP/1.1 6-connection deadlock.
  const STREAM_RE = /\/exa\.language_server_pb\.[\w.]+\/\w*(Subscribe|Watch|Stream)\w*$/;
  const OPEN = 1, CANCEL = 3, HEAD = 4, CHUNK = 5, END = 6, ERR = 7;
  const enc = new TextEncoder(), dec = new TextDecoder();
  let sock = null, sockPromise = null, nextId = 1, brokenUntil = 0;
  const streams = new Map();

  function frame(type, id, payload) {
    const out = new Uint8Array(5 + payload.length);
    out[0] = type;
    new DataView(out.buffer).setUint32(1, id);
    out.set(payload, 5);
    return out;
  }

  function connectMux() {
    if (sock && sock.readyState === WebSocket.OPEN) return Promise.resolve(sock);
    if (sockPromise) return sockPromise;
    sockPromise = new Promise((resolve, reject) => {
      let opened = false;
      const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/__agy_lan/rpc-mux");
      ws.binaryType = "arraybuffer";
      ws.onopen = () => { opened = true; sock = ws; resolve(ws); };
      ws.onmessage = (ev) => {
        const buf = new Uint8Array(ev.data);
        if (buf.length < 5) return;
        const type = buf[0];
        const id = new DataView(buf.buffer, buf.byteOffset).getUint32(1);
        const s = streams.get(id);
        if (!s) return;
        const payload = buf.subarray(5);
        if (type === HEAD) s.head(JSON.parse(dec.decode(payload)));
        else if (type === CHUNK) s.chunk(payload.slice());
        else if (type === END) { streams.delete(id); s.end(); }
        else if (type === ERR) { streams.delete(id); s.fail(new TypeError(dec.decode(payload))); }
      };
      ws.onerror = () => { if (!opened) reject(new Error("mux error")); };
      ws.onclose = () => {
        if (sock === ws) sock = null;
        sockPromise = null;
        if (!opened) { reject(new Error("mux closed")); return; }
        for (const s of streams.values()) s.fail(new TypeError("network error"));
        streams.clear();
      };
    });
    return sockPromise;
  }

  async function readBody(input, init) {
    const isReq = typeof Request !== "undefined" && input instanceof Request;
    const body = init && init.body !== undefined ? init.body : null;
    if (body === null) return isReq ? new Uint8Array(await input.clone().arrayBuffer()) : new Uint8Array(0);
    if (typeof body === "string") return enc.encode(body);
    if (body instanceof ArrayBuffer) return new Uint8Array(body);
    if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength).slice();
    return new Uint8Array(await new Response(body).arrayBuffer());
  }

  function muxFetch(ws, pathname, headers, bodyBytes, signal) {
    return new Promise((resolve, reject) => {
      const id = nextId++;
      let ctrl = null, done = false;
      const body = new ReadableStream({
        start(c) { ctrl = c; },
        cancel() { if (!done) { done = true; streams.delete(id); try { ws.send(frame(CANCEL, id, new Uint8Array(0))); } catch (_) {} } }
      });
      const entry = {
        head(h) {
          const noBody = h.status === 101 || h.status === 204 || h.status === 205 || h.status === 304;
          resolve(new Response(noBody ? null : body, { status: h.status, headers: h.headers || {} }));
        },
        chunk(b) { try { ctrl.enqueue(b); } catch (_) {} },
        end() { done = true; try { ctrl.close(); } catch (_) {} },
        fail(err) { done = true; reject(err); try { ctrl.error(err); } catch (_) {} }
      };
      streams.set(id, entry);
      if (signal) {
        const onAbort = () => {
          if (done) return;
          done = true; streams.delete(id);
          try { ws.send(frame(CANCEL, id, new Uint8Array(0))); } catch (_) {}
          const ae = new DOMException("Aborted", "AbortError");
          reject(ae); try { ctrl.error(ae); } catch (_) {}
        };
        if (signal.aborted) { onAbort(); return; }
        signal.addEventListener("abort", onAbort, { once: true });
      }
      const meta = enc.encode(JSON.stringify({ path: pathname, headers }));
      const payload = new Uint8Array(4 + meta.length + bodyBytes.length);
      new DataView(payload.buffer).setUint32(0, meta.length);
      payload.set(meta, 4);
      payload.set(bodyBytes, 4 + meta.length);
      try { ws.send(frame(OPEN, id, payload)); } catch (e) { streams.delete(id); reject(e); }
    });
  }

  window.fetch = async function(input, init) {
    const rawUrl = typeof input === "string" ? input : (input && input.url ? input.url : "");
    if (rawUrl && blocked.some((b) => rawUrl.includes(b))) {
      return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
    }
    try {
      const isReq = typeof Request !== "undefined" && input instanceof Request;
      const method = String((init && init.method) || (isReq && input.method) || "GET").toUpperCase();
      const url = new URL(rawUrl, location.href);
      if (method === "POST" && url.origin === location.origin && STREAM_RE.test(url.pathname) && Date.now() >= brokenUntil && typeof WebSocket !== "undefined") {
        const bytes = await readBody(input, init);
        const hdrs = {};
        new Headers((init && init.headers) || (isReq ? input.headers : undefined)).forEach((v, k) => { hdrs[k] = v; });
        const ws = await connectMux();
        return await muxFetch(ws, url.pathname, hdrs, bytes, (init && init.signal) || (isReq ? input.signal : undefined));
      }
    } catch (_) {
      brokenUntil = Date.now() + 3000;
    }
    return rawFetch(input, init);
  };
})();`
