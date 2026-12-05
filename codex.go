package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	reBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reLineComment  = regexp.MustCompile(`(?m)//[^\n]*`)
	reWorkersURL   = regexp.MustCompile(`https://[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]*workers\.dev`)
)

type i18nBundle struct {
	stamp        string
	etag         string
	rawBytes     []byte
	gzipBytes    []byte
	source       string
	locale       string
	depth        string
	dictCount    int
	patternCount int
	hasCustomJS  bool
	workerOrigin string
}

// CodexI18n dynamically assembles the user's local Antigravity host i18n runtime
// from either usage-monitor (host-i18n packs) or antigravity-codex-theme,
// hot-reloading automatically whenever local config or dictionary files change.
type CodexI18n struct {
	dir              string
	usageMonitorDirs []string
	sourcePref       string
	httpClient       *http.Client

	mu     sync.RWMutex
	cached *i18nBundle
}

func defaultCodexDir() string {
	if d := strings.TrimSpace(os.Getenv("AGY_LAN_CODEX_DIR")); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".gemini", "antigravity", "codex-theme")
}

func defaultI18nSource() string {
	return normalizeI18nSource(os.Getenv("AGY_LAN_I18N_SOURCE"))
}

func normalizeI18nSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "usage-monitor", "usage_monitor", "usagemonitor", "monitor", "um":
		return "usage-monitor"
	case "codex-theme", "codex_theme", "codex":
		return "codex-theme"
	case "off", "none", "disabled":
		return "off"
	default:
		return "auto"
	}
}

// NewCodexI18n constructs a codex-theme-only provider (kept for isolated unit tests).
func NewCodexI18n(dir string) *CodexI18n {
	if strings.TrimSpace(dir) == "" {
		dir = defaultCodexDir()
	}
	return &CodexI18n{
		dir:        dir,
		sourcePref: "codex-theme",
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// NewI18nProvider constructs a unified provider supporting both usage-monitor host-i18n and codex-theme.
func NewI18nProvider(codexDir, usageMonitorDir, sourcePref string) *CodexI18n {
	if strings.TrimSpace(codexDir) == "" {
		codexDir = defaultCodexDir()
	}
	return &CodexI18n{
		dir:              codexDir,
		usageMonitorDirs: resolveUsageMonitorHostI18nDirs(usageMonitorDir),
		sourcePref:       normalizeI18nSource(sourcePref),
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (c *CodexI18n) watchedCodexPaths() []string {
	return []string{
		filepath.Join(c.dir, "user", "config.json"),
		filepath.Join(c.dir, "core", "i18n.json"),
		filepath.Join(c.dir, "user", "i18n.override.json"),
		filepath.Join(c.dir, "core", "runtime", "00-head.js"),
		filepath.Join(c.dir, "core", "runtime", "60-i18n-engine.js"),
		filepath.Join(c.dir, "core", "runtime", "90-tail.js"),
		filepath.Join(c.dir, "user", "custom.js"),
	}
}

func appendFileStamp(b *strings.Builder, path string) {
	info, err := os.Stat(path)
	if err != nil {
		b.WriteString("0:0|")
		return
	}
	fmt.Fprintf(b, "%d:%d|", info.ModTime().UnixNano(), info.Size())
}

func (c *CodexI18n) computeStamp() string {
	var b strings.Builder
	b.WriteString(c.sourcePref)
	b.WriteByte('|')

	if c.sourcePref == "auto" || c.sourcePref == "usage-monitor" {
		for _, dir := range c.usageMonitorDirs {
			sp := filepath.Join(dir, "state.json")
			appendFileStamp(&b, sp)
		}
		if _, sp, pp, st, ok := findActiveUsageMonitorHostI18n(c.usageMonitorDirs); ok {
			b.WriteString("um:")
			b.WriteString(st.Locale)
			b.WriteByte(':')
			b.WriteString(st.Depth)
			b.WriteByte(':')
			appendFileStamp(&b, sp)
			appendFileStamp(&b, pp)
		}
	}

	if c.sourcePref == "auto" || c.sourcePref == "codex-theme" {
		b.WriteString("cx:")
		for _, p := range c.watchedCodexPaths() {
			appendFileStamp(&b, p)
		}
	}
	return b.String()
}

func (c *CodexI18n) Bundle() *i18nBundle {
	stamp := c.computeStamp()
	c.mu.RLock()
	if c.cached != nil && c.cached.stamp == stamp {
		b := c.cached
		c.mu.RUnlock()
		return b
	}
	c.mu.RUnlock()

	built := c.build(stamp)
	c.mu.Lock()
	c.cached = built
	c.mu.Unlock()
	return built
}

func stripBOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

func hasExecutableJS(src string) bool {
	cleaned := reBlockComment.ReplaceAllString(src, "")
	cleaned = reLineComment.ReplaceAllString(cleaned, "")
	return strings.TrimSpace(cleaned) != ""
}

func (c *CodexI18n) codexI18nEnabled() bool {
	raw, err := os.ReadFile(filepath.Join(c.dir, "user", "config.json"))
	if err != nil {
		return true
	}
	var cfg struct {
		Enabled *bool           `json:"enabled"`
		Modules map[string]bool `json:"modules"`
	}
	if err := json.Unmarshal(stripBOM(raw), &cfg); err != nil {
		return true
	}
	if cfg.Enabled != nil && !*cfg.Enabled {
		return false
	}
	if cfg.Modules != nil {
		if enabled, exists := cfg.Modules["i18n"]; exists && !enabled {
			return false
		}
	}
	return true
}

func (c *CodexI18n) build(stamp string) *i18nBundle {
	switch c.sourcePref {
	case "off":
		return makeI18nBundle(stamp, []byte("/* agy-lan: i18n disabled */\n"), "none", "", "", 0, 0, false, "")
	case "usage-monitor":
		if _, _, pp, st, ok := findActiveUsageMonitorHostI18n(c.usageMonitorDirs); ok {
			if b, ok := buildUsageMonitorBundle(stamp, pp, st); ok {
				return b
			}
		}
		return makeI18nBundle(stamp, []byte("/* agy-lan: usage-monitor host-i18n not active */\n"), "none", "", "", 0, 0, false, "")
	case "codex-theme":
		if b, ok := c.buildCodexBundle(stamp); ok {
			return b
		}
		return makeI18nBundle(stamp, []byte("/* agy-lan: codex-theme runtime not found */\n"), "none", "", "", 0, 0, false, "")
	default: // "auto"
		if _, _, pp, st, ok := findActiveUsageMonitorHostI18n(c.usageMonitorDirs); ok {
			if b, ok := buildUsageMonitorBundle(stamp, pp, st); ok {
				return b
			}
		}
		if b, ok := c.buildCodexBundle(stamp); ok {
			return b
		}
		return makeI18nBundle(stamp, []byte("/* agy-lan: no active i18n provider */\n"), "none", "", "", 0, 0, false, "")
	}
}

func (c *CodexI18n) buildCodexBundle(stamp string) (*i18nBundle, bool) {
	if !c.codexI18nEnabled() {
		return nil, false
	}
	headBytes, err1 := os.ReadFile(filepath.Join(c.dir, "core", "runtime", "00-head.js"))
	engineBytes, err2 := os.ReadFile(filepath.Join(c.dir, "core", "runtime", "60-i18n-engine.js"))
	tailBytes, err3 := os.ReadFile(filepath.Join(c.dir, "core", "runtime", "90-tail.js"))
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}

	mergedDict := make(map[string]string, 2200)
	if rawDict, err := os.ReadFile(filepath.Join(c.dir, "core", "i18n.json")); err == nil {
		_ = json.Unmarshal(stripBOM(rawDict), &mergedDict)
	}
	if rawOverride, err := os.ReadFile(filepath.Join(c.dir, "user", "i18n.override.json")); err == nil {
		var ov map[string]any
		if json.Unmarshal(stripBOM(rawOverride), &ov) == nil {
			for k, v := range ov {
				if strings.HasPrefix(k, "_") {
					continue
				}
				if s, ok := v.(string); ok {
					mergedDict[k] = s
				}
			}
		}
	}

	customJS := ""
	hasCustom := false
	workerOrigin := ""
	if rawCustom, err := os.ReadFile(filepath.Join(c.dir, "user", "custom.js")); err == nil {
		s := string(stripBOM(rawCustom))
		if hasExecutableJS(s) {
			customJS = s
			hasCustom = true
			if m := reWorkersURL.FindString(s); m != "" {
				workerOrigin = strings.TrimRight(m, "/")
			}
		}
	}

	bootPayload := map[string]any{
		"version": "agy-lan-live",
		"enabled": true,
		"modules": map[string]bool{
			"theme":             false,
			"i18n":              true,
			"metrics":           false,
			"quota":             false,
			"quotaSidebar":      false,
			"promptSuggestions": false,
			"deadlockHealer":    false,
			"zoomShortcuts":     false,
			"cdpAutoRelaunch":   false,
			"customCss":         false,
			"customJs":          hasCustom,
		},
		"i18nDict": mergedDict,
		"customJs": customJS,
	}
	bootJSON, _ := json.Marshal(bootPayload)

	var combined bytes.Buffer
	if workerOrigin != "" {
		// Transparent same-origin proxy shim for user/custom.js Worker fetches to avoid LAN CORS issues.
		fmt.Fprintf(&combined, `(() => {
  const targetOrigin = %q;
  const origFetch = window.fetch;
  window.fetch = function(input, init) {
    const raw = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    if (raw && raw.startsWith(targetOrigin)) {
      const rest = raw.slice(targetOrigin.length) || '/';
      return origFetch.call(this, '/__agy_lan/worker-proxy' + rest, init);
    }
    return origFetch.apply(this, arguments);
  };
})();
`, workerOrigin)
	}

	combined.Write(stripBOM(headBytes))
	combined.WriteByte('\n')
	combined.Write(stripBOM(engineBytes))
	combined.WriteByte('\n')

	tailStr := string(stripBOM(tailBytes))
	idx := strings.LastIndex(tailStr, "__AG_BOOT_PAYLOAD__")
	if idx >= 0 {
		combined.WriteString(tailStr[:idx])
		combined.Write(bootJSON)
		combined.WriteString(tailStr[idx+len("__AG_BOOT_PAYLOAD__"):])
	} else {
		combined.WriteString(tailStr)
	}

	return makeI18nBundle(stamp, combined.Bytes(), "codex-theme", "zh-CN", "", len(mergedDict), 0, hasCustom, workerOrigin), true
}

func makeI18nBundle(stamp string, raw []byte, source, locale, depth string, dictCount, patternCount int, hasCustom bool, workerOrigin string) *i18nBundle {
	sum := sha256.Sum256(raw)
	tag := hex.EncodeToString(sum[:8])
	var gz bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	_, _ = gw.Write(raw)
	_ = gw.Close()
	return &i18nBundle{
		stamp:        stamp,
		etag:         fmt.Sprintf(`W/"%s"`, tag),
		rawBytes:     raw,
		gzipBytes:    gz.Bytes(),
		source:       source,
		locale:       locale,
		depth:        depth,
		dictCount:    dictCount,
		patternCount: patternCount,
		hasCustomJS:  hasCustom,
		workerOrigin: workerOrigin,
	}
}

func (c *CodexI18n) ETagShort() string {
	b := c.Bundle()
	return strings.Trim(strings.TrimPrefix(b.etag, "W/"), `"`)
}

func (c *CodexI18n) ServeJS(w http.ResponseWriter, r *http.Request) {
	b := c.Bundle()
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == b.etag {
		w.Header().Set("ETag", b.etag)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("ETag", b.etag)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Vary", "Accept-Encoding")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && len(b.gzipBytes) > 0 {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b.gzipBytes)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b.gzipBytes)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b.rawBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.rawBytes)
}

// ServeWorkerProxy transparently forwards same-origin Worker calls from user/custom.js
// without browser Origin headers so Cloudflare Worker CORS checks pass on LAN devices.
func (c *CodexI18n) ServeWorkerProxy(w http.ResponseWriter, r *http.Request) {
	b := c.Bundle()
	if b.workerOrigin == "" {
		http.Error(w, "no worker origin configured in user/custom.js", http.StatusNotFound)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/__agy_lan/worker-proxy")
	if rest == "" {
		rest = "/"
	}
	target, err := url.Parse(b.workerOrigin + rest)
	if err != nil {
		http.Error(w, "invalid target", http.StatusBadRequest)
		return
	}
	target.RawQuery = r.URL.RawQuery

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "proxy request failed", http.StatusInternalServerError)
		return
	}
	for _, h := range []string{"Content-Type", "X-Client-Token", "If-None-Match", "Accept"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		http.Error(w, "upstream worker error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for _, h := range []string{"Content-Type", "ETag", "Cache-Control", "X-Client-Version"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 2<<20))
}
