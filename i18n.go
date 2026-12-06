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
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	reBlockComment        = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reLineComment         = regexp.MustCompile(`(?m)//[^\n]*`)
	reWorkersURL          = regexp.MustCompile(`https://[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]*workers\.dev`)
	reHostI18nLocale      = regexp.MustCompile(`^[a-zA-Z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$`)
	reHostI18nUnsafeRegex = regexp.MustCompile(`\([^)]*[+*][^)]*\)[+*{]`)
	gzipPool              = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed); return w }}
)

func gzipCompress(data []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(data)/2 + 64)
	gw := gzipPool.Get().(*gzip.Writer)
	gw.Reset(&buf)
	_, _ = gw.Write(data)
	_ = gw.Close()
	gw.Reset(io.Discard)
	gzipPool.Put(gw)
	return buf.Bytes()
}

type i18nBundle struct {
	stamp, etag, source, locale, depth, workerOrigin string
	etagHdr, rawLen, gzipLen                         []string
	rawBytes, gzipBytes                              []byte
	dictCount, patternCount                          int
	hasCustomJS                                      bool
}

type CodexI18n struct {
	sourcePref, umStateKey, umPackPath, umLocale, umDepth string
	usageMonitorDirs, codexPaths                          []string
	httpClient                                            *http.Client
	lastCheckNs                                           atomic.Int64
	mu                                                    sync.RWMutex
	cached                                                *i18nBundle
	umOK                                                  bool
}

func defaultCodexDir() string {
	return envOr("AGY_LAN_CODEX_DIR", homeJoin(".gemini", "antigravity", "codex-theme"))
}
func defaultI18nSource() string          { return normalizeI18nSource(os.Getenv("AGY_LAN_I18N_SOURCE")) }
func NewCodexI18n(dir string) *CodexI18n { return NewI18nProvider(dir, "", "codex-theme") }

func normalizeI18nSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "usage-monitor", "usage_monitor", "usagemonitor", "monitor", "um":
		return "usage-monitor"
	case "codex-theme", "codex_theme", "codex":
		return "codex-theme"
	case "off", "none", "disabled":
		return "off"
	}
	return "auto"
}

func NewI18nProvider(codexDir, usageMonitorDir, sourcePref string) *CodexI18n {
	d := orStr(codexDir, defaultCodexDir())
	j := func(e ...string) string { return filepath.Join(append([]string{d}, e...)...) }
	return &CodexI18n{
		usageMonitorDirs: resolveUsageMonitorHostI18nDirs(usageMonitorDir), sourcePref: normalizeI18nSource(sourcePref),
		httpClient: &http.Client{Timeout: 15 * time.Second},
		codexPaths: []string{j("user", "config.json"), j("core", "i18n.json"), j("user", "i18n.override.json"), j("core", "runtime", "00-head.js"), j("core", "runtime", "60-i18n-engine.js"), j("core", "runtime", "90-tail.js"), j("user", "custom.js")},
	}
}

func statStamp(b *strings.Builder, path string) {
	if info, err := os.Stat(path); err == nil {
		fmt.Fprintf(b, "%d:%d|", info.ModTime().UnixNano(), info.Size())
	} else {
		b.WriteString("0:0|")
	}
}

func (c *CodexI18n) computeStampLocked() string {
	var b strings.Builder
	b.Grow(192)
	b.WriteString(c.sourcePref)
	b.WriteByte('|')
	if c.sourcePref == "auto" || c.sourcePref == "usage-monitor" {
		var sb strings.Builder
		for _, dir := range c.usageMonitorDirs {
			statStamp(&sb, filepath.Join(dir, "state.json"))
		}
		if sk := sb.String(); sk != c.umStateKey {
			c.umStateKey, c.umPackPath, c.umLocale, c.umDepth, c.umOK = sk, "", "", "", false
			for _, dir := range c.usageMonitorDirs {
				var st struct{ Locale, Depth string }
				if readJSONFile(filepath.Join(dir, "state.json"), &st) != nil {
					continue
				}
				if loc := normalizeHostI18nLocale(st.Locale); loc != "off" {
					pp := filepath.Join(dir, "packs", loc+".json")
					if info, err := os.Stat(pp); err == nil && !info.IsDir() {
						c.umPackPath, c.umLocale, c.umDepth, c.umOK = pp, loc, "light", true
						if d := strings.ToLower(strings.TrimSpace(st.Depth)); d == "deep" || d == "full" {
							c.umDepth = "deep"
						}
						break
					}
				}
			}
		}
		b.WriteString(c.umStateKey)
		if c.umOK {
			fmt.Fprintf(&b, "um:%s:%s:", c.umLocale, c.umDepth)
			statStamp(&b, c.umPackPath)
		}
	}
	if c.sourcePref == "auto" || c.sourcePref == "codex-theme" {
		b.WriteString("cx:")
		for _, p := range c.codexPaths {
			statStamp(&b, p)
		}
	}
	return b.String()
}

func (c *CodexI18n) Bundle() *i18nBundle {
	c.mu.RLock()
	if b := c.cached; b != nil && time.Now().UnixNano()-c.lastCheckNs.Load() < 5_000_000 {
		c.mu.RUnlock()
		return b
	}
	c.mu.RUnlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.cached; b != nil && time.Now().UnixNano()-c.lastCheckNs.Load() < 5_000_000 {
		return b
	}
	stamp := c.computeStampLocked()
	if c.cached == nil || c.cached.stamp != stamp {
		c.cached = c.buildLocked(stamp)
	}
	c.lastCheckNs.Store(time.Now().UnixNano())
	return c.cached
}

func (c *CodexI18n) buildLocked(stamp string) *i18nBundle {
	if c.sourcePref == "off" {
		return makeI18nBundle(stamp, []byte("/* agy-lan: i18n disabled */\n"), "none", "", "", 0, 0, false, "")
	}
	if (c.sourcePref == "auto" || c.sourcePref == "usage-monitor") && c.umOK {
		if b, ok := buildUsageMonitorBundle(stamp, c.umPackPath, c.umLocale, c.umDepth); ok {
			return b
		}
	}
	if c.sourcePref == "auto" || c.sourcePref == "codex-theme" {
		if b, ok := c.buildCodexBundle(stamp); ok {
			return b
		}
	}
	return makeI18nBundle(stamp, []byte("/* agy-lan: no active i18n provider */\n"), "none", "", "", 0, 0, false, "")
}

func (c *CodexI18n) buildCodexBundle(stamp string) (*i18nBundle, bool) {
	var cfg struct {
		Enabled *bool
		Modules map[string]bool
	}
	if readJSONFile(c.codexPaths[0], &cfg) == nil {
		if en, ok := cfg.Modules["i18n"]; (cfg.Enabled != nil && !*cfg.Enabled) || (ok && !en) {
			return nil, false
		}
	}
	bom := []byte{0xEF, 0xBB, 0xBF}
	var rt [3][]byte
	for i := range rt {
		b, err := os.ReadFile(c.codexPaths[3+i])
		if err != nil {
			return nil, false
		}
		rt[i] = bytes.TrimPrefix(b, bom)
	}
	dict := make(map[string]string, 2200)
	_ = readJSONFile(c.codexPaths[1], &dict)
	var ov map[string]any
	if readJSONFile(c.codexPaths[2], &ov) == nil {
		for k, v := range ov {
			if s, ok := v.(string); ok && !strings.HasPrefix(k, "_") {
				dict[k] = s
			}
		}
	}
	customJS, hasCustom, workerOrigin := "", false, ""
	if raw, err := os.ReadFile(c.codexPaths[6]); err == nil {
		if s := string(bytes.TrimPrefix(raw, bom)); strings.TrimSpace(reLineComment.ReplaceAllString(reBlockComment.ReplaceAllString(s, ""), "")) != "" {
			customJS, hasCustom, workerOrigin = s, true, strings.TrimRight(reWorkersURL.FindString(s), "/")
		}
	}
	bootJSON, _ := json.Marshal(map[string]any{"version": "agy-lan-live", "enabled": true, "modules": map[string]bool{"i18n": true, "customJs": hasCustom}, "i18nDict": dict, "customJs": customJS})
	rt2 := rt[2]
	if idx := bytes.LastIndex(rt2, []byte("__AG_BOOT_PAYLOAD__")); idx >= 0 {
		rt2 = bytes.Join([][]byte{rt2[:idx], bootJSON, rt2[idx+len("__AG_BOOT_PAYLOAD__"):]}, nil)
	}
	raw := bytes.Join([][]byte{rt[0], rt[1], rt2}, []byte{'\n'})
	if workerOrigin != "" {
		raw = append([]byte(fmt.Sprintf(`(()=>{const o=%q,f=window.fetch;window.fetch=function(i,n){const u=typeof i==='string'?i:i&&i.url||'';return u&&u.startsWith(o)?f.call(this,'/__agy_lan/worker-proxy'+(u.slice(o.length)||'/'),n):f.apply(this,arguments);};})();`+"\n", workerOrigin)), raw...)
	}
	return makeI18nBundle(stamp, raw, "codex-theme", "zh-CN", "", len(dict), 0, hasCustom, workerOrigin), true
}

var hdrJS = []string{"application/javascript; charset=utf-8"}

func makeI18nBundle(stamp string, raw []byte, source, locale, depth string, dictCount, patternCount int, hasCustom bool, workerOrigin string) *i18nBundle {
	sum, gz := sha256.Sum256(raw), gzipCompress(raw)
	etag := `W/"` + hex.EncodeToString(sum[:8]) + `"`
	return &i18nBundle{stamp, etag, source, locale, depth, workerOrigin, []string{etag}, []string{strconv.Itoa(len(raw))}, []string{strconv.Itoa(len(gz))}, raw, gz, dictCount, patternCount, hasCustom}
}

func (c *CodexI18n) ServeJS(w http.ResponseWriter, r *http.Request) {
	b := c.Bundle()
	serveCachedResponse(w, r, hdrJS, hdrNoCache, b.etagHdr, b.gzipBytes, b.rawBytes, b.gzipLen, b.rawLen)
}

func (c *CodexI18n) ServeWorkerProxy(w http.ResponseWriter, r *http.Request) {
	target, err := url.Parse(c.Bundle().workerOrigin)
	if target.String() == "" || err != nil {
		http.Error(w, "no worker origin configured in user/custom.js", http.StatusNotFound)
		return
	}
	rest := orStr(strings.TrimPrefix(r.URL.Path, "/__agy_lan/worker-proxy"), "/")
	(&httputil.ReverseProxy{
		Transport: c.httpClient.Transport,
		Director: func(req *http.Request) {
			req.URL.Scheme, req.URL.Host, req.URL.Path, req.URL.RawQuery, req.Host = target.Scheme, target.Host, rest, r.URL.RawQuery, target.Host
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(rw, "upstream worker error", http.StatusBadGateway)
		},
	}).ServeHTTP(w, r)
}

func normalizeHostI18nLocale(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "_", "-")
	if strings.EqualFold(s, "off") || !reHostI18nLocale.MatchString(s) {
		return "off"
	}
	parts := strings.Split(s, "-")
	parts[0] = strings.ToLower(parts[0])
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) == 2 {
			parts[i] = strings.ToUpper(parts[i])
		} else if len(parts[i]) == 4 {
			parts[i] = strings.ToUpper(parts[i][:1]) + strings.ToLower(parts[i][1:])
		}
	}
	return strings.Join(parts, "-")
}

func resolveUsageMonitorHostI18nDirs(explicitDir string) (out []string) {
	seen := make(map[string]struct{}, 12)
	add := func(p string) {
		p = filepath.Clean(p)
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, d := range []string{explicitDir, os.Getenv("AGY_LAN_USAGE_MONITOR_DIR"), os.Getenv("USAGE_MONITOR_DATA_DIR")} {
		if d = strings.TrimSpace(d); d != "" {
			if !strings.EqualFold(filepath.Base(d), "host-i18n") {
				add(filepath.Join(d, "host-i18n"))
			}
			add(d)
		}
	}
	if base := envOr("ANTIGRAVITY_GEMINI_DIR", homeJoin(".gemini")); base != "" {
		for _, r := range []string{"antigravity", "antigravity-ide", "antigravity-cli", "antigravity-idea"} {
			add(filepath.Join(base, r, "sidecar_data", "usage-monitor", "panel", "data", "host-i18n"))
			add(filepath.Join(base, r, "sidecar_data", "usage-monitor", "data", "host-i18n"))
		}
	}
	return out
}

func buildUsageMonitorBundle(stamp, packPath, loc, depth string) (*i18nBundle, bool) {
	type pat struct {
		Source  string `json:"source"`
		Flags   string `json:"flags,omitempty"`
		Replace string `json:"replace"`
		Hint    string `json:"hint,omitempty"`
	}
	type bucket struct {
		Exact    map[string]string
		Patterns []pat
	}
	var pack struct {
		SchemaVersion   int
		Locale, Version string
		Base            bucket
		Modes           struct{ Light, Deep bucket }
	}
	if readJSONFile(packPath, &pack) != nil || pack.SchemaVersion != 1 {
		return nil, false
	}
	if l := normalizeHostI18nLocale(pack.Locale); l != "off" {
		loc = l
	}
	mode := pack.Modes.Light
	if depth == "deep" {
		mode = pack.Modes.Deep
	}
	exact := make(map[string]string, len(pack.Base.Exact)+len(mode.Exact))
	for _, src := range []map[string]string{pack.Base.Exact, mode.Exact} {
		for k, v := range src {
			ck, cv := strings.TrimSpace(strings.ReplaceAll(k, "\r\n", "\n")), strings.TrimSpace(strings.ReplaceAll(v, "\r\n", "\n"))
			if ck != "" && cv != "" && len(ck) <= 1000 && len(cv) <= 1500 {
				exact[ck] = cv
			}
		}
	}
	patterns := make([]pat, 0, len(pack.Base.Patterns)+len(mode.Patterns))
	for _, src := range [][]pat{pack.Base.Patterns, mode.Patterns} {
		for _, it := range src {
			if it.Source != "" && len(it.Source) <= 360 && it.Source[0] == '^' && it.Source[len(it.Source)-1] == '$' &&
				(it.Flags == "" || it.Flags == "i") && !reHostI18nUnsafeRegex.MatchString(it.Source) && it.Replace != "" && len(it.Replace) <= 800 {
				it.Hint = strings.TrimSpace(it.Hint)
				patterns = append(patterns, it)
			}
		}
	}
	if len(exact) == 0 && len(patterns) == 0 {
		return nil, false
	}
	ver := strings.TrimSpace(pack.Version)
	payload, err := json.Marshal(map[string]any{"locale": loc, "depth": depth, "version": ver, "revision": loc + ":" + depth + ":" + ver, "exact": exact, "patterns": patterns})
	if err != nil {
		return nil, false
	}
	raw := append(append(make([]byte, 0, len(usageMonitorTranslatorJSHead)+len(payload)+64), "/* agy-lan: usage-monitor host-i18n runtime */\n"+usageMonitorTranslatorJSHead...), payload...)
	return makeI18nBundle(stamp, append(raw, ");\n"...), "usage-monitor", loc, depth, len(exact), len(patterns), false, ""), true
}

const usageMonitorTranslatorJSHead = `(p=>{if(typeof window==='undefined'||typeof document==='undefined')return;const GK='__AGYLanUsageMonitorHostI18n';if(window[GK]&&window[GK].revision===p.revision)return;const ATTRS=['placeholder','title','aria-label','aria-description','aria-placeholder'],CONV_RE=/^\/c\/[0-9a-f-]{8,}(?:[/?#]|$)/i,LW_RE=/^[a-z][a-z'-]*$/,LM_RE=/^\^([A-Za-z]{2,})/,NP_RE=/^\^(?:\\d|\(\\d|\\\(|\\\+|, \\\+)/,TW_P=/([A-Za-z]{2,})s\?(?:\\\)|\\\.|\?|!|"|'|…)*\$$/,TW_E=/(?:^|[\s(\\/-])([A-Za-z]{2,})(?:\\\)|\\\.|\?|!|"|'|…)*\$$/,TR_L=/^[A-Za-z][A-Za-z0-9'-]*/,TR_T=/([A-Za-z]{2,})[.)?!'"\u201d\u2019…]*$/,SKIP_TAGS=new Set(['SCRIPT','STYLE','NOSCRIPT','CODE','PRE','TEXTAREA','SVG','MATH','KBD','SAMP','VAR','CANVAS','VIDEO','AUDIO','IFRAME']),SKIP_ATTRS=['data-ag-i18n-ignore','data-markdown-root','data-markdown-block-index','data-md-table','data-quotable-inline','data-uri','data-line-tokens','data-line-number','data-diff-type','data-current-original-line','data-current-modified-line'],SKIP_ASET=new Set(SKIP_ATTRS),SKIP_TIDS=new Set(['user-message-content','user-message-bubble','agent-message-bubble','user-message-document-chip','attached-context-pill','entity-pill','resource-link','file-title-name','webview-download-filename','breadcrumb-segment','planner-response-text','progress-update-response-text','planner-response-debug-error','ask-question-header-text','ask-question-option-text','side-question-followup-user','browser-subagent-thinking','live-agent-turn','live-user-turn','voice-agent-message','voice-user-message','voice-transcript-summary','coordinator-card-latest-line','comment-card-text','step-plan-item','vcs-commit-message','setup-script-output','pill-comment-anchor-text','markdown-code-block-preview','markdown-frontmatter','automation-instructions-markdown','lsp-hover-body','code-gutter','code-gutter-diff','diff-gutter-strip','artifact-pdf-view','pdf-text-layer','transcript-line-text','terminal-surface','terminal-tab-surface','swarm-title','swarm-overview-frame','swarm-raw','swarm-control-message','swarm-running-activity','swarm-member-activity','swarm-member-owner','swarm-member-workspace']),SKIP_CLS=new Set(['monaco-editor','xterm','cm-editor','cm-content','cm-line','ProseMirror','markdown-body','prose','md-divider-spacing','agy-sidebar-row','katex','katex-display','katex-html','katex-mathml','md-math-display','code-block','code-line','line-content','diff-line','view-lines','shiki','prism-code','hljs','token-line','swarm-title','ov-frame','raw','raw-pre','raw-meta','msg-body','post-body','post-md','msg-author','msg-to','chip-name','sys-text','o2-mauth','o2-wchip','o2-runsum','o2-runt','o2-runnote','o2-donem','o2-rcap','o2-thg','o2-sttxt','o2-mnow','o2-mrole','o2-tvcap','hv-nm','hv-rl']),clsCache=new Map(),hasSkipCls=cls=>{if(typeof cls!=='string'||!cls)return false;let hit=clsCache.get(cls);if(hit!==undefined)return hit;if(cls.indexOf(' ')===-1)hit=SKIP_CLS.has(cls);else{hit=false;for(let i=0,n=cls.length;i<n;){while(i<n&&cls.charCodeAt(i)<=32)i++;if(i>=n)break;let j=i+1;while(j<n&&cls.charCodeAt(j)>32)j++;if(SKIP_CLS.has(cls.slice(i,j))){hit=true;break;}i=j+1;}}if(clsCache.size>=2048)clsCache.clear();clsCache.set(cls,hit);return hit;},isSelfSkip=el=>{if(!el||el.nodeType!==1)return false;if(SKIP_TAGS.has(el.tagName)||el.isContentEditable===true)return true;const id=el.id;if(id==='ag-usage-monitor-capsule'||id==='ag-usage-monitor-portal')return true;if(hasSkipCls(el.className))return true;if(el.hasAttributes&&!el.hasAttributes())return false;if(el.getAttribute){if(el.getAttribute('contenteditable')==='true')return true;const t=el.getAttribute('data-testid');if(t&&SKIP_TIDS.has(t))return true;if(el.tagName==='A'&&CONV_RE.test(el.getAttribute('href')||''))return true;}const at=el.attributes;if(at&&at.length!==undefined){for(let i=0;i<at.length;i++)if(SKIP_ASET.has(at[i].name))return true;}else if(el.hasAttribute)for(let i=0;i<SKIP_ATTRS.length;i++)if(el.hasAttribute(SKIP_ATTRS[i]))return true;return false;},isAncSkip=el=>{for(let c=el;c&&c.nodeType===1;c=c.parentElement||(c.parentNode&&c.parentNode.nodeType===1?c.parentNode:null))if(isSelfSkip(c))return true;return false;},hasAscii=s=>{for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);if((c>=65&&c<=90)||(c>=97&&c<=122))return true;}return false;},spec=s=>{let l=0,d=0,cc=false;for(let i=0;i<s.length;i++){const c=s[i];if(c==='\\'&&i+1<s.length){if(d===0&&!cc&&!/[dDwWsSbB]/.test(s[i+1]))l++;i++;continue;}if(c==='['&&!cc){cc=true;continue;}if(c===']'&&cc){cc=false;continue;}if(cc)continue;if(c==='('){d++;continue;}if(c===')'){if(d>0)d--;continue;}if(d===0&&!'^$.*+?{}|'.includes(c))l++;}return l*4+(s.match(/\\d\+/g)||[]).length*3-(s.match(/\(\.\+\?\)|\(\.\*\?\)/g)||[]).length*6;},tailWords=s=>{const m=s.match(TW_P);if(m){const b=m[1].toLowerCase();return[b,b+'s'];}const e=s.match(TW_E);return e?[e[1].toLowerCase()]:[];},compile=()=>{const em=new Map(),elm=new Map(),pb=new Map(),sb=new Map(),np=[],fp=[],pe=p&&p.exact;if(pe)for(const k in pe){const v=pe[k];if(typeof v==='string'&&v){em.set(k,v);if(k.length<=80){const l=k.toLowerCase();if(!elm.has(l))elm.set(l,v);}}}const rp=Array.isArray(p&&p.patterns)?p.patterns:[];for(let i=0;i<rp.length;i++){const it=rp[i];if(!it||typeof it.source!=='string'||typeof it.replace!=='string')continue;try{const src=it.source,c={re:new RegExp(src,typeof it.flags==='string'?it.flags:''),replace:it.replace,hint:typeof it.hint==='string'?it.hint.toLowerCase():'',src,spec:-1,len:src.length,ord:i};const lm=src.match(LM_RE);if(lm){const k=lm[1].toLowerCase();let b=pb.get(k);if(!b)pb.set(k,b=[]);b.push(c);}else if(NP_RE.test(src))np.push(c);else{const tw=tailWords(src);if(tw.length)for(let j=0;j<tw.length;j++){let b=sb.get(tw[j]);if(!b)sb.set(tw[j],b=[]);b.push(c);}else fp.push(c);}}catch(_){}}const sf=(a,b)=>(b.spec<0?(b.spec=spec(b.src)):b.spec)-(a.spec<0?(a.spec=spec(a.src)):a.spec)||b.len-a.len||a.ord-b.ord;for(const b of pb.values())if(b.length>1)b.sort(sf);for(const b of sb.values())if(b.length>1)b.sort(sf);if(np.length>1)np.sort(sf);if(fp.length>1)fp.sort(sf);return{em,elm,pb,sb,np,fp,miss:new Set()};},runPats=(tr,lo,list)=>{if(!list||!list.length)return;for(let i=0;i<list.length;i++){const q=list[i];if(q.hint){if(lo===null)lo=tr.toLowerCase();if(!lo.includes(q.hint))continue;}if(q.re.test(tr)){const nx=tr.replace(q.re,q.replace);if(nx&&nx!==tr)return nx;}}},translate=(raw,m)=>{if(typeof raw!=='string'||!raw||raw.length>1000)return null;let out=m.em.get(raw);if(out!==undefined)return out===raw?null:out;const norm=raw.indexOf('\r')>=0?raw.replace(/\r\n/g,'\n'):raw,tr=norm.trim();if(!tr||tr.length>1000||(tr.length<=160&&m.miss.has(tr)))return null;out=m.em.get(tr);if(out===undefined&&hasAscii(tr)){let lo=null;if(tr.length<=80&&!LW_RE.test(tr)){lo=tr.toLowerCase();out=m.elm.get(lo);}if(out===undefined&&tr.length<=360&&tr.indexOf('\n')===-1){const fc=tr.charCodeAt(0);if((fc>=65&&fc<=90)||(fc>=97&&fc<=122)){const lm=tr.match(TR_L);if(lm)out=runPats(tr,lo,m.pb.get(lm[0].toLowerCase()));}else if(m.np.length)out=runPats(tr,lo,m.np);if(out===undefined){const tm=tr.match(TR_T);if(tm)out=runPats(tr,lo,m.sb.get(tm[1].toLowerCase()));}if(out===undefined&&m.fp.length)out=runPats(tr,lo,m.fp);}}if(out===undefined||out===tr){if(tr.length<=160){if(m.miss.size>=1024)m.miss.clear();m.miss.add(tr);}return null;}const idx=norm.indexOf(tr);return(idx>0?norm.slice(0,idx):'')+out+(idx+tr.length<norm.length?norm.slice(idx+tr.length):'');},start=()=>{const root=document.body||document.documentElement;if(!root)return;const m=compile(),tRec=new WeakMap(),aRec=new WeakMap(),pend=new Set();let full=false,fh=null,mut=false;const sched=typeof window.requestAnimationFrame==='function'?cb=>window.requestAnimationFrame(cb):cb=>setTimeout(cb,16),applyText=(n,safe)=>{if(!n||n.nodeType!==3)return;if(!safe&&isAncSkip(n.parentElement||n.parentNode))return;const cur=n.nodeValue;if(typeof cur!=='string'||!cur)return;const ex=tRec.get(n);if(ex){if(cur===ex.t)return;tRec.delete(n);}const nx=translate(cur,m);if(nx!==null&&nx!==cur){tRec.set(n,{o:cur,t:nx});mut=true;try{n.nodeValue=nx;}finally{mut=false;}}},applyRun=(run,safe)=>{if(!Array.isArray(run)||run.length<2)return;if(!safe&&run[0]&&isAncSkip(run[0].parentElement||run[0].parentNode))return;const fr=tRec.get(run[0]);if(fr&&fr.g&&fr.g.nodes.length===run.length&&fr.g.nodes.every((x,i)=>x===run[i])&&run.every(x=>{const r=tRec.get(x);return r&&x.nodeValue===r.t;}))return;const origs=run.map(x=>{const cv=typeof(x&&x.nodeValue)==='string'?x.nodeValue:'',r=tRec.get(x);return r&&cv===r.t?r.o:cv;}),comb=origs.join(''),ct=translate(comb,m);if(ct!==null&&ct!==comb){const g={nodes:run.slice()};mut=true;try{for(let k=0;k<run.length;k++){const nv=k===0?ct:'';tRec.set(run[k],{o:origs[k],t:nv,g});if(run[k].nodeValue!==nv)run[k].nodeValue=nv;}}finally{mut=false;}return;}mut=true;try{for(const x of run){const r=tRec.get(x);if(r&&r.g){if(x.nodeValue===r.t)x.nodeValue=r.o;tRec.delete(x);}}}finally{mut=false;}for(const x of run)applyText(x,true);},applyAttrs=el=>{if(el.hasAttributes&&!el.hasAttributes())return;for(let i=0;i<ATTRS.length;i++){const a=ATTRS[i],cv=el.getAttribute(a);if(!cv)continue;let am=aRec.get(el);const ex=am&&am.get(a);if(ex){if(cv===ex.t)continue;am.delete(a);}const nx=translate(cv,m);if(nx!==null&&nx!==cv){if(!am)aRec.set(el,am=new Map());am.set(a,{o:cv,t:nx});mut=true;try{el.setAttribute(a,nx);}finally{mut=false;}}}},walk=(rn,bud,safe)=>{if(!rn||bud.n<=0)return;const ns=[rn],sf=[safe?1:0];while(ns.length){if(bud.n<=0){for(let s=ns.length-1;s>=0;s--){const x=ns[s];pend.add(sf[s]<0&&x[0]&&x[0].parentNode?x[0].parentNode:x);}return;}const it=ns.pop(),md=sf.pop();if(md<0){bud.n-=it.length;applyRun(it,true);continue;}if(!it)continue;if(it.nodeType===3){bud.n--;applyText(it,md===1);continue;}if(it.nodeType!==1&&it.nodeType!==11)continue;if(it.nodeType===1){if(md===1?isSelfSkip(it):isAncSkip(it))continue;bud.n--;applyAttrs(it);}const ch=it.childNodes;if(it.nodeType===1&&it.shadowRoot&&it.id!=='ag-usage-monitor-capsule'&&it.id!=='ag-usage-monitor-portal'){ns.push(it.shadowRoot);sf.push(1);}if(ch)for(let i=ch.length-1;i>=0;i--){const c=ch[i];if(c&&c.nodeType===3&&i>0&&ch[i-1]&&ch[i-1].nodeType===3){let j=i-1;while(j>0&&ch[j-1]&&ch[j-1].nodeType===3)j--;const run=[];for(let k=j;k<=i;k++)run.push(ch[k]);ns.push(run);sf.push(-1);i=j;continue;}ns.push(c);sf.push(1);}}},flush=()=>{if(fh!==null)return;fh=sched(()=>{fh=null;if(full){full=false;pend.clear();const r=document.body||document.documentElement;if(r)pend.add(r);}const bud={n:1200},batch=Array.from(pend);pend.clear();for(let i=0;i<batch.length;i++){if(bud.n<=0){for(let j=i;j<batch.length;j++)pend.add(batch[j]);break;}walk(batch[i],bud,false);}if(pend.size||full)flush();});},enq=n=>{if(!n)return;if(pend.size>=4096){full=true;pend.clear();}else pend.add(n);flush();};walk(root,{n:4000},true);if(pend.size)flush();if(typeof window.MutationObserver==='function'){new window.MutationObserver(ms=>{if(mut)return;for(let i=0;i<ms.length;i++){const x=ms[i];if(x.type==='characterData'){const r=tRec.get(x.target);if(r&&x.target.nodeValue===r.t)continue;const adj=(x.target.previousSibling&&x.target.previousSibling.nodeType===3)||(x.target.nextSibling&&x.target.nextSibling.nodeType===3);enq(((r&&r.g)||adj)&&x.target.parentNode?x.target.parentNode:x.target);}else if(x.type==='attributes')enq(x.target);else if(x.type==='childList'){const add=x.addedNodes||[];let cp=x.removedNodes&&x.removedNodes.length>0;for(let j=0;!cp&&j<add.length;j++)cp=add[j]&&add[j].nodeType===3;let ep=false;if(x.target&&cp){const ks=x.target.childNodes||[];for(let c=0;c<ks.length-1;c++)if(ks[c]&&ks[c].nodeType===3&&ks[c+1]&&ks[c+1].nodeType===3){enq(x.target);ep=true;break;}}if(!ep)for(let j=0;j<add.length;j++)enq(add[j]);}}}).observe(root,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:ATTRS});}window[GK]={revision:p.revision,locale:p.locale,depth:p.depth};};document.readyState==='loading'?document.addEventListener('DOMContentLoaded',start,{once:true}):start();})(`
