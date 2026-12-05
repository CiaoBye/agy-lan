package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	reHostI18nLocale      = regexp.MustCompile(`^[a-zA-Z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$`)
	reHostI18nFlags       = regexp.MustCompile(`^[i]?$`)
	reHostI18nUnsafeRegex = regexp.MustCompile(`\([^)]*[+*][^)]*\)[+*{]`)
)

type hostI18nState struct {
	SchemaVersion int    `json:"schemaVersion"`
	Locale        string `json:"locale"`
	Depth         string `json:"depth"`
}

type hostI18nPattern struct {
	Source  string `json:"source"`
	Flags   string `json:"flags,omitempty"`
	Replace string `json:"replace"`
	Hint    string `json:"hint,omitempty"`
}

type hostI18nBucket struct {
	Exact    map[string]string `json:"exact"`
	Patterns []hostI18nPattern `json:"patterns"`
}

type hostI18nPack struct {
	SchemaVersion int            `json:"schemaVersion"`
	Locale        string         `json:"locale"`
	Version       string         `json:"version"`
	Base          hostI18nBucket `json:"base"`
	Modes         struct {
		Light hostI18nBucket `json:"light"`
		Deep  hostI18nBucket `json:"deep"`
	} `json:"modes"`
}

type hostI18nRuntimePayload struct {
	Locale   string            `json:"locale"`
	Depth    string            `json:"depth"`
	Version  string            `json:"version"`
	Revision string            `json:"revision"`
	Exact    map[string]string `json:"exact"`
	Patterns []hostI18nPattern `json:"patterns"`
}

func normalizeHostI18nLocale(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "off"
	}
	lower := strings.ToLower(s)
	switch lower {
	case "off", "none", "disabled", "original", "default":
		return "off"
	}
	s = strings.ReplaceAll(s, "_", "-")
	if !reHostI18nLocale.MatchString(s) {
		return "off"
	}
	parts := strings.Split(s, "-")
	for i, part := range parts {
		if i == 0 {
			parts[i] = strings.ToLower(part)
		} else if len(part) == 2 {
			parts[i] = strings.ToUpper(part)
		} else if len(part) == 4 {
			parts[i] = strings.ToUpper(part[:1]) + strings.ToLower(part[1:])
		}
	}
	return strings.Join(parts, "-")
}

func normalizeHostI18nDepth(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "deep", "full":
		return "deep"
	default:
		return "light"
	}
}

func resolveUsageMonitorHostI18nDirs(explicitDir string) []string {
	var rawCandidates []string
	addDir := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		if strings.EqualFold(filepath.Base(d), "host-i18n") {
			rawCandidates = append(rawCandidates, d)
		} else {
			rawCandidates = append(rawCandidates, filepath.Join(d, "host-i18n"), d)
		}
	}

	if explicitDir != "" {
		addDir(explicitDir)
	}
	if envDir := os.Getenv("AGY_LAN_USAGE_MONITOR_DIR"); strings.TrimSpace(envDir) != "" {
		addDir(envDir)
	}
	if envData := os.Getenv("USAGE_MONITOR_DATA_DIR"); strings.TrimSpace(envData) != "" {
		addDir(envData)
	}

	geminiBase := strings.TrimSpace(os.Getenv("ANTIGRAVITY_GEMINI_DIR"))
	if geminiBase == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			geminiBase = filepath.Join(home, ".gemini")
		}
	}
	if geminiBase != "" {
		for _, root := range []string{"antigravity", "antigravity-ide", "antigravity-cli", "antigravity-idea"} {
			rawCandidates = append(rawCandidates,
				filepath.Join(geminiBase, root, "sidecar_data", "usage-monitor", "panel", "data", "host-i18n"),
				filepath.Join(geminiBase, root, "sidecar_data", "usage-monitor", "data", "host-i18n"),
			)
		}
	}

	seen := make(map[string]struct{}, len(rawCandidates))
	out := make([]string, 0, len(rawCandidates))
	for _, c := range rawCandidates {
		clean := filepath.Clean(c)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func findActiveUsageMonitorHostI18n(dirs []string) (hostI18nDir, statePath, packPath string, st hostI18nState, ok bool) {
	for _, dir := range dirs {
		sp := filepath.Join(dir, "state.json")
		raw, err := os.ReadFile(sp)
		if err != nil {
			continue
		}
		var parsed hostI18nState
		if err := json.Unmarshal(stripBOM(raw), &parsed); err != nil {
			continue
		}
		locale := normalizeHostI18nLocale(parsed.Locale)
		if locale == "off" {
			continue
		}
		pp := filepath.Join(dir, "packs", locale+".json")
		if info, err := os.Stat(pp); err != nil || info.IsDir() {
			continue
		}
		parsed.Locale = locale
		parsed.Depth = normalizeHostI18nDepth(parsed.Depth)
		return dir, sp, pp, parsed, true
	}
	return "", "", "", hostI18nState{}, false
}

func sanitizeExactInto(dst, src map[string]string) {
	for k, v := range src {
		ck := strings.TrimSpace(strings.ReplaceAll(k, "\r\n", "\n"))
		cv := strings.TrimSpace(strings.ReplaceAll(v, "\r\n", "\n"))
		if ck == "" || cv == "" || len(ck) > 1000 || len(cv) > 1500 {
			continue
		}
		dst[ck] = cv
	}
}

func sanitizePatternsInto(dst []hostI18nPattern, src []hostI18nPattern) []hostI18nPattern {
	for _, item := range src {
		if item.Source == "" || len(item.Source) > 360 || !strings.HasPrefix(item.Source, "^") || !strings.HasSuffix(item.Source, "$") {
			continue
		}
		if !reHostI18nFlags.MatchString(item.Flags) || reHostI18nUnsafeRegex.MatchString(item.Source) {
			continue
		}
		if item.Replace == "" || len(item.Replace) > 800 {
			continue
		}
		dst = append(dst, hostI18nPattern{
			Source:  item.Source,
			Flags:   item.Flags,
			Replace: item.Replace,
			Hint:    strings.TrimSpace(item.Hint),
		})
	}
	return dst
}

func buildUsageMonitorBundle(stamp, packPath string, st hostI18nState) (*i18nBundle, bool) {
	rawPack, err := os.ReadFile(packPath)
	if err != nil {
		return nil, false
	}
	var pack hostI18nPack
	if err := json.Unmarshal(stripBOM(rawPack), &pack); err != nil {
		return nil, false
	}
	if pack.SchemaVersion != 1 {
		return nil, false
	}
	packLocale := normalizeHostI18nLocale(pack.Locale)
	if packLocale == "off" {
		packLocale = st.Locale
	}
	depth := normalizeHostI18nDepth(st.Depth)

	modeBucket := pack.Modes.Light
	if depth == "deep" {
		modeBucket = pack.Modes.Deep
	}

	exact := make(map[string]string, len(pack.Base.Exact)+len(modeBucket.Exact))
	sanitizeExactInto(exact, pack.Base.Exact)
	sanitizeExactInto(exact, modeBucket.Exact)

	patterns := make([]hostI18nPattern, 0, len(pack.Base.Patterns)+len(modeBucket.Patterns))
	patterns = sanitizePatternsInto(patterns, pack.Base.Patterns)
	patterns = sanitizePatternsInto(patterns, modeBucket.Patterns)

	if len(exact) == 0 && len(patterns) == 0 {
		return nil, false
	}

	payload := hostI18nRuntimePayload{
		Locale:   packLocale,
		Depth:    depth,
		Version:  strings.TrimSpace(pack.Version),
		Revision: fmt.Sprintf("%s:%s:%s", packLocale, depth, strings.TrimSpace(pack.Version)),
		Exact:    exact,
		Patterns: patterns,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, false
	}

	var buf bytes.Buffer
	buf.WriteString("/* agy-lan: usage-monitor host-i18n runtime */\n")
	buf.WriteString(usageMonitorTranslatorJSHead)
	buf.Write(payloadJSON)
	buf.WriteString(usageMonitorTranslatorJSTail)

	b := makeI18nBundle(stamp, buf.Bytes(), "usage-monitor", packLocale, depth, len(exact), len(patterns), false, "")
	return b, true
}

// Browser-side lossless DOM translator compatible with usage-monitor host-i18n packs
// (exact map + case-insensitive short exact + bucketed regex patterns + React text-node run merging).
const usageMonitorTranslatorJSHead = `((payload) => {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const GLOBAL_KEY = '__AGYLanUsageMonitorHostI18n';
  if (window[GLOBAL_KEY] && window[GLOBAL_KEY].revision === payload.revision) return;

  const FRAME_NODE_BUDGET = 450;
  const INITIAL_SCAN_BUDGET = 4000;
  const MAX_PENDING_NODES = 4096;
  const MAX_MISS_CACHE = 1024;
  const MAX_EXACT_LEN = 1000;
  const MAX_PATTERN_LEN = 360;
  const TRANSLATABLE_ATTRS = ['placeholder', 'title', 'aria-label', 'aria-description', 'aria-placeholder'];
  const SKIP_TAGS = new Set(['SCRIPT','STYLE','NOSCRIPT','CODE','PRE','TEXTAREA','SVG','MATH','KBD','SAMP','VAR','CANVAS','VIDEO','AUDIO','IFRAME']);
  const SKIP_ATTRS = ['data-ag-i18n-ignore','data-markdown-root','data-markdown-block-index','data-md-table','data-quotable-inline','data-uri','data-line-tokens','data-line-number','data-diff-type','data-current-original-line','data-current-modified-line'];
  const SKIP_TESTIDS = new Set([
    'user-message-content','user-message-bubble','agent-message-bubble','user-message-document-chip',
    'attached-context-pill','entity-pill','resource-link','file-title-name','webview-download-filename',
    'breadcrumb-segment','planner-response-text','progress-update-response-text','planner-response-debug-error',
    'ask-question-header-text','ask-question-option-text','side-question-followup-user','browser-subagent-thinking',
    'live-agent-turn','live-user-turn','voice-agent-message','voice-user-message','voice-transcript-summary',
    'coordinator-card-latest-line','comment-card-text','step-plan-item','vcs-commit-message','setup-script-output',
    'pill-comment-anchor-text','markdown-code-block-preview','markdown-frontmatter','automation-instructions-markdown',
    'lsp-hover-body','code-gutter','code-gutter-diff','diff-gutter-strip','artifact-pdf-view','pdf-text-layer',
    'transcript-line-text','terminal-surface','terminal-tab-surface','swarm-title','swarm-overview-frame',
    'swarm-raw','swarm-control-message','swarm-running-activity','swarm-member-activity','swarm-member-owner','swarm-member-workspace'
  ]);
  const SKIP_CLASSES = new Set([
    'monaco-editor','xterm','cm-editor','cm-content','cm-line','ProseMirror','markdown-body','prose',
    'md-divider-spacing','agy-sidebar-row','katex','katex-display','katex-html','katex-mathml','md-math-display',
    'code-block','code-line','line-content','diff-line','view-lines','shiki','prism-code','hljs','token-line',
    'swarm-title','ov-frame','raw','raw-pre','raw-meta','msg-body','post-body','post-md','msg-author','msg-to',
    'chip-name','sys-text','o2-mauth','o2-wchip','o2-runsum','o2-runt','o2-runnote','o2-donem','o2-rcap','o2-thg',
    'o2-sttxt','o2-mnow','o2-mrole','o2-tvcap','hv-nm','hv-rl'
  ]);
  const CONVERSATION_HREF_RE = /^\/c\/[0-9a-f-]{8,}(?:[/?#]|$)/i;
  const SINGLE_LOWER_WORD_RE = /^[a-z][a-z'-]*$/;

  function isSkippedSelf(el) {
    if (!el || el.nodeType !== 1) return false;
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.isContentEditable === true) return true;
    const id = el.id;
    if (id === 'ag-usage-monitor-capsule' || id === 'ag-usage-monitor-portal') return true;
    if (typeof el.hasAttribute === 'function') {
      for (let i = 0; i < SKIP_ATTRS.length; i += 1) {
        if (el.hasAttribute(SKIP_ATTRS[i])) return true;
      }
    }
    if (typeof el.getAttribute === 'function') {
      if (el.getAttribute('contenteditable') === 'true') return true;
      const tid = el.getAttribute('data-testid');
      if (tid && SKIP_TESTIDS.has(tid)) return true;
      if (el.tagName === 'A' && CONVERSATION_HREF_RE.test(el.getAttribute('href') || '')) return true;
    }
    const cls = el.className;
    if (typeof cls === 'string' && cls) {
      if (cls.indexOf(' ') === -1) {
        if (SKIP_CLASSES.has(cls)) return true;
      } else {
        const parts = cls.split(/\s+/);
        for (let i = 0; i < parts.length; i += 1) {
          if (SKIP_CLASSES.has(parts[i])) return true;
        }
      }
    }
    return false;
  }

  function isSkippedElement(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (isSkippedSelf(cur)) return true;
      cur = cur.parentElement || (cur.parentNode && cur.parentNode.nodeType === 1 ? cur.parentNode : null);
    }
    return false;
  }

  function hasAsciiLetter(str) {
    for (let i = 0; i < str.length; i += 1) {
      const c = str.charCodeAt(i);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) return true;
    }
    return false;
  }

  function isAsciiLetterCode(c) {
    return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  }

  function extractFirstWordLower(str) {
    const m = str.match(/^[A-Za-z][A-Za-z0-9'-]*/);
    return m ? m[0].toLowerCase() : '';
  }

  function extractLastWordLower(str) {
    const m = str.match(/([A-Za-z]{2,})[.)?!'"\u201d\u2019…]*$/);
    return m ? m[1].toLowerCase() : '';
  }

  function extractPatternLeadingWordLower(source) {
    const m = String(source || '').match(/^\^([A-Za-z]{2,})/);
    return m ? m[1].toLowerCase() : '';
  }

  function isNumericStartPattern(source) {
    return /^\^(?:\\d|\(\\d|\\\(|\\\+|, \\\+)/.test(String(source || ''));
  }

  function extractPatternTrailingWordsLower(source) {
    const s = String(source || '');
    const plural = s.match(/([A-Za-z]{2,})s\?(?:\\\)|\\\.|\?|!|"|'|…)*\$$/);
    if (plural) {
      const base = plural[1].toLowerCase();
      return [base, base + 's'];
    }
    const exact = s.match(/(?:^|[\s(\\/-])([A-Za-z]{2,})(?:\\\)|\\\.|\?|!|"|'|…)*\$$/);
    return exact ? [exact[1].toLowerCase()] : [];
  }

  function computePatternSpecificity(source) {
    const s = String(source || '');
    let literalChars = 0, parenDepth = 0, inCharClass = false;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (ch === '\\' && i + 1 < s.length) {
        const next = s[i + 1];
        if (parenDepth === 0 && !inCharClass && !/[dDwWsSbB]/.test(next)) literalChars += 1;
        i += 1;
        continue;
      }
      if (ch === '[' && !inCharClass) { inCharClass = true; continue; }
      if (ch === ']' && inCharClass) { inCharClass = false; continue; }
      if (inCharClass) continue;
      if (ch === '(') { parenDepth += 1; continue; }
      if (ch === ')') { if (parenDepth > 0) parenDepth -= 1; continue; }
      if (parenDepth === 0 && !'^$.*+?{}|'.includes(ch)) literalChars += 1;
    }
    const looseWildcards = (s.match(/\(\.\+\?\)|\(\.\*\?\)/g) || []).length;
    const typedCaptures = (s.match(/\\d\+/g) || []).length;
    return literalChars * 4 + typedCaptures * 3 - looseWildcards * 6;
  }

  function compileMatchers(rawPayload) {
    const exactMap = new Map();
    const exactLowerMap = new Map();
    const rawExact = rawPayload && rawPayload.exact;
    if (rawExact && typeof rawExact === 'object') {
      for (const [k, v] of Object.entries(rawExact)) {
        if (typeof v !== 'string' || !v) continue;
        exactMap.set(k, v);
        if (k.length <= 80) {
          const lk = k.toLowerCase();
          if (!exactLowerMap.has(lk)) exactLowerMap.set(lk, v);
        }
      }
    }
    const prefixBuckets = new Map();
    const suffixBuckets = new Map();
    const numericFallbacks = [];
    const fallbackPatterns = [];
    const rawPatterns = Array.isArray(rawPayload && rawPayload.patterns) ? rawPayload.patterns : [];
    for (let i = 0; i < rawPatterns.length; i += 1) {
      const item = rawPatterns[i];
      if (!item || typeof item.source !== 'string' || typeof item.replace !== 'string') continue;
      try {
        const compiled = {
          re: new RegExp(item.source, typeof item.flags === 'string' ? item.flags : ''),
          replace: item.replace,
          hintLower: typeof item.hint === 'string' ? item.hint.toLowerCase() : '',
          specificity: computePatternSpecificity(item.source),
          sourceLen: item.source.length,
          order: i,
        };
        const leadWord = extractPatternLeadingWordLower(item.source);
        if (leadWord) {
          let b = prefixBuckets.get(leadWord);
          if (!b) { b = []; prefixBuckets.set(leadWord, b); }
          b.push(compiled);
        } else if (isNumericStartPattern(item.source)) {
          numericFallbacks.push(compiled);
        } else {
          const tailWords = extractPatternTrailingWordsLower(item.source);
          if (tailWords.length > 0) {
            for (let t = 0; t < tailWords.length; t += 1) {
              const tw = tailWords[t];
              let sb = suffixBuckets.get(tw);
              if (!sb) { sb = []; suffixBuckets.set(tw, sb); }
              sb.push(compiled);
            }
          } else {
            fallbackPatterns.push(compiled);
          }
        }
      } catch (_) {}
    }
    const sortFn = (a, b) => b.specificity - a.specificity || b.sourceLen - a.sourceLen || a.order - b.order;
    for (const b of prefixBuckets.values()) { if (b.length > 1) b.sort(sortFn); }
    for (const b of suffixBuckets.values()) { if (b.length > 1) b.sort(sortFn); }
    if (numericFallbacks.length > 1) numericFallbacks.sort(sortFn);
    if (fallbackPatterns.length > 1) fallbackPatterns.sort(sortFn);
    return { exactMap, exactLowerMap, prefixBuckets, suffixBuckets, numericFallbacks, fallbackPatterns, missCache: new Set() };
  }

  function runPatternList(trimmed, lowerRef, list) {
    if (!list || list.length === 0) return undefined;
    for (let i = 0; i < list.length; i += 1) {
      const pat = list[i];
      if (pat.hintLower) {
        if (lowerRef.value === null) lowerRef.value = trimmed.toLowerCase();
        if (!lowerRef.value.includes(pat.hintLower)) continue;
      }
      if (pat.re.test(trimmed)) {
        const next = trimmed.replace(pat.re, pat.replace);
        if (next && next !== trimmed) return next;
      }
    }
    return undefined;
  }

  function translateText(rawText, matchers) {
    if (typeof rawText !== 'string' || !rawText || rawText.length > MAX_EXACT_LEN) return null;
    const normalizedRaw = rawText.includes('\r') ? rawText.replace(/\r\n/g, '\n') : rawText;
    const trimmed = normalizedRaw.trim();
    if (!trimmed || trimmed.length > MAX_EXACT_LEN) return null;
    if (trimmed.length <= 160 && matchers.missCache.has(trimmed)) return null;

    let translatedCore = matchers.exactMap.get(trimmed);
    const hasLetter = translatedCore === undefined ? hasAsciiLetter(trimmed) : false;
    const lowerRef = { value: null };

    if (translatedCore === undefined && trimmed.length <= 80 && hasLetter && !SINGLE_LOWER_WORD_RE.test(trimmed)) {
      lowerRef.value = trimmed.toLowerCase();
      translatedCore = matchers.exactLowerMap.get(lowerRef.value);
    }
    if (translatedCore === undefined && trimmed.length <= MAX_PATTERN_LEN && !trimmed.includes('\n') && hasLetter) {
      const firstCode = trimmed.charCodeAt(0);
      if (isAsciiLetterCode(firstCode)) {
        const lead = extractFirstWordLower(trimmed);
        if (lead) translatedCore = runPatternList(trimmed, lowerRef, matchers.prefixBuckets.get(lead));
      } else if (matchers.numericFallbacks.length > 0) {
        translatedCore = runPatternList(trimmed, lowerRef, matchers.numericFallbacks);
      }
      if (translatedCore === undefined) {
        const tail = extractLastWordLower(trimmed);
        if (tail) translatedCore = runPatternList(trimmed, lowerRef, matchers.suffixBuckets.get(tail));
      }
      if (translatedCore === undefined && matchers.fallbackPatterns.length > 0) {
        translatedCore = runPatternList(trimmed, lowerRef, matchers.fallbackPatterns);
      }
    }
    if (translatedCore === undefined || translatedCore === trimmed) {
      if (trimmed.length <= 160) {
        if (matchers.missCache.size >= MAX_MISS_CACHE) matchers.missCache.clear();
        matchers.missCache.add(trimmed);
      }
      return null;
    }
    const idx = normalizedRaw.indexOf(trimmed);
    const leading = idx > 0 ? normalizedRaw.slice(0, idx) : '';
    const trailing = idx + trimmed.length < normalizedRaw.length ? normalizedRaw.slice(idx + trimmed.length) : '';
    return leading + translatedCore + trailing;
  }

  function start() {
    const root = document.body || document.documentElement;
    if (!root) return;
    const matchers = compileMatchers(payload);
    const textRecords = new WeakMap();
    const attrRecords = new WeakMap();
    const pendingNodes = new Set();
    let fullRescanPending = false;
    let frameHandle = null;
    let isMutating = false;

    const scheduleFrame = typeof window.requestAnimationFrame === 'function'
      ? (cb) => window.requestAnimationFrame(cb)
      : (cb) => setTimeout(cb, 16);

    function applyTextNode(node, parentSafe) {
      if (!node || node.nodeType !== 3) return;
      if (!parentSafe) {
        const p = node.parentElement || node.parentNode;
        if (p && isSkippedElement(p)) return;
      }
      const curVal = node.nodeValue;
      if (typeof curVal !== 'string' || !curVal) return;
      const existing = textRecords.get(node);
      if (existing) {
        if (curVal === existing.translated) return;
        textRecords.delete(node);
      }
      const nextVal = translateText(curVal, matchers);
      if (nextVal !== null && nextVal !== curVal) {
        textRecords.set(node, { orig: curVal, translated: nextVal });
        isMutating = true;
        try { node.nodeValue = nextVal; } finally { isMutating = false; }
      }
    }

    function applyTextNodeRun(run, parentSafe) {
      if (!Array.isArray(run) || run.length < 2) return;
      if (!parentSafe) {
        const p = run[0] && (run[0].parentElement || run[0].parentNode);
        if (p && isSkippedElement(p)) return;
      }
      const firstRec = textRecords.get(run[0]);
      if (firstRec && firstRec.runGroup && firstRec.runGroup.nodes.length === run.length &&
          firstRec.runGroup.nodes.every((n, idx) => n === run[idx]) &&
          run.every((n) => { const r = textRecords.get(n); return r && n.nodeValue === r.translated; })) {
        return;
      }
      const origs = [];
      for (let k = 0; k < run.length; k += 1) {
        const n = run[k];
        const curVal = typeof (n && n.nodeValue) === 'string' ? n.nodeValue : '';
        const rec = textRecords.get(n);
        origs.push(rec && curVal === rec.translated ? rec.orig : curVal);
      }
      const combinedOrig = origs.join('');
      const combinedTranslated = translateText(combinedOrig, matchers);
      if (combinedTranslated !== null && combinedTranslated !== combinedOrig) {
        const runGroup = { nodes: run.slice() };
        isMutating = true;
        try {
          for (let k = 0; k < run.length; k += 1) {
            const nextVal = k === 0 ? combinedTranslated : '';
            textRecords.set(run[k], { orig: origs[k], translated: nextVal, runGroup });
            if (run[k].nodeValue !== nextVal) run[k].nodeValue = nextVal;
          }
        } finally { isMutating = false; }
        return;
      }
      isMutating = true;
      try {
        for (let k = 0; k < run.length; k += 1) {
          const rec = textRecords.get(run[k]);
          if (rec && rec.runGroup) {
            if (run[k].nodeValue === rec.translated) run[k].nodeValue = rec.orig;
            textRecords.delete(run[k]);
          }
        }
      } finally { isMutating = false; }
      for (let k = 0; k < run.length; k += 1) applyTextNode(run[k], true);
    }

    function applyElementAttrs(el, selfSafe) {
      if (!el || el.nodeType !== 1) return;
      if (!selfSafe && isSkippedElement(el)) return;
      if (typeof el.getAttribute !== 'function' || typeof el.setAttribute !== 'function') return;
      for (let i = 0; i < TRANSLATABLE_ATTRS.length; i += 1) {
        const attrName = TRANSLATABLE_ATTRS[i];
        const curVal = el.getAttribute(attrName);
        if (!curVal) continue;
        let attrMap = attrRecords.get(el);
        const existing = attrMap && attrMap.get(attrName);
        if (existing) {
          if (curVal === existing.translated) continue;
          attrMap.delete(attrName);
        }
        const nextVal = translateText(curVal, matchers);
        if (nextVal !== null && nextVal !== curVal) {
          if (!attrMap) { attrMap = new Map(); attrRecords.set(el, attrMap); }
          attrMap.set(attrName, { orig: curVal, translated: nextVal });
          isMutating = true;
          try { el.setAttribute(attrName, nextVal); } finally { isMutating = false; }
        }
      }
    }

    function walkSubtree(rootNode, budgetRef, ancestorsSafe) {
      if (!rootNode || budgetRef.remaining <= 0) return false;
      const stack = [{ node: rootNode, safe: ancestorsSafe }];
      while (stack.length > 0) {
        if (budgetRef.remaining <= 0) {
          for (let s = stack.length - 1; s >= 0; s -= 1) {
            const p = stack[s];
            if (p && p.run && p.run[0] && p.run[0].parentNode) pendingNodes.add(p.run[0].parentNode);
            else if (p && p.node) pendingNodes.add(p.node);
          }
          return false;
        }
        const item = stack.pop();
        if (item && item.run) {
          budgetRef.remaining -= item.run.length;
          applyTextNodeRun(item.run, true);
          continue;
        }
        const node = item && item.node;
        const safe = Boolean(item && item.safe);
        if (!node) continue;
        if (node.nodeType === 3) {
          budgetRef.remaining -= 1;
          applyTextNode(node, safe);
          continue;
        }
        if (node.nodeType !== 1 && node.nodeType !== 11) continue;
        if (node.nodeType === 1) {
          if (safe ? isSkippedSelf(node) : isSkippedElement(node)) continue;
          budgetRef.remaining -= 1;
          applyElementAttrs(node, true);
        }
        const children = node.childNodes || [];
        const nextItems = [];
        for (let i = 0; i < children.length; i += 1) {
          if (children[i] && children[i].nodeType === 3) {
            let j = i + 1;
            while (j < children.length && children[j] && children[j].nodeType === 3) j += 1;
            if (j - i >= 2) {
              const run = [];
              for (let k = i; k < j; k += 1) run.push(children[k]);
              nextItems.push({ run });
              i = j - 1;
              continue;
            }
          }
          nextItems.push({ node: children[i], safe: true });
        }
        for (let i = nextItems.length - 1; i >= 0; i -= 1) stack.push(nextItems[i]);
        if (node.nodeType === 1 && node.shadowRoot && node.id !== 'ag-usage-monitor-capsule' && node.id !== 'ag-usage-monitor-portal') {
          stack.push({ node: node.shadowRoot, safe: true });
        }
      }
      return true;
    }

    function scheduleFlush() {
      if (frameHandle !== null) return;
      frameHandle = scheduleFrame(() => {
        frameHandle = null;
        if (fullRescanPending) {
          fullRescanPending = false;
          pendingNodes.clear();
          const r = document.body || document.documentElement;
          if (r) pendingNodes.add(r);
        }
        const budgetRef = { remaining: FRAME_NODE_BUDGET };
        const batch = Array.from(pendingNodes);
        pendingNodes.clear();
        for (let i = 0; i < batch.length; i += 1) {
          if (budgetRef.remaining <= 0) {
            for (let j = i; j < batch.length; j += 1) pendingNodes.add(batch[j]);
            break;
          }
          walkSubtree(batch[i], budgetRef, false);
        }
        if (pendingNodes.size > 0 || fullRescanPending) scheduleFlush();
      });
    }

    function enqueue(node) {
      if (!node) return;
      if (pendingNodes.size >= MAX_PENDING_NODES) {
        fullRescanPending = true;
        pendingNodes.clear();
      } else {
        pendingNodes.add(node);
      }
      scheduleFlush();
    }

    walkSubtree(root, { remaining: INITIAL_SCAN_BUDGET }, true);
    if (pendingNodes.size > 0) scheduleFlush();

    if (typeof window.MutationObserver === 'function') {
      const observer = new window.MutationObserver((mutations) => {
        if (isMutating) return;
        for (let i = 0; i < mutations.length; i += 1) {
          const m = mutations[i];
          if (m.type === 'characterData') {
            const rec = textRecords.get(m.target);
            if (rec && m.target.nodeValue === rec.translated) continue;
            const hasAdj = (m.target && m.target.previousSibling && m.target.previousSibling.nodeType === 3) ||
              (m.target && m.target.nextSibling && m.target.nextSibling.nodeType === 3);
            enqueue(((rec && rec.runGroup) || hasAdj) && m.target && m.target.parentNode ? m.target.parentNode : m.target);
          } else if (m.type === 'attributes') {
            enqueue(m.target);
          } else if (m.type === 'childList') {
            const added = m.addedNodes || [];
            let checkParent = m.removedNodes && m.removedNodes.length > 0;
            for (let j = 0; !checkParent && j < added.length; j += 1) {
              checkParent = added[j] && added[j].nodeType === 3;
            }
            let enqueuedParent = false;
            if (m.target && checkParent) {
              const kids = m.target.childNodes || [];
              for (let c = 0; c < kids.length - 1; c += 1) {
                if (kids[c] && kids[c].nodeType === 3 && kids[c + 1] && kids[c + 1].nodeType === 3) {
                  enqueue(m.target);
                  enqueuedParent = true;
                  break;
                }
              }
            }
            if (!enqueuedParent) {
              for (let j = 0; j < added.length; j += 1) enqueue(added[j]);
            }
          }
        }
      });
      observer.observe(root, {
        subtree: true,
        childList: true,
        characterData: true,
        attributes: true,
        attributeFilter: TRANSLATABLE_ATTRS,
      });
    }

    window[GLOBAL_KEY] = { revision: payload.revision, locale: payload.locale, depth: payload.depth };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
})(`

const usageMonitorTranslatorJSTail = `);\n`
