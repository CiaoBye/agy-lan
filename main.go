package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.2.1"

func defaultPort() int {
	if raw := strings.TrimSpace(os.Getenv("AGY_LAN_PORT")); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 58900
}

func defaultDataDir() string {
	if d := strings.TrimSpace(os.Getenv("AGY_LAN_DATA_DIR")); d != "" {
		return d
	}
	if d := strings.TrimSpace(os.Getenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR")); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "agy-lan")
}

func detectLANIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 != nil && ip4.IsPrivate() {
				return ip4.String()
			}
		}
	}
	return ""
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "pair":
			runPairCLI(defaultPort())
			return
		case "status":
			runStatusCLI(defaultPort())
			return
		case "mode":
			mode := ""
			if len(os.Args) > 2 {
				mode = os.Args[2]
			}
			runModeCLI(defaultPort(), mode)
			return
		case "devices":
			runDevicesCLI(defaultPort())
			return
		case "revoke":
			target := ""
			if len(os.Args) > 2 {
				target = os.Args[2]
			}
			runRevokeCLI(defaultPort(), target)
			return
		case "update":
			checkOnly := false
			for _, arg := range os.Args[2:] {
				if arg == "--check" || arg == "-c" || arg == "check" {
					checkOnly = true
				}
			}
			runUpdateCLI(defaultPort(), checkOnly)
			return
		case "skill":
			runSkillCLI(os.Args[2:])
			return
		case "version", "-v", "--version":
			fmt.Println("agy-lan", version)
			return
		}
	}

	port := flag.Int("port", defaultPort(), "LAN HTTP/WebSocket listen port")
	trustLAN := flag.Bool("trust-lan", true, "Allow passwordless access from private LAN (can toggle via 'agy-lan mode')")
	codexDir := flag.String("codex-dir", defaultCodexDir(), "Path to antigravity-codex-theme directory")
	usageMonitorDir := flag.String("usage-monitor-dir", "", "Path to usage-monitor data or host-i18n directory (auto-detected if empty)")
	i18nSource := flag.String("i18n-source", defaultI18nSource(), "Host i18n source: auto, usage-monitor, codex-theme, or off")
	autoUpdate := flag.String("auto-update", defaultAutoUpdateMode(), "Auto-update mode: auto, notify, or off")
	dataDir := flag.String("data-dir", defaultDataDir(), "Data directory for pairing state")
	flag.Parse()

	auth := NewLANAuth(*dataDir, *trustLAN)
	codex := NewI18nProvider(*codexDir, *usageMonitorDir, *i18nSource)

	var proxy *Proxy
	disc := NewDiscoverer(func(u *Upstream) {
		if proxy != nil {
			proxy.OnUpstreamChange(u)
		}
	})
	proxy = NewProxy(disc, codex)
	disc.Start(5 * time.Second)
	defer disc.Stop()

	restartCh := make(chan struct{}, 1)
	updater := NewUpdater(UpdaterConfig{
		CurrentVersion: version,
		Repo:           defaultUpdateRepo(),
		Mode:           *autoUpdate,
		PluginDir:      defaultPluginDir(),
		ActiveCount:    proxy.ActiveWS,
		OnRestart: func() {
			select {
			case restartCh <- struct{}{}:
			default:
			}
		},
	})
	updater.Start()
	defer updater.Stop()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /__agy_lan/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"version":"` + version + `"}`))
	})
	mux.HandleFunc("GET /__agy_lan/favicon.svg", serveFaviconSVG)
	mux.HandleFunc("GET /__agy_lan/apple-touch-icon.png", serveAppleTouchIconPNG)
	mux.HandleFunc("GET /favicon.svg", serveFaviconSVG)
	mux.HandleFunc("GET /favicon.ico", serveAppleTouchIconPNG)
	mux.HandleFunc("GET /apple-touch-icon.png", serveAppleTouchIconPNG)
	mux.HandleFunc("GET /__agy_lan/login", auth.HandleLoginPage)
	mux.HandleFunc("POST /__agy_lan/pair", auth.HandlePair)
	mux.HandleFunc("GET /__agy_lan/i18n.js", codex.ServeJS)
	mux.HandleFunc("GET /__agy_lan/codex-i18n.js", codex.ServeJS)
	mux.HandleFunc("/__agy_lan/worker-proxy/", codex.ServeWorkerProxy)
	mux.HandleFunc("/__agy_lan/worker-proxy", codex.ServeWorkerProxy)

	// Loopback-only admin control endpoints for CLI (`agy-lan status|pair|mode|update`)
	mux.HandleFunc("GET /__agy_lan/admin/status", func(w http.ResponseWriter, r *http.Request) {
		u := disc.Current()
		cb := codex.Bundle()
		up := updater.Status()
		resp := map[string]any{
			"version":           version,
			"port":              *port,
			"lan_ip":            detectLANIPv4(),
			"trust_lan":         auth.TrustLAN(),
			"paired_count":      auth.PairedCount(),
			"connected":         u != nil,
			"upstream":          u,
			"active_ws":         proxy.ActiveWS(),
			"i18n_source":       cb.source,
			"i18n_locale":       cb.locale,
			"i18n_depth":        cb.depth,
			"i18n_entries":      cb.dictCount,
			"i18n_patterns":     cb.patternCount,
			"custom_js":         cb.hasCustomJS,
			"codex_etag":        cb.etag,
			"worker_origin":     cb.workerOrigin != "",
			"auto_update":       up.Mode,
			"latest_version":    up.LatestVersion,
			"update_available":  up.UpdateAvailable,
			"pending_restart":   up.PendingRestart,
			"last_update_check": up.LastCheck,
			"last_update_error": up.LastError,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("POST /__agy_lan/admin/pair-code", func(w http.ResponseWriter, r *http.Request) {
		code, exp, err := auth.NewPairCode()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":       code,
			"expires_at": exp.Format(time.RFC3339),
			"lan_url":    fmt.Sprintf("http://%s:%d", detectLANIPv4(), *port),
		})
	})
	mux.HandleFunc("POST /__agy_lan/admin/mode", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			TrustLAN bool `json:"trust_lan"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := auth.SetTrustLAN(req.TrustLAN); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"trust_lan": auth.TrustLAN()})
	})
	mux.HandleFunc("GET /__agy_lan/admin/devices", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"devices": auth.ListDevices()})
	})
	mux.HandleFunc("POST /__agy_lan/admin/revoke", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		n, err := auth.RevokeDevice(req.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": n, "paired_count": auth.PairedCount()})
	})
	mux.HandleFunc("POST /__agy_lan/admin/update", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CheckOnly bool `json:"check_only"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()

		var (
			res UpdateResult
			err error
		)
		if req.CheckOnly {
			res, err = updater.CheckOnly(ctx)
		} else {
			res, err = updater.CheckAndApply(ctx, true)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	mux.Handle("/", proxy)

	addr := fmt.Sprintf("0.0.0.0:%d", *port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Fatalf("[agy-lan] failed to listen on %s: %v", addr, err)
	}

	srv := &http.Server{
		Handler:           auth.Middleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		IdleTimeout:       120 * time.Second,
	}

	lanIP := detectLANIPv4()
	cb := codex.Bundle()
	log.Printf("[agy-lan] v%s listening on http://%s:%d (trust_lan=%v, auto_update=%s, i18n=%s locale=%s exact=%d patterns=%d, custom_js=%v)",
		version, lanIP, *port, auth.TrustLAN(), normalizeAutoUpdateMode(*autoUpdate), cb.source, cb.locale, cb.dictCount, cb.patternCount, cb.hasCustomJS)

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

func loopbackHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   timeout,
	}
}

func runStatusCLI(port int) {
	resp, err := loopbackHTTPClient(5*time.Second).Get(fmt.Sprintf("http://127.0.0.1:%d/__agy_lan/admin/status", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-lan 未在端口 %d 运行 (%v)\n", port, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func runPairCLI(port int) {
	resp, err := loopbackHTTPClient(5*time.Second).Post(fmt.Sprintf("http://127.0.0.1:%d/__agy_lan/admin/pair-code", port), "application/json", bytes.NewBufferString("{}"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-lan 未在端口 %d 运行 (%v)\n", port, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	var out struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
		LANURL    string `json:"lan_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		fmt.Fprintf(os.Stderr, "解析配对响应失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("局域网地址: %s\n", out.LANURL)
	fmt.Printf("登录配对页: %s/__agy_lan/login\n", out.LANURL)
	fmt.Printf("6位配对码:  %s (5分钟有效)\n", out.Code)
}

func runModeCLI(port int, mode string) {
	var trust bool
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "trust", "lan", "open":
		trust = true
	case "pair", "strict":
		trust = false
	default:
		fmt.Fprintln(os.Stderr, "用法: agy-lan mode [trust|pair]")
		os.Exit(2)
	}
	payload := fmt.Sprintf(`{"trust_lan":%v}`, trust)
	resp, err := loopbackHTTPClient(5*time.Second).Post(fmt.Sprintf("http://127.0.0.1:%d/__agy_lan/admin/mode", port), "application/json", strings.NewReader(payload))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-lan 未在端口 %d 运行 (%v)\n", port, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if trust {
		fmt.Println("已切换为：家庭私网免密模式 (trust_lan=true)")
	} else {
		fmt.Println("已切换为：严格配对模式 (trust_lan=false，仅已配对设备可访问)")
	}
}

func runDevicesCLI(port int) {
	resp, err := loopbackHTTPClient(5*time.Second).Get(fmt.Sprintf("http://127.0.0.1:%d/__agy_lan/admin/devices", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-lan 未在端口 %d 运行 (%v)\n", port, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	var out struct {
		Devices []PairedDevice `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		fmt.Fprintf(os.Stderr, "解析设备列表失败: %v\n", err)
		os.Exit(1)
	}
	if len(out.Devices) == 0 {
		fmt.Println("当前暂无已配对设备")
		return
	}
	fmt.Printf("已配对设备 (%d):\n", len(out.Devices))
	for _, d := range out.Devices {
		fmt.Printf("  %s  %s\n", d.ID, d.Label)
	}
}

func runRevokeCLI(port int, target string) {
	if strings.TrimSpace(target) == "" {
		fmt.Fprintln(os.Stderr, "用法: agy-lan revoke <设备ID前缀|all>")
		os.Exit(2)
	}
	payload, _ := json.Marshal(map[string]string{"id": target})
	resp, err := loopbackHTTPClient(5*time.Second).Post(fmt.Sprintf("http://127.0.0.1:%d/__agy_lan/admin/revoke", port), "application/json", bytes.NewReader(payload))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-lan 未在端口 %d 运行 (%v)\n", port, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(os.Stderr, "撤销失败: %s\n", strings.TrimSpace(string(msg)))
		os.Exit(1)
	}
	var out struct {
		Revoked     int `json:"revoked"`
		PairedCount int `json:"paired_count"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	fmt.Printf("已撤销 %d 台设备，当前剩余已配对设备: %d\n", out.Revoked, out.PairedCount)
}

func runUpdateCLI(port int, checkOnly bool) {
	payload, _ := json.Marshal(map[string]bool{"check_only": checkOnly})
	resp, err := loopbackHTTPClient(90*time.Second).Post(
		fmt.Sprintf("http://127.0.0.1:%d/__agy_lan/admin/update", port),
		"application/json",
		bytes.NewReader(payload),
	)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "检查/更新失败: %s\n", strings.TrimSpace(string(msg)))
			os.Exit(1)
		}
		var out UpdateResult
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			fmt.Fprintf(os.Stderr, "解析更新响应失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(out.Message)
		return
	}

	// Daemon not running on local port: perform check/update directly in-process.
	u := NewUpdater(UpdaterConfig{
		CurrentVersion: version,
		Repo:           defaultUpdateRepo(),
		Mode:           "auto",
		PluginDir:      defaultPluginDir(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var res UpdateResult
	if checkOnly {
		res, err = u.CheckOnly(ctx)
	} else {
		res, err = u.CheckAndApply(ctx, false)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "检查/更新失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(res.Message)
}
