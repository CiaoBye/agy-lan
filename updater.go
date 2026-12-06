package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var reValidRepoSlug = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

type UpdaterConfig struct {
	CurrentVersion, Repo, Mode, PluginDir, ExePath, BaseURL, GOOS, GOARCH string
	CheckInterval, InitialDelay                                           time.Duration
	HTTPClient                                                            *http.Client
	ActiveCount                                                           func() int64
	OnRestart                                                             func()
}

type UpdateStatus struct {
	Mode            string `json:"auto_update"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	PendingRestart  bool   `json:"pending_restart"`
	LastCheck       string `json:"last_update_check,omitempty"`
	LastError       string `json:"last_update_error,omitempty"`
}

type UpdateResult struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Restarting      bool   `json:"restarting"`
	Message         string `json:"message"`
}

type Updater struct {
	cfg          UpdaterConfig
	opMu         sync.Mutex
	stateMu      sync.RWMutex
	status       UpdateStatus
	stopCh       chan struct{}
	stopOnce     sync.Once
	restartGuard sync.Once
}

func defaultAutoUpdateMode() string      { return normalizeAutoUpdateMode(os.Getenv("AGY_LAN_AUTO_UPDATE")) }
func cleanVersionString(v string) string { return strings.TrimLeft(strings.TrimSpace(v), "vV") }
func normalizeAutoUpdateMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "notify", "check", "prompt":
		return "notify"
	case "off", "false", "0", "no", "disabled":
		return "off"
	default:
		return "auto"
	}
}

func NewUpdater(cfg UpdaterConfig) *Updater {
	cfg.CurrentVersion, cfg.Mode = orStr(cfg.CurrentVersion, version), normalizeAutoUpdateMode(cfg.Mode)
	if !reValidRepoSlug.MatchString(strings.TrimSpace(cfg.Repo)) {
		if cfg.Repo = envOr("AGY_LAN_REPO", "CiaoBye/agy-lan"); !reValidRepoSlug.MatchString(cfg.Repo) {
			cfg.Repo = "CiaoBye/agy-lan"
		}
	}
	cfg.BaseURL = strings.TrimRight(orStr(cfg.BaseURL, "https://github.com"), "/")
	cfg.GOOS, cfg.GOARCH = orStr(cfg.GOOS, runtime.GOOS), orStr(cfg.GOARCH, runtime.GOARCH)
	cfg.PluginDir = orStr(cfg.PluginDir, envOr("AGY_LAN_PLUGIN_DIR", homeJoin(".gemini", "config", "plugins", "agy-lan")))
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = 12 * time.Hour
	}
	if cfg.InitialDelay <= 0 {
		cfg.InitialDelay = 2 * time.Minute
	}
	if cfg.ExePath == "" {
		if exe, err := os.Executable(); err == nil {
			if res, err := filepath.EvalSymlinks(exe); err == nil {
				exe = res
			}
			cfg.ExePath = exe
		}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 45 * time.Second}
	}
	return &Updater{cfg: cfg, status: UpdateStatus{Mode: cfg.Mode, CurrentVersion: cleanVersionString(cfg.CurrentVersion)}, stopCh: make(chan struct{})}
}

func (u *Updater) CleanupOldBinary() {
	if u.cfg.ExePath != "" {
		_ = os.Remove(u.cfg.ExePath + ".old")
	}
}
func (u *Updater) Status() UpdateStatus {
	u.stateMu.RLock()
	defer u.stateMu.RUnlock()
	return u.status
}
func (u *Updater) Stop() { u.stopOnce.Do(func() { close(u.stopCh) }) }

func (u *Updater) waitStop(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-u.stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (u *Updater) Start() {
	u.CleanupOldBinary()
	_ = syncPluginSkill(u.cfg.PluginDir)
	p := filepath.ToSlash(strings.ToLower(u.cfg.ExePath))
	if u.cfg.Mode == "off" || strings.Contains(strings.ToLower(u.cfg.CurrentVersion), "-dev") || strings.Contains(p, "/go-build") || strings.HasSuffix(p, ".test") || strings.HasSuffix(p, ".test.exe") {
		return
	}
	go func() {
		for wait := u.cfg.InitialDelay; u.waitStop(wait); wait = u.cfg.CheckInterval {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			if res, err := u.runCheck(ctx, u.cfg.Mode != "notify", false); err == nil {
				if res.Updated {
					log.Printf("[agy-lan] updated v%s -> v%s (%s)", res.CurrentVersion, res.LatestVersion, res.Message)
				} else if u.cfg.Mode == "notify" && res.UpdateAvailable {
					log.Printf("[agy-lan] new version v%s available (current v%s); run 'agy-lan update'", res.LatestVersion, res.CurrentVersion)
				}
			}
			cancel()
		}
	}()
}

func (u *Updater) CheckOnly(ctx context.Context) (UpdateResult, error) {
	return u.runCheck(ctx, false, false)
}
func (u *Updater) CheckAndApply(ctx context.Context, immediateRestart bool) (UpdateResult, error) {
	return u.runCheck(ctx, true, immediateRestart)
}

func (u *Updater) runCheck(ctx context.Context, apply, immediateRestart bool) (res UpdateResult, err error) {
	u.opMu.Lock()
	defer u.opMu.Unlock()
	cur := cleanVersionString(u.cfg.CurrentVersion)
	res = UpdateResult{CurrentVersion: cur}
	defer func() {
		u.stateMu.Lock()
		u.status.LastCheck, u.status.LastError = time.Now().Format(time.RFC3339), ""
		if err != nil {
			u.status.LastError = err.Error()
		} else {
			u.status.LatestVersion, u.status.UpdateAvailable = res.LatestVersion, res.UpdateAvailable
			if res.Updated {
				u.status.UpdateAvailable, u.status.PendingRestart = false, true
			}
		}
		u.stateMu.Unlock()
	}()
	cp := *u.cfg.HTTPClient
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	code, hdr, _, err := httpDoRead(ctx, &cp, http.MethodGet, fmt.Sprintf("%s/%s/releases/latest", u.cfg.BaseURL, u.cfg.Repo), nil, map[string]string{"User-Agent": "agy-lan/" + cur}, 4096)
	if err != nil {
		return res, err
	}
	if code < 300 || code >= 400 {
		return res, fmt.Errorf("release check HTTP %d", code)
	}
	loc := strings.TrimSpace(hdr.Get("Location"))
	p, err := url.Parse(loc)
	if err != nil || !strings.Contains(p.Path, "/releases/tag/") {
		return res, fmt.Errorf("unexpected release URL: %q", loc)
	}
	_, tagRest, _ := strings.Cut(p.Path, "/releases/tag/")
	tag := strings.Trim(strings.TrimSpace(tagRest), "/")
	lv, ok := parseSemver(tag, false)
	if !ok || strings.Contains(tag, "/") {
		return res, fmt.Errorf("invalid release version tag: %q", tag)
	}
	ls := fmt.Sprintf("%d.%d.%d", lv[0], lv[1], lv[2])
	cv, cok := parseSemver(cur, true)
	res.LatestVersion, res.UpdateAvailable = ls, cok && (lv[0] > cv[0] || (lv[0] == cv[0] && (lv[1] > cv[1] || (lv[1] == cv[1] && lv[2] > cv[2]))))
	res.Message = "当前已是最新版本 v" + cur
	if res.UpdateAvailable {
		res.Message = "发现新版本 v" + ls + "（当前 v" + cur + "）"
		if apply {
			err = u.applyLocked(ctx, &res, immediateRestart)
		}
	}
	return res, err
}

func (u *Updater) applyLocked(ctx context.Context, res *UpdateResult, immediateRestart bool) error {
	assetName := "agy-lan-" + u.cfg.GOOS + "-" + u.cfg.GOARCH
	if u.cfg.GOOS == "windows" && u.cfg.GOARCH == "amd64" {
		assetName += ".exe"
	} else if (u.cfg.GOOS != "darwin" && u.cfg.GOOS != "linux") || (u.cfg.GOARCH != "arm64" && u.cfg.GOARCH != "amd64") {
		return fmt.Errorf("unsupported platform: %s/%s", u.cfg.GOOS, u.cfg.GOARCH)
	}
	if strings.TrimSpace(u.cfg.ExePath) == "" {
		return errors.New("cannot resolve executable path")
	}
	base, ua := fmt.Sprintf("%s/%s/releases/download/v%s", u.cfg.BaseURL, u.cfg.Repo, res.LatestVersion), "agy-lan/"+cleanVersionString(u.cfg.CurrentVersion)
	code, _, sumRaw, err := httpDoRead(ctx, u.cfg.HTTPClient, http.MethodGet, base+"/SHA256SUMS.txt", nil, map[string]string{"User-Agent": ua}, 64<<10)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("SHA256SUMS.txt failed (status=%d): %v", code, err)
	}
	expected := ""
	for _, line := range strings.Split(string(sumRaw), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0][0] != '#' && filepath.Base(strings.TrimPrefix(f[1], "*")) == assetName {
			if _, herr := hex.DecodeString(f[0]); herr != nil || len(f[0]) != 64 {
				return fmt.Errorf("invalid sha256 entry for %s", assetName)
			}
			expected = strings.ToLower(f[0])
			break
		}
	}
	if expected == "" {
		return fmt.Errorf("asset %q not found in SHA256SUMS.txt", assetName)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+assetName, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := u.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("binary download HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(filepath.Dir(u.cfg.ExePath), ".agy-lan-update-*")
	if err != nil {
		return err
	}
	tmpPath, h := tmp.Name(), sha256.New()
	fail := func(err error) error { _ = os.Remove(tmpPath); return err }
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, (64<<20)+1))
	if ce := tmp.Close(); err != nil || n == 0 || n > 64<<20 || ce != nil {
		return fail(fmt.Errorf("binary read failed (%d bytes): %v %v", n, err, ce))
	}
	if actual := hex.EncodeToString(h.Sum(nil)); subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fail(fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expected, actual))
	}
	if err := replaceBinary(tmpPath, u.cfg.ExePath, u.cfg.GOOS); err != nil {
		return fail(err)
	}
	if mp := filepath.Join(u.cfg.PluginDir, "plugin.json"); strings.TrimSpace(u.cfg.PluginDir) != "" && strings.TrimSpace(res.LatestVersion) != "" {
		var doc map[string]any
		if readJSONFile(mp, &doc) == nil {
			doc["version"] = cleanVersionString(res.LatestVersion)
			_ = writeJSONFile(mp, doc, 0o644)
		}
	}
	res.Updated = true
	if u.cfg.OnRestart == nil {
		res.Message = "已更新到 v" + res.LatestVersion
		return nil
	}
	interval := 300 * time.Millisecond
	if immediateRestart {
		res.Restarting, res.Message = true, "已更新到 v"+res.LatestVersion+"，正在重启服务以生效"
	} else if u.cfg.ActiveCount == nil || u.cfg.ActiveCount() == 0 {
		res.Restarting, res.Message = true, "已静默更新到 v"+res.LatestVersion+"，当前无活跃连接，即将重启生效"
	} else {
		interval, res.Message = 5*time.Second, "已静默更新到 v"+res.LatestVersion+"，等待当前手机连接空闲后自动重启生效"
	}
	waitIdle := !res.Restarting
	u.restartGuard.Do(func() {
		go func() {
			for u.waitStop(interval) {
				if !waitIdle || u.cfg.ActiveCount == nil || u.cfg.ActiveCount() == 0 {
					u.cfg.OnRestart()
					return
				}
			}
		}()
	})
	return nil
}

func replaceBinary(tmpPath, exePath, goos string) error {
	if goos != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return err
		}
		return os.Rename(tmpPath, exePath)
	}
	oldPath := exePath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(exePath, oldPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		_ = os.Rename(oldPath, exePath)
		return err
	}
	return nil
}

func parseSemver(raw string, allowSuffix bool) (out [3]int, _ bool) {
	s := cleanVersionString(raw)
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		if !allowSuffix {
			return out, false
		}
		s = s[:i]
	}
	for i := range out {
		seg, rest, ok := strings.Cut(s, ".")
		if (i < 2 && !ok) || (i == 2 && ok) || seg == "" {
			return [3]int{}, false
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i], s = n, rest
	}
	return out, true
}
