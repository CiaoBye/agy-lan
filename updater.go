package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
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

const (
	defaultGitHubRepo      = "CiaoBye/agy-lan"
	defaultGitHubBaseURL   = "https://github.com"
	defaultUpdateInterval  = 12 * time.Hour
	defaultUpdateDelay     = 2 * time.Minute
	maxReleaseBinaryBytes  = 64 << 20 // 64 MiB
	maxChecksumsFileBytes  = 64 << 10 // 64 KiB
)

var (
	reValidRepoSlug = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	reSHA256Hex     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// UpdaterConfig configures GitHub Releases checking and atomic self-updating.
type UpdaterConfig struct {
	CurrentVersion string
	Repo           string
	Mode           string // "auto", "notify", "off"
	PluginDir      string
	ExePath        string
	BaseURL        string
	GOOS           string
	GOARCH         string
	CheckInterval  time.Duration
	InitialDelay   time.Duration
	HTTPClient     *http.Client
	ActiveCount    func() int64
	OnRestart      func()
}

// UpdateStatus is exposed via admin status endpoint for diagnostics.
type UpdateStatus struct {
	Mode            string `json:"auto_update"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	PendingRestart  bool   `json:"pending_restart"`
	LastCheck       string `json:"last_update_check,omitempty"`
	LastError       string `json:"last_update_error,omitempty"`
}

// UpdateResult summarizes one check or apply invocation.
type UpdateResult struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Restarting      bool   `json:"restarting"`
	Message         string `json:"message"`
}

// Updater checks GitHub Releases, verifies SHA256SUMS.txt, atomically replaces the
// running binary and plugin.json version, and triggers a clean idle restart so
// Antigravity's Sidecar supervisor (`restart_policy: "always"`) launches the new binary.
type Updater struct {
	cfg UpdaterConfig

	opMu    sync.Mutex
	stateMu sync.RWMutex
	status  UpdateStatus

	stopCh       chan struct{}
	stopOnce     sync.Once
	restartGuard sync.Once
}

func defaultAutoUpdateMode() string {
	return normalizeAutoUpdateMode(os.Getenv("AGY_LAN_AUTO_UPDATE"))
}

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

func defaultUpdateRepo() string {
	if raw := strings.TrimSpace(os.Getenv("AGY_LAN_REPO")); reValidRepoSlug.MatchString(raw) {
		return raw
	}
	return defaultGitHubRepo
}

func defaultPluginDir() string {
	if raw := strings.TrimSpace(os.Getenv("AGY_LAN_PLUGIN_DIR")); raw != "" {
		return raw
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".gemini", "config", "plugins", "agy-lan")
}

func NewUpdater(cfg UpdaterConfig) *Updater {
	if strings.TrimSpace(cfg.CurrentVersion) == "" {
		cfg.CurrentVersion = version
	}
	if !reValidRepoSlug.MatchString(strings.TrimSpace(cfg.Repo)) {
		cfg.Repo = defaultUpdateRepo()
	}
	cfg.Mode = normalizeAutoUpdateMode(cfg.Mode)
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultGitHubBaseURL
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if strings.TrimSpace(cfg.GOOS) == "" {
		cfg.GOOS = runtime.GOOS
	}
	if strings.TrimSpace(cfg.GOARCH) == "" {
		cfg.GOARCH = runtime.GOARCH
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = defaultUpdateInterval
	}
	if cfg.InitialDelay <= 0 {
		cfg.InitialDelay = defaultUpdateDelay
	}
	if cfg.PluginDir == "" {
		cfg.PluginDir = defaultPluginDir()
	}
	if cfg.ExePath == "" {
		if exe, err := os.Executable(); err == nil {
			if resolved, err := filepath.EvalSymlinks(exe); err == nil {
				cfg.ExePath = resolved
			} else {
				cfg.ExePath = exe
			}
		}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 45 * time.Second}
	}

	return &Updater{
		cfg: cfg,
		status: UpdateStatus{
			Mode:           cfg.Mode,
			CurrentVersion: cleanVersionString(cfg.CurrentVersion),
		},
		stopCh: make(chan struct{}),
	}
}

// CleanupOldBinary removes any leftover .old executable from a prior Windows update.
func (u *Updater) CleanupOldBinary() {
	if u.cfg.ExePath == "" {
		return
	}
	_ = os.Remove(u.cfg.ExePath + ".old")
}

func (u *Updater) Status() UpdateStatus {
	u.stateMu.RLock()
	defer u.stateMu.RUnlock()
	return u.status
}

func (u *Updater) Start() {
	u.CleanupOldBinary()
	if err := syncPluginSkill(u.cfg.PluginDir); err != nil {
		log.Printf("[agy-lan] warning: failed to sync plugin SKILL.md: %v", err)
	}
	if u.cfg.Mode == "off" {
		return
	}
	if isDevBuild(u.cfg.CurrentVersion, u.cfg.ExePath) {
		log.Printf("[agy-lan] auto-update skipped for dev/temporary binary (%s)", u.cfg.ExePath)
		return
	}

	go func() {
		delayTimer := time.NewTimer(u.cfg.InitialDelay)
		defer delayTimer.Stop()

		select {
		case <-u.stopCh:
			return
		case <-delayTimer.C:
			u.runBackgroundCycle()
		}

		ticker := time.NewTicker(u.cfg.CheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-u.stopCh:
				return
			case <-ticker.C:
				u.runBackgroundCycle()
			}
		}
	}()
}

func (u *Updater) Stop() {
	u.stopOnce.Do(func() { close(u.stopCh) })
}

func (u *Updater) runBackgroundCycle() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if u.cfg.Mode == "notify" {
		res, err := u.CheckOnly(ctx)
		if err != nil {
			log.Printf("[agy-lan] update check failed: %v", err)
			return
		}
		if res.UpdateAvailable {
			log.Printf("[agy-lan] new version v%s available (current v%s); run 'agy-lan update' to upgrade",
				res.LatestVersion, res.CurrentVersion)
		}
		return
	}

	res, err := u.CheckAndApply(ctx, false)
	if err != nil {
		log.Printf("[agy-lan] auto-update failed: %v", err)
		return
	}
	if res.Updated {
		log.Printf("[agy-lan] updated v%s -> v%s (%s)", res.CurrentVersion, res.LatestVersion, res.Message)
	}
}

// CheckOnly queries GitHub Releases without downloading or modifying any files.
func (u *Updater) CheckOnly(ctx context.Context) (UpdateResult, error) {
	u.opMu.Lock()
	defer u.opMu.Unlock()
	return u.checkLocked(ctx)
}

// CheckAndApply checks for a newer release, verifies SHA256SUMS.txt, replaces the binary
// and plugin.json version atomically, and schedules a restart (immediate if immediateRestart
// is true, otherwise once active WebSocket connections reach zero).
func (u *Updater) CheckAndApply(ctx context.Context, immediateRestart bool) (UpdateResult, error) {
	u.opMu.Lock()
	defer u.opMu.Unlock()

	res, err := u.checkLocked(ctx)
	if err != nil || !res.UpdateAvailable {
		return res, err
	}

	assetName, ok := releaseAssetName(u.cfg.GOOS, u.cfg.GOARCH)
	if !ok {
		err = fmt.Errorf("unsupported platform for prebuilt release: %s/%s", u.cfg.GOOS, u.cfg.GOARCH)
		u.recordError(err)
		return res, err
	}
	if strings.TrimSpace(u.cfg.ExePath) == "" {
		err = errors.New("cannot resolve current executable path")
		u.recordError(err)
		return res, err
	}

	tag := "v" + res.LatestVersion
	sumsURL := fmt.Sprintf("%s/%s/releases/download/%s/SHA256SUMS.txt", u.cfg.BaseURL, u.cfg.Repo, tag)
	expectedHash, err := u.fetchExpectedSHA256(ctx, sumsURL, assetName)
	if err != nil {
		u.recordError(err)
		return res, err
	}

	binURL := fmt.Sprintf("%s/%s/releases/download/%s/%s", u.cfg.BaseURL, u.cfg.Repo, tag, assetName)
	tmpPath, err := u.downloadAndVerify(ctx, binURL, expectedHash, filepath.Dir(u.cfg.ExePath))
	if err != nil {
		u.recordError(err)
		return res, err
	}

	if err := replaceBinary(tmpPath, u.cfg.ExePath, u.cfg.GOOS); err != nil {
		_ = os.Remove(tmpPath)
		u.recordError(err)
		return res, err
	}

	if err := syncPluginManifestVersion(u.cfg.PluginDir, res.LatestVersion); err != nil {
		log.Printf("[agy-lan] warning: binary updated to v%s, but failed to sync plugin.json version: %v", res.LatestVersion, err)
	}

	res.Updated = true
	u.stateMu.Lock()
	u.status.LastError = ""
	u.status.UpdateAvailable = false
	u.status.PendingRestart = true
	u.stateMu.Unlock()

	if u.cfg.OnRestart == nil {
		res.Message = fmt.Sprintf("已更新到 v%s", res.LatestVersion)
		return res, nil
	}

	if immediateRestart {
		res.Restarting = true
		res.Message = fmt.Sprintf("已更新到 v%s，正在重启服务以生效", res.LatestVersion)
		u.triggerRestartAfter(300 * time.Millisecond)
		return res, nil
	}

	if u.cfg.ActiveCount == nil || u.cfg.ActiveCount() == 0 {
		res.Restarting = true
		res.Message = fmt.Sprintf("已静默更新到 v%s，当前无活跃连接，即将重启生效", res.LatestVersion)
		u.triggerRestartAfter(300 * time.Millisecond)
		return res, nil
	}

	res.Message = fmt.Sprintf("已静默更新到 v%s，等待当前手机连接空闲后自动重启生效", res.LatestVersion)
	u.waitIdleAndRestart()
	return res, nil
}

func (u *Updater) checkLocked(ctx context.Context) (UpdateResult, error) {
	cur := cleanVersionString(u.cfg.CurrentVersion)
	res := UpdateResult{CurrentVersion: cur}

	tag, err := u.fetchLatestTag(ctx)
	now := time.Now().Format(time.RFC3339)
	if err != nil {
		u.stateMu.Lock()
		u.status.LastCheck = now
		u.status.LastError = err.Error()
		u.stateMu.Unlock()
		return res, err
	}

	latestVer, ok := parseReleaseSemver(tag)
	if !ok {
		err = fmt.Errorf("invalid release version tag: %q", tag)
		u.stateMu.Lock()
		u.status.LastCheck = now
		u.status.LastError = err.Error()
		u.stateMu.Unlock()
		return res, err
	}
	latestStr := fmt.Sprintf("%d.%d.%d", latestVer[0], latestVer[1], latestVer[2])
	res.LatestVersion = latestStr

	curSemver, curOK := parseBaseSemver(cur)
	available := curOK && compareSemver(latestVer, curSemver) > 0
	res.UpdateAvailable = available
	if available {
		res.Message = fmt.Sprintf("发现新版本 v%s（当前 v%s）", latestStr, cur)
	} else {
		res.Message = fmt.Sprintf("当前已是最新版本 v%s", cur)
	}

	u.stateMu.Lock()
	u.status.LastCheck = now
	u.status.LastError = ""
	u.status.LatestVersion = latestStr
	u.status.UpdateAvailable = available
	u.stateMu.Unlock()
	return res, nil
}

func (u *Updater) recordError(err error) {
	if err == nil {
		return
	}
	u.stateMu.Lock()
	u.status.LastError = err.Error()
	u.stateMu.Unlock()
}

func (u *Updater) triggerRestartAfter(delay time.Duration) {
	u.restartGuard.Do(func() {
		go func() {
			t := time.NewTimer(delay)
			defer t.Stop()
			select {
			case <-u.stopCh:
				return
			case <-t.C:
				u.cfg.OnRestart()
			}
		}()
	})
}

func (u *Updater) waitIdleAndRestart() {
	u.restartGuard.Do(func() {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-u.stopCh:
					return
				case <-ticker.C:
					if u.cfg.ActiveCount == nil || u.cfg.ActiveCount() == 0 {
						log.Printf("[agy-lan] no active WebSocket connections; restarting to activate update")
						u.cfg.OnRestart()
						return
					}
				}
			}
		}()
	})
}

func (u *Updater) noRedirectClient() *http.Client {
	cp := *u.cfg.HTTPClient
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

// fetchLatestTag resolves the latest GitHub Release tag via the 302 redirect on
// /<repo>/releases/latest so background checks never hit the GitHub REST API rate limit.
func (u *Updater) fetchLatestTag(ctx context.Context) (string, error) {
	latestURL := fmt.Sprintf("%s/%s/releases/latest", u.cfg.BaseURL, u.cfg.Repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "agy-lan/"+cleanVersionString(u.cfg.CurrentVersion))
	req.Header.Set("Accept", "text/html,application/xhtml+xml")

	resp, err := u.noRedirectClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if tag, ok := extractTagFromReleaseURL(loc); ok {
			return tag, nil
		}
		return "", fmt.Errorf("unexpected redirect location: %q", loc)
	}
	if resp.StatusCode == http.StatusOK {
		if tag, ok := extractTagFromReleaseURL(resp.Request.URL.String()); ok {
			return tag, nil
		}
	}
	return "", fmt.Errorf("release check HTTP %d", resp.StatusCode)
}

func extractTagFromReleaseURL(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	const marker = "/releases/tag/"
	idx := strings.Index(parsed.Path, marker)
	if idx < 0 {
		return "", false
	}
	tag := strings.Trim(strings.TrimSpace(parsed.Path[idx+len(marker):]), "/")
	if tag == "" || strings.Contains(tag, "/") {
		return "", false
	}
	return tag, true
}

func (u *Updater) fetchExpectedSHA256(ctx context.Context, sumsURL, assetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sumsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "agy-lan/"+cleanVersionString(u.cfg.CurrentVersion))

	resp, err := u.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download SHA256SUMS.txt failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("SHA256SUMS.txt HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumsFileBytes))
	if err != nil {
		return "", err
	}
	hash, ok := parseSHA256Sums(string(raw), assetName)
	if !ok {
		return "", fmt.Errorf("asset %q not found in SHA256SUMS.txt", assetName)
	}
	return hash, nil
}

func parseSHA256Sums(content, assetName string) (string, bool) {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := fields[0]
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) != assetName {
			continue
		}
		if !reSHA256Hex.MatchString(sum) {
			return "", false
		}
		return strings.ToLower(sum), true
	}
	return "", false
}

func (u *Updater) downloadAndVerify(ctx context.Context, binURL, expectedSHA256, destDir string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, binURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "agy-lan/"+cleanVersionString(u.cfg.CurrentVersion))

	resp, err := u.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download binary failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("binary download HTTP %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp(destDir, ".agy-lan-update-*")
	if err != nil {
		return "", fmt.Errorf("create temp file in %s failed: %w", destDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxReleaseBinaryBytes+1))
	if err != nil {
		cleanup()
		return "", fmt.Errorf("read binary failed: %w", err)
	}
	if written == 0 || written > maxReleaseBinaryBytes {
		cleanup()
		return "", fmt.Errorf("unexpected binary size: %d bytes", written)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}

	actual := strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(expectedSHA256))) != 1 {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expectedSHA256, actual)
	}
	return tmpPath, nil
}

func replaceBinary(tmpPath, exePath, goos string) error {
	if goos == "windows" {
		oldPath := exePath + ".old"
		_ = os.Remove(oldPath)
		if _, err := os.Stat(exePath); err == nil {
			if err := os.Rename(exePath, oldPath); err != nil {
				return fmt.Errorf("rename current exe failed: %w", err)
			}
		}
		if err := os.Rename(tmpPath, exePath); err != nil {
			_ = os.Rename(oldPath, exePath)
			return fmt.Errorf("install new exe failed: %w", err)
		}
		return nil
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return fmt.Errorf("chmod new binary failed: %w", err)
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		return fmt.Errorf("replace binary failed: %w", err)
	}
	return nil
}

func syncPluginManifestVersion(pluginDir, newVersion string) error {
	if strings.TrimSpace(pluginDir) == "" || strings.TrimSpace(newVersion) == "" {
		return nil
	}
	manifestPath := filepath.Join(pluginDir, "plugin.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	doc["version"] = cleanVersionString(newVersion)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := manifestPath + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, manifestPath)
}

func releaseAssetName(goos, goarch string) (string, bool) {
	switch goos {
	case "darwin", "linux":
		if goarch == "arm64" || goarch == "amd64" {
			return fmt.Sprintf("agy-lan-%s-%s", goos, goarch), true
		}
	case "windows":
		if goarch == "amd64" {
			return "agy-lan-windows-amd64.exe", true
		}
	}
	return "", false
}

func cleanVersionString(v string) string {
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "v"), "V")
}

// parseReleaseSemver strictly parses stable release tags (no prerelease/build suffixes).
func parseReleaseSemver(raw string) ([3]int, bool) {
	s := cleanVersionString(raw)
	if s == "" || strings.ContainsAny(s, "-+") {
		return [3]int{}, false
	}
	return parseThreePartSemver(s)
}

// parseBaseSemver parses the numeric MAJOR.MINOR.PATCH prefix (allowing local -dev suffixes).
func parseBaseSemver(raw string) ([3]int, bool) {
	s := cleanVersionString(raw)
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	return parseThreePartSemver(s)
}

func parseThreePartSemver(s string) ([3]int, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		if parts[i] == "" {
			return [3]int{}, false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func compareSemver(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] > b[i] {
			return 1
		}
		if a[i] < b[i] {
			return -1
		}
	}
	return 0
}

func isDevBuild(ver, exePath string) bool {
	if strings.Contains(strings.ToLower(ver), "-dev") {
		return true
	}
	p := filepath.ToSlash(strings.ToLower(exePath))
	return strings.Contains(p, "/go-build") || strings.HasSuffix(p, ".test") || strings.HasSuffix(p, ".test.exe")
}
