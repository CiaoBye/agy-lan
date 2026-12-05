package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Upstream describes a running local Antigravity language_server instance.
type Upstream struct {
	PID       int    `json:"pid"`
	Port      int    `json:"port"`
	CSRFToken string `json:"-"`
	Version   string `json:"version,omitempty"`
	Source    string `json:"source,omitempty"`
}

func (u *Upstream) BaseURL() string {
	return fmt.Sprintf("https://127.0.0.1:%d", u.Port)
}

type daemonFile struct {
	PID       int    `json:"pid"`
	HTTPSPort int    `json:"httpsPort"`
	HTTPPort  int    `json:"httpPort"`
	LSVersion string `json:"lsVersion"`
	CSRFToken string `json:"csrfToken"`
}

// Discoverer tracks the live local Antigravity language_server via daemon discovery files.
type Discoverer struct {
	daemonDirs []string
	client     *http.Client

	mu       sync.RWMutex
	current  *Upstream
	onChange func(*Upstream)

	scanMu sync.Mutex
	stopCh chan struct{}
	once   sync.Once
}

func newLoopbackTLSClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     60 * time.Second,
		},
	}
}

func defaultDaemonDirs() []string {
	home, _ := os.UserHomeDir()
	var dirs []string
	if custom := strings.TrimSpace(os.Getenv("AGY_LAN_DAEMON_DIR")); custom != "" {
		dirs = append(dirs, custom)
	}
	if home != "" {
		dirs = append(dirs,
			filepath.Join(home, ".gemini", "antigravity", "daemon"),
			filepath.Join(home, ".gemini", "antigravity-cli", "daemon"),
		)
	}
	return dirs
}

func NewDiscoverer(onChange func(*Upstream)) *Discoverer {
	return &Discoverer{
		daemonDirs: defaultDaemonDirs(),
		client:     newLoopbackTLSClient(2 * time.Second),
		onChange:   onChange,
		stopCh:     make(chan struct{}),
	}
}

func (d *Discoverer) Current() *Upstream {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.current == nil {
		return nil
	}
	cp := *d.current
	return &cp
}

func (d *Discoverer) Start(interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	d.Scan()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-d.stopCh:
				return
			case <-ticker.C:
				d.Scan()
			}
		}
	}()
}

func (d *Discoverer) Stop() {
	d.once.Do(func() { close(d.stopCh) })
}

// Scan probes daemon discovery files and updates the active Antigravity instance.
func (d *Discoverer) Scan() *Upstream {
	d.scanMu.Lock()
	defer d.scanMu.Unlock()

	if found := d.scanDaemonFiles(); found != nil {
		d.setCurrent(found)
		return found
	}

	// Keep current only if still responding.
	d.mu.RLock()
	curr := d.current
	d.mu.RUnlock()
	if curr != nil && d.verifyInstance(curr.Port, curr.CSRFToken) {
		return curr
	}
	d.setCurrent(nil)
	return nil
}

func (d *Discoverer) setCurrent(next *Upstream) {
	d.mu.Lock()
	changed := (d.current == nil) != (next == nil) ||
		(d.current != nil && next != nil &&
			(d.current.Port != next.Port || d.current.CSRFToken != next.CSRFToken || d.current.PID != next.PID))
	d.current = next
	cb := d.onChange
	d.mu.Unlock()

	if changed {
		if next != nil {
			log.Printf("[agy-lan] connected to Antigravity %s (pid=%d port=%d)", next.Version, next.PID, next.Port)
		} else {
			log.Printf("[agy-lan] waiting for Antigravity desktop instance...")
		}
		if cb != nil {
			cb(next)
		}
	}
}

type daemonCandidate struct {
	path    string
	rank    int
	isHub   bool
	modTime time.Time
}

func (d *Discoverer) scanDaemonFiles() *Upstream {
	var cands []daemonCandidate
	for rank, dir := range d.daemonDirs {
		for _, pattern := range []string{"hub_*.json", "ls_*.json"} {
			matches, err := filepath.Glob(filepath.Join(dir, pattern))
			if err != nil {
				continue
			}
			for _, m := range matches {
				info, err := os.Stat(m)
				if err != nil || info.IsDir() {
					continue
				}
				cands = append(cands, daemonCandidate{
					path:    m,
					rank:    rank,
					isHub:   strings.HasPrefix(filepath.Base(m), "hub_"),
					modTime: info.ModTime(),
				})
			}
		}
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].rank != cands[j].rank {
			return cands[i].rank < cands[j].rank
		}
		if cands[i].isHub != cands[j].isHub {
			return cands[i].isHub
		}
		return cands[i].modTime.After(cands[j].modTime)
	})

	for _, c := range cands {
		raw, err := os.ReadFile(c.path)
		if err != nil {
			continue
		}
		var df daemonFile
		if err := json.Unmarshal(raw, &df); err != nil {
			continue
		}
		if df.HTTPSPort <= 0 || df.HTTPSPort > 65535 {
			continue
		}
		if d.verifyInstance(df.HTTPSPort, df.CSRFToken) {
			return &Upstream{
				PID:       df.PID,
				Port:      df.HTTPSPort,
				CSRFToken: df.CSRFToken,
				Version:   df.LSVersion,
				Source:    filepath.Base(c.path),
			}
		}
	}
	return nil
}

func (d *Discoverer) verifyInstance(port int, token string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	// Verify both RPC health and Web UI serving on the HTTPS port.
	rpcURL := fmt.Sprintf("https://127.0.0.1:%d/exa.language_server_pb.LanguageServerService/GetStatus", port)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rpcURL, bytes.NewBufferString("{}"))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	if token != "" {
		req.Header.Set("x-codeium-csrf-token", token)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}

	uiReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", port), nil)
	if err != nil {
		return false
	}
	uiResp, err := d.client.Do(uiReq)
	if err != nil {
		return false
	}
	head, _ := io.ReadAll(io.LimitReader(uiResp.Body, 4096))
	_ = uiResp.Body.Close()
	return uiResp.StatusCode == http.StatusOK && bytes.Contains(head, []byte("__APP_CONFIG__"))
}
