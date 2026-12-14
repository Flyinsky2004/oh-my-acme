package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
	"github.com/Flyinsky2004/oh-my-acme/internal/store"
	"github.com/Flyinsky2004/oh-my-acme/internal/updater"
)

func withServerVersion(t *testing.T, version string) {
	t.Helper()
	previous := Version
	Version = version
	t.Cleanup(func() { Version = previous })
}

func agentDistTestFiles() map[string][]byte {
	installer := []byte("#!/bin/bash\necho install\n")
	amd64 := []byte("amd64-archive")
	arm64 := []byte("arm64-archive")
	manifest := fmt.Sprintf("%x  %s\n%x  %s\n%x  %s\n",
		sha256.Sum256(installer), updater.AgentInstallerName,
		sha256.Sum256(amd64), updater.AgentLinuxAMD64Name,
		sha256.Sum256(arm64), updater.AgentLinuxARM64Name)
	return map[string][]byte{
		updater.AgentInstallerName:  installer,
		updater.AgentChecksumsName:  []byte(manifest),
		updater.AgentLinuxAMD64Name: amd64,
		updater.AgentLinuxARM64Name: arm64,
	}
}

func installAgentDistFetch(t *testing.T, fetch func(context.Context, string) (map[string][]byte, error)) *int32 {
	t.Helper()
	var calls int32
	previous := fetchAgentReleaseFiles
	fetchAgentReleaseFiles = func(ctx context.Context, tag string) (map[string][]byte, error) {
		calls++
		return fetch(ctx, tag)
	}
	t.Cleanup(func() { fetchAgentReleaseFiles = previous })
	return &calls
}

// agentDistTestPin is the fake control-port pin that makes distribution
// available in tests; production always computes it from the server identity.
var agentDistTestPin = "sha256//" + strings.Repeat("A", 44)

func newAgentDistTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	return newAgentDistTestServerWithLog(t, cfg, slog.Default())
}

func newAgentDistTestServerWithLog(t *testing.T, cfg Config, log *slog.Logger) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, log: log, ctx: ctx, cancel: cancel, serverSPKIPin: agentDistTestPin}
	t.Cleanup(func() {
		cancel()
		s.wg.Wait()
	})
	return s
}

func writeAgentDistCache(t *testing.T, root, version string, files map[string][]byte) {
	t.Helper()
	dir := filepath.Join(root, version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentDistAvailableRequiresStableVersionAndPin(t *testing.T) {
	tests := []struct {
		name    string
		version string
		pin     string
		want    bool
	}{
		{"stable", "v1.2.3", agentDistTestPin, true},
		{"development", "dev", agentDistTestPin, false},
		{"prerelease", "v1.2.3-rc.1", agentDistTestPin, false},
		{"without v", "1.2.3", agentDistTestPin, false},
		{"leading zero", "v01.2.3", agentDistTestPin, false},
		{"empty version", "", agentDistTestPin, false},
		{"missing pin", "v1.2.3", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withServerVersion(t, tt.version)
			// The config flag is deliberately absent: availability must not
			// depend on the global default.
			s := &Server{cfg: Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "cache")}, serverSPKIPin: tt.pin}
			if got := s.agentDistAvailable(); got != tt.want {
				t.Fatalf("agentDistAvailable() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAgentDistDefaultSourceAndPerAgentChoice(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	root := filepath.Join(t.TempDir(), "cache")
	available := &Server{cfg: Config{AgentDistCacheDir: root}, serverSPKIPin: agentDistTestPin}
	if got := available.agentDistDefaultSource(); got != domain.DistSourceGitHub {
		t.Fatalf("default source without config = %q, want github", got)
	}
	available.cfg.AgentDistEnabled = true
	if got := available.agentDistDefaultSource(); got != domain.DistSourceServer {
		t.Fatalf("configured default source = %q, want server", got)
	}
	if got := available.effectiveAgentDistSource(&domain.Agent{DistSource: domain.DistSourceGitHub}); got != domain.DistSourceGitHub {
		t.Fatalf("explicit github source = %q", got)
	}
	if got := available.effectiveAgentDistSource(nil); got != domain.DistSourceServer {
		t.Fatalf("nil legacy agent source = %q, want the default", got)
	}
	if got := available.effectiveAgentDistSource(&domain.Agent{}); got != domain.DistSourceServer {
		t.Fatalf("empty legacy agent source = %q, want the default", got)
	}

	withServerVersion(t, "dev")
	available.cfg.AgentDistEnabled = true
	if got := available.agentDistDefaultSource(); got != domain.DistSourceGitHub {
		t.Fatalf("unavailable default source = %q, want github", got)
	}
	if got := available.effectiveAgentDistSource(&domain.Agent{DistSource: domain.DistSourceServer}); got != domain.DistSourceServer {
		t.Fatalf("explicit server source = %q", got)
	}
	if got := agentDistSourceLabel(domain.DistSourceServer); got != "本 Server 分发" {
		t.Fatalf("server label = %q", got)
	}
	if got := agentDistSourceLabel(domain.DistSourceGitHub); got != "GitHub" {
		t.Fatalf("github label = %q", got)
	}
}

func TestAgentDistHintExplainsUnavailability(t *testing.T) {
	withServerVersion(t, "dev")
	s := &Server{cfg: Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "cache")}, serverSPKIPin: agentDistTestPin}
	if got := s.agentDistHint(); !strings.Contains(got, "vX.Y.Z") {
		t.Fatalf("development hint = %q", got)
	}
	withServerVersion(t, "v1.2.3")
	unsafeRoot := filepath.Join(t.TempDir(), "cache")
	if err := os.Mkdir(unsafeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	unsafe := &Server{cfg: Config{AgentDistCacheDir: unsafeRoot}, serverSPKIPin: agentDistTestPin}
	if err := os.Chmod(unsafe.cfg.AgentDistCacheDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if got := unsafe.agentDistHint(); !strings.Contains(got, "缓存目录不安全") {
		t.Fatalf("unsafe root hint = %q", got)
	}
	noPin := &Server{cfg: Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "cache")}}
	if got := noPin.agentDistHint(); !strings.Contains(got, "安装命令") {
		t.Fatalf("missing pin hint = %q", got)
	}
	noPin.serverSPKIPin = agentDistTestPin
	if got := noPin.agentDistHint(); got != "" {
		t.Fatalf("available hint = %q, want empty", got)
	}
}

func TestAgentDistWantedFollowsConfigOrAnyServerAgent(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newAgentDistTestServer(t, Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "cache")})
	s.st = st
	if s.agentDistWanted() {
		t.Fatal("wanted without config or Agents")
	}
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["a1"] = &domain.Agent{ID: "a1", DistSource: domain.DistSourceGitHub}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s.agentDistWanted() {
		t.Fatal("wanted for a GitHub-only Agent")
	}
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["a1"].DistSource = domain.DistSourceServer
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !s.agentDistWanted() {
		t.Fatal("not wanted although an Agent uses server distribution")
	}
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["a1"].DistSource = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.cfg.AgentDistEnabled = true
	if !s.agentDistWanted() {
		t.Fatal("not wanted although the configured default is server")
	}
}

func TestAgentDistWantedFollowsConsumableServerToken(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newAgentDistTestServer(t, Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "cache")})
	s.st = st
	setToken := func(token *domain.TokenRecord) {
		t.Helper()
		if err := st.WithState(true, func(state *domain.State) error {
			state.Tokens[token.Token] = token
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if s.agentDistWanted() {
		t.Fatal("wanted without any use")
	}
	setToken(&domain.TokenRecord{Token: "github", DistSource: domain.DistSourceGitHub})
	if s.agentDistWanted() {
		t.Fatal("wanted for a GitHub token")
	}
	setToken(&domain.TokenRecord{Token: "used", DistSource: domain.DistSourceServer, UsedAt: time.Now()})
	if s.agentDistWanted() {
		t.Fatal("wanted for a used token")
	}
	setToken(&domain.TokenRecord{Token: "expired", DistSource: domain.DistSourceServer, ExpiresAt: time.Now().Add(-time.Minute)})
	if s.agentDistWanted() {
		t.Fatal("wanted for an expired token")
	}
	setToken(&domain.TokenRecord{Token: "valid", DistSource: domain.DistSourceServer, ExpiresAt: time.Now().Add(time.Minute)})
	if !s.agentDistWanted() {
		t.Fatal("not wanted although a consumable server token exists")
	}
	setToken(&domain.TokenRecord{Token: "valid", DistSource: domain.DistSourceServer, ExpiresAt: time.Now().Add(time.Minute), UsedAt: time.Now()})
	if s.agentDistWanted() {
		t.Fatal("wanted after the last server token was consumed")
	}
}

func TestAgentDistRouteInactiveWithoutUse(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	files := agentDistTestFiles()
	request := func(s *Server, version string) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/agent-dist/"+version+"/"+updater.AgentInstallerName, nil)
		rw := httptest.NewRecorder()
		s.ControlHandler().ServeHTTP(rw, r)
		return rw.Code
	}
	noFetch := func(t *testing.T) *int32 {
		t.Helper()
		return installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
			t.Fatal("inactive route must not fetch")
			return nil, nil
		})
	}

	t.Run("incomplete cache", func(t *testing.T) {
		calls := noFetch(t)
		s := newAgentDistTestServer(t, Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "cache")})
		if got := request(s, "v1.2.3"); got != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", got)
		}
		if *calls != 0 {
			t.Fatalf("fetches = %d, want 0", *calls)
		}
	})
	t.Run("complete cache", func(t *testing.T) {
		calls := noFetch(t)
		root := filepath.Join(t.TempDir(), "cache")
		writeAgentDistCache(t, root, "v1.2.3", files)
		s := newAgentDistTestServer(t, Config{AgentDistCacheDir: root})
		if got := request(s, "v1.2.3"); got != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", got)
		}
		if *calls != 0 {
			t.Fatalf("fetches = %d, want 0", *calls)
		}
	})
	t.Run("active with server token", func(t *testing.T) {
		calls := noFetch(t)
		root := filepath.Join(t.TempDir(), "cache")
		writeAgentDistCache(t, root, "v1.2.3", files)
		st, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WithState(true, func(state *domain.State) error {
			state.Tokens["valid"] = &domain.TokenRecord{
				Token: "valid", DistSource: domain.DistSourceServer, ExpiresAt: time.Now().Add(time.Minute),
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		s := newAgentDistTestServer(t, Config{AgentDistCacheDir: root})
		s.st = st
		if got := request(s, "v1.2.3"); got != http.StatusOK {
			t.Fatalf("status = %d, want 200", got)
		}
		if *calls != 0 {
			t.Fatalf("fetches = %d, want 0", *calls)
		}
	})
}

func TestAgentDistOwnedByEUID(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !agentDistOwnedByEUID(info) {
		t.Fatal("the current user's directory was not trusted")
	}
}

func TestAgentDistRoot(t *testing.T) {
	if got := (&Server{cfg: Config{DataDir: "/data"}}).agentDistRoot(); got != filepath.Join("/data", "agent-dist") {
		t.Fatalf("default root = %q", got)
	}
	if got := (&Server{cfg: Config{DataDir: "/data", AgentDistCacheDir: "/cache"}}).agentDistRoot(); got != "/cache" {
		t.Fatalf("override root = %q", got)
	}
}

func TestAgentDistEnsureCachesFilesOnce(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	root := filepath.Join(t.TempDir(), "cache")
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
	files := agentDistTestFiles()
	calls := installAgentDistFetch(t, func(_ context.Context, tag string) (map[string][]byte, error) {
		if tag != "v1.2.3" {
			t.Fatalf("tag = %q", tag)
		}
		return files, nil
	})
	if err := s.agentDistEnsure(context.Background(), "v1.2.3"); err != nil {
		t.Fatalf("agentDistEnsure() error = %v", err)
	}
	if *calls != 1 {
		t.Fatalf("fetches = %d, want 1", *calls)
	}
	if !s.agentDistComplete("v1.2.3") {
		t.Fatal("cache is incomplete after a successful fetch")
	}
	for name, want := range files {
		path := filepath.Join(root, "v1.2.3", name)
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s content mismatch", name)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %#o, want 0600", name, info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "v1.2.3" {
		t.Fatalf("cache root entries = %v, want only the version directory", entries)
	}
	dirInfo, err := os.Stat(filepath.Join(root, "v1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("version directory mode = %#o, want 0700", dirInfo.Mode().Perm())
	}
	if err := s.agentDistEnsure(context.Background(), "v1.2.3"); err != nil {
		t.Fatalf("second agentDistEnsure() error = %v", err)
	}
	if *calls != 1 {
		t.Fatalf("fetches after complete cache = %d, want 1", *calls)
	}
}

func TestAgentDistEnsureReplacesIncompleteCache(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	root := t.TempDir()
	stale := filepath.Join(root, "v1.2.3")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "stale.txt"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
	files := agentDistTestFiles()
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) { return files, nil })
	if err := s.agentDistEnsure(context.Background(), "v1.2.3"); err != nil {
		t.Fatalf("agentDistEnsure() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stale, "stale.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale file survived cache replacement: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(stale, updater.AgentInstallerName)); err != nil || !bytes.Equal(got, files[updater.AgentInstallerName]) {
		t.Fatalf("installer not replaced: %v", err)
	}
}

func TestAgentDistEnsureRejectsInvalidTag(t *testing.T) {
	calls := installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		t.Fatal("fetch must not be called")
		return nil, nil
	})
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: t.TempDir()})
	for _, tag := range []string{"dev", "v1.2.3-rc.1", "1.2.3", "../v1.2.3", "v01.2.3", ""} {
		if err := s.agentDistEnsure(context.Background(), tag); err == nil {
			t.Fatalf("agentDistEnsure() accepted tag %q", tag)
		}
	}
	if *calls != 0 {
		t.Fatalf("fetches = %d, want 0", *calls)
	}
}

func TestAgentDistEnsureSingleFlightAndWaiterContext(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	root := t.TempDir()
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
	files := agentDistTestFiles()
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	calls := installAgentDistFetch(t, func(ctx context.Context, _ string) (map[string][]byte, error) {
		started <- struct{}{}
		select {
		case <-release:
			return files, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.agentDistEnsure(context.Background(), "v1.2.3")
		}()
	}
	<-started
	waiterCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := s.agentDistEnsure(waiterCtx, "v1.2.3"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter error = %v, want its own deadline", err)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("shared fetch error = %v", err)
		}
	}
	if *calls != 1 {
		t.Fatalf("fetches = %d, want one shared fetch", *calls)
	}
}

func TestAgentDistRouteServesAllowlistedFiles(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	root := t.TempDir()
	files := agentDistTestFiles()
	writeAgentDistCache(t, root, "v1.2.3", files)
	var fetches int32
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		fetches++
		return files, nil
	})
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
	handler := s.ControlHandler()
	tests := []struct {
		name        string
		file        string
		contentType string
	}{
		{updater.AgentInstallerName, updater.AgentInstallerName, "text/plain; charset=utf-8"},
		{updater.AgentChecksumsName, updater.AgentChecksumsName, "text/plain; charset=utf-8"},
		{updater.AgentLinuxAMD64Name, updater.AgentLinuxAMD64Name, "application/gzip"},
		{updater.AgentLinuxARM64Name, updater.AgentLinuxARM64Name, "application/gzip"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/agent-dist/v1.2.3/"+tt.file, nil)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			if !bytes.Equal(recorder.Body.Bytes(), files[tt.file]) {
				t.Fatalf("body mismatch for %s", tt.file)
			}
			if got := recorder.Header().Get("Content-Type"); got != tt.contentType {
				t.Fatalf("Content-Type = %q, want %q", got, tt.contentType)
			}
			if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q", got)
			}
			if got := recorder.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
				t.Fatalf("Cache-Control = %q", got)
			}
		})
	}
	head := httptest.NewRequest(http.MethodHead, "/agent-dist/v1.2.3/"+updater.AgentInstallerName, nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, head)
	if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
		t.Fatalf("HEAD = %d with %d body bytes", recorder.Code, recorder.Body.Len())
	}
	if fetches != 0 {
		t.Fatalf("complete cache caused %d fetches", fetches)
	}
}

func TestAgentDistRouteRejectsDisallowedRequests(t *testing.T) {
	files := agentDistTestFiles()
	tests := []struct {
		name    string
		pin     string
		version string
		path    string
	}{
		{"missing pin", "", "v1.2.3", "/agent-dist/v1.2.3/install-agent.sh"},
		{"development version", agentDistTestPin, "dev", "/agent-dist/v1.2.3/install-agent.sh"},
		{"prerelease version", agentDistTestPin, "v1.2.3", "/agent-dist/v1.2.3-rc.1/install-agent.sh"},
		{"version without v", agentDistTestPin, "v1.2.3", "/agent-dist/1.2.3/install-agent.sh"},
		{"version leading zero", agentDistTestPin, "v1.2.3", "/agent-dist/v01.2.3/install-agent.sh"},
		{"server archive", agentDistTestPin, "v1.2.3", "/agent-dist/v1.2.3/oh-my-acme-server_linux_amd64.tar.gz"},
		{"installer variant", agentDistTestPin, "v1.2.3", "/agent-dist/v1.2.3/install-server.sh"},
		{"arbitrary file", agentDistTestPin, "v1.2.3", "/agent-dist/v1.2.3/config.json"},
		{"checksum suffix", agentDistTestPin, "v1.2.3", "/agent-dist/v1.2.3/checksums.txt.bak"},
		{"traversal segment", agentDistTestPin, "v1.2.3", "/agent-dist/%2e%2e/checksums.txt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withServerVersion(t, tt.version)
			root := t.TempDir()
			writeAgentDistCache(t, root, "v1.2.3", files)
			calls := installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
				t.Fatal("fetch must not be called for a rejected request")
				return nil, nil
			})
			s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
			s.serverSPKIPin = tt.pin
			request := httptest.NewRequest(http.MethodGet, tt.path, nil)
			recorder := httptest.NewRecorder()
			s.ControlHandler().ServeHTTP(recorder, request)
			if recorder.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", recorder.Code)
			}
			if *calls != 0 {
				t.Fatalf("fetches = %d, want 0", *calls)
			}
		})
	}
}

func TestAgentDistRouteFetchFailureReturnsFixed502(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		return nil, errors.New("github unavailable")
	})
	s := newAgentDistTestServerWithLog(t, Config{AgentDistEnabled: true, AgentDistCacheDir: t.TempDir()}, log)
	request := httptest.NewRequest(http.MethodGet, "/agent-dist/v1.2.3/install-agent.sh", nil)
	recorder := httptest.NewRecorder()
	s.ControlHandler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", recorder.Code)
	}
	if got := strings.TrimSpace(recorder.Body.String()); got != "agent distribution unavailable" {
		t.Fatalf("body = %q", got)
	}
	if !strings.Contains(logs.String(), "v1.2.3") || !strings.Contains(logs.String(), "github unavailable") {
		t.Fatalf("log = %q, want version and error", logs.String())
	}
}

func TestAgentDistRouteFetchesMissingVersion(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	root := t.TempDir()
	files := agentDistTestFiles()
	calls := installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		return files, nil
	})
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
	request := httptest.NewRequest(http.MethodGet, "/agent-dist/v1.2.3/"+updater.AgentInstallerName, nil)
	recorder := httptest.NewRecorder()
	s.ControlHandler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if *calls != 1 {
		t.Fatalf("fetches = %d, want 1", *calls)
	}
	if !s.agentDistComplete("v1.2.3") {
		t.Fatal("route did not complete the cache")
	}
}

func TestNewComputesServerSPKIPin(t *testing.T) {
	withServerVersion(t, "dev")
	ca, err := pki.NewCA("distribution-test")
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := ca.SignServerClientIdentity()
	if err != nil {
		t.Fatal(err)
	}
	serverIdentity, err := ca.SignServerIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := New(Config{DataDir: t.TempDir()}, log, st, ca, clientCert, serverIdentity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	if !strings.HasPrefix(s.serverSPKIPin, "sha256//") {
		t.Fatalf("pin = %q", s.serverSPKIPin)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s.serverSPKIPin, "sha256//"))
	if err != nil || len(decoded) != sha256.Size {
		t.Fatalf("pin payload = %d bytes, err=%v", len(decoded), err)
	}
	der, err := x509.MarshalPKIXPublicKey(serverIdentity.Cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	if !bytes.Equal(decoded, sum[:]) {
		t.Fatal("pin does not match the control identity public key")
	}
	if spkiPin(nil) != "" {
		t.Fatal("spkiPin(nil) is not empty")
	}
}

func TestAgentInstallCommandUsesServerDistribution(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	srv := newInstallCommandTestServer(t, "203.0.113.1")
	srv.cfg.AgentDistEnabled = true
	srv.serverSPKIPin = agentDistTestPin

	// The legacy wrappers follow the configured default (server here).
	withSudo := srv.AgentInstallCommandWithSudo("agent1", "tok", true)
	withoutSudo := srv.AgentInstallCommandWithSudo("agent1", "tok", false)
	if got := strings.TrimPrefix(withSudo, "sudo "); got != withoutSudo {
		t.Fatalf("commands differ by more than the sudo prefix")
	}
	if got := srv.AgentInstallCommandWithSource("agent1", "tok", domain.DistSourceServer, true); got != withSudo {
		t.Fatal("explicit server source differs from the configured default")
	}
	base := "https://203.0.113.1:9444/agent-dist/v1.2.3"
	for _, want := range []string{
		shellQuote(base + "/install-agent.sh"),
		shellQuote(base + "/checksums.txt"),
		"-dist-base " + shellQuote(base),
		"-dist-pin " + shellQuote(srv.serverSPKIPin),
		"-version 'v1.2.3'",
	} {
		if !strings.Contains(withSudo, want) {
			t.Fatalf("install command is missing %q: %s", want, withSudo)
		}
	}
	for _, unwanted := range []string{"github.com", "raw.githubusercontent.com"} {
		if strings.Contains(withSudo, unwanted) {
			t.Fatalf("distribution command still references %q: %s", unwanted, withSudo)
		}
	}
}

func TestAgentInstallCommandSourceFallsBackToGitHub(t *testing.T) {
	tests := []struct {
		name    string
		version string
		enabled bool
		pin     string
		source  string
		wantURL string
	}{
		{"default github", "v1.2.3", false, agentDistTestPin, "", "https://github.com/Flyinsky2004/oh-my-acme/releases/download/v1.2.3/install-agent.sh"},
		{"default server without pin", "v1.2.3", true, "", "", "https://github.com/Flyinsky2004/oh-my-acme/releases/download/v1.2.3/install-agent.sh"},
		{"explicit github overrides server default", "v1.2.3", true, agentDistTestPin, domain.DistSourceGitHub, "https://github.com/Flyinsky2004/oh-my-acme/releases/download/v1.2.3/install-agent.sh"},
		{"dev build with server source", "dev", true, agentDistTestPin, domain.DistSourceServer, "https://raw.githubusercontent.com/Flyinsky2004/oh-my-acme/main/agent/install.sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withServerVersion(t, tt.version)
			srv := newInstallCommandTestServer(t, "203.0.113.1")
			srv.cfg.AgentDistEnabled = tt.enabled
			srv.serverSPKIPin = tt.pin
			command := srv.AgentInstallCommandWithSource("agent1", "tok", tt.source, true)
			if !strings.Contains(command, tt.wantURL) {
				t.Fatalf("installer URL is not %q: %s", tt.wantURL, command)
			}
			if strings.Contains(command, "-dist-base") || strings.Contains(command, "-dist-pin") {
				t.Fatalf("GitHub fallback carries distribution flags: %s", command)
			}
		})
	}
}

// TestAgentInstallCommandDistributionBootstrap proves the generated bootstrap
// pins the control-port key, uses only the Server URLs, and still forwards the
// installer flags after three positional arguments.
func TestAgentInstallCommandDistributionBootstrap(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithState(true, func(state *domain.State) error {
		state.Config.ServerHost = "203.0.113.1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	installer := "#!/bin/bash\nset -eu\nprintf '%s\\0' \"$@\" > \"$OMA_CAPTURE\"\n"
	installerPath := filepath.Join(dir, "fixture.sh")
	if err := os.WriteFile(installerPath, []byte(installer), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(installer))
	hash := hex.EncodeToString(sum[:])
	scripts := map[string]string{
		"mktemp":    "#!/bin/bash\nset -eu\n[ \"$1\" = -d ]\n[ \"$2\" = /tmp/oh-my-acme-agent.XXXXXXXX ]\nmkdir -m 700 \"$OMA_STAGE\"\nprintf '%s\\n' \"$OMA_STAGE\"\n",
		"sha256sum": "#!/bin/bash\nprintf '%s  %s\\n' \"$OMA_HASH\" \"$1\"\n",
		"curl": `#!/bin/bash
set -eu
out=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --proto|--proto-redir) [ "$2" = '=https' ]; shift 2 ;;
    --max-redirs) [ "$2" = 0 ]; shift 2 ;;
    --pinnedpubkey) printf '%s\n' "$2" >> "$OMA_PINS"; shift 2 ;;
    -k|-fsSL) shift ;;
    -o) out="$2"; shift 2 ;;
    *) url="$1"; shift ;;
  esac
done
printf '%s\n' "$url" >> "$OMA_URLS"
case "$url" in
  */checksums.txt) printf '%s  install-agent.sh\n' "$OMA_HASH" > "$out" ;;
  *) cp "$OMA_INSTALLER" "$out" ;;
esac
`,
	}
	mockBin := filepath.Join(dir, "mock-bin")
	if err := os.Mkdir(mockBin, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(mockBin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	capture := filepath.Join(dir, "arguments")
	stage := filepath.Join(dir, "private-stage")
	urls := filepath.Join(dir, "urls")
	pins := filepath.Join(dir, "pins")
	srv := &Server{
		cfg: Config{
			ControlPort:       9444,
			AgentDistEnabled:  true,
			AgentDistCacheDir: filepath.Join(dir, "agent-dist"),
		},
		st:            st,
		serverLeafFP:  "SHA256:" + strings.Repeat("a", 64),
		serverSPKIPin: "sha256//" + strings.Repeat("B", 44),
	}
	command := srv.AgentInstallCommandWithSudo("agent1", "tok", false)
	cmd := exec.Command("bash", "-c", command)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"OMA_INSTALLER="+installerPath, "OMA_CAPTURE="+capture,
		"OMA_STAGE="+stage, "OMA_HASH="+hash, "OMA_URLS="+urls, "OMA_PINS="+pins)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("distribution bootstrap failed: %v, %s", err, out)
	}
	if strings.Contains(string(out), srv.serverSPKIPin) {
		t.Fatalf("bootstrap echoed the pin: %s", out)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("stage not removed: %v", err)
	}
	base := "https://203.0.113.1:9444/agent-dist/v1.2.3"
	downloaded, err := os.ReadFile(urls)
	if err != nil {
		t.Fatal(err)
	}
	wantURLs := base + "/install-agent.sh\n" + base + "/checksums.txt\n"
	if string(downloaded) != wantURLs {
		t.Fatalf("downloaded URLs = %q, want %q", downloaded, wantURLs)
	}
	pinBytes, err := os.ReadFile(pins)
	if err != nil {
		t.Fatal(err)
	}
	if string(pinBytes) != srv.serverSPKIPin+"\n"+srv.serverSPKIPin+"\n" {
		t.Fatalf("curl pins = %q", pinBytes)
	}
	args, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(args), "\x00"), "\x00")
	want := []string{
		"-server", "https://203.0.113.1:9444", "-token", "tok",
		"-ca-fingerprint", srv.serverLeafFP, "-name", "agent1", "-port", "9123",
		"-version", "v1.2.3", "-dist-base", base, "-dist-pin", srv.serverSPKIPin,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("installer arguments = %#v, want %#v", got, want)
	}
}

func TestUpdateAgentRequiresDistributionBeforeSignaling(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	st := newAgentUpdatesStore(t)
	pool := x509.NewCertPool()
	fake := newAgentUpdatesFake(t, pool, "agent", "1.0.0", "linux", "amd64")
	fake.mu.Lock()
	fake.rejectUpdate = true
	fake.mu.Unlock()
	addAgentUpdatesAgent(t, st, agentUpdatesRegisteredAgent(t, fake, "1.0.0"))
	srv := newAgentUpdatesTestServer(t, st, pool)
	srv.cfg = Config{AgentDistEnabled: true, DataDir: filepath.Join(t.TempDir(), "data")}
	srv.serverSPKIPin = agentDistTestPin
	files := agentDistTestFiles()
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) { return files, nil })

	err := srv.updateAgent(context.Background(), "agent", "v2.0.0")
	if err == nil || !strings.Contains(err.Error(), "agent rejected update") {
		t.Fatalf("updateAgent() error = %v, want the update request to be sent", err)
	}
	if updates := fake.updateVersions(); len(updates) != 1 || updates[0] != "v2.0.0" {
		t.Fatalf("updates = %v, want one v2.0.0", updates)
	}
	sum := sha256.Sum256(files[updater.AgentLinuxAMD64Name])
	wantDigest := hex.EncodeToString(sum[:])
	if digests := fake.updateArchiveDigests(); len(digests) != 1 || digests[0] != wantDigest {
		t.Fatalf("archive digests = %v, want [%s]", digests, wantDigest)
	}
	if !srv.agentDistComplete("v2.0.0") {
		t.Fatal("updateAgent() signaled the Agent before caching the version")
	}
}

func TestUpdateAgentDistributionDigestMissingPlatformSkipsSignal(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	st := newAgentUpdatesStore(t)
	pool := x509.NewCertPool()
	fake := newAgentUpdatesFake(t, pool, "agent", "1.0.0", "linux", "amd64")
	addAgentUpdatesAgent(t, st, agentUpdatesRegisteredAgent(t, fake, "1.0.0"))
	srv := newAgentUpdatesTestServer(t, st, pool)
	srv.cfg = Config{AgentDistEnabled: true, DataDir: filepath.Join(t.TempDir(), "data")}
	srv.serverSPKIPin = agentDistTestPin
	files := agentDistTestFiles()
	installer := files[updater.AgentInstallerName]
	arm64 := files[updater.AgentLinuxARM64Name]
	manifest := fmt.Sprintf("%x  %s\n%x  %s\n",
		sha256.Sum256(installer), updater.AgentInstallerName,
		sha256.Sum256(arm64), updater.AgentLinuxARM64Name)
	files[updater.AgentChecksumsName] = []byte(manifest)
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) { return files, nil })

	err := srv.updateAgent(context.Background(), "agent", "v2.0.0")
	if err == nil || !strings.Contains(err.Error(), "prepare agent distribution digest for v2.0.0") {
		t.Fatalf("updateAgent() error = %v", err)
	}
	if updates := fake.updateVersions(); len(updates) != 0 {
		t.Fatalf("updates = %v, want none", updates)
	}
}

func TestUpdateAgentDistributionFailureSkipsSignal(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	st := newAgentUpdatesStore(t)
	pool := x509.NewCertPool()
	fake := newAgentUpdatesFake(t, pool, "agent", "1.0.0", "linux", "amd64")
	addAgentUpdatesAgent(t, st, agentUpdatesRegisteredAgent(t, fake, "1.0.0"))
	srv := newAgentUpdatesTestServer(t, st, pool)
	srv.cfg = Config{AgentDistEnabled: true, DataDir: filepath.Join(t.TempDir(), "data")}
	srv.serverSPKIPin = agentDistTestPin
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		return nil, errors.New("github unavailable")
	})

	err := srv.updateAgent(context.Background(), "agent", "v2.0.0")
	if err == nil || !strings.Contains(err.Error(), "prepare agent distribution for v2.0.0") {
		t.Fatalf("updateAgent() error = %v", err)
	}
	if updates := fake.updateVersions(); len(updates) != 0 {
		t.Fatalf("updates = %v, want none", updates)
	}
}

func TestUpdateAgentGitHubSourceSkipsCacheAndDigest(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	st := newAgentUpdatesStore(t)
	pool := x509.NewCertPool()
	fake := newAgentUpdatesFake(t, pool, "agent", "1.0.0", "linux", "amd64")
	fake.mu.Lock()
	fake.rejectUpdate = true
	fake.mu.Unlock()
	agent := agentUpdatesRegisteredAgent(t, fake, "1.0.0")
	agent.DistSource = domain.DistSourceGitHub
	addAgentUpdatesAgent(t, st, agent)
	srv := newAgentUpdatesTestServer(t, st, pool)
	// The configured default is server, but this Agent explicitly chose GitHub.
	srv.cfg = Config{AgentDistEnabled: true, DataDir: filepath.Join(t.TempDir(), "data")}
	srv.serverSPKIPin = agentDistTestPin
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		t.Fatal("GitHub-source update must not prefetch the distribution cache")
		return nil, nil
	})

	err := srv.updateAgent(context.Background(), "agent", "v2.0.0")
	if err == nil || !strings.Contains(err.Error(), "agent rejected update") {
		t.Fatalf("updateAgent() error = %v, want the update request to be sent", err)
	}
	if updates := fake.updateVersions(); len(updates) != 1 || updates[0] != "v2.0.0" {
		t.Fatalf("updates = %v, want one v2.0.0", updates)
	}
	if digests := fake.updateArchiveDigests(); len(digests) != 1 || digests[0] != "" {
		t.Fatalf("archive digests = %v, want one empty value", digests)
	}
	if srv.agentDistComplete("v2.0.0") {
		t.Fatal("GitHub-source update materialized the distribution cache")
	}
}

func TestUpdateAgentServerSourceRequiresAvailableDistribution(t *testing.T) {
	withServerVersion(t, "dev")
	st := newAgentUpdatesStore(t)
	pool := x509.NewCertPool()
	fake := newAgentUpdatesFake(t, pool, "agent", "1.0.0", "linux", "amd64")
	agent := agentUpdatesRegisteredAgent(t, fake, "1.0.0")
	agent.DistSource = domain.DistSourceServer
	addAgentUpdatesAgent(t, st, agent)
	srv := newAgentUpdatesTestServer(t, st, pool)
	srv.cfg = Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "agent-dist")}
	srv.serverSPKIPin = agentDistTestPin
	installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		t.Fatal("unavailable distribution must not fetch")
		return nil, nil
	})

	err := srv.updateAgent(context.Background(), "agent", "v2.0.0")
	if err == nil || !strings.Contains(err.Error(), "server distribution is not available") {
		t.Fatalf("updateAgent() error = %v", err)
	}
	if updates := fake.updateVersions(); len(updates) != 0 {
		t.Fatalf("updates = %v, want none", updates)
	}
}

func TestAgentDistRouteFetchesOnlyRunningVersion(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	files := agentDistTestFiles()
	tests := []struct {
		name       string
		version    string
		complete   bool
		wantStatus int
		wantCalls  int32
	}{
		{"running version fetches", "v1.2.3", false, http.StatusOK, 1},
		{"other version incomplete", "v9.9.9", false, http.StatusNotFound, 0},
		{"other version complete", "v9.9.9", true, http.StatusOK, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cache")
			if tt.complete {
				writeAgentDistCache(t, root, tt.version, files)
			}
			calls := installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
				return files, nil
			})
			s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
			request := httptest.NewRequest(http.MethodGet, "/agent-dist/"+tt.version+"/"+updater.AgentInstallerName, nil)
			recorder := httptest.NewRecorder()
			s.ControlHandler().ServeHTTP(recorder, request)
			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
			if *calls != tt.wantCalls {
				t.Fatalf("fetches = %d, want %d", *calls, tt.wantCalls)
			}
		})
	}
}

func TestAgentDistRouteFetchCooldown(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	previous := agentDistRouteRetryAfter
	agentDistRouteRetryAfter = time.Minute
	t.Cleanup(func() { agentDistRouteRetryAfter = previous })
	calls := installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
		return nil, errors.New("github unavailable")
	})
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: t.TempDir()})
	handler := s.ControlHandler()
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest(http.MethodGet, "/agent-dist/v1.2.3/"+updater.AgentInstallerName, nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadGateway {
			t.Fatalf("request %d status = %d, want 502", i, recorder.Code)
		}
	}
	if *calls != 1 {
		t.Fatalf("fetches during cooldown = %d, want 1", *calls)
	}
	agentDistRouteRetryAfter = 0
	request := httptest.NewRequest(http.MethodGet, "/agent-dist/v1.2.3/"+updater.AgentInstallerName, nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("post-cooldown status = %d, want 502", recorder.Code)
	}
	if *calls != 2 {
		t.Fatalf("fetches after cooldown = %d, want 2", *calls)
	}
}

// A request that disconnects only stops waiting; the lifecycle fetch keeps
// running and its eventual success must not be hidden behind a route cooldown.
func TestAgentDistRouteCallerCancellationDoesNotCooldown(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	previous := agentDistRouteRetryAfter
	agentDistRouteRetryAfter = time.Minute
	t.Cleanup(func() { agentDistRouteRetryAfter = previous })
	files := agentDistTestFiles()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	installAgentDistFetch(t, func(ctx context.Context, _ string) (map[string][]byte, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return files, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: t.TempDir()})
	requestCtx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/agent-dist/v1.2.3/"+updater.AgentInstallerName, nil).WithContext(requestCtx)
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		s.ControlHandler().ServeHTTP(recorder, request)
		close(done)
	}()
	<-started
	cancel()
	<-done
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("canceled request status = %d, want 502", recorder.Code)
	}
	if s.agentDistRouteRetryBlocked("v1.2.3") {
		t.Fatal("caller cancellation recorded a route cooldown")
	}
	close(release)
	if err := s.agentDistEnsure(context.Background(), "v1.2.3"); err != nil {
		t.Fatalf("shared fetch after cancellation: %v", err)
	}
	if !s.agentDistComplete("v1.2.3") {
		t.Fatal("shared fetch did not complete after cancellation")
	}
}

func TestAgentDistEnsureFetchSurvivesCallerCancellation(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	files := agentDistTestFiles()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	calls := installAgentDistFetch(t, func(ctx context.Context, _ string) (map[string][]byte, error) {
		started <- struct{}{}
		select {
		case <-release:
			return files, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: t.TempDir()})

	starterCtx, cancelStarter := context.WithCancel(context.Background())
	starterErr := make(chan error, 1)
	go func() { starterErr <- s.agentDistEnsure(starterCtx, "v1.2.3") }()
	<-started
	cancelStarter()
	if err := <-starterErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("starter error = %v, want its own cancellation", err)
	}

	waiterDone := make(chan error, 1)
	go func() { waiterDone <- s.agentDistEnsure(context.Background(), "v1.2.3") }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-waiterDone; err != nil {
		t.Fatalf("live waiter error = %v, want the shared success", err)
	}
	if *calls != 1 {
		t.Fatalf("fetches = %d, want one lifecycle fetch", *calls)
	}
	if !s.agentDistComplete("v1.2.3") {
		t.Fatal("cache incomplete after the shared fetch")
	}
}

func TestAgentDistAvailableFailsClosedOnUnsafeRoot(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	tests := []struct {
		name    string
		prepare func(t *testing.T, path string)
		want    bool
	}{
		{"missing root", func(*testing.T, string) {}, true},
		{"private root", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"root 0755", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"group writable root", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o775); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"world writable root", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o777); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"symlink root", func(t *testing.T, path string) {
			real := path + ".real"
			if err := os.Mkdir(real, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"root is a file", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("not a directory"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent-dist")
			tt.prepare(t, path)
			s := &Server{cfg: Config{AgentDistCacheDir: path}, serverSPKIPin: agentDistTestPin}
			if got := s.agentDistAvailable(); got != tt.want {
				t.Fatalf("agentDistAvailable() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAgentDistCacheRejectsUnsafeEntries(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	files := agentDistTestFiles()
	const version = "v9.9.9" // never the running version, so the route cannot fetch
	tests := []struct {
		name      string
		mutate    func(t *testing.T, root string)
		wantServe bool
	}{
		{"safe 0755/0644", func(t *testing.T, root string) {
			if err := os.Chmod(root, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(root, version), 0o755); err != nil {
				t.Fatal(err)
			}
			for name := range files {
				if err := os.Chmod(filepath.Join(root, version, name), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}, true},
		{"writable version directory", func(t *testing.T, root string) {
			if err := os.Chmod(filepath.Join(root, version), 0o777); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"symlinked version directory", func(t *testing.T, root string) {
			real := filepath.Join(filepath.Dir(root), "real-"+version)
			if err := os.Rename(filepath.Join(root, version), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(root, version)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"writable file", func(t *testing.T, root string) {
			if err := os.Chmod(filepath.Join(root, version, updater.AgentChecksumsName), 0o666); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"symlinked file", func(t *testing.T, root string) {
			external := filepath.Join(filepath.Dir(root), "external-checksums.txt")
			if err := os.WriteFile(external, files[updater.AgentChecksumsName], 0o600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(root, version, updater.AgentChecksumsName)
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(external, target); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"empty file", func(t *testing.T, root string) {
			if err := os.WriteFile(filepath.Join(root, version, updater.AgentInstallerName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cache")
			writeAgentDistCache(t, root, version, files)
			tt.mutate(t, root)
			calls := installAgentDistFetch(t, func(context.Context, string) (map[string][]byte, error) {
				t.Fatal("route fetch must not run for a non-running version")
				return nil, nil
			})
			s := newAgentDistTestServer(t, Config{AgentDistEnabled: true, AgentDistCacheDir: root})
			if got := s.agentDistComplete(version); got != tt.wantServe {
				t.Fatalf("agentDistComplete() = %v, want %v", got, tt.wantServe)
			}
			request := httptest.NewRequest(http.MethodGet, "/agent-dist/"+version+"/"+updater.AgentInstallerName, nil)
			recorder := httptest.NewRecorder()
			s.ControlHandler().ServeHTTP(recorder, request)
			wantStatus := http.StatusNotFound
			if tt.wantServe {
				wantStatus = http.StatusOK
			}
			if recorder.Code != wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, wantStatus)
			}
			if *calls != 0 {
				t.Fatalf("fetches = %d, want 0", *calls)
			}
		})
	}
}

func TestNewWarnsOnUnsafeDistributionCache(t *testing.T) {
	withServerVersion(t, "v1.2.3")
	ca, err := pki.NewCA("distribution-test")
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := ca.SignServerClientIdentity()
	if err != nil {
		t.Fatal(err)
	}
	serverIdentity, err := ca.SignServerIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "agent-dist")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	s, err := New(Config{DataDir: t.TempDir(), AgentDistEnabled: true, AgentDistCacheDir: root}, log, st, ca, clientCert, serverIdentity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	if s.agentDistAvailable() {
		t.Fatal("unsafe cache root did not disable distribution")
	}
	if !strings.Contains(logs.String(), "agent distribution disabled") {
		t.Fatalf("log = %q, want an unsafe-cache warning", logs.String())
	}
}
