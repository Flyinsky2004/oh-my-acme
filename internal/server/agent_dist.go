package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/updater"
)

// agentDistRouteRetryAfter bounds repeated route-triggered fetch failures for
// the running Server version so unauthenticated requests cannot hammer GitHub
// or the logs. It is a variable so tests can shorten it.
var agentDistRouteRetryAfter = 30 * time.Second

// agentDistFetchTimeout bounds one shared cache materialization.
const agentDistFetchTimeout = 5 * time.Minute

// stableReleaseTagPattern accepts only stable vMAJOR.MINOR.PATCH tags. The
// Server never distributes prerelease or development builds.
var stableReleaseTagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// agentDistFileNames is the exact set of official release files served by the
// optional distribution cache. Everything else is rejected before any fetch.
var agentDistFileNames = []string{
	updater.AgentInstallerName,
	updater.AgentChecksumsName,
	updater.AgentLinuxAMD64Name,
	updater.AgentLinuxARM64Name,
}

// fetchAgentReleaseFiles is a package-level seam for tests; production always
// uses the updater's fixed official GitHub source. Tests that replace this
// seam or the Version variable must not use t.Parallel.
var fetchAgentReleaseFiles = updater.FetchAgentReleaseFiles

// agentDistFetch tracks one in-flight cache materialization per version.
type agentDistFetch struct {
	done chan struct{}
	err  error
}

// agentDistAvailable reports whether this Server can distribute Agent release
// files at all: the running binary is a stable release, the cache root is a
// private real directory, and the control-port key pin is known. It fails
// closed and does not depend on any per-Agent choice.
func (s *Server) agentDistAvailable() bool {
	return stableReleaseTag(Version) && s.agentDistRootTrusted() && s.serverSPKIPin != ""
}

// agentDistDefaultSource is the source for Agents and tokens without an
// explicit choice. agent_dist_enabled is only this default, not a feature gate.
func (s *Server) agentDistDefaultSource() string {
	if s.cfg.AgentDistEnabled && s.agentDistAvailable() {
		return domain.DistSourceServer
	}
	return domain.DistSourceGitHub
}

// effectiveAgentDistSource resolves one Agent's download source. Legacy Agents
// have no explicit value and therefore follow the configured default.
func (s *Server) effectiveAgentDistSource(agent *domain.Agent) string {
	if agent != nil && (agent.DistSource == domain.DistSourceGitHub || agent.DistSource == domain.DistSourceServer) {
		return agent.DistSource
	}
	return s.agentDistDefaultSource()
}

// agentDistSourceLabel returns the user-facing name of a distribution source.
func agentDistSourceLabel(source string) string {
	if source == domain.DistSourceServer {
		return "本 Server 分发"
	}
	return "GitHub"
}

// agentDistHint explains why server distribution cannot be selected. It is
// empty when the capability is available.
func (s *Server) agentDistHint() string {
	if s.agentDistAvailable() {
		return ""
	}
	if !stableReleaseTag(Version) {
		return "当前 Server 不是 vX.Y.Z 正式版本，暂不支持服务端分发。"
	}
	if !s.agentDistRootTrusted() {
		return "Server 分发缓存目录不安全（需真实目录、属主为运行用户、组/其他用户不可写），请检查配置。"
	}
	return "无法生成服务端分发安装命令。"
}

// agentDistWanted reports whether the configured default, a registered Agent
// or a still-consumable registration token uses server distribution. Startup
// only prefetches and the public route only exists for a feature in use.
func (s *Server) agentDistWanted() bool {
	if s.cfg.AgentDistEnabled {
		return true
	}
	if s.st == nil {
		return false
	}
	state := s.st.State()
	for _, agent := range state.Agents {
		if s.effectiveAgentDistSource(agent) == domain.DistSourceServer {
			return true
		}
	}
	for _, token := range state.Tokens {
		if token != nil && token.DistSource == domain.DistSourceServer && token.TokenConsumable() {
			return true
		}
	}
	return false
}

// prefetchAgentDist warms the running version's cache without blocking the
// caller. It silently does nothing when distribution is unavailable.
func (s *Server) prefetchAgentDist() {
	if !s.agentDistAvailable() || s.ctx == nil {
		return
	}
	s.Go(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if err := s.agentDistEnsure(ctx, Version); err != nil && s.log != nil {
			s.log.Warn("agent distribution prefetch failed", "version", Version, "err", err)
		}
	})
}

func stableReleaseTag(tag string) bool {
	return stableReleaseTagPattern.MatchString(tag)
}

// agentDistRoot returns the cache root. Cache contents are derived public
// release data and are re-fetched after deletion.
func (s *Server) agentDistRoot() string {
	if s.cfg.AgentDistCacheDir != "" {
		return s.cfg.AgentDistCacheDir
	}
	return filepath.Join(s.cfg.DataDir, "agent-dist")
}

// agentDistRootTrusted accepts a missing root (created 0700 on first fetch) or
// a real directory that group and other users cannot write to.
func (s *Server) agentDistRootTrusted() bool {
	info, err := os.Lstat(s.agentDistRoot())
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	return agentDistTrustedDir(info)
}

func agentDistTrustedDir(info os.FileInfo) bool {
	return info.IsDir() && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o022 == 0 && agentDistOwnedByEUID(info)
}

// agentDistVersionDirTrusted requires an existing real, non-writable version
// directory. A missing directory is never complete.
func agentDistVersionDirTrusted(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return agentDistTrustedDir(info)
}

// agentDistTrustedFile requires a non-symlink regular file that group and
// other users cannot write to and that is not empty.
func agentDistTrustedFile(path string) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || info.Size() <= 0 || !agentDistOwnedByEUID(info) {
		return nil, false
	}
	return info, true
}

func agentDistAllowedFile(name string) bool {
	for _, candidate := range agentDistFileNames {
		if name == candidate {
			return true
		}
	}
	return false
}

// agentDistComplete reports whether every required file for one version is
// already cached and trusted. The tag is validated so it can never escape the
// cache root.
func (s *Server) agentDistComplete(tag string) bool {
	if !stableReleaseTag(tag) || !s.agentDistRootTrusted() {
		return false
	}
	versionDir := filepath.Join(s.agentDistRoot(), tag)
	if !agentDistVersionDirTrusted(versionDir) {
		return false
	}
	for _, name := range agentDistFileNames {
		if _, ok := agentDistTrustedFile(filepath.Join(versionDir, name)); !ok {
			return false
		}
	}
	return true
}

// agentDistEnsure materializes one version's official release files. The first
// caller starts one fetch under the Server lifecycle; every caller, including
// the starter, waits on its own context against the shared result.
func (s *Server) agentDistEnsure(ctx context.Context, tag string) error {
	if !stableReleaseTag(tag) {
		return fmt.Errorf("agent distribution requires a stable release tag")
	}
	if s.agentDistComplete(tag) {
		return nil
	}
	s.agentDistMu.Lock()
	if s.agentDistFetches == nil {
		s.agentDistFetches = make(map[string]*agentDistFetch)
	}
	if pending, ok := s.agentDistFetches[tag]; ok {
		s.agentDistMu.Unlock()
		return waitAgentDistFetch(ctx, pending)
	}
	pending := &agentDistFetch{done: make(chan struct{})}
	s.agentDistFetches[tag] = pending
	s.agentDistMu.Unlock()

	run := func(parent context.Context) {
		fetchCtx, cancel := context.WithTimeout(parent, agentDistFetchTimeout)
		defer cancel()
		pending.err = s.agentDistFetch(fetchCtx, tag)
		close(pending.done)
		s.agentDistMu.Lock()
		delete(s.agentDistFetches, tag)
		s.agentDistMu.Unlock()
	}
	if s.ctx == nil {
		// Directly constructed test servers have no lifecycle context.
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			run(context.Background())
		}()
	} else {
		s.Go(run)
	}
	return waitAgentDistFetch(ctx, pending)
}

func waitAgentDistFetch(ctx context.Context, pending *agentDistFetch) error {
	select {
	case <-pending.done:
		return pending.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// agentDistFetch downloads one version once and publishes it with an atomic
// directory rename. Files are written 0600 into a 0700 staging directory so a
// partially written cache is never served.
func (s *Server) agentDistFetch(ctx context.Context, tag string) error {
	if !s.agentDistRootTrusted() {
		return errors.New("agent distribution cache directory is not a private real directory")
	}
	files, err := fetchAgentReleaseFiles(ctx, tag)
	if err != nil {
		return fmt.Errorf("download agent release %s: %w", tag, err)
	}
	for _, name := range agentDistFileNames {
		if len(files[name]) == 0 {
			return fmt.Errorf("downloaded agent release %s is missing %s", tag, name)
		}
	}
	// The tag was validated before any work started; only now may an existing
	// incomplete target directory be replaced.
	if !stableReleaseTag(tag) {
		return fmt.Errorf("agent distribution requires a stable release tag")
	}
	root := s.agentDistRoot()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("create agent distribution cache: %w", err)
	}
	if !s.agentDistRootTrusted() {
		return errors.New("agent distribution cache directory is not a private real directory")
	}
	staging, err := os.MkdirTemp(root, ".agent-dist-*")
	if err != nil {
		return fmt.Errorf("create agent distribution staging directory: %w", err)
	}
	defer os.RemoveAll(staging)
	for _, name := range agentDistFileNames {
		if err := os.WriteFile(filepath.Join(staging, name), files[name], 0o600); err != nil {
			return fmt.Errorf("write cached agent distribution file: %w", err)
		}
	}
	target := filepath.Join(root, tag)
	if err := os.RemoveAll(target); err != nil {
		return fmt.Errorf("replace agent distribution cache: %w", err)
	}
	if err := os.Rename(staging, target); err != nil {
		return fmt.Errorf("publish agent distribution cache: %w", err)
	}
	return nil
}

// agentDistArchiveSHA256 returns the lowercase hex SHA-256 of the cached Agent
// release archive for one target platform. The Server sends this digest in its
// authenticated mTLS update request so the Agent can verify the archive
// end-to-end regardless of which peer served the bytes.
func (s *Server) agentDistArchiveSHA256(tag, goos, goarch string) (string, error) {
	if !s.agentDistComplete(tag) {
		return "", fmt.Errorf("agent distribution cache for %s is incomplete", tag)
	}
	manifest, err := os.ReadFile(filepath.Join(s.agentDistRoot(), tag, updater.AgentChecksumsName))
	if err != nil {
		return "", fmt.Errorf("read cached agent checksums: %w", err)
	}
	digest, err := updater.ArchiveSHA256FromChecksums(manifest, updater.ComponentAgent, goos, goarch)
	if err != nil {
		return "", fmt.Errorf("read cached agent checksums for %s/%s: %w", goos, goarch, err)
	}
	return digest, nil
}

// agentDistRouteRetryBlocked reports whether a recent route-triggered fetch
// failure for tag is still inside the cooldown window.
func (s *Server) agentDistRouteRetryBlocked(tag string) bool {
	if agentDistRouteRetryAfter <= 0 {
		return false
	}
	s.agentDistMu.Lock()
	defer s.agentDistMu.Unlock()
	failedAt, ok := s.agentDistRouteFailures[tag]
	return ok && time.Since(failedAt) < agentDistRouteRetryAfter
}

func (s *Server) recordAgentDistRouteFailure(tag string) {
	s.agentDistMu.Lock()
	defer s.agentDistMu.Unlock()
	if s.agentDistRouteFailures == nil {
		s.agentDistRouteFailures = make(map[string]time.Time)
	}
	s.agentDistRouteFailures[tag] = time.Now()
}

// handleAgentDist serves one cached release file. The route exists only while
// server distribution is in use (configured default, a server-source Agent or
// a consumable server-source token) and only the four fixed file names for a
// validated stable tag are accepted. On-demand fetching is limited to the
// running Server version (the one install commands reference); other versions
// are served only from an already complete cache, so unauthenticated requests
// cannot make the Server fetch arbitrary tags.
func (s *Server) handleAgentDist(w http.ResponseWriter, r *http.Request) {
	if !s.agentDistAvailable() || !s.agentDistWanted() {
		http.NotFound(w, r)
		return
	}
	version := r.PathValue("version")
	name := r.PathValue("file")
	if !stableReleaseTag(version) || !agentDistAllowedFile(name) {
		http.NotFound(w, r)
		return
	}
	if version == Version {
		if !s.agentDistComplete(version) {
			if s.agentDistRouteRetryBlocked(version) {
				http.Error(w, "agent distribution unavailable", http.StatusBadGateway)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), agentDistFetchTimeout)
			defer cancel()
			if err := s.agentDistEnsure(ctx, version); err != nil {
				// A disconnected caller only stops waiting; the lifecycle-bound
				// fetch continues for the next request. Do not turn that into a
				// route cooldown.
				if !errors.Is(err, context.Canceled) {
					s.recordAgentDistRouteFailure(version)
				}
				if s.log != nil {
					s.log.Warn("agent distribution unavailable", "version", version, "err", err)
				}
				http.Error(w, "agent distribution unavailable", http.StatusBadGateway)
				return
			}
		}
	} else if !s.agentDistComplete(version) {
		http.NotFound(w, r)
		return
	}
	versionDir := filepath.Join(s.agentDistRoot(), version)
	if !agentDistVersionDirTrusted(versionDir) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(versionDir, name)
	if _, ok := agentDistTrustedFile(path); !ok {
		http.NotFound(w, r)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", agentDistContentType(name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func agentDistContentType(name string) string {
	if strings.HasSuffix(name, ".tar.gz") {
		return "application/gzip"
	}
	return "text/plain; charset=utf-8"
}

// spkiPin returns the standard Base64 SHA-256 pin of a certificate's
// SubjectPublicKeyInfo, in the form curl --pinnedpubkey expects.
func spkiPin(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}
