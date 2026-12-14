package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

// ErrSourceUnavailable reports that a caller-supplied release source does not
// carry the requested files. An Agent treats this as a signal to fall back to
// the official GitHub release source; checksum, TLS and other failures stay
// ordinary errors so a broken or tampered mirror is never silently bypassed.
var ErrSourceUnavailable = errors.New("release source unavailable")

// Official Agent release file names distributed by an oh-my-acme Server. They
// are fixed by the release workflow and never chosen by a request.
const (
	AgentInstallerName  = "install-agent.sh"
	AgentChecksumsName  = "checksums.txt"
	AgentLinuxAMD64Name = "oh-my-acme-agent_linux_amd64.tar.gz"
	AgentLinuxARM64Name = "oh-my-acme-agent_linux_arm64.tar.gz"
)

// agentReleasePayloads are the checksummed Agent release files other than the
// manifest itself.
var agentReleasePayloads = []string{
	AgentInstallerName,
	AgentLinuxAMD64Name,
	AgentLinuxARM64Name,
}

// UpdateToFromBase installs one exact eligible stable target version from a
// caller-supplied HTTPS base. It downloads only <base>/<archive-name>, verifies
// the archive against the caller-supplied digest, and atomically replaces the
// running executable. The digest must come from an authenticated source (the
// Server's mTLS update request); the distribution peer itself is only
// transport trust.
func UpdateToFromBase(ctx context.Context, component Component, currentVersion, targetVersion, baseURL, archiveSHA256 string, client Client) (string, error) {
	executablePath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	u := newUpdater(client, executablePath, platform{goos: runtime.GOOS, goarch: runtime.GOARCH})
	return u.updateToFromBase(ctx, component, currentVersion, targetVersion, baseURL, archiveSHA256)
}

func (u *updater) updateToFromBase(ctx context.Context, component Component, currentVersion, targetVersion, baseURL, archiveSHA256 string) (string, error) {
	if u.executablePath == "" {
		return "", errors.New("empty executable path")
	}
	base, err := normalizeDistributionBase(baseURL)
	if err != nil {
		return "", err
	}
	expectedDigest, err := parseArchiveSHA256(archiveSHA256)
	if err != nil {
		return "", err
	}
	current, targetPlatform, err := parseTarget(component, currentVersion, u.platform.goos, u.platform.goarch)
	if err != nil {
		return "", err
	}
	target, err := parseSemVer(targetVersion)
	if err != nil || !target.stable() {
		return "", fmt.Errorf("target version %q is not a stable SemVer", targetVersion)
	}
	if target.compare(current) <= 0 {
		return "", fmt.Errorf("target version %q is not an upgrade over %q", targetVersion, currentVersion)
	}
	archive, err := archiveName(component, targetPlatform)
	if err != nil {
		return "", err
	}
	archiveBytes, err := u.downloadReleaseURL(ctx, base+"/"+archive, maxArchiveSize)
	if err != nil {
		return "", fmt.Errorf("download archive for %s: %w", targetVersion, err)
	}
	return u.installArchiveBytes(component, targetVersion, archiveBytes, expectedDigest)
}

// parseArchiveSHA256 requires exactly 64 hex characters and rejects anything
// else before any network access.
func parseArchiveSHA256(value string) ([]byte, error) {
	if len(value) != 64 {
		return nil, errors.New("archive SHA-256 must be 64 hex characters")
	}
	digest, err := hex.DecodeString(value)
	if err != nil {
		return nil, errors.New("archive SHA-256 must be 64 hex characters")
	}
	return digest, nil
}

// ArchiveSHA256FromChecksums resolves the archive name for one component and
// target platform and returns its lowercase hex SHA-256 from the manifest.
func ArchiveSHA256FromChecksums(manifest []byte, component Component, goos, goarch string) (string, error) {
	name, err := archiveName(component, platform{goos: goos, goarch: goarch})
	if err != nil {
		return "", err
	}
	digest, err := checksumForAsset(manifest, name)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest), nil
}

// normalizeDistributionBase accepts only an absolute HTTPS base without
// credentials, query or fragment, and returns it without a trailing slash.
func normalizeDistributionBase(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid release base URL: %w", err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" {
		return "", errors.New("release base URL must be an absolute https URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", errors.New("release base URL must not contain credentials, query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

// downloadReleaseURL fetches one file from a caller-supplied release source.
// Only a missing file signals ErrSourceUnavailable so the Agent may fall back
// to GitHub; every other failure must be surfaced to the operator.
func (u *updater) downloadReleaseURL(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	body, err := u.request(ctx, http.MethodGet, rawURL, "application/octet-stream", limit)
	if err != nil {
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && statusErr.status == http.StatusNotFound {
			return nil, fmt.Errorf("%w: %v", ErrSourceUnavailable, err)
		}
		return nil, err
	}
	return body, nil
}

// FetchAgentReleaseFiles downloads the official Agent release files for one
// exact stable tag and verifies them against the release checksums.
func FetchAgentReleaseFiles(ctx context.Context, version string) (map[string][]byte, error) {
	return fetchAgentReleaseFilesWithClient(ctx, newGitHubClientWithTimeout(2*time.Minute), version)
}

// fetchAgentReleaseFilesWithClient is FetchAgentReleaseFiles with a
// caller-supplied transport. The repository, URLs and limits stay fixed.
func fetchAgentReleaseFilesWithClient(ctx context.Context, client Client, version string) (map[string][]byte, error) {
	parsed, err := parseSemVer(version)
	if err != nil || !parsed.stable() {
		return nil, fmt.Errorf("agent release version %q is not a stable SemVer", version)
	}
	if client == nil {
		return nil, errors.New("nil HTTP client")
	}
	u := newUpdater(client, "", platform{})
	download := func(name string, limit int64) ([]byte, error) {
		return u.request(ctx, http.MethodGet, agentReleaseURL(version, name), "application/octet-stream", limit)
	}
	manifest, err := download(AgentChecksumsName, maxChecksumsSize)
	if err != nil {
		return nil, fmt.Errorf("download checksums for %s: %w", version, err)
	}
	files := make(map[string][]byte, len(agentReleasePayloads)+1)
	files[AgentChecksumsName] = manifest
	for _, name := range agentReleasePayloads {
		limit := int64(maxChecksumsSize)
		if strings.HasSuffix(name, ".tar.gz") {
			limit = maxArchiveSize
		}
		body, err := download(name, limit)
		if err != nil {
			return nil, fmt.Errorf("download %s for %s: %w", name, version, err)
		}
		expected, err := checksumForAsset(manifest, name)
		if err != nil {
			return nil, fmt.Errorf("read checksum manifest for %s: %w", version, err)
		}
		sum := sha256.Sum256(body)
		if !bytes.Equal(sum[:], expected) {
			return nil, fmt.Errorf("verify %s for %s: SHA-256 mismatch", name, version)
		}
		files[name] = body
	}
	return files, nil
}

func agentReleaseURL(version, name string) string {
	return "https://github.com/" + repository + "/releases/download/" + version + "/" + name
}
