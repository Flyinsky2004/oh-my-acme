package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Flyinsky2004/oh-my-acme/internal/updater"
)

const testArchiveSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeAgentCAFile(t *testing.T, pemText string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, []byte(pemText), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func swapUpdateSeams(t *testing.T, fromBase func(context.Context, updater.Component, string, string, string, string, updater.Client) (string, error), github func(context.Context, updater.Component, string, string) (string, error)) {
	t.Helper()
	previousFromBase, previousGitHub := updateToFromBase, updateToGitHub
	updateToFromBase = fromBase
	updateToGitHub = github
	t.Cleanup(func() {
		updateToFromBase, updateToGitHub = previousFromBase, previousGitHub
	})
}

func TestUpdateBinarySourceSelection(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	tests := []struct {
		name      string
		serverURL string
		digest    string
		wantBase  string
		wantErr   bool
	}{
		{"empty digest with https server url", "https://ctl.example:9444/", "", "", false},
		{"empty digest with empty server url", "", "", "", false},
		{"empty digest with non-https server url", "http://ctl.example:9444", "", "", false},
		{"digest with https server url", "https://ctl.example:9444/", testArchiveSHA256, "https://ctl.example:9444/agent-dist/v2.0.0", false},
		{"digest without server url", "", testArchiveSHA256, "", true},
		{"digest with non-https server url", "http://ctl.example:9444", testArchiveSHA256, "", true},
		{"digest with unparsable server url", "://bad", testArchiveSHA256, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fromBaseCalls, githubCalls int
			var gotBase, gotDigest string
			var gotClient updater.Client
			swapUpdateSeams(t,
				func(_ context.Context, component updater.Component, current, target, base, digest string, client updater.Client) (string, error) {
					fromBaseCalls++
					gotBase = base
					gotDigest = digest
					gotClient = client
					return target, nil
				},
				func(context.Context, updater.Component, string, string) (string, error) {
					githubCalls++
					return "github", nil
				},
			)
			a := &Agent{cfg: Config{ServerURL: tt.serverURL, ServerCAFile: caFile}, log: slog.Default()}
			version, err := a.updateBinary(context.Background(), "v2.0.0", tt.digest)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("updateBinary() succeeded, version=%q", version)
				}
				if fromBaseCalls != 0 || githubCalls != 0 {
					t.Fatalf("sources used on invalid configuration: fromBase=%d github=%d", fromBaseCalls, githubCalls)
				}
				return
			}
			if err != nil {
				t.Fatalf("updateBinary() error = %v", err)
			}
			if tt.wantBase == "" {
				if fromBaseCalls != 0 || githubCalls != 1 || version != "github" {
					t.Fatalf("github path: fromBase=%d github=%d version=%q", fromBaseCalls, githubCalls, version)
				}
				return
			}
			if fromBaseCalls != 1 || githubCalls != 0 || version != "v2.0.0" {
				t.Fatalf("server path: fromBase=%d github=%d version=%q", fromBaseCalls, githubCalls, version)
			}
			if gotBase != tt.wantBase {
				t.Fatalf("base = %q, want %q", gotBase, tt.wantBase)
			}
			if gotDigest != tt.digest {
				t.Fatalf("digest = %q, want %q", gotDigest, tt.digest)
			}
			if gotClient == nil {
				t.Fatal("server path used a nil HTTP client")
			}
		})
	}
}

func TestUpdateBinaryRejectsUnusableServerCA(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.crt")
	invalid := filepath.Join(dir, "invalid.crt")
	if err := os.WriteFile(invalid, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, caFile := range []string{missing, invalid} {
		t.Run(filepath.Base(caFile), func(t *testing.T) {
			swapUpdateSeams(t,
				func(context.Context, updater.Component, string, string, string, string, updater.Client) (string, error) {
					t.Fatal("server source must not be used")
					return "", nil
				},
				func(context.Context, updater.Component, string, string) (string, error) {
					t.Fatal("GitHub source must not be used")
					return "", nil
				},
			)
			a := &Agent{cfg: Config{ServerURL: "https://ctl.example:9444", ServerCAFile: caFile}, log: slog.Default()}
			if _, err := a.updateBinary(context.Background(), "v2.0.0", testArchiveSHA256); err == nil {
				t.Fatal("updateBinary() accepted an unusable server CA")
			}
		})
	}
}

func TestUpdateBinaryFallsBackOnlyOnSourceUnavailable(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	tests := []struct {
		name       string
		sourceErr  error
		wantGitHub bool
	}{
		{"missing server file", fmt.Errorf("download: %w", updater.ErrSourceUnavailable), true},
		{"digest mismatch", errors.New("SHA-256 mismatch"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var githubCalls int
			swapUpdateSeams(t,
				func(context.Context, updater.Component, string, string, string, string, updater.Client) (string, error) {
					return "", tt.sourceErr
				},
				func(context.Context, updater.Component, string, string) (string, error) {
					githubCalls++
					return "v2.0.0", nil
				},
			)
			a := &Agent{cfg: Config{ServerURL: "https://ctl.example:9444", ServerCAFile: caFile}, log: slog.Default()}
			version, err := a.updateBinary(context.Background(), "v2.0.0", testArchiveSHA256)
			if tt.wantGitHub {
				if err != nil || githubCalls != 1 || version != "v2.0.0" {
					t.Fatalf("fallback: err=%v github=%d version=%q", err, githubCalls, version)
				}
				return
			}
			if err == nil || githubCalls != 0 {
				t.Fatalf("non-fallback: err=%v github=%d", err, githubCalls)
			}
		})
	}
}

func TestServerUpdateSourceValidatesServerURL(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	tests := []struct {
		name      string
		serverURL string
		wantBase  string
		wantErr   bool
	}{
		{"empty", "", "", false},
		{"https", "https://ctl.example:9444", "https://ctl.example:9444/agent-dist/v2.0.0", false},
		{"https path prefix", "https://ctl.example/control/", "https://ctl.example/control/agent-dist/v2.0.0", false},
		{"http", "http://ctl.example", "", true},
		{"missing host", "https://", "", true},
		{"userinfo", "https://user@ctl.example", "", true},
		{"query", "https://ctl.example?x=1", "", true},
		{"fragment", "https://ctl.example#fragment", "", true},
		{"opaque", "https:ctl.example", "", true},
		{"unparsable", "://bad", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Agent{cfg: Config{ServerURL: tt.serverURL, ServerCAFile: caFile}, log: slog.Default()}
			base, client, err := a.serverUpdateSource("v2.0.0")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("serverUpdateSource() accepted %q", tt.serverURL)
				}
				if base != "" || client != nil {
					t.Fatalf("invalid URL returned base=%q client=%v", base, client != nil)
				}
				return
			}
			if err != nil {
				t.Fatalf("serverUpdateSource() error = %v", err)
			}
			if base != tt.wantBase {
				t.Fatalf("base = %q, want %q", base, tt.wantBase)
			}
			if (client != nil) != (tt.wantBase != "") {
				t.Fatalf("client = %v for base %q", client, base)
			}
		})
	}
}

func TestServerUpdateSourceMatchesRegistrationPathPrefix(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	endpoint, err := registrationEndpoint("https://ctl.example/control/")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "https://ctl.example/control/v1/register" {
		t.Fatalf("registration endpoint = %q", endpoint)
	}
	a := &Agent{cfg: Config{ServerURL: "https://ctl.example/control/", ServerCAFile: caFile}, log: slog.Default()}
	base, _, err := a.serverUpdateSource("v2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if base != "https://ctl.example/control/agent-dist/v2.0.0" {
		t.Fatalf("distribution base = %q", base)
	}
}

func TestDistributionClientRequiresControlIdentitySubject(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	_, _, certPEM, keyPEM := newTestLeaf(t, ca, leafSpec{
		eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		dns: []string{"oh-my-acme-agent:evil"},
	})
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca.pem)) {
		t.Fatal("failed to build trust pool")
	}
	client := distributionClient(pool)
	defer client.CloseIdleConnections()
	if _, err := client.Get(server.URL + "/checksums.txt"); err == nil {
		t.Fatal("distribution client accepted an Agent ServerAuth identity")
	}
}

func TestDistributionClientTrustsInternalCAWithoutHostname(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	// The CN must be the control identity; the SAN deliberately does not match
	// the IP the client connects to, proving hostname verification is not used.
	_, _, certPEM, keyPEM := newTestLeaf(t, ca, leafSpec{
		eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		dns: []string{"oh-my-acme-server"},
	})
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca.pem)) {
		t.Fatal("failed to build trust pool")
	}
	client := distributionClient(pool)
	defer client.CloseIdleConnections()

	resp, err := client.Get(server.URL + "/checksums.txt")
	if err != nil {
		t.Fatalf("pinned client rejected the internal CA: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	redirect, err := client.Get(server.URL + "/redirect")
	if err != nil {
		t.Fatalf("redirect request error = %v", err)
	}
	redirect.Body.Close()
	if redirect.StatusCode != http.StatusFound {
		t.Fatalf("redirect status = %d, want an unfollowed 302", redirect.StatusCode)
	}

	other := newTestCA(t, "other-root", nil, 1, false)
	otherPool := x509.NewCertPool()
	otherPool.AppendCertsFromPEM([]byte(other.pem))
	untrusted := distributionClient(otherPool)
	defer untrusted.CloseIdleConnections()
	if _, err := untrusted.Get(server.URL + "/checksums.txt"); err == nil {
		t.Fatal("distribution client accepted a certificate from an unrelated CA")
	}
}

func TestUpdateBinaryRejectsMalformedDigestOnServerPath(t *testing.T) {
	// The updater validates the digest, but the Agent must also pass it through
	// unchanged so malformed values never silently select another source.
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	var gotDigest string
	swapUpdateSeams(t,
		func(_ context.Context, _ updater.Component, _, _, _, digest string, _ updater.Client) (string, error) {
			gotDigest = digest
			return "", errors.New("archive SHA-256 must be 64 hex characters")
		},
		func(context.Context, updater.Component, string, string) (string, error) {
			t.Fatal("GitHub fallback must not run for a malformed digest")
			return "", nil
		},
	)
	a := &Agent{cfg: Config{ServerURL: "https://ctl.example:9444", ServerCAFile: caFile}, log: slog.Default()}
	if _, err := a.updateBinary(context.Background(), "v2.0.0", "short"); err == nil {
		t.Fatal("updateBinary() accepted a malformed digest")
	}
	if gotDigest != "short" {
		t.Fatalf("digest passed to updater = %q", gotDigest)
	}
}

func TestUpdateBinaryTrimsDigestWhitespace(t *testing.T) {
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	var gotDigest string
	swapUpdateSeams(t,
		func(_ context.Context, _ updater.Component, _, _, _, digest string, _ updater.Client) (string, error) {
			gotDigest = digest
			return "v2.0.0", nil
		},
		func(context.Context, updater.Component, string, string) (string, error) {
			t.Fatal("GitHub source must not be used")
			return "", nil
		},
	)
	a := &Agent{cfg: Config{ServerURL: "https://ctl.example:9444", ServerCAFile: caFile}, log: slog.Default()}
	if _, err := a.updateBinary(context.Background(), "v2.0.0", "  "+testArchiveSHA256+"\n"); err != nil {
		t.Fatalf("updateBinary() error = %v", err)
	}
	if gotDigest != testArchiveSHA256 {
		t.Fatalf("digest = %q, want trimmed", gotDigest)
	}
}

func TestUpdateBinaryBlankDigestUsesGitHub(t *testing.T) {
	// Guard against accidental whitespace-only digests selecting the server.
	ca := newTestCA(t, "distribution-root", nil, 1, false)
	caFile := writeAgentCAFile(t, ca.pem)
	var githubCalls int
	swapUpdateSeams(t,
		func(context.Context, updater.Component, string, string, string, string, updater.Client) (string, error) {
			t.Fatal("server source must not be used for a blank digest")
			return "", nil
		},
		func(context.Context, updater.Component, string, string) (string, error) {
			githubCalls++
			return "v2.0.0", nil
		},
	)
	a := &Agent{cfg: Config{ServerURL: "https://ctl.example:9444", ServerCAFile: caFile}, log: slog.Default()}
	if _, err := a.updateBinary(context.Background(), "v2.0.0", strings.Repeat(" ", 8)); err != nil {
		t.Fatalf("updateBinary() error = %v", err)
	}
	if githubCalls != 1 {
		t.Fatalf("github calls = %d, want 1", githubCalls)
	}
}
