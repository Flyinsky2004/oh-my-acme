package updater

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateToFromBaseVerifiesDigestAndReplaces(t *testing.T) {
	const archiveName = "oh-my-acme-server_linux_amd64.tar.gz"
	archive := makeArchive(t, []tarTestEntry{{name: "oh-my-acme-server", typeflag: tar.TypeReg, data: []byte("updated")}})
	digest := sha256Hex(archive)
	archiveURL := "https://example.test/agent-dist/v1.1.0/" + archiveName
	var urls []string
	client := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		urls = append(urls, req.URL.String())
		if req.Header.Get("User-Agent") != userAgent {
			t.Fatalf("missing fixed User-Agent")
		}
		if req.URL.String() != archiveURL {
			t.Fatalf("unexpected URL %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(archive)), Header: make(http.Header)}, nil
	})
	destination := filepath.Join(t.TempDir(), "oh-my-acme-server")
	if err := os.WriteFile(destination, []byte("old"), 0o700); err != nil {
		t.Fatal(err)
	}
	u := newUpdater(client, destination, platform{goos: "linux", goarch: "amd64"})
	version, err := u.updateToFromBase(context.Background(), ComponentServer, "1.0.0", "v1.1.0", "https://example.test/agent-dist/v1.1.0/", digest)
	if err != nil {
		t.Fatalf("updateToFromBase() error = %v", err)
	}
	if version != "v1.1.0" {
		t.Fatalf("version = %q, want v1.1.0", version)
	}
	if fmt.Sprint(urls) != fmt.Sprint([]string{archiveURL}) {
		t.Fatalf("URLs = %v, want only the archive", urls)
	}
	content, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "updated" {
		t.Fatalf("destination = %q, want updated", content)
	}
}

func TestUpdateToFromBaseMissingArchiveIsSourceUnavailable(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "oh-my-acme-server")
	client := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return response(http.StatusNotFound, ""), nil
	})
	u := newUpdater(client, destination, platform{goos: "linux", goarch: "amd64"})
	_, err := u.updateToFromBase(context.Background(), ComponentServer, "1.0.0", "v1.1.0", "https://example.test/dist", strings.Repeat("a", 64))
	if !errors.Is(err, ErrSourceUnavailable) {
		t.Fatalf("error = %v, want ErrSourceUnavailable", err)
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after failed update: %v", err)
	}
}

func TestUpdateToFromBaseRejectsDigestMismatch(t *testing.T) {
	const archiveName = "oh-my-acme-server_linux_amd64.tar.gz"
	base := "https://example.test/dist"
	archive := makeArchive(t, []tarTestEntry{{name: "oh-my-acme-server", typeflag: tar.TypeReg, data: []byte("updated")}})
	client := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != base+"/"+archiveName {
			t.Fatalf("unexpected URL %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(archive)), Header: make(http.Header)}, nil
	})
	destination := filepath.Join(t.TempDir(), "oh-my-acme-server")
	if err := os.WriteFile(destination, []byte("old"), 0o700); err != nil {
		t.Fatal(err)
	}
	u := newUpdater(client, destination, platform{goos: "linux", goarch: "amd64"})
	wrong := sha256Hex([]byte("different"))
	_, err := u.updateToFromBase(context.Background(), ComponentServer, "1.0.0", "v1.1.0", base, wrong)
	if err == nil {
		t.Fatal("updateToFromBase() accepted a digest mismatch")
	}
	if errors.Is(err, ErrSourceUnavailable) {
		t.Fatalf("digest mismatch reported as source unavailable: %v", err)
	}
	content, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(content) != "old" {
		t.Fatalf("destination = %q, want preserved old content", content)
	}
}

func TestUpdateToFromBaseValidatesInputsWithoutNetwork(t *testing.T) {
	validDigest := strings.Repeat("ab", 32)
	client := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("client must not be called")
		return nil, nil
	})
	u := newUpdater(client, filepath.Join(t.TempDir(), "binary"), platform{goos: "linux", goarch: "amd64"})
	bases := []string{
		"http://example.test/base",
		"https://",
		"https:///path",
		"https://user@example.test/base",
		"https://example.test/base?x=1",
		"https://example.test/base#fragment",
		"not a url",
	}
	for _, base := range bases {
		if _, err := u.updateToFromBase(context.Background(), ComponentServer, "1.0.0", "v1.1.0", base, validDigest); err == nil {
			t.Fatalf("updateToFromBase() accepted base %q", base)
		}
	}
	digests := []string{"", "short", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("z", 64)}
	for _, digest := range digests {
		if _, err := u.updateToFromBase(context.Background(), ComponentServer, "1.0.0", "v1.1.0", "https://example.test/base", digest); err == nil {
			t.Fatalf("updateToFromBase() accepted digest %q", digest)
		}
	}
	versions := []struct{ current, target string }{
		{"1.0.0", "v1.0.0"},
		{"1.0.0", "v0.9.0"},
		{"1.0.0", "v1.1.0-rc.1"},
		{"dev", "v1.1.0"},
	}
	for _, item := range versions {
		if _, err := u.updateToFromBase(context.Background(), ComponentServer, item.current, item.target, "https://example.test/base", validDigest); err == nil {
			t.Fatalf("updateToFromBase() accepted %q -> %q", item.current, item.target)
		}
	}
}

func TestArchiveSHA256FromChecksums(t *testing.T) {
	amd64 := "amd64-archive"
	arm64 := "arm64-archive"
	manifest := fmt.Sprintf("%s  %s\n%s  %s\n",
		sha256Hex([]byte(amd64)), AgentLinuxAMD64Name,
		sha256Hex([]byte(arm64)), AgentLinuxARM64Name)
	tests := []struct {
		name      string
		component Component
		goos      string
		goarch    string
		want      string
		wantErr   bool
	}{
		{"agent amd64", ComponentAgent, "linux", "amd64", sha256Hex([]byte(amd64)), false},
		{"agent arm64", ComponentAgent, "linux", "arm64", sha256Hex([]byte(arm64)), false},
		{"missing server entry", ComponentServer, "linux", "amd64", "", true},
		{"unsupported platform", ComponentAgent, "darwin", "amd64", "", true},
		{"unsupported arch", ComponentAgent, "linux", "386", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ArchiveSHA256FromChecksums([]byte(manifest), tt.component, tt.goos, tt.goarch)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ArchiveSHA256FromChecksums() error = %v, wantErr=%v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("digest = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFetchAgentReleaseFilesVerifiesChecksums(t *testing.T) {
	const version = "v1.2.3"
	installer := []byte("#!/bin/bash\necho install\n")
	amd64 := makeArchive(t, []tarTestEntry{{name: "oh-my-acme-agent", typeflag: tar.TypeReg, data: []byte("amd64")}})
	arm64 := makeArchive(t, []tarTestEntry{{name: "oh-my-acme-agent", typeflag: tar.TypeReg, data: []byte("arm64")}})
	manifest := fmt.Sprintf("%s  %s\n%s  %s\n%s  %s\n",
		sha256Hex(installer), AgentInstallerName,
		sha256Hex(amd64), AgentLinuxAMD64Name,
		sha256Hex(arm64), AgentLinuxARM64Name)
	payloads := map[string][]byte{
		AgentChecksumsName:  []byte(manifest),
		AgentInstallerName:  installer,
		AgentLinuxAMD64Name: amd64,
		AgentLinuxARM64Name: arm64,
	}
	var urls []string
	client := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		urls = append(urls, req.URL.String())
		if req.Header.Get("User-Agent") != userAgent {
			t.Fatalf("missing fixed User-Agent")
		}
		name := filepath.Base(req.URL.Path)
		body, ok := payloads[name]
		if !ok {
			t.Fatalf("unexpected URL %s", req.URL)
		}
		if req.URL.String() != agentReleaseURL(version, name) {
			t.Fatalf("URL = %s, want %s", req.URL, agentReleaseURL(version, name))
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	})
	files, err := fetchAgentReleaseFilesWithClient(context.Background(), client, version)
	if err != nil {
		t.Fatalf("fetchAgentReleaseFilesWithClient() error = %v", err)
	}
	if len(files) != 4 {
		t.Fatalf("files = %d, want 4", len(files))
	}
	for name, want := range payloads {
		if !bytes.Equal(files[name], want) {
			t.Fatalf("%s content mismatch", name)
		}
	}
	if len(urls) != 4 || !strings.HasSuffix(urls[0], "/"+AgentChecksumsName) {
		t.Fatalf("URLs = %v, want checksums downloaded first", urls)
	}
}

func TestFetchAgentReleaseFilesRejectsMissingChecksumEntry(t *testing.T) {
	const version = "v1.2.3"
	amd64 := makeArchive(t, []tarTestEntry{{name: "oh-my-acme-agent", typeflag: tar.TypeReg, data: []byte("amd64")}})
	arm64 := makeArchive(t, []tarTestEntry{{name: "oh-my-acme-agent", typeflag: tar.TypeReg, data: []byte("arm64")}})
	manifest := fmt.Sprintf("%s  %s\n%s  %s\n",
		sha256Hex(amd64), AgentLinuxAMD64Name,
		sha256Hex(arm64), AgentLinuxARM64Name)
	payloads := map[string][]byte{
		AgentChecksumsName:  []byte(manifest),
		AgentInstallerName:  []byte("#!/bin/bash\n"),
		AgentLinuxAMD64Name: amd64,
		AgentLinuxARM64Name: arm64,
	}
	client := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := payloads[filepath.Base(req.URL.Path)]
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	})
	if _, err := fetchAgentReleaseFilesWithClient(context.Background(), client, version); err == nil {
		t.Fatal("fetchAgentReleaseFilesWithClient() accepted a manifest without install-agent.sh")
	}
}

func TestFetchAgentReleaseFilesRejectsInvalidVersion(t *testing.T) {
	client := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("client must not be called")
		return nil, nil
	})
	for _, version := range []string{"dev", "v1.2.3-rc.1", "1.2", ""} {
		if _, err := fetchAgentReleaseFilesWithClient(context.Background(), client, version); err == nil {
			t.Fatalf("fetchAgentReleaseFilesWithClient() accepted version %q", version)
		}
	}
}
