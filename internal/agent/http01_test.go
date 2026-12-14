package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

var (
	http01TestToken      = strings.Repeat("a", 43)
	http01TestThumbprint = strings.Repeat("B", 43)
	http01TestKeyAuth    = http01TestToken + "." + http01TestThumbprint
)

func newHTTP01TestAgent(t *testing.T, webroot string) *Agent {
	t.Helper()
	dir := t.TempDir()
	a, err := New(Config{
		CertDir:       filepath.Join(dir, "certs"),
		CertFile:      filepath.Join(dir, "agent.crt"),
		KeyFile:       filepath.Join(dir, "agent.key"),
		ServerCAFile:  filepath.Join(dir, "ca.crt"),
		AgentID:       "agent-http01",
		HTTP01Webroot: webroot,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.nginxInstalled = false
	return a
}

func http01Request(action, token, keyAuthorization string) protocol.HTTP01Request {
	return protocol.HTTP01Request{
		AgentID:          "agent-http01",
		Action:           action,
		Token:            token,
		KeyAuthorization: keyAuthorization,
	}
}

func callHTTP01(t *testing.T, a *Agent, req protocol.HTTP01Request) (int, protocol.HTTP01Response) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return callHTTP01Body(t, a, string(body))
}

func callHTTP01Body(t *testing.T, a *Agent, body string) (int, protocol.HTTP01Response) {
	t.Helper()
	rw := httptest.NewRecorder()
	a.handleHTTP01(rw, httptest.NewRequest(http.MethodPost, protocol.HTTP01Path, strings.NewReader(body)))
	var resp protocol.HTTP01Response
	if err := json.Unmarshal(rw.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (body %q)", err, rw.Body.String())
	}
	return rw.Code, resp
}

func http01FilePath(webroot, token string) string {
	return filepath.Join(webroot, ".well-known", "acme-challenge", token)
}

func http01EntryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestHTTP01PresentWritesExactChallengeFile(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("present: status = %d, response = %+v", code, resp)
	}
	if resp.AgentID != "agent-http01" || resp.Error != "" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	path := http01FilePath(webroot, http01TestToken)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != http01TestKeyAuth {
		t.Fatalf("challenge content = %q, want the exact key authorization", data)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("challenge file mode = %o, want 644", fi.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Join(webroot, ".well-known", "acme-challenge"))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("challenge directory mode = %o, want 755", dirInfo.Mode().Perm())
	}
	names := http01EntryNames(t, filepath.Dir(path))
	if len(names) != 1 || names[0] != http01TestToken {
		t.Fatalf("challenge directory entries = %v, want only the token file", names)
	}
}

func TestHTTP01PresentIsIdempotent(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	for i := 0; i < 2; i++ {
		code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
		if code != http.StatusOK || !resp.Success {
			t.Fatalf("present %d: status = %d, response = %+v", i, code, resp)
		}
	}
	data, err := os.ReadFile(http01FilePath(webroot, http01TestToken))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != http01TestKeyAuth {
		t.Fatalf("challenge content changed: %q", data)
	}
}

func TestHTTP01ConcurrentPresentIsIdempotent(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	body, err := json.Marshal(http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rw := httptest.NewRecorder()
			a.handleHTTP01(rw, httptest.NewRequest(http.MethodPost, protocol.HTTP01Path, bytes.NewReader(body)))
			if rw.Code != http.StatusOK {
				t.Errorf("concurrent present status = %d, want 200", rw.Code)
			}
		}()
	}
	wg.Wait()

	data, err := os.ReadFile(http01FilePath(webroot, http01TestToken))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != http01TestKeyAuth {
		t.Fatalf("challenge content = %q, want the exact key authorization", data)
	}
	if names := http01EntryNames(t, filepath.Dir(http01FilePath(webroot, http01TestToken))); len(names) != 1 {
		t.Fatalf("challenge directory entries = %v, want only the token file", names)
	}
}

func TestHTTP01PresentRefusesDifferentContent(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	path := http01FilePath(webroot, http01TestToken)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("already-here"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("conflicting present: status = %d, response = %+v", code, resp)
	}
	if strings.Contains(resp.Error, http01TestToken) || strings.Contains(resp.Error, http01TestThumbprint) {
		t.Fatalf("response echoed request material: %q", resp.Error)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "already-here" {
		t.Fatalf("existing file was overwritten: %q", data)
	}
}

func TestHTTP01PresentRefusesDirectoryTarget(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	path := http01FilePath(webroot, http01TestToken)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("directory target: status = %d, response = %+v", code, resp)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
		t.Fatalf("target directory must be preserved: %v", err)
	}
}

func TestHTTP01PresentRefusesSymlinkTarget(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	path := http01FilePath(webroot, http01TestToken)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(webroot, "target.txt")
	if err := os.WriteFile(target, []byte(http01TestKeyAuth), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("symlink target: status = %d, response = %+v", code, resp)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != http01TestKeyAuth {
		t.Fatalf("symlink target was modified: %q", data)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink must be preserved: %v", err)
	}
}

func TestHTTP01PresentRefusesSymlinkedChallengeDirectory(t *testing.T) {
	webroot := t.TempDir()
	outside := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	if err := os.Symlink(outside, filepath.Join(webroot, ".well-known")); err != nil {
		t.Fatal(err)
	}

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("symlinked directory: status = %d, response = %+v", code, resp)
	}
	if names := http01EntryNames(t, outside); len(names) != 0 {
		t.Fatalf("symlink target was written through: %v", names)
	}
}

func TestHTTP01CleanupRemovesOnlyMatchingToken(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("cleanup of a missing token: status = %d, response = %+v", code, resp)
	}

	if code, resp = callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth)); code != http.StatusOK || !resp.Success {
		t.Fatalf("present: status = %d, response = %+v", code, resp)
	}
	otherToken := strings.Repeat("c", 43)
	otherKeyAuth := otherToken + "." + http01TestThumbprint
	if code, resp = callHTTP01(t, a, http01Request(http01ActionPresent, otherToken, otherKeyAuth)); code != http.StatusOK || !resp.Success {
		t.Fatalf("present other token: status = %d, response = %+v", code, resp)
	}

	if code, resp = callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth)); code != http.StatusOK || !resp.Success {
		t.Fatalf("cleanup: status = %d, response = %+v", code, resp)
	}
	if _, err := os.Stat(http01FilePath(webroot, http01TestToken)); !os.IsNotExist(err) {
		t.Fatalf("cleaned token must be removed: %v", err)
	}
	data, err := os.ReadFile(http01FilePath(webroot, otherToken))
	if err != nil {
		t.Fatalf("unrelated token must be preserved: %v", err)
	}
	if string(data) != otherKeyAuth {
		t.Fatalf("unrelated token content changed: %q", data)
	}

	if code, resp = callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth)); code != http.StatusOK || !resp.Success {
		t.Fatalf("repeated cleanup of a missing token: status = %d, response = %+v", code, resp)
	}
}

func TestHTTP01CleanupRequiresExactContent(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	path := http01FilePath(webroot, http01TestToken)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, resp := callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("content mismatch cleanup: status = %d, response = %+v", code, resp)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "changed-content" {
		t.Fatalf("mismatched file was modified: %q", data)
	}
}

func TestHTTP01CleanupRefusesDirectoryTarget(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	path := http01FilePath(webroot, http01TestToken)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}

	code, resp := callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("directory cleanup: status = %d, response = %+v", code, resp)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
		t.Fatalf("target directory must be preserved: %v", err)
	}
}

func TestHTTP01CleanupMissingDoesNotCreateDirectories(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("cleanup of a missing token: status = %d, response = %+v", code, resp)
	}
	for _, path := range []string{
		filepath.Join(webroot, ".well-known"),
		filepath.Join(webroot, ".well-known", "acme-challenge"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("cleanup must not create %s: %v", path, err)
		}
	}
}

func TestHTTP01CleanupRefusesSymlinkedWellKnown(t *testing.T) {
	webroot := t.TempDir()
	other := filepath.Join(webroot, "other")
	challenge := filepath.Join(other, "acme-challenge")
	if err := os.MkdirAll(challenge, 0o755); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(challenge, http01TestToken)
	if err := os.WriteFile(tokenPath, []byte(http01TestKeyAuth), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(webroot, ".well-known")); err != nil {
		t.Fatal(err)
	}
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("symlinked .well-known: status = %d, response = %+v", code, resp)
	}
	if data, err := os.ReadFile(tokenPath); err != nil || string(data) != http01TestKeyAuth {
		t.Fatalf("file behind the symlink must be preserved: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(webroot, ".well-known")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink must be preserved: %v", err)
	}
}

func TestHTTP01CleanupRefusesSymlinkedChallengeSubdir(t *testing.T) {
	webroot := t.TempDir()
	wellKnown := filepath.Join(webroot, ".well-known")
	other := filepath.Join(webroot, "other-challenges")
	if err := os.MkdirAll(wellKnown, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(other, http01TestToken)
	if err := os.WriteFile(tokenPath, []byte(http01TestKeyAuth), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(wellKnown, "acme-challenge")); err != nil {
		t.Fatal(err)
	}
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("symlinked acme-challenge: status = %d, response = %+v", code, resp)
	}
	if data, err := os.ReadFile(tokenPath); err != nil || string(data) != http01TestKeyAuth {
		t.Fatalf("file behind the symlink must be preserved: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(wellKnown, "acme-challenge")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink must be preserved: %v", err)
	}
}

func TestHTTP01PresentDoesNotChangeExistingDirModes(t *testing.T) {
	webroot := t.TempDir()
	wellKnown := filepath.Join(webroot, ".well-known")
	challenge := filepath.Join(wellKnown, "acme-challenge")
	if err := os.MkdirAll(challenge, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{wellKnown, challenge} {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("present with existing directories: status = %d, response = %+v", code, resp)
	}
	for _, dir := range []string{wellKnown, challenge} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %o, want 700 (existing modes must not be changed)", dir, fi.Mode().Perm())
		}
	}
}

func TestHTTP01PresentRefusesWritableExistingDir(t *testing.T) {
	webroot := t.TempDir()
	wellKnown := filepath.Join(webroot, ".well-known")
	if err := os.MkdirAll(wellKnown, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wellKnown, 0o777); err != nil {
		t.Fatal(err)
	}
	a := newHTTP01TestAgent(t, webroot)

	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("writable existing directory: status = %d, response = %+v", code, resp)
	}
	fi, err := os.Stat(wellKnown)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o777 {
		t.Fatalf("existing directory mode = %o, want an unchanged 777", fi.Mode().Perm())
	}
	if _, err := os.Lstat(http01FilePath(webroot, http01TestToken)); !os.IsNotExist(err) {
		t.Fatalf("no challenge file may be written: %v", err)
	}
}

func TestHTTP01CleanupRefusesWritableDirectory(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	code, _ := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusOK {
		t.Fatalf("present: %d", code)
	}
	path := http01FilePath(webroot, http01TestToken)
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	code, _ = callHTTP01(t, a, http01Request(http01ActionCleanup, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict {
		t.Fatalf("cleanup in untrusted directory: %d", code)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != http01TestKeyAuth {
		t.Fatal("cleanup changed a file in an untrusted directory")
	}
}

func TestHTTP01RejectsInvalidRequests(t *testing.T) {
	webroot := t.TempDir()
	a := newHTTP01TestAgent(t, webroot)
	shortToken := strings.Repeat("a", 21)
	longToken := strings.Repeat("a", 201)
	thumb := http01TestThumbprint
	otherToken := strings.Repeat("d", 43)

	tests := []struct {
		name string
		req  protocol.HTTP01Request
		want int
	}{
		{name: "wrong agent", req: protocol.HTTP01Request{
			AgentID: "other-agent", Action: http01ActionPresent,
			Token: http01TestToken, KeyAuthorization: http01TestKeyAuth,
		}, want: http.StatusForbidden},
		{name: "empty action", req: http01Request("", http01TestToken, http01TestKeyAuth), want: http.StatusBadRequest},
		{name: "unknown action", req: http01Request("delete", http01TestToken, http01TestKeyAuth), want: http.StatusBadRequest},
		{name: "short token", req: http01Request(http01ActionPresent, shortToken, shortToken+"."+thumb), want: http.StatusBadRequest},
		{name: "long token", req: http01Request(http01ActionPresent, longToken, longToken+"."+thumb), want: http.StatusBadRequest},
		{name: "padded token", req: http01Request(http01ActionPresent, shortToken+"=", shortToken+"=."+thumb), want: http.StatusBadRequest},
		{name: "path token", req: http01Request(http01ActionPresent, shortToken+"/etc", shortToken+"/etc."+thumb), want: http.StatusBadRequest},
		{name: "dot-dot token", req: http01Request(http01ActionPresent, shortToken+"..", shortToken+"..."+thumb), want: http.StatusBadRequest},
		{name: "empty token", req: http01Request(http01ActionPresent, "", ""), want: http.StatusBadRequest},
		{name: "missing thumbprint", req: http01Request(http01ActionPresent, http01TestToken, http01TestToken+"."), want: http.StatusBadRequest},
		{name: "short thumbprint", req: http01Request(http01ActionPresent, http01TestToken, http01TestToken+"."+strings.Repeat("B", 42)), want: http.StatusBadRequest},
		{name: "long thumbprint", req: http01Request(http01ActionPresent, http01TestToken, http01TestToken+"."+strings.Repeat("B", 44)), want: http.StatusBadRequest},
		{name: "padded thumbprint", req: http01Request(http01ActionPresent, http01TestToken, http01TestToken+"."+strings.Repeat("B", 42)+"="), want: http.StatusBadRequest},
		{name: "key authorization for another token", req: http01Request(http01ActionPresent, http01TestToken, otherToken+"."+thumb), want: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, resp := callHTTP01(t, a, tt.req)
			if code != tt.want || resp.Success {
				t.Fatalf("status = %d, response = %+v, want status %d and failure", code, resp, tt.want)
			}
			if strings.Contains(resp.Error, tt.req.Token) && tt.req.Token != "" {
				t.Fatalf("response echoed the token: %q", resp.Error)
			}
		})
	}
	if names := http01EntryNames(t, webroot); len(names) != 0 {
		t.Fatalf("invalid requests must not write into the webroot: %v", names)
	}
}

func TestHTTP01NotConfiguredReturnsConflict(t *testing.T) {
	a := newHTTP01TestAgent(t, "")
	code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if code != http.StatusConflict || resp.Success {
		t.Fatalf("disabled endpoint: status = %d, response = %+v", code, resp)
	}
	if !strings.Contains(resp.Error, "not configured") {
		t.Fatalf("error = %q, want a fixed not-configured description", resp.Error)
	}
	if resp.AgentID != "agent-http01" {
		t.Fatalf("agent id = %q, want the local agent id", resp.AgentID)
	}
}

func TestHTTP01RejectsOversizedAndMalformedBodies(t *testing.T) {
	a := newHTTP01TestAgent(t, t.TempDir())
	valid, err := json.Marshal(http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
	if err != nil {
		t.Fatal(err)
	}
	unknownField, err := json.Marshal(map[string]any{
		"agent_id":          "agent-http01",
		"action":            http01ActionPresent,
		"token":             http01TestToken,
		"key_authorization": http01TestKeyAuth,
		"path":              "/tmp",
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		body string
	}{
		{name: "oversized", body: strings.Repeat("a", 5<<10)},
		{name: "trailing json value", body: string(valid) + ` {"x":1}`},
		{name: "unknown field", body: string(unknownField)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, resp := callHTTP01Body(t, a, tt.body)
			if code != http.StatusBadRequest || resp.Success {
				t.Fatalf("status = %d, response = %+v, want 400 and failure", code, resp)
			}
		})
	}
}

func TestNewDisablesInvalidHTTP01Webroot(t *testing.T) {
	base := func(t *testing.T) Config {
		dir := t.TempDir()
		return Config{
			AgentID:      "agent-http01",
			CertDir:      filepath.Join(dir, "certs"),
			CertFile:     filepath.Join(dir, "agent.crt"),
			KeyFile:      filepath.Join(dir, "agent.key"),
			ServerCAFile: filepath.Join(dir, "ca.crt"),
		}
	}
	newAgent := func(t *testing.T, cfg Config) *Agent {
		t.Helper()
		a, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("New must not fail for an optional invalid webroot: %v", err)
		}
		return a
	}

	tests := []struct {
		name    string
		webroot func(t *testing.T) string
	}{
		{name: "relative", webroot: func(t *testing.T) string { return "relative/webroot" }},
		{name: "unclean", webroot: func(t *testing.T) string { return t.TempDir() + "/" }},
		{name: "missing", webroot: func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }},
		{name: "regular file", webroot: func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "webroot")
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
		{name: "symlink", webroot: func(t *testing.T) string {
			link := filepath.Join(t.TempDir(), "webroot")
			if err := os.Symlink(t.TempDir(), link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{name: "group writable", webroot: func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o770); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{name: "world writable", webroot: func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o777); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base(t)
			cfg.HTTP01Webroot = tt.webroot(t)
			a := newAgent(t, cfg)
			if a.http01Root != nil {
				t.Fatal("invalid webroot must disable HTTP-01")
			}
			code, resp := callHTTP01(t, a, http01Request(http01ActionPresent, http01TestToken, http01TestKeyAuth))
			if code != http.StatusConflict || resp.Success {
				t.Fatalf("disabled endpoint: status = %d, response = %+v", code, resp)
			}
			if resp.AgentID != a.cfg.AgentID {
				t.Fatalf("agent id = %q, want the local agent id", resp.AgentID)
			}
		})
	}

	t.Run("valid", func(t *testing.T) {
		cfg := base(t)
		cfg.HTTP01Webroot = t.TempDir()
		a := newAgent(t, cfg)
		if a.http01Root == nil {
			t.Fatal("expected an open webroot root")
		}
	})
}

func TestInvalidHTTP01WebrootDoesNotAffectDeploy(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Config{
		CertDir:       dir,
		CertFile:      filepath.Join(dir, "agent.crt"),
		KeyFile:       filepath.Join(dir, "agent.key"),
		ServerCAFile:  filepath.Join(dir, "ca.crt"),
		HTTP01Webroot: "relative/webroot",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New must keep running with an invalid optional webroot: %v", err)
	}
	a.nginxInstalled = false
	resp := a.deploy(newTestChain(t, leafSpec{}).request("example.com"))
	if !resp.Success {
		t.Fatalf("domain deploy must be unaffected by the invalid webroot: %+v", resp)
	}
}
