package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// writeInstallScriptMocks writes the fixed command substitutes used to run the
// real agent/install.sh without root, curl or systemd. It returns a PATH entry.
func writeInstallScriptMocks(t *testing.T, dir string, scripts map[string]string) string {
	t.Helper()
	mockBin := filepath.Join(dir, "mock-bin")
	if err := os.Mkdir(mockBin, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(mockBin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return mockBin
}

func installScriptEnv(mockBin string, extra ...string) []string {
	env := append(os.Environ(), "PATH="+mockBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return append(env, extra...)
}

const distInstallBaseArgs = `-server https://127.0.0.1:9444 -token tok -ca-fingerprint SHA256:abcd`

func installScriptPath(t *testing.T) string {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "..", "agent", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return script
}

func TestInstallScriptsRejectUnsafeDistArguments(t *testing.T) {
	script := installScriptPath(t)
	tests := []struct {
		name     string
		distArgs string
		want     string
	}{
		{"non-https base", "-dist-base http://127.0.0.1:9444/agent-dist/v1.2.3", "-dist-base must start with https://"},
		{"missing pin", "-dist-base https://127.0.0.1:9444/agent-dist/v1.2.3", "-dist-pin is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "curl-called")
			mockBin := writeInstallScriptMocks(t, dir, map[string]string{
				"id":    "#!/bin/bash\nprintf '0\\n'\n",
				"uname": "#!/bin/bash\ncase \"$1\" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n",
				"curl":  "#!/bin/bash\necho called > \"$OMA_CURL_MARKER\"\nexit 1\n",
			})
			args := []string{script, "-config", filepath.Join(dir, "agent", "config.json")}
			args = append(args, strings.Fields(distInstallBaseArgs)...)
			args = append(args, strings.Fields(tt.distArgs)...)
			cmd := exec.Command("bash", args...)
			cmd.Dir = dir
			cmd.Env = installScriptEnv(mockBin, "OMA_CURL_MARKER="+marker)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("install.sh accepted %s", tt.distArgs)
			}
			if !strings.Contains(string(out), tt.want) {
				t.Fatalf("output = %q, want %q", out, tt.want)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("curl ran before rejecting arguments: %v", statErr)
			}
		})
	}
}

func TestInstallScriptsDistDownloadsWithPinAndStopsOnChecksumMismatch(t *testing.T) {
	script := installScriptPath(t)
	dir := t.TempDir()
	pin := "sha256//" + strings.Repeat("A", 44)
	base := "https://127.0.0.1:9444/agent-dist/v1.2.3"
	curlArgs := filepath.Join(dir, "curl-args")
	urls := filepath.Join(dir, "urls")
	systemctlMarker := filepath.Join(dir, "systemctl-called")
	tarMarker := filepath.Join(dir, "tar-called")
	mockBin := writeInstallScriptMocks(t, dir, map[string]string{
		"id":        "#!/bin/bash\nprintf '0\\n'\n",
		"uname":     "#!/bin/bash\ncase \"$1\" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n",
		"sha256sum": "#!/bin/bash\nprintf '%064d  %s\\n' 1 \"$1\"\n",
		"systemctl": "#!/bin/bash\necho called > \"$OMA_SYSTEMCTL_MARKER\"\nexit 1\n",
		"tar":       "#!/bin/bash\necho called > \"$OMA_TAR_MARKER\"\nexit 1\n",
		"curl": `#!/bin/bash
set -eu
out=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --proto|--proto-redir|--max-redirs|--pinnedpubkey) printf '%s=%s\n' "$1" "$2" >> "$OMA_CURL_ARGS"; shift 2 ;;
    -k|-fsSL) printf '%s\n' "$1" >> "$OMA_CURL_ARGS"; shift ;;
    -o) out="$2"; shift 2 ;;
    *) printf '%s\n' "$1" >> "$OMA_URLS"; shift ;;
  esac
done
case "$out" in
  */checksums.txt) printf '%064d  oh-my-acme-agent_linux_amd64.tar.gz\n' 0 > "$out" ;;
  *) printf 'not-an-archive' > "$out" ;;
esac
`,
	})
	args := []string{
		script, "-config", filepath.Join(dir, "agent", "config.json"),
		"-dist-base", base, "-dist-pin", pin,
	}
	args = append(args, strings.Fields(distInstallBaseArgs)...)
	cmd := exec.Command("bash", args...)
	cmd.Dir = dir
	cmd.Env = installScriptEnv(mockBin,
		"OMA_CURL_ARGS="+curlArgs, "OMA_URLS="+urls,
		"OMA_SYSTEMCTL_MARKER="+systemctlMarker, "OMA_TAR_MARKER="+tarMarker)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("install.sh ignored the checksum mismatch: %s", out)
	}
	if !strings.Contains(string(out), "checksum mismatch") {
		t.Fatalf("output = %q, want a checksum failure", out)
	}
	downloaded, readErr := os.ReadFile(urls)
	if readErr != nil {
		t.Fatal(readErr)
	}
	wantURLs := base + "/oh-my-acme-agent_linux_amd64.tar.gz\n" + base + "/checksums.txt\n"
	if string(downloaded) != wantURLs {
		t.Fatalf("URLs = %q, want %q", downloaded, wantURLs)
	}
	flags, readErr := os.ReadFile(curlArgs)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, want := range []string{"--max-redirs=0", "-k", "--pinnedpubkey=" + pin} {
		if !strings.Contains(string(flags), want+"\n") {
			t.Fatalf("curl flags = %q, missing %q", flags, want)
		}
	}
	for name, marker := range map[string]string{"systemctl": systemctlMarker, "tar": tarMarker} {
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("%s ran before the checksum was verified: %v", name, statErr)
		}
	}
	if _, statErr := os.Stat(filepath.Join(dir, "agent")); !os.IsNotExist(statErr) {
		t.Fatalf("install directory was created before verification: %v", statErr)
	}
}
