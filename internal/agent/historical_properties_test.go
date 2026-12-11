package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// This file backfills property coverage for historical fixes. The ledger that
// maps each property to its source commit, production function and earlier
// example tests is docs/historical-bug-properties.md.

// nginxCommandCases enumerates the fixed binary locations the agent resolves
// from its startup whitelist. No request value can select a binary or argv.
var nginxCommandCases = []struct {
	name      string
	nginxPath string
	systemctl string
}{
	{name: "systemd with usr-sbin nginx", nginxPath: "/usr/sbin/nginx", systemctl: "/bin/systemctl"},
	{name: "systemd with usr-bin nginx", nginxPath: "/usr/bin/nginx", systemctl: "/usr/bin/systemctl"},
	{name: "no systemctl fallback", nginxPath: "/usr/sbin/nginx", systemctl: ""},
}

// TestNginxCommandContractProperty covers the nginx deployment lineage:
// f791ed5 switched reload to systemctl restart, 2013730 made restart the
// validator, and eeeac38 superseded both with the current contract — a
// bounded nginx -t validation followed by systemctl reload (or the
// non-systemd nginx -s reload fallback). The property asserts that every
// resolution emits exactly the documented fixed argv, surfaces the runner
// error without falling through to another binary, and never adds a second
// command on failure.
func TestNginxCommandContractProperty(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range nginxCommandCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, fail := range []bool{false, true} {
				var calls [][2]string
				runnerErr := error(nil)
				if fail {
					runnerErr = errors.New("command failed")
				}
				a := &Agent{
					nginxPath:      tc.nginxPath,
					systemctlPath:  tc.systemctl,
					nginxInstalled: true,
					log:            logger,
					nginxTimeout:   time.Second,
					runFn: func(_ context.Context, bin string, args []string) ([]byte, error) {
						calls = append(calls, [2]string{bin, strings.Join(args, " ")})
						return []byte("command output"), runnerErr
					},
				}

				// Validation is always the hard-coded nginx -t, independent of
				// whether systemd is available.
				calls = nil
				out, err := a.validateNginx()
				if (err != nil) != fail {
					t.Fatalf("validateNginx error = %v, fail=%v", err, fail)
				}
				if out != "command output" {
					t.Fatalf("validateNginx output = %q, want runner output", out)
				}
				wantValidate := [2]string{tc.nginxPath, "-t"}
				if len(calls) != 1 || calls[0] != wantValidate {
					t.Fatalf("validateNginx calls = %v, want [%v]", calls, wantValidate)
				}

				// The reload step is exactly one command: systemctl reload
				// nginx when systemd exists, otherwise nginx -s reload. On
				// failure it must not try the other binary.
				calls = nil
				out, err = a.reloadNginx(context.Background())
				if (err != nil) != fail {
					t.Fatalf("reloadNginx error = %v, fail=%v", err, fail)
				}
				if out != "command output" {
					t.Fatalf("reloadNginx output = %q, want runner output", out)
				}
				wantReload := [2]string{tc.nginxPath, "-s reload"}
				if tc.systemctl != "" {
					wantReload = [2]string{tc.systemctl, "reload nginx"}
				}
				if len(calls) != 1 || calls[0] != wantReload {
					t.Fatalf("reloadNginx calls = %v, want [%v]", calls, wantReload)
				}
				for _, call := range calls {
					if call[0] != tc.nginxPath && call[0] != tc.systemctl {
						t.Fatalf("command used non-whitelisted binary %q", call[0])
					}
					switch call[1] {
					case "-t", "reload nginx", "-s reload":
					default:
						t.Fatalf("command used unexpected argv %q", call[1])
					}
				}
			}
		})
	}
}
