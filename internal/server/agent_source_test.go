package server

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/store"
)

// newAgentSourceTestServer builds a control server that can distribute Agent
// releases: stable version, safe cache root and a known control-port pin.
func newAgentSourceTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	withServerVersion(t, "v1.2.3")
	srv, st, _ := newControlTestServer(t)
	srv.cfg = Config{AgentDistCacheDir: filepath.Join(t.TempDir(), "agent-dist")}
	srv.serverSPKIPin = agentDistTestPin
	return srv, st
}

func TestCreateAgentTokenWithSourceRecordsChoice(t *testing.T) {
	for _, source := range []string{"", domain.DistSourceGitHub, domain.DistSourceServer} {
		t.Run("source="+source, func(t *testing.T) {
			srv, st := newAgentSourceTestServer(t)
			token, _, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, source)
			if err != nil {
				t.Fatal(err)
			}
			rec := st.State().Tokens[token]
			if rec == nil {
				t.Fatal("token was not persisted")
			}
			if rec.DistSource != source {
				t.Fatalf("token DistSource = %q, want %q", rec.DistSource, source)
			}
		})
	}
	t.Run("whitespace is trimmed", func(t *testing.T) {
		srv, st := newAgentSourceTestServer(t)
		token, _, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, " server ")
		if err != nil {
			t.Fatal(err)
		}
		if got := st.State().Tokens[token].DistSource; got != domain.DistSourceServer {
			t.Fatalf("token DistSource = %q, want server", got)
		}
	})
}

func TestCreateAgentTokenWithSourceRejectsInvalid(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	before := len(st.State().Tokens)
	for _, source := range []string{"bogus", "GitHub", "ftp", "server ;; rm -rf /"} {
		if _, _, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, source); err == nil {
			t.Fatalf("source %q was accepted", source)
		}
	}
	if after := len(st.State().Tokens); after != before {
		t.Fatalf("tokens = %d, want %d", after, before)
	}
}

func TestCreateAgentTokenWithServerSourceRequiresAvailability(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	withServerVersion(t, "dev")
	before := len(st.State().Tokens)
	if _, _, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, domain.DistSourceServer); err == nil {
		t.Fatal("server source was accepted without distribution")
	}
	if after := len(st.State().Tokens); after != before {
		t.Fatalf("tokens = %d, want %d", after, before)
	}
}

func TestRegisterCopiesTokenDistSource(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	token, agentID, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, domain.DistSourceServer)
	if err != nil {
		t.Fatal(err)
	}
	_, csrPEM := controlTestCSR(t, "agent")
	rw := doRegister(srv, registerBody(t, token, "", "my-agent", 9123, csrPEM))
	if rw.Code != http.StatusOK {
		t.Fatalf("register status = %d, body=%s", rw.Code, rw.Body.String())
	}
	agent := st.State().Agents[agentID]
	if agent == nil {
		t.Fatal("agent was not persisted")
	}
	if agent.DistSource != domain.DistSourceServer {
		t.Fatalf("agent DistSource = %q, want server", agent.DistSource)
	}
}

func TestRegisterFallsBackWhenServerDistributionUnavailable(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	var logs bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	token, agentID, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, domain.DistSourceServer)
	if err != nil {
		t.Fatal(err)
	}
	withServerVersion(t, "dev")
	_, csrPEM := controlTestCSR(t, "agent")
	rw := doRegister(srv, registerBody(t, token, "", "my-agent", 9123, csrPEM))
	if rw.Code != http.StatusOK {
		t.Fatalf("register status = %d, body=%s", rw.Code, rw.Body.String())
	}
	// The Agent's stored source must not outlive the capability: it falls back
	// to the configured default, while the consumed token record keeps the
	// requested value.
	if got := st.State().Agents[agentID].DistSource; got != "" {
		t.Fatalf("agent DistSource = %q, want empty fallback", got)
	}
	if rec := st.State().Tokens[token]; rec == nil || rec.DistSource != domain.DistSourceServer {
		t.Fatalf("token record = %+v, want its server source preserved", rec)
	}
	if got := strings.Count(logs.String(), "agent registered while server distribution was unavailable"); got != 1 {
		t.Fatalf("warning count = %d, want 1; logs=%s", got, logs.String())
	}
	if !strings.Contains(logs.String(), agentID) {
		t.Fatalf("warning does not identify the Agent: %s", logs.String())
	}
}

func TestCreateAgentTokenWithoutSourceFollowsDefault(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	srv.cfg.AgentDistEnabled = true
	token, _, err := srv.CreateAgentTokenWithCertificatesAndSource("agent", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	// Empty stays empty in the record; the default is applied when the source
	// is resolved, so later configuration changes can still take effect.
	if got := st.State().Tokens[token].DistSource; got != "" {
		t.Fatalf("token DistSource = %q, want empty", got)
	}
	if got := srv.agentDistDefaultSource(); got != domain.DistSourceServer {
		t.Fatalf("default source = %q, want server", got)
	}
}

func TestSetAgentDistSource(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["agent"] = &domain.Agent{ID: "agent", Name: "agent", Status: domain.AgentRegistered}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := srv.SetAgentDistSource("agent", domain.DistSourceServer); err != nil {
		t.Fatalf("set server: %v", err)
	}
	if got := st.State().Agents["agent"].DistSource; got != domain.DistSourceServer {
		t.Fatalf("DistSource = %q, want server", got)
	}
	// Switching back to GitHub is allowed even when distribution is available.
	if err := srv.SetAgentDistSource("agent", domain.DistSourceGitHub); err != nil {
		t.Fatalf("set github: %v", err)
	}
	if got := st.State().Agents["agent"].DistSource; got != domain.DistSourceGitHub {
		t.Fatalf("DistSource = %q, want github", got)
	}

	for _, source := range []string{"", "bogus", "Server"} {
		if err := srv.SetAgentDistSource("agent", source); err == nil {
			t.Fatalf("source %q was accepted", source)
		}
	}
	if err := srv.SetAgentDistSource("missing", domain.DistSourceGitHub); !errors.Is(err, errNotFound) {
		t.Fatalf("missing agent error = %v, want errNotFound", err)
	}
	if got := st.State().Agents["agent"].DistSource; got != domain.DistSourceGitHub {
		t.Fatalf("rejected updates changed DistSource to %q", got)
	}
}

func TestSetAgentDistSourceRejectsUnavailableServer(t *testing.T) {
	srv, st := newAgentSourceTestServer(t)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["agent"] = &domain.Agent{ID: "agent", Name: "agent", Status: domain.AgentRegistered, DistSource: domain.DistSourceGitHub}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	withServerVersion(t, "dev")
	err := srv.SetAgentDistSource("agent", domain.DistSourceServer)
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("error = %v, want an availability rejection", err)
	}
	if got := st.State().Agents["agent"].DistSource; got != domain.DistSourceGitHub {
		t.Fatalf("rejected update changed DistSource to %q", got)
	}
	// Update status is unrelated and must stay untouched.
	if got := st.State().Agents["agent"].UpdateStatus; got != "" {
		t.Fatalf("update status = %q, want empty", got)
	}
}
