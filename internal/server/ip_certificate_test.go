package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
	"github.com/Flyinsky2004/oh-my-acme/internal/store"
)

// seedIPState seeds an enabled Let's Encrypt production CA, an Agent and one
// IP certificate bound to it. The certificate IP is an ordinary public address
// string; no network request is ever made by these tests.
func seedIPState(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.WithState(true, func(s *domain.State) error {
		s.CAs["le-prod"] = &domain.ACMECA{ID: "le-prod", Name: "LE", DirectoryURL: caLetsEncryptProd, Enabled: true}
		s.CAs["le-stage"] = &domain.ACMECA{ID: "le-stage", Name: "LES", DirectoryURL: caLetsEncryptTest, Enabled: true}
		s.Agents["agent1"] = &domain.Agent{ID: "agent1", Name: "one", Address: "192.0.2.10", Port: 9123}
		s.Agents["agent2"] = &domain.Agent{ID: "agent2", Name: "two", Address: "192.0.2.11", Port: 9123}
		s.Certificates["cert-ip"] = &domain.Certificate{
			ID: "cert-ip", Kind: domain.CertificateKindIP,
			RootDomain: "8.8.8.8", SanDomains: []string{"8.8.8.8"},
			ACMEID: "le-prod", KeyType: domain.KeyTypeEC256, Enabled: true,
			TargetAgents: []string{"agent1"},
			Deploys:      map[string]*domain.AgentDeployState{},
			IssueStatus:  domain.StatusPending,
			CreatedAt:    time.Now(),
		}
		s.Credentials["cred1"] = &domain.CloudflareCredential{ID: "cred1", Name: "CF", Enabled: true, Token: "token"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateIPCertificateContractAndLegacyDomainBehaviour(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	srv := &Server{st: st}

	id, err := srv.CreateIPCertificate("8.8.4.4", "agent2", "le-prod", domain.KeyTypeEC384)
	if err != nil {
		t.Fatalf("create ip certificate: %v", err)
	}
	cert := st.State().Certificates[id]
	if cert == nil {
		t.Fatal("ip certificate not persisted")
	}
	if cert.Kind != domain.CertificateKindIP || cert.RootDomain != "8.8.4.4" {
		t.Fatalf("certificate = %+v", cert)
	}
	if cert.CredentialID != "" {
		t.Fatalf("IP certificate carries a Cloudflare credential: %q", cert.CredentialID)
	}
	if len(cert.SanDomains) != 1 || cert.SanDomains[0] != "8.8.4.4" {
		t.Fatalf("SAN = %v", cert.SanDomains)
	}
	if len(cert.TargetAgents) != 1 || cert.TargetAgents[0] != "agent2" {
		t.Fatalf("targets = %v", cert.TargetAgents)
	}
	if cert.KeyType != domain.KeyTypeEC384 {
		t.Fatalf("key type = %s", cert.KeyType)
	}

	// Legacy domain certificates keep their empty Kind and wildcard SAN.
	domainID, err := srv.CreateCertificate("example.com", "cred1", "le-prod", domain.KeyTypeEC256, nil)
	if err != nil {
		t.Fatalf("create domain certificate: %v", err)
	}
	legacy := st.State().Certificates[domainID]
	if legacy.Kind != "" || legacy.IsIP() {
		t.Fatalf("legacy kind = %q", legacy.Kind)
	}
	if len(legacy.SanDomains) != 2 || legacy.SanDomains[1] != "*.example.com" {
		t.Fatalf("legacy SAN = %v", legacy.SanDomains)
	}

	// A bare IP must never enter the domain branch, even though the old
	// character rules would accept dotted decimal text.
	if _, err := srv.CreateCertificate("8.8.8.8", "cred1", "le-prod", domain.KeyTypeEC256, nil); err == nil {
		t.Fatal("domain creation accepted a bare IP")
	}
	if _, err := srv.CreateCertificate("1.2.3.4", "cred1", "le-prod", domain.KeyTypeEC256, nil); err == nil {
		t.Fatal("domain creation accepted a bare IPv4 literal")
	}
}

func TestCreateIPCertificateRejectsPrivateAddressesBadTargetsAndCAs(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	if err := st.WithState(true, func(s *domain.State) error {
		s.CAs["custom"] = &domain.ACMECA{ID: "custom", Name: "custom", DirectoryURL: "https://example.invalid/directory", Enabled: true}
		s.CAs["disabled"] = &domain.ACMECA{ID: "disabled", Name: "off", DirectoryURL: caLetsEncryptProd, Enabled: false}
		s.Agents["no-addr"] = &domain.Agent{ID: "no-addr", Address: "", Port: 9123}
		s.Agents["no-port"] = &domain.Agent{ID: "no-port", Address: "192.0.2.12", Port: 0}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st}

	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "169.254.1.1", "203.0.113.9", "::1", "fe80::1"} {
		if _, err := srv.CreateIPCertificate(ip, "agent1", "le-prod", domain.KeyTypeEC256); err == nil {
			t.Errorf("private/special address %s accepted", ip)
		}
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "", "le-prod", domain.KeyTypeEC256); !errors.Is(err, errIPAgentRequired) {
		t.Fatalf("missing agent err = %v", err)
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "missing", "le-prod", domain.KeyTypeEC256); err == nil {
		t.Fatal("unknown agent accepted")
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "no-addr", "le-prod", domain.KeyTypeEC256); err == nil {
		t.Fatal("agent without address accepted")
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "no-port", "le-prod", domain.KeyTypeEC256); err == nil {
		t.Fatal("agent without port accepted")
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "agent1", "custom", domain.KeyTypeEC256); !errors.Is(err, errIPCA) {
		t.Fatalf("non-LE CA err = %v", err)
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "agent1", "disabled", domain.KeyTypeEC256); err == nil {
		t.Fatal("disabled CA accepted")
	}
	if _, err := srv.CreateIPCertificate("8.8.8.8", "agent1", "le-prod", "bogus"); err == nil {
		t.Fatal("unknown key type accepted")
	}

	// The seeded cert-ip already binds agent1 to 8.8.8.8.
	if _, err := srv.CreateIPCertificate("8.8.8.8", "agent1", "le-prod", domain.KeyTypeEC256); !errors.Is(err, errIPDuplicate) {
		t.Fatalf("duplicate err = %v", err)
	}
}

func TestUpdateIPCertificateRebindAndKindRules(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-ip"].Current = &domain.CertificateVersion{ID: "v1"}
		s.Certificates["cert-domain"] = &domain.Certificate{
			ID: "cert-domain", RootDomain: "example.com", SanDomains: []string{"example.com", "*.example.com"},
			CredentialID: "cred1", ACMEID: "le-prod", KeyType: domain.KeyTypeEC256, Enabled: true,
			TargetAgents: []string{"agent1"}, Deploys: map[string]*domain.AgentDeployState{},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st}

	if err := srv.UpdateIPCertificate("cert-ip", "8.8.4.4", "agent1", "le-prod", domain.KeyTypeEC256, true); !errors.Is(err, errIPIssuedRebind) {
		t.Fatalf("issued address change err = %v", err)
	}
	if err := srv.UpdateIPCertificate("cert-ip", "8.8.8.8", "agent2", "le-prod", domain.KeyTypeEC256, true); !errors.Is(err, errIPIssuedRebind) {
		t.Fatalf("issued target change err = %v", err)
	}
	if err := srv.UpdateIPCertificate("cert-ip", "8.8.8.8", "agent1", "le-stage", domain.KeyTypeRSA2048, false); err != nil {
		t.Fatalf("issued CA/algorithm/enabled edit: %v", err)
	}
	cert := st.State().Certificates["cert-ip"]
	if cert.Enabled || cert.ACMEID != "le-stage" || cert.KeyType != domain.KeyTypeRSA2048 {
		t.Fatalf("certificate after edit = %+v", cert)
	}
	if err := srv.UpdateCertificate("cert-ip", "example.com", "cred1", "le-prod", domain.KeyTypeEC256, true, nil); !errors.Is(err, errIPKindMismatch) {
		t.Fatalf("domain update of IP cert err = %v", err)
	}
	if err := srv.UpdateIPCertificate("cert-domain", "8.8.8.8", "agent1", "le-prod", domain.KeyTypeEC256, true); !errors.Is(err, errIPKindMismatch) {
		t.Fatalf("IP update of domain cert err = %v", err)
	}

	// Before issuance the address and target may still be corrected.
	id, err := srv.CreateIPCertificate("8.8.4.4", "agent2", "le-prod", domain.KeyTypeEC256)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.UpdateIPCertificate(id, "9.9.9.9", "agent1", "le-prod", domain.KeyTypeEC256, true); err != nil {
		t.Fatalf("unissued correction: %v", err)
	}
	// Duplicate (agent1, 8.8.8.8) already exists as cert-ip.
	if err := srv.UpdateIPCertificate(id, "8.8.8.8", "agent1", "le-prod", domain.KeyTypeEC256, true); !errors.Is(err, errIPDuplicate) {
		t.Fatalf("duplicate update err = %v", err)
	}
}

func TestDeleteAgentDisablesIPCertificateAndBlocksBinding(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-ip"].Current = &domain.CertificateVersion{ID: "v1"}
		s.Certificates["cert-ip"].Deploys["agent1"] = &domain.AgentDeployState{AgentID: "agent1", VersionID: "v1", Status: domain.StatusSuccess}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st, log: slog.Default()}
	srv.DeleteAgent("agent1")

	cert := st.State().Certificates["cert-ip"]
	if cert.Enabled {
		t.Fatal("IP certificate was not disabled after its Agent was deleted")
	}
	if len(cert.TargetAgents) != 1 || cert.TargetAgents[0] != "agent1" {
		t.Fatalf("IP binding changed on delete: %v", cert.TargetAgents)
	}
	if cert.Deploys["agent1"] != nil {
		t.Fatal("deploy record for the deleted Agent was not cleared")
	}
	if _, err := srv.StartDeploy("cert-ip"); !errors.Is(err, errIPDeployTargetMissing) {
		t.Fatalf("deploy after delete err = %v", err)
	}
	if err := srv.DeployAll(context.Background(), "cert-ip"); !errors.Is(err, errIPDeployTargetMissing) {
		t.Fatalf("deploy all after delete err = %v", err)
	}
	if err := srv.DeployCert(context.Background(), "cert-ip", "agent1"); err == nil {
		t.Fatal("direct deploy to deleted Agent succeeded")
	}
	if st.State().Certificates["cert-ip"].Deploys["agent1"] != nil {
		t.Fatal("late deploy result recreated a record for the deleted Agent")
	}

	if _, _, err := srv.CreateAgentTokenWithCertificates("new", []string{"cert-ip"}); !errors.Is(err, errCertificateSelectionKind) {
		t.Fatalf("token selection of IP cert err = %v", err)
	}
	if err := st.WithState(true, func(s *domain.State) error {
		bindAgentToCertificates(s, "fresh-agent", []string{"cert-ip"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := st.State().Certificates["cert-ip"].TargetAgents; len(got) != 1 || got[0] != "agent1" {
		t.Fatalf("token consumption rewrote the IP binding: %v", got)
	}
	web := &Web{srv: srv}
	if options := web.agentCertificateOptions(); len(options) != 0 {
		t.Fatalf("IP certificate offered to registration tokens: %+v", options)
	}
}

func TestClaimIssueIPUsesBoundAgentSnapshotWithoutCredential(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	srv := &Server{st: st}

	// IP invariants are re-checked at claim time.
	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-ip"].TargetAgents = []string{"agent1", "agent2"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := srv.claimIssue("cert-ip", taskTypeIssue); !errors.Is(err, errIPAgentRequired) {
		t.Fatalf("multi-target claim err = %v", err)
	}
	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-ip"].TargetAgents = []string{"agent1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	plan, task, started, err := srv.claimIssue("cert-ip", taskTypeIssue)
	if err != nil || !started || task == nil {
		t.Fatalf("claim ip: plan=%+v task=%v started=%v err=%v", plan, task, started, err)
	}
	if plan.Kind != domain.CertificateKindIP || plan.IPAddress != "8.8.8.8" {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.HTTP01Agent.ID != "agent1" || plan.HTTP01Agent.Address != "192.0.2.10" {
		t.Fatalf("HTTP-01 target snapshot = %+v", plan.HTTP01Agent)
	}
	if plan.Credential.Token != "" || plan.Credential.ID != "" {
		t.Fatalf("IP plan carries a credential: %+v", plan.Credential)
	}
	if plan.DirectoryURL != caLetsEncryptProd {
		t.Fatalf("directory = %q", plan.DirectoryURL)
	}

	// A domain certificate still requires an enabled credential.
	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-domain"] = &domain.Certificate{
			ID: "cert-domain", RootDomain: "example.com", SanDomains: []string{"example.com", "*.example.com"},
			CredentialID: "missing", ACMEID: "le-prod", KeyType: domain.KeyTypeEC256,
			TargetAgents: []string{"agent1"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := srv.claimIssue("cert-domain", taskTypeIssue); err == nil {
		t.Fatal("domain claim succeeded without a credential")
	}
}

func TestStartDeployIPOnlyTouchesBoundAgent(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-ip"].Current = &domain.CertificateVersion{ID: "v1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st, ctx: context.Background(), log: slog.Default()}

	if _, err := srv.StartDeployToAgents("cert-ip", []string{"agent2"}); !errors.Is(err, errInvalidTargetAgent) {
		t.Fatalf("foreign selection err = %v", err)
	}
	if _, err := srv.StartDeployToAgents("cert-ip", []string{"agent1", "agent2"}); !errors.Is(err, errInvalidTargetAgent) {
		t.Fatalf("mixed selection err = %v", err)
	}
	if err := srv.DeployCert(context.Background(), "cert-ip", "agent2"); !errors.Is(err, errIPDeployTarget) {
		t.Fatalf("direct deploy to foreign agent err = %v", err)
	}
	if st.State().Certificates["cert-ip"].Deploys["agent2"] != nil {
		t.Fatal("foreign agent deploy record was created")
	}

	if err := st.WithState(true, func(s *domain.State) error {
		s.Certificates["cert-ip"].TargetAgents = []string{"agent1", "agent2"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.StartDeploy("cert-ip"); !errors.Is(err, errIPDeployTarget) {
		t.Fatalf("multi-target deploy err = %v", err)
	}
	if err := srv.DeployAll(context.Background(), "cert-ip"); !errors.Is(err, errIPDeployTarget) {
		t.Fatalf("multi-target deploy all err = %v", err)
	}
}

func TestShortLivedIPCertificateRenewWindow(t *testing.T) {
	now := time.Now()
	ipCert := func(issuedAgo, expiresIn time.Duration) *domain.Certificate {
		return &domain.Certificate{
			ID: "cert-ip", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
			SanDomains: []string{"8.8.8.8"},
			Current:    &domain.CertificateVersion{IssuedAt: now.Add(-issuedAgo), ExpiresAt: now.Add(expiresIn)},
		}
	}
	if !inRenewWindow(ipCert(150*time.Hour, 10*time.Hour), 30) {
		t.Fatal("short-lived IP certificate inside lifetime/3 was not scheduled")
	}
	if inRenewWindow(ipCert(60*time.Hour, 100*time.Hour), 30) {
		t.Fatal("short-lived IP certificate outside lifetime/3 was scheduled")
	}
	// Legacy domain certificates keep the 30-day preference for 90-day
	// lifetimes.
	legacy := &domain.Certificate{
		ID: "cert-domain", RootDomain: "example.com",
		Current: &domain.CertificateVersion{IssuedAt: now.Add(-80 * 24 * time.Hour), ExpiresAt: now.Add(10 * 24 * time.Hour)},
	}
	if !inRenewWindow(legacy, 30) {
		t.Fatal("legacy certificate inside the 30-day preference was not scheduled")
	}
}

func TestHTTP01SolverFixedEndpointAndSanitizedErrors(t *testing.T) {
	type received struct {
		method, path, action, token, keyAuth, agentID string
	}
	cases := []struct {
		name       string
		status     int
		response   string
		wantAction string
		wantSubstr string
	}{
		{name: "present ok", status: http.StatusOK, response: `{"agent_id":"agent-test","success":true}`, wantAction: "present"},
		{name: "cleanup ok", status: http.StatusOK, response: `{"agent_id":"agent-test","success":true}`, wantAction: "cleanup"},
		{name: "not found", status: http.StatusNotFound, wantAction: "present", wantSubstr: "升级 Agent"},
		{name: "conflict", status: http.StatusConflict, wantAction: "present", wantSubstr: "http01_webroot"},
		{name: "server error redacted", status: http.StatusInternalServerError, response: `raw secret-token body`, wantAction: "present", wantSubstr: "HTTP 500"},
		{name: "identity mismatch", status: http.StatusOK, response: `{"agent_id":"other","success":true}`, wantAction: "present", wantSubstr: "身份"},
		{name: "agent failure not echoed", status: http.StatusOK, response: `{"agent_id":"agent-test","success":false,"error":"failed with secret-token"}`, wantAction: "present", wantSubstr: "Agent 拒绝 HTTP-01 请求"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got atomic.Value
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body protocol.HTTP01Request
				data, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(data, &body)
				got.Store(received{
					method: r.Method, path: r.URL.Path,
					action: body.Action, token: body.Token, keyAuth: body.KeyAuthorization, agentID: body.AgentID,
				})
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.response))
			}))
			defer target.Close()

			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			agent := testAgentAt(t, target)
			agent.Name = "test-agent"
			if err := st.WithState(true, func(state *domain.State) error {
				state.Agents[agent.ID] = agent
				state.Certificates["cert1"] = &domain.Certificate{
					ID: "cert1", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
					SanDomains: []string{"8.8.8.8"}, ACMEID: "le-prod", KeyType: domain.KeyTypeEC256,
					TargetAgents: []string{agent.ID}, Deploys: map[string]*domain.AgentDeployState{},
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			pool.AddCert(target.Certificate())
			srv := &Server{st: st, log: slog.Default(), cliTLSCfg: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
			solver := &agentHTTP01Solver{srv: srv, certID: "cert1", agent: *agent}

			if tc.wantAction == "cleanup" {
				err = solver.CleanUp(context.Background(), "secret-token", "secret-key-auth")
			} else {
				err = solver.Present(context.Background(), "secret-token", "secret-key-auth")
			}
			if tc.wantSubstr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantSubstr)
			}
			if err != nil && strings.Contains(err.Error(), "secret-token") {
				t.Fatalf("challenge token leaked into error: %v", err)
			}
			value := got.Load()
			if value == nil {
				t.Fatalf("Agent did not receive the request")
			}
			req := value.(received)
			if req.method != http.MethodPost || req.path != protocol.HTTP01Path {
				t.Fatalf("request = %+v", req)
			}
			if req.action != tc.wantAction || req.agentID != agent.ID {
				t.Fatalf("request body = %+v", req)
			}
			if req.token != "secret-token" || req.keyAuth != "secret-key-auth" {
				t.Fatalf("challenge material was not forwarded verbatim: %+v", req)
			}
		})
	}
}

func TestHTTP01SolverCancellationAndRedirects(t *testing.T) {
	var redirected atomic.Int32
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
	}))
	defer redirectTarget.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/elsewhere", http.StatusFound)
	}))
	defer source.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agent := testAgentAt(t, source)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents[agent.ID] = agent
		state.Certificates["cert1"] = &domain.Certificate{
			ID: "cert1", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
			SanDomains: []string{"8.8.8.8"}, ACMEID: "le-prod", KeyType: domain.KeyTypeEC256,
			TargetAgents: []string{agent.ID},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(source.Certificate())
	pool.AddCert(redirectTarget.Certificate())
	srv := &Server{st: st, log: slog.Default(), cliTLSCfg: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	solver := &agentHTTP01Solver{srv: srv, certID: "cert1", agent: *agent}

	if err := solver.Present(context.Background(), "token", "key"); err == nil {
		t.Fatal("redirect accepted")
	}
	if redirected.Load() != 0 {
		t.Fatal("redirect target received the challenge")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := solver.Present(ctx, "token", "key"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context err = %v", err)
	}

	// A certificate no longer bound to this Agent must stop before any call.
	if err := st.WithState(true, func(state *domain.State) error {
		state.Certificates["cert1"].TargetAgents = []string{"someone-else"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := solver.Present(context.Background(), "token", "key"); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("unbound certificate err = %v", err)
	}
}

func TestIPCertificateWebEntriesAndFormSubmission(t *testing.T) {
	web, st, _ := newDeployFeedbackTestWeb(t)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["a1"] = &domain.Agent{ID: "a1", Name: "node one", Address: "8.8.8.8", Port: 9123}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// The Agents-page entry only pre-fills; it never mutates state.
	req := httptest.NewRequest(http.MethodGet, "/certificates/new?kind=ip&agent_id=a1", nil)
	rw := httptest.NewRecorder()
	web.handleCertificateNew(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("GET ip form status = %d, body=%s", rw.Code, rw.Body.String())
	}
	body := rw.Body.String()
	for _, want := range []string{
		"新建 IP 证书", `data-address="8.8.8.8"`, `value="8.8.8.8"`, `value="a1"`, "selected", "http01_webroot",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("IP form missing %q: %s", want, body)
		}
	}
	if got := len(st.State().Certificates); got != 0 {
		t.Fatalf("GET created %d certificates", got)
	}

	// The ordinary entry still renders the domain form with its own fields.
	req = httptest.NewRequest(http.MethodGet, "/certificates/new", nil)
	rw = httptest.NewRecorder()
	web.handleCertificateNew(rw, req)
	if domainBody := rw.Body.String(); !strings.Contains(domainBody, "Cloudflare 凭据") || strings.Contains(domainBody, "data-ip-form") {
		t.Fatalf("default entry did not render the domain form: %s", domainBody)
	}

	// An IP form submits with no Cloudflare credential at all.
	form := url.Values{
		"kind": {"ip"}, "ip": {"8.8.8.8"}, "agent_id": {"a1"},
		"acme_id": {"le-prod"}, "key_type": {"ec-256"},
	}
	req = httptest.NewRequest(http.MethodPost, "/certificates", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw = httptest.NewRecorder()
	web.handleCertificateCreate(rw, req)
	if rw.Code != http.StatusFound || rw.Header().Get("Location") != "/certificates" {
		t.Fatalf("POST ip status=%d location=%q body=%s", rw.Code, rw.Header().Get("Location"), rw.Body.String())
	}
	var ipCert *domain.Certificate
	for _, cert := range st.State().Certificates {
		if cert.Kind == domain.CertificateKindIP {
			ipCert = cert
		}
	}
	if ipCert == nil || ipCert.CredentialID != "" || ipCert.RootDomain != "8.8.8.8" {
		t.Fatalf("IP certificate after form submit = %+v", ipCert)
	}

	// Private addresses are rejected before persistence.
	bad := url.Values{"kind": {"ip"}, "ip": {"10.0.0.1"}, "agent_id": {"a1"}, "acme_id": {"le-prod"}}
	req = httptest.NewRequest(http.MethodPost, "/certificates", strings.NewReader(bad.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw = httptest.NewRecorder()
	web.handleCertificateCreate(rw, req)
	if rw.Code != http.StatusBadRequest {
		t.Fatalf("private IP status = %d, body=%s", rw.Code, rw.Body.String())
	}

	// Registration-candidate lists exclude IP certificates.
	if options := web.agentCertificateOptions(); len(options) != 0 {
		t.Fatalf("agent registration list includes IP certificate: %+v", options)
	}
}

func TestIPCertificateTemplatesMarkKindAndConfirmAutoDeploy(t *testing.T) {
	tmpl, err := parseWebTemplates()
	if err != nil {
		t.Fatal(err)
	}
	st := domain.State{
		Agents: map[string]*domain.Agent{"a1": {ID: "a1", Name: "node one", Address: "192.0.2.10", Port: 9123}},
	}
	ipCert := &domain.Certificate{
		ID: "cert-ip", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
		SanDomains: []string{"8.8.8.8"}, KeyType: domain.KeyTypeEC256,
		TargetAgents: []string{"a1"}, IssueStatus: domain.StatusPending,
	}
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, "certificate-row", certificateRowWithCA(st, ipCert)); err != nil {
		t.Fatal(err)
	}
	row := out.String()
	if !strings.Contains(row, "IP 证书") {
		t.Fatalf("IP row is not marked: %s", row)
	}
	if !strings.Contains(row, "自动下发") || !strings.Contains(row, "node one") {
		t.Fatalf("IP issue confirmation is missing target/auto-deploy: %s", row)
	}

	legacy := &domain.Certificate{
		ID: "cert-domain", RootDomain: "example.com", SanDomains: []string{"example.com", "*.example.com"},
		KeyType: domain.KeyTypeEC256, TargetAgents: []string{"a1"}, IssueStatus: domain.StatusPending,
	}
	out.Reset()
	if err := tmpl.ExecuteTemplate(&out, "certificate-row", certificateRowWithCA(st, legacy)); err != nil {
		t.Fatal(err)
	}
	legacyRow := out.String()
	if strings.Contains(legacyRow, "IP 证书") {
		t.Fatalf("legacy row was marked as IP: %s", legacyRow)
	}
	if !strings.Contains(legacyRow, "执行「签发证书」操作？") || strings.Contains(legacyRow, "自动下发") {
		t.Fatalf("legacy issue confirmation changed: %s", legacyRow)
	}

	// Each Agent row links to the pre-filled IP entry.
	out.Reset()
	if err := tmpl.ExecuteTemplate(&out, "agents", map[string]any{
		"Agents":               []agentRow{{ID: "a1", Name: "node one"}},
		"CSRF":                 "csrf-token",
		"SelectedCertificates": map[string]bool{},
		"ServerVersion":        "test",
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `/certificates/new?kind=ip&agent_id=a1`) {
		t.Fatalf("agents page is missing the IP certificate entry: %s", out.String())
	}
}

func TestIPCertificateKindJSONCompatibility(t *testing.T) {
	legacy, err := json.Marshal(domain.Certificate{ID: "legacy", RootDomain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(legacy), `"kind"`) {
		t.Fatalf("legacy certificate serialized a kind: %s", legacy)
	}
	ip, err := json.Marshal(domain.Certificate{ID: "ip", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ip), `"kind":"ip"`) {
		t.Fatalf("IP certificate did not serialize kind: %s", ip)
	}
}

// newHTTP01TestSolver seeds one IP certificate bound to a TLS test Agent and
// returns a solver wired to it. The response is produced by handler; calls
// counts how many HTTP-01 requests actually reached the Agent.
func newHTTP01TestSolver(t *testing.T, handler http.Handler) (*agentHTTP01Solver, *store.Store, func() int32) {
	t.Helper()
	var calls atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(target.Close)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agent := testAgentAt(t, target)
	agent.Name = "test-agent"
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents[agent.ID] = agent
		state.Certificates["cert1"] = &domain.Certificate{
			ID: "cert1", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
			SanDomains: []string{"8.8.8.8"}, ACMEID: "le-prod", KeyType: domain.KeyTypeEC256,
			TargetAgents: []string{agent.ID}, Deploys: map[string]*domain.AgentDeployState{},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())
	srv := &Server{st: st, log: slog.Default(), cliTLSCfg: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &agentHTTP01Solver{srv: srv, certID: "cert1", agent: *agent}, st, func() int32 { return calls.Load() }
}

func TestHTTP01SolverNeverEchoesAgentBody(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr, wantLog string
		status                       int
	}{
		{
			name: "failure field", status: http.StatusOK,
			body:    `{"agent_id":"agent-test","success":false,"error":"marker-text secret-token"}`,
			wantErr: "Agent 拒绝 HTTP-01 请求", wantLog: "Agent 拒绝 HTTP-01 请求",
		},
		{
			name: "conflict", status: http.StatusConflict, body: "marker-text secret-token",
			wantErr: "http01_webroot", wantLog: "409",
		},
		{
			name: "server error", status: http.StatusInternalServerError, body: "marker-text secret-token",
			wantErr: "HTTP 500", wantLog: "HTTP 500",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			solver, st, calls := newHTTP01TestSolver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			err := solver.Present(context.Background(), "secret-token", "secret-key-auth")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
			if calls() == 0 {
				t.Fatal("Agent did not receive the HTTP-01 request")
			}
			text := err.Error()
			if tc.status == http.StatusConflict {
				if !strings.Contains(text, "未启用") || !strings.Contains(text, "文件冲突") {
					t.Fatalf("409 message must ask to check both causes: %v", err)
				}
			}
			if strings.Contains(text, "marker-text") || strings.Contains(text, "secret-token") {
				t.Fatalf("Agent body or token leaked into error: %v", err)
			}
			logText, logErr := st.ReadCertificateLog("cert1")
			if logErr != nil {
				t.Fatal(logErr)
			}
			if !strings.Contains(logText, tc.wantLog) {
				t.Fatalf("certificate log missing local diagnostic %q: %s", tc.wantLog, logText)
			}
			if strings.Contains(logText, "marker-text") || strings.Contains(logText, "secret-token") {
				t.Fatalf("Agent body or token leaked into certificate log: %s", logText)
			}
		})
	}
}

func TestHTTP01SolverSkipsRequestsAfterTargetDeletion(t *testing.T) {
	solver, st, calls := newHTTP01TestSolver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"agent_id":"agent-test","success":true}`)
	}))
	if err := st.WithState(true, func(state *domain.State) error {
		delete(state.Agents, "agent-test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := solver.Present(context.Background(), "token", "key"); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("present after deletion err = %v", err)
	}
	if err := solver.CleanUp(context.Background(), "token", "key"); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("cleanup after deletion err = %v", err)
	}
	if calls() != 0 {
		t.Fatalf("deleted target received %d HTTP-01 requests", calls())
	}
	logText, err := st.ReadCertificateLog("cert1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logText, "无法清理") || !strings.Contains(logText, "未向缺失目标发起请求") {
		t.Fatalf("cleanup skip was not logged: %s", logText)
	}
}

func TestCommitIssuedVersionResetsDeployStateForIP(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	agent := *st.State().Agents["agent1"]
	if err := st.WithState(true, func(state *domain.State) error {
		cert := state.Certificates["cert-ip"]
		cert.Current = &domain.CertificateVersion{ID: "v1"}
		cert.DeployStatus = domain.StatusSuccess
		cert.Deploys["agent1"] = &domain.AgentDeployState{AgentID: "agent1", VersionID: "v1", Status: domain.StatusSuccess}
		state.Tasks["task1"] = &domain.Task{ID: "task1", Type: taskTypeIssue, CertID: "cert-ip", Status: domain.StatusRunning}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st, log: slog.Default()}
	plan := issuePlan{TaskID: "task1", CertID: "cert-ip", Kind: domain.CertificateKindIP, IPAddress: "8.8.8.8", HTTP01Agent: agent}
	if err := srv.commitIssuedVersion(plan, domain.CertificateVersion{ID: "v2"}); err != nil {
		t.Fatalf("commit issued version: %v", err)
	}
	cert := st.State().Certificates["cert-ip"]
	if cert.Current == nil || cert.Current.ID != "v2" {
		t.Fatalf("current version = %+v", cert.Current)
	}
	if cert.DeployStatus != domain.StatusPending {
		t.Fatalf("deploy status = %s, want pending", cert.DeployStatus)
	}
	if len(cert.Deploys) != 0 {
		t.Fatalf("old deploy rows survived the new version: %+v", cert.Deploys)
	}
	if task := st.State().Tasks["task1"]; task == nil || task.Status != domain.StatusSuccess {
		t.Fatalf("task = %+v", task)
	}

	// A changed management address, target, IP or a deleted certificate must
	// abort the publish and keep the previous version.
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["agent1"].Address = "192.0.2.99"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.commitIssuedVersion(plan, domain.CertificateVersion{ID: "v3"}); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("changed address err = %v", err)
	}
	if got := st.State().Certificates["cert-ip"].Current.ID; got != "v2" {
		t.Fatalf("current version changed after rejected commit: %s", got)
	}
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["agent1"].Address = agent.Address
		state.Certificates["cert-ip"].TargetAgents = []string{"agent2"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.commitIssuedVersion(plan, domain.CertificateVersion{ID: "v3"}); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("changed target err = %v", err)
	}
	if err := st.WithState(true, func(state *domain.State) error {
		state.Certificates["cert-ip"].TargetAgents = []string{"agent1"}
		state.Certificates["cert-ip"].RootDomain = "8.8.4.4"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.commitIssuedVersion(plan, domain.CertificateVersion{ID: "v3"}); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("changed IP err = %v", err)
	}
	if err := st.WithState(true, func(state *domain.State) error {
		delete(state.Certificates, "cert-ip")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.commitIssuedVersion(plan, domain.CertificateVersion{ID: "v3"}); !errors.Is(err, errIPTargetChanged) {
		t.Fatalf("deleted certificate err = %v", err)
	}
}

func TestMarkIPAutoDeployFailedPersistsStateAndLog(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Certificates["cert-ip"].Current = &domain.CertificateVersion{ID: "v1"}
		state.Certificates["cert-ip"].DeployStatus = domain.StatusPending
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st, log: slog.Default()}
	srv.markIPAutoDeployFailed("cert-ip", "agent1", "自动下发未能开始: test failure")
	cert := st.State().Certificates["cert-ip"]
	if cert.DeployStatus != domain.StatusFailed {
		t.Fatalf("deploy status = %s, want failed", cert.DeployStatus)
	}
	d := cert.Deploys["agent1"]
	if d == nil || d.Status != domain.StatusFailed || !strings.Contains(d.Error, "自动下发未能开始") || d.VersionID != "v1" {
		t.Fatalf("deploy state = %+v", d)
	}
	logText, err := st.ReadAgentDeployLog("cert-ip", "agent1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logText, "自动下发未能开始") {
		t.Fatalf("deploy log missing failure: %s", logText)
	}
}

func TestAutoDeployIPAfterIssueRecordsStartFailure(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Certificates["cert-ip"].Current = &domain.CertificateVersion{ID: "v1"}
		state.Certificates["cert-ip"].IssueStatus = domain.StatusSuccess
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Remove the bound Agent so StartDeploy fails synchronously without any
	// network request.
	if err := st.WithState(true, func(state *domain.State) error {
		delete(state.Agents, "agent1")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st, log: slog.Default()}
	srv.autoDeployIPAfterIssue(issuePlan{
		CertID: "cert-ip", Kind: domain.CertificateKindIP, IPAddress: "8.8.8.8",
		HTTP01Agent: domain.Agent{ID: "agent1"},
	})
	cert := st.State().Certificates["cert-ip"]
	if cert.DeployStatus != domain.StatusFailed {
		t.Fatalf("deploy status = %s, want failed", cert.DeployStatus)
	}
	if cert.Deploys["agent1"] != nil {
		t.Fatalf("deleted target was revived by the failure record: %+v", cert.Deploys["agent1"])
	}
	logText, err := st.ReadCertificateLog("cert-ip")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logText, "自动下发未能开始") {
		t.Fatalf("certificate log missing auto-deploy failure: %s", logText)
	}
}

func TestIPIssuedEditFormLocksAddressAndTarget(t *testing.T) {
	web, st, _ := newDeployFeedbackTestWeb(t)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["a1"] = &domain.Agent{ID: "a1", Name: "node one", Address: "192.0.2.10", Port: 9123}
		state.Certificates["cert-ip"] = &domain.Certificate{
			ID: "cert-ip", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
			SanDomains: []string{"8.8.8.8"}, ACMEID: "le-prod", KeyType: domain.KeyTypeEC256,
			Enabled: true, TargetAgents: []string{"a1"},
			Current: &domain.CertificateVersion{ID: "v1"}, Deploys: map[string]*domain.AgentDeployState{},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/certificates/cert-ip/edit", nil)
	req.SetPathValue("id", "cert-ip")
	rw := httptest.NewRecorder()
	web.handleCertificateEdit(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("status=%d, body=%s", rw.Code, rw.Body.String())
	}
	body := rw.Body.String()
	for _, want := range []string{
		"已签发：为避免旧私钥错发，公网 IP 与目标 Agent 不可修改；如需更换请新建证书。",
		"readonly", `type="hidden" name="agent_id" value="a1"`, "disabled",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("issued IP edit form missing %q: %s", want, body)
		}
	}
}

func TestIPMissingTargetFormAndRowDisableIssueDeploy(t *testing.T) {
	web, st, _ := newDeployFeedbackTestWeb(t)
	if err := st.WithState(true, func(state *domain.State) error {
		state.Agents["a1"] = &domain.Agent{ID: "a1", Name: "node one", Address: "192.0.2.10", Port: 9123}
		state.Certificates["cert-ip"] = &domain.Certificate{
			ID: "cert-ip", Kind: domain.CertificateKindIP, RootDomain: "8.8.8.8",
			SanDomains: []string{"8.8.8.8"}, ACMEID: "le-prod", KeyType: domain.KeyTypeEC256,
			Enabled: false, TargetAgents: []string{"deleted-agent"},
			Current: &domain.CertificateVersion{ID: "v1"}, Deploys: map[string]*domain.AgentDeployState{},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/certificates/cert-ip/edit", nil)
	req.SetPathValue("id", "cert-ip")
	rw := httptest.NewRecorder()
	web.handleCertificateEdit(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("status=%d, body=%s", rw.Code, rw.Body.String())
	}
	body := rw.Body.String()
	for _, want := range []string{"已删除或不存在", "原绑定 Agent 已删除（deleted-agent）"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing-target form missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, `data-address="192.0.2.10" selected`) {
		t.Fatalf("form silently selected another Agent: %s", body)
	}

	cert := st.State().Certificates["cert-ip"]
	row := certificateRowWithCA(st.State(), cert)
	if row.CanIssue {
		t.Fatal("deleted bound Agent still allows issue")
	}
	if row.CanDeploy {
		t.Fatal("deleted bound Agent still allows deploy")
	}
	if !strings.Contains(row.IssueDisabledReason, "已删除") || !strings.Contains(row.DeployDisabledReason, "已删除") {
		t.Fatalf("row reasons = %q / %q", row.IssueDisabledReason, row.DeployDisabledReason)
	}
	tmpl, err := parseWebTemplates()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, "certificate-row", row); err != nil {
		t.Fatal(err)
	}
	rendered := out.String()
	for _, want := range []string{
		`title="绑定的 Agent 已删除，无法签发；请新建 IP 证书"`,
		`title="绑定的 Agent 已删除，无法下发"`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("disabled row missing %q: %s", want, rendered)
		}
	}
}

func TestIPDeployStartFailureDoesNotOverwriteRetry(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedIPState(t, st)
	srv := &Server{st: st, log: slog.Default()}
	for _, status := range []domain.OperationStatus{domain.StatusRunning, domain.StatusSuccess} {
		if err := st.Update(func(state *domain.State) error {
			c := state.Certificates["cert-ip"]
			c.Current = &domain.CertificateVersion{ID: "v1"}
			c.DeployStatus = status
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		srv.markIPAutoDeployFailed("cert-ip", "agent1", "late failure")
		c := st.State().Certificates["cert-ip"]
		if c.DeployStatus != status || c.Deploys["agent1"] != nil {
			t.Fatalf("late start failure overwrote %s retry", status)
		}
	}
}
