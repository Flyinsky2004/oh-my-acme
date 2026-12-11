package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
)

var benchmarkStateSink domain.State

type stateFixtureSize struct {
	name                                                  string
	cas, credentials, certificates, agents, tokens, tasks int
	logins, deploysPerCertificate                         int
}

func BenchmarkStoreState(b *testing.B) {
	for _, size := range []stateFixtureSize{
		{"small", 2, 3, 12, 6, 3, 24, 16, 2},
		{"medium", 4, 12, 120, 36, 30, 240, 50, 4},
		{"large", 8, 32, 800, 160, 120, 1600, 50, 6},
	} {
		b.Run(size.name, func(b *testing.B) {
			s := Store{state: makeStateFixture(size)}
			encoded, err := json.Marshal(&s.state)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				benchmarkStateSink = s.State()
			}
			b.ReportMetric(float64(len(encoded)), "fixture-JSON-B")
		})
	}
}

func makeStateFixture(size stateFixtureSize) domain.State {
	created := time.Date(2026, time.June, 15, 12, 34, 56, 123456789, time.UTC)
	registered := created.In(time.FixedZone("fixture-zone", 8*60*60))
	expires := created.Add(90 * 24 * time.Hour)
	st := domain.State{
		Version: stateVersion,
		Config: domain.SystemConfig{
			WebListen: "127.0.0.1", WebPort: 8080, AgentControlListen: "0.0.0.0", AgentControlPort: 9444,
			DefaultACMEID: "ca-0", ACMEAccountEmail: "acme@example.test", DefaultKeyType: domain.KeyTypeEC256,
			RenewPreferenceDays: 30, RenewCheckInterval: "24h", MaxAgentDeployRetries: 3,
			ServerConnectTimeoutSeconds: 10, ServerHost: "acme.example.test", CreatedAt: created,
		},
		Admin: domain.AdminAccount{
			Username: "benchmark-admin", PasswordHash: "synthetic-password-hash", SetupTokenUsed: true, CreatedAt: created,
			TwoFactor: domain.AdminTwoFactor{
				Enabled: true, EncryptedSecret: "synthetic-encrypted-secret", LastStep: 59381234,
				RecoveryHashes: []string{"synthetic-recovery-hash-1", "synthetic-recovery-hash-2"},
			},
		},
		CAs:          make(map[string]*domain.ACMECA, size.cas),
		Credentials:  make(map[string]*domain.CloudflareCredential, size.credentials),
		Certificates: make(map[string]*domain.Certificate, size.certificates),
		Agents:       make(map[string]*domain.Agent, size.agents),
		Tokens:       make(map[string]*domain.TokenRecord, size.tokens),
		Tasks:        make(map[string]*domain.Task, size.tasks),
		AdminLogins:  make([]domain.AdminLogin, 0, size.logins),
	}
	for i := range size.cas {
		id := fmt.Sprintf("ca-%d", i)
		st.CAs[id] = &domain.ACMECA{
			ID: id, Name: "测试 ACME CA " + id, DirectoryURL: "https://" + id + ".example.test/directory",
			Builtin: i == 0, Enabled: true, CreatedAt: created,
		}
	}
	for i := range size.credentials {
		id := fmt.Sprintf("credential-%d", i)
		st.Credentials[id] = &domain.CloudflareCredential{
			ID: id, Name: "Fixture DNS " + id, Token: "synthetic-dns-token-" + id,
			ZoneID: "zone-" + id, AccountID: "account-" + id, Remark: "DNS-01 fixture", Enabled: true, CreatedAt: created,
		}
	}
	for i := range size.agents {
		id := fmt.Sprintf("agent-%d", i)
		st.Agents[id] = &domain.Agent{
			ID: id, Name: "Web frontend " + id, Address: id + ".example.test", Port: 9444,
			Status: domain.AgentRegistered, Version: "1.2.3", GOOS: "linux", GOARCH: "arm64",
			RegisteredAt: registered, CertExpiresAt: expires, LastSeenAt: created.Add(time.Duration(i) * time.Second),
		}
	}
	for i := range size.certificates {
		id := fmt.Sprintf("certificate-%d", i)
		root := id + ".example.test"
		cert := &domain.Certificate{
			ID: id, RootDomain: root, SanDomains: []string{"www." + root, "api." + root},
			CredentialID: fmt.Sprintf("credential-%d", i%size.credentials), ACMEID: fmt.Sprintf("ca-%d", i%size.cas),
			KeyType: domain.KeyTypeEC256, Enabled: true, CreatedAt: created, IssueStatus: domain.StatusPending,
			TargetAgents: []string{}, Deploys: map[string]*domain.AgentDeployState{},
		}
		if i%8 == 0 {
			cert.SanDomains = []string{}
		} else {
			const version = "version-1"
			path := "certs/" + id + "/" + version + "/"
			cert.Current = &domain.CertificateVersion{
				ID: version, IssuedAt: created, ExpiresAt: expires, Serial: fmt.Sprintf("%016x", i+1),
				CertFile: path + "cert.pem", CAFile: path + "ca.pem", FullchainFile: path + "fullchain.pem",
				PrivkeyFile: path + "privkey.pem",
			}
			cert.IssueStatus, cert.DeployStatus = domain.StatusSuccess, domain.StatusSuccess
			for j := range size.deploysPerCertificate {
				agent := fmt.Sprintf("agent-%d", (i+j)%size.agents)
				cert.TargetAgents = append(cert.TargetAgents, agent)
				cert.Deploys[agent] = &domain.AgentDeployState{
					AgentID: agent, VersionID: version, Status: domain.StatusSuccess, LastAttemptAt: created,
					LastSuccessAt: created, NginxStatus: "reloaded", LastLog: "nginx: configuration test successful\nnginx: reload complete",
				}
			}
		}
		st.Certificates[id] = cert
	}
	for i := range size.tokens {
		key := fmt.Sprintf("synthetic-registration-token-%d", i)
		token := &domain.TokenRecord{
			Token: key, AgentID: fmt.Sprintf("agent-%d", i%size.agents), AgentName: "Fixture node", ExpiresAt: expires,
		}
		if i%2 == 0 {
			token.CertificateIDs = []string{fmt.Sprintf("certificate-%d", i%size.certificates)}
			token.UsedAt = created
		}
		st.Tokens[key] = token
	}
	for i := range size.tasks {
		id := fmt.Sprintf("task-%d", i)
		st.Tasks[id] = &domain.Task{
			ID: id, Type: "deploy", CertID: fmt.Sprintf("certificate-%d", i%size.certificates),
			AgentID: fmt.Sprintf("agent-%d", i%size.agents), Status: domain.StatusSuccess,
			CreatedAt: created, StartedAt: created.Add(time.Second), FinishedAt: created.Add(2 * time.Second),
		}
	}
	for i := range size.logins {
		st.AdminLogins = append(st.AdminLogins, domain.AdminLogin{
			Username: st.Admin.Username, Time: created.Add(time.Duration(i) * time.Minute), IP: "192.0.2.10",
			Success: i%5 != 0, Device: "Desktop", Browser: "Fixture browser",
			UserAgent:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
			Fingerprint: fmt.Sprintf("%064x", i), FingerprintSource: "client",
		})
	}
	return st
}
