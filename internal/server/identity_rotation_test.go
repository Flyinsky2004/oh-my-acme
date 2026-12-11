package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/agent"
	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

func TestFreshPKIUsesP384(t *testing.T) {
	ca, control, push, err := EnsurePKI(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, cert := range []*x509.Certificate{ca.Cert, control.Cert, push.Cert} {
		if pki.ECDSACurveName(cert.PublicKey) != "P-384" || cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
			t.Fatalf("expected a P-384 key and an ECDSA/SHA-384 signature for %s", cert.Subject)
		}
	}
}

func TestIdentityMaintenanceStopsWithSchedulerOrServer(t *testing.T) {
	for _, source := range []string{"scheduler", "server shutdown"} {
		t.Run(source, func(t *testing.T) {
			srv, st, _ := newControlTestServer(t)
			srv.ctx, srv.cancel = context.WithCancel(context.Background())
			defer srv.cancel()
			schedulerCtx, cancelScheduler := context.WithCancel(context.Background())
			defer cancelScheduler()
			testCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			started, stopped := make(chan struct{}), make(chan struct{})
			endpoint := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-r.Context().Done():
					close(stopped)
				case <-testCtx.Done():
				}
			}))
			t.Cleanup(endpoint.Close)
			srv.cliTLSCfg = endpoint.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			host, portText, err := net.SplitHostPort(endpoint.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Update(func(state *domain.State) error {
				state.Agents["agent"] = &domain.Agent{
					ID: "agent", Address: host, Port: port, Status: domain.AgentRegistered,
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			go srv.Scheduler(schedulerCtx, time.Hour, srv.log)
			select {
			case <-started:
			case <-testCtx.Done():
				t.Fatal("maintenance did not start its health probe")
			}
			if source == "scheduler" {
				cancelScheduler()
			} else if err := srv.Shutdown(testCtx); err != nil {
				t.Fatal(err)
			}
			select {
			case <-stopped:
			case <-testCtx.Done():
				t.Fatal("cancellation did not reach the maintenance probe")
			}
			if err := srv.Shutdown(testCtx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestP384IdentityMigrationWithLegacyPKI(t *testing.T) {
	srv, st, _ := newControlTestServer(t)
	ip := net.ParseIP("127.0.0.1")
	ca, control, push := legacyPKI(t, ip)
	pkiDir := t.TempDir()
	for name, contents := range map[string][]byte{
		"ca.crt": ca.EncodeCA(), "ca.key": ca.EncodeKey(),
		"server.crt": control.CertPEM, "server.key": control.KeyPEM,
		"server-client.crt": push.CertPEM, "server-client.key": push.KeyPEM,
	} {
		writeRotationFixture(t, filepath.Join(pkiDir, name), contents)
	}
	currentCA, currentControl, currentPush, err := EnsurePKI(pkiDir)
	if err != nil {
		t.Fatal(err)
	}
	if !currentCA.Cert.Equal(ca.Cert) || currentControl.Fingerprint() == control.Fingerprint() {
		t.Fatal("expected the original CA and a different bootstrap leaf pin")
	}
	for _, pair := range []*pki.KeyPair{currentControl, currentPush} {
		if pki.ECDSACurveName(pair.Cert.PublicKey) != "P-384" || pair.Cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			t.Fatal("expected P-384 server identities signed by the legacy P-256 CA")
		}
	}
	_, againControl, againPush, err := EnsurePKI(pkiDir)
	if err != nil || !againControl.Cert.Equal(currentControl.Cert) || !againPush.Cert.Equal(currentPush.Cert) {
		t.Fatalf("server startup did not reuse the published generation: %v", err)
	}
	// An incomplete generation must never mix the fallback and rotated pairs.
	if err := os.Remove(filepath.Join(pkiDir, p384IdentityDir, "server-client.key")); err != nil {
		t.Fatal(err)
	}
	_, fallbackControl, fallbackPush, err := EnsurePKI(pkiDir)
	if err != nil || !fallbackControl.Cert.Equal(control.Cert) || !fallbackPush.Cert.Equal(push.Cert) {
		t.Fatalf("incomplete generation did not restore both original identities: %v", err)
	}
	srv.ca = currentCA
	srv.cliTLSCfg = rotationTestClientTLS(t, currentCA, currentPush)

	// Token-compatible P-256 CSRs remain accepted alongside the new default.
	_, oldCSR := controlTestCSR(t, "legacy")
	_, newCSR, err := agent.GenerateKeyAndCSR("new")
	if err != nil {
		t.Fatal(err)
	}
	for curve, csr := range map[string][]byte{"P-256": oldCSR, "P-384": newCSR} {
		pair, err := ca.SignAgentCSR(csr, []net.IP{ip})
		if err != nil || pki.ECDSACurveName(pair.Cert.PublicKey) != curve {
			t.Fatalf("registration did not accept %s CSR: %v", curve, err)
		}
	}

	original := legacyRotationPair(t, ca, "oh-my-acme-agent:legacy", []net.IP{ip}, x509.ExtKeyUsageServerAuth)
	dir := t.TempDir()
	cfg := agent.Config{
		AgentID: "existing-agent", CertDir: filepath.Join(dir, "certs"),
		CertFile: filepath.Join(dir, "agent.crt"), KeyFile: filepath.Join(dir, "agent.key"),
		ServerCAFile: filepath.Join(dir, "ca.crt"),
	}
	for path, contents := range map[string][]byte{
		cfg.CertFile: original.CertPEM, cfg.KeyFile: original.KeyPEM, cfg.ServerCAFile: ca.EncodeCA(),
	} {
		writeRotationFixture(t, path, contents)
	}
	a, err := agent.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := a.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	var legacyProtocol atomic.Bool
	legacyProtocol.Store(true)
	handler := a.Handler()
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if legacyProtocol.Load() {
			if r.URL.Path != protocol.AgentAPIPrefix+"/health" {
				http.NotFound(w, r)
				return
			}
			writeJSON(w, protocol.HealthResponse{AgentID: cfg.AgentID, Version: "v1.0.0"})
			return
		}
		if r.URL.Path == protocol.IdentityRotationPath {
			var rotation protocol.IdentityRotationRequest
			if err := json.NewDecoder(r.Body).Decode(&rotation); err != nil {
				t.Error(err)
				http.Error(w, "invalid test request", http.StatusBadRequest)
				return
			}
			// A valid PEM block can end at EOF. The installed bundle must
			// still separate it from the private key when the agent restarts.
			rotation.CertPEM = strings.TrimSpace(rotation.CertPEM)
			body, err := encodeJSON(rotation)
			if err != nil {
				t.Error(err)
				http.Error(w, "invalid test request", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(body)
		}
		handler.ServeHTTP(w, r)
	}))
	endpoint.TLS = tlsCfg
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	_, rawPort, err := net.SplitHostPort(endpoint.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	record := &domain.Agent{
		ID: cfg.AgentID, Name: "legacy", Address: ip.String(), Port: port, Status: domain.AgentRegistered,
		RegisteredAt: time.Now(), CertExpiresAt: original.Cert.NotAfter,
	}
	if err := st.Update(func(state *domain.State) error {
		state.Agents[record.ID] = record
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.checkAgentIdentity(ctx, record); err != nil {
		t.Fatalf("new push leaf could not check an old protocol peer: %v", err)
	}
	client := srv.agentHTTPClient(time.Second)
	defer client.CloseIdleConnections()
	rotationURL := endpoint.URL + protocol.IdentityRotationPath
	var response protocol.IdentityRotationResponse
	if err := postAgentIdentityRotation(ctx, client, rotationURL, protocol.IdentityRotationRequest{AgentID: record.ID}, &response); !errors.Is(err, errAgentRotationUnsupported) {
		t.Fatalf("missing migration route returned %v", err)
	}
	legacyProtocol.Store(false)
	if err := postAgentIdentityRotation(ctx, client, rotationURL, protocol.IdentityRotationRequest{AgentID: "different-id"}, &response); err == nil {
		t.Fatal("agent accepted a different ID")
	}
	if _, err := ca.ReissueAgentIdentity(newCSR, original.Cert, ip); err == nil {
		t.Fatal("rotation CSR accepted a requested subject")
	}
	sanKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sanDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"localhost"}}, sanKey)
	if err != nil {
		t.Fatal(err)
	}
	sanCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: sanDER})
	if _, err := ca.ReissueAgentIdentity(sanCSR, original.Cert, ip); err == nil {
		t.Fatal("rotation CSR accepted a requested SAN")
	}

	sidecar := fmt.Sprintf("%s.p384-%x.pem", cfg.CertFile, sha256.Sum256(original.Cert.Raw))
	if err := os.Mkdir(sidecar, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := srv.checkAgentIdentity(ctx, record); err == nil {
		t.Fatal("expected rotation to fail when the sidecar cannot be written")
	}
	health, leaf, err := srv.probeAgentIdentity(ctx, record)
	if err != nil || !original.Cert.Equal(leaf) || health.AgentID != record.ID || health.IdentityCurve != "P-256" {
		t.Fatalf("failed rotation changed the working identity: %+v, %v", health, err)
	}
	if err := os.Remove(sidecar); err != nil {
		t.Fatal(err)
	}
	rotations := make(chan error, 2)
	for range 2 {
		go func() { rotations <- srv.checkAgentIdentity(ctx, record) }()
	}
	first, second := <-rotations, <-rotations
	if first != nil && second != nil {
		t.Fatalf("concurrent retries did not install an identity: %v, %v", first, second)
	}
	health, leaf, err = srv.probeAgentIdentity(ctx, record)
	if err != nil || health.AgentID != record.ID || health.IdentityCurve != "P-384" ||
		pki.ECDSACurveName(leaf.PublicKey) != "P-384" || leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("wrong identity after rotation: %+v, %v", health, err)
	}
	oldPushServer := &Server{st: st, ca: ca, cliTLSCfg: rotationTestClientTLS(t, ca, push)}
	if _, observed, err := oldPushServer.probeAgentIdentity(ctx, record); err != nil || !leaf.Equal(observed) {
		t.Fatalf("old Server push identity could not connect to the rotated Agent: %v", err)
	}
	persisted := st.State().Agents[record.ID]
	if persisted.Status != record.Status || !persisted.RegisteredAt.Equal(record.RegisteredAt) ||
		!persisted.CertExpiresAt.Equal(leaf.NotAfter) {
		t.Fatalf("migration changed the registration or missed the new expiry: %+v", persisted)
	}
	for path, originalContents := range map[string][]byte{
		cfg.CertFile: original.CertPEM, cfg.KeyFile: original.KeyPEM, cfg.ServerCAFile: ca.EncodeCA(),
	} {
		if contents, err := os.ReadFile(path); err != nil || !bytes.Equal(contents, originalContents) {
			t.Fatalf("migration lost the original %s: %v", path, err)
		}
	}
	restarted, err := agent.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	restartedTLS, err := restarted.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := restartedTLS.GetCertificate(nil)
	if err != nil || !pair.Leaf.Equal(leaf) {
		t.Fatalf("restarted agent did not load the installed identity: %v", err)
	}
}

func legacyPKI(t *testing.T, ip net.IP) (*pki.CA, *pki.KeyPair, *pki.KeyPair) {
	t.Helper()
	root := legacyRotationPair(t, nil, "oh-my-acme-ca", nil, 0)
	ca := &pki.CA{Cert: root.Cert, Key: root.Key}
	control := legacyRotationPair(t, ca, "oh-my-acme-server", []net.IP{ip}, x509.ExtKeyUsageServerAuth)
	push := legacyRotationPair(t, ca, "oh-my-acme-server-push", nil, x509.ExtKeyUsageClientAuth)
	return ca, control, push
}

func legacyRotationPair(t *testing.T, ca *pki.CA, cn string, ips []net.IP, usage x509.ExtKeyUsage) *pki.KeyPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template, err := legacyRotationTemplate(cn, ips, usage, ca == nil)
	if err != nil {
		t.Fatal(err)
	}
	parent, signer := template, key
	if ca != nil {
		parent, signer = ca.Cert, ca.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &pki.KeyPair{
		Cert: cert, Key: key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

func legacyRotationTemplate(cn string, ips []net.IP, usage x509.ExtKeyUsage, root bool) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn, Organization: []string{"oh-my-acme"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: ips,
	}
	if root {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		template.NotAfter = now.Add(48 * time.Hour)
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	return template, nil
}

func rotationTestClientTLS(t *testing.T, ca *pki.CA, push *pki.KeyPair) *tls.Config {
	t.Helper()
	identity, err := push.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	return &tls.Config{Certificates: []tls.Certificate{identity}, RootCAs: roots, MinVersion: tls.VersionTLS12}
}

func writeRotationFixture(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}
