package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

func TestCanceledIdentityInstallReturnsRequestTimeout(t *testing.T) {
	ca, err := pki.NewCA("rotation-test-ca")
	if err != nil {
		t.Fatal(err)
	}
	push, err := ca.SignServerClientIdentity()
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "oh-my-acme-agent:legacy"},
	}, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("127.0.0.1")
	old, err := ca.SignAgentCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: oldCSR}), []net.IP{ip})
	if err != nil {
		t.Fatal(err)
	}
	nextKey, nextCSR, err := generateIdentityCSR(pkix.Name{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := ca.ReissueAgentIdentity(nextCSR, old.Cert, ip)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{AgentID: "legacy", CertFile: filepath.Join(t.TempDir(), "agent.crt")}}
	active := &tls.Certificate{Leaf: old.Cert}
	a.identity.active.Store(active)
	a.identity.pending = &rotationChallenge{
		client: push.Cert, expires: time.Now().Add(time.Minute), keyPEM: nextKey,
		reply: protocol.IdentityRotationResponse{AgentID: a.cfg.AgentID, Challenge: "challenge"},
	}
	body, err := json.Marshal(protocol.IdentityRotationRequest{
		AgentID: a.cfg.AgentID, Challenge: "challenge", CertPEM: string(next.CertPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, protocol.IdentityRotationPath, bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{push.Cert, ca.Cert}}}
	recorder := httptest.NewRecorder()
	a.handleIdentityRotation(recorder, req)
	if recorder.Code != http.StatusRequestTimeout {
		t.Fatalf("canceled rotation returned HTTP %d", recorder.Code)
	}
	if a.identity.active.Load() != active {
		t.Fatal("canceled rotation changed the active identity")
	}
	if _, err := os.Lstat(a.rotatedIdentityPath(old.Cert)); !os.IsNotExist(err) {
		t.Fatalf("canceled rotation touched the identity bundle: %v", err)
	}
}
