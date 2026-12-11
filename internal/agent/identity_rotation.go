package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

const (
	rotationChallengeTTL = time.Minute
	rotationHTTPTimeout  = 10 * time.Second
)

type identityRotation struct {
	mu      sync.Mutex
	active  atomic.Pointer[tls.Certificate]
	pending *rotationChallenge
}

type rotationChallenge struct {
	client  *x509.Certificate
	expires time.Time
	keyPEM  []byte
	reply   protocol.IdentityRotationResponse
}

// The sidecar's name binds it to the exact original registration leaf. It
// holds both new PEM blocks and can be published with one same-directory
// rename, even when the original certificate and key paths are separate.
func (a *Agent) rotatedIdentityPath(previous *x509.Certificate) string {
	return fmt.Sprintf("%s.p384-%x.pem", a.cfg.CertFile, sha256.Sum256(previous.Raw))
}

func (a *Agent) loadRotatedIdentity(previous *tls.Certificate, rootsPEM []byte) *tls.Certificate {
	if pki.ECDSACurveName(previous.Leaf.PublicKey) != "P-256" {
		return previous
	}
	path := a.rotatedIdentityPath(previous.Leaf)
	bundle, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return previous
	}
	if err != nil {
		a.log.Warn("cannot read rotated agent identity; using original", "err", err)
		return previous
	}
	certBlock, keyPEM := pem.Decode(bundle)
	if certBlock != nil && certBlock.Type == "CERTIFICATE" {
		certPEM := pem.EncodeToMemory(certBlock)
		for {
			block, rest := pem.Decode(rootsPEM)
			if block == nil {
				break
			}
			rootsPEM = rest
			if block.Type != "CERTIFICATE" {
				continue
			}
			issuer, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			if next, err := validateRotatedIdentity(previous.Leaf, issuer, certPEM, keyPEM); err == nil {
				return next
			}
		}
	}
	a.log.Warn("invalid rotated agent identity; using original", "path", path)
	return previous
}

func validateRotatedIdentity(previous, issuer *x509.Certificate, certPEM, keyPEM []byte) (*tls.Certificate, error) {
	if !bytes.Equal(previous.RawIssuer, issuer.RawSubject) || previous.CheckSignatureFrom(issuer) != nil {
		return nil, errors.New("rotation requires the original issuing CA")
	}
	reg := &Registration{
		CertPEM: certPEM,
		CAPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}),
	}
	if err := validateIdentityMaterial(reg, keyPEM); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	if pki.ECDSACurveName(pair.Leaf.PublicKey) != "P-384" ||
		!pki.HasIdentityUsage(pair.Leaf, x509.ExtKeyUsageServerAuth) ||
		!pki.SameIdentityNames(previous, pair.Leaf) {
		return nil, errors.New("replacement must preserve the subject and SAN of the agent's ServerAuth identity")
	}
	return &pair, nil
}

func (a *Agent) handleIdentityRotation(w http.ResponseWriter, r *http.Request) {
	deadline := time.Now().Add(rotationHTTPTimeout)
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)

	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) != 2 {
		http.Error(w, "verified server push identity required", http.StatusForbidden)
		return
	}
	client, issuer := r.TLS.VerifiedChains[0][0], r.TLS.VerifiedChains[0][1]
	if client.Subject.CommonName != "oh-my-acme-server-push" || !pki.HasIdentityUsage(client, x509.ExtKeyUsageClientAuth) {
		http.Error(w, "verified server push identity required", http.StatusForbidden)
		return
	}

	// Keep the body limit below decodeStrictJSON's reader limit so it
	// detects overflow even after a complete JSON value plus whitespace.
	r.Body = http.MaxBytesReader(w, r.Body, (4<<10)-1)
	var req protocol.IdentityRotationRequest
	if err := decodeStrictJSON(r, &req); err != nil || (req.Challenge == "") != (req.CertPEM == "") {
		http.Error(w, "invalid identity rotation request", http.StatusBadRequest)
		return
	}
	if a.cfg.AgentID == "" || req.AgentID != a.cfg.AgentID {
		http.Error(w, "agent ID mismatch", http.StatusForbidden)
		return
	}

	if !a.identity.mu.TryLock() {
		http.Error(w, "identity rotation is busy", http.StatusConflict)
		return
	}
	defer a.identity.mu.Unlock()
	previous := a.identity.active.Load()
	if previous == nil || pki.ECDSACurveName(previous.Leaf.PublicKey) != "P-256" {
		http.Error(w, "no P-256 agent identity to rotate", http.StatusConflict)
		return
	}
	if previous.Leaf.CheckSignatureFrom(issuer) != nil {
		http.Error(w, "push identity uses a different CA", http.StatusForbidden)
		return
	}
	if req.Challenge == "" {
		a.beginIdentityRotation(w, client)
		return
	}

	pending := a.identity.pending
	if pending == nil || !pending.client.Equal(client) || pending.reply.Challenge != req.Challenge ||
		!time.Now().Before(pending.expires) {
		http.Error(w, "identity rotation challenge is invalid or expired", http.StatusConflict)
		return
	}
	certPEM := []byte(req.CertPEM)
	next, err := validateRotatedIdentity(previous.Leaf, issuer, certPEM, pending.keyPEM)
	if err != nil {
		http.Error(w, "invalid replacement identity", http.StatusBadRequest)
		return
	}
	if r.Context().Err() != nil || !time.Now().Before(deadline) {
		http.Error(w, "identity rotation request timed out", http.StatusRequestTimeout)
		return
	}
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.Leaf.Raw}), pending.keyPEM...)
	err = writeFilesAtomic([]fileWrite{{
		path: a.rotatedIdentityPath(previous.Leaf), data: bundle, mode: 0o600,
	}})
	if err != nil {
		var cleanup *IdentityCleanupError
		if !errors.As(err, &cleanup) {
			a.log.Warn("cannot persist rotated agent identity", "err", err)
			http.Error(w, "cannot persist replacement identity", http.StatusInternalServerError)
			return
		}
		a.log.Warn("rotated agent identity committed; backup cleanup required", "err", cleanup)
	}
	a.identity.active.Store(next)
	a.identity.pending = nil
	a.log.Info("agent mTLS identity rotated", "agent_id", a.cfg.AgentID, "identity_curve", "P-384")
	w.WriteHeader(http.StatusNoContent)
}

func (a *Agent) beginIdentityRotation(w http.ResponseWriter, client *x509.Certificate) {
	if pending := a.identity.pending; pending != nil && time.Now().Before(pending.expires) {
		if !pending.client.Equal(client) {
			http.Error(w, "identity rotation already pending", http.StatusConflict)
			return
		}
		writeJSON(w, pending.reply)
		return
	}
	keyPEM, csr, err := generateIdentityCSR(pkix.Name{})
	if err != nil {
		a.log.Warn("cannot generate replacement agent identity", "err", err)
		http.Error(w, "cannot generate replacement identity", http.StatusInternalServerError)
		return
	}
	a.identity.pending = &rotationChallenge{
		client:  client,
		expires: time.Now().Add(rotationChallengeTTL),
		keyPEM:  keyPEM,
		reply: protocol.IdentityRotationResponse{
			AgentID: a.cfg.AgentID, Challenge: rand.Text(), CSR: string(csr),
		},
	}
	writeJSON(w, a.identity.pending.reply)
}
