package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	acmex "github.com/mholt/acmez/v3/acme"
)

// These tests are offline: the ACME server is an in-process fake, the Agent
// solver is a recording stub, and no real CA, DNS provider, or network is
// contacted. This round compiles them without executing the suite.

const fakeChallengeToken = "fake-challenge-token"

type fakeSolver struct {
	mu sync.Mutex

	present    []string
	cleanup    []string
	presentErr error
	cleanupErr error
	cancel     context.CancelFunc

	cleanupCtxErr error
}

func (f *fakeSolver) Present(ctx context.Context, token, keyAuthorization string) error {
	f.mu.Lock()
	f.present = append(f.present, token+"|"+keyAuthorization)
	cancel := f.cancel
	err := f.presentErr
	f.mu.Unlock()
	if cancel != nil {
		cancel()
		return ctx.Err()
	}
	return err
}

func (f *fakeSolver) CleanUp(ctx context.Context, token, keyAuthorization string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanup = append(f.cleanup, token+"|"+keyAuthorization)
	f.cleanupCtxErr = ctx.Err()
	return f.cleanupErr
}

func (f *fakeSolver) calls() (present, cleanup []string, cleanupCtxErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.present...), append([]string(nil), f.cleanup...), f.cleanupCtxErr
}

type fakeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type fakeCapture struct {
	profile         string
	identifierType  string
	identifierValue string
	csr             *x509.CertificateRequest
	orderCreated    bool
}

type fakeACMEServer struct {
	t               *testing.T
	base            string
	server          *httptest.Server
	profiles        map[string]string
	existingAccount bool
	offerHTTP01     bool
	authzIdentifier string
	failInitiate    bool

	mu              sync.Mutex
	challenged      bool
	profile         string
	identifierType  string
	identifierValue string
	csr             *x509.CertificateRequest
	chainPEM        []byte
	orderCreated    bool
}

func newFakeACMEServer(t *testing.T, profiles map[string]string, existingAccount bool) *fakeACMEServer {
	t.Helper()
	f := &fakeACMEServer{
		t:               t,
		profiles:        profiles,
		existingAccount: existingAccount,
		offerHTTP01:     true,
	}
	mux := http.NewServeMux()
	f.server = httptest.NewServer(mux)
	f.base = f.server.URL
	t.Cleanup(f.server.Close)

	mux.HandleFunc("/dir", f.handleDirectory)
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "fake-nonce")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/new-account", f.handleNewAccount)
	mux.HandleFunc("/new-order", f.handleNewOrder)
	mux.HandleFunc("/authz/1", f.handleAuthorization)
	mux.HandleFunc("/challenge/1", f.handleChallenge)
	mux.HandleFunc("/finalize/1", f.handleFinalize)
	mux.HandleFunc("/cert/1", f.handleCertificate)
	return f
}

func (f *fakeACMEServer) capture() fakeCapture {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fakeCapture{
		profile:         f.profile,
		identifierType:  f.identifierType,
		identifierValue: f.identifierValue,
		csr:             f.csr,
		orderCreated:    f.orderCreated,
	}
}

func writeFakeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Replay-Nonce", "fake-nonce")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func decodeJWSPayload(r *http.Request) (map[string]json.RawMessage, error) {
	var body struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(body.Payload)
	if err != nil {
		return nil, err
	}
	payload := map[string]json.RawMessage{}
	if len(raw) == 0 {
		return payload, nil
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func (f *fakeACMEServer) handleDirectory(w http.ResponseWriter, r *http.Request) {
	writeFakeJSON(w, http.StatusOK, map[string]any{
		"newNonce":   f.base + "/new-nonce",
		"newAccount": f.base + "/new-account",
		"newOrder":   f.base + "/new-order",
		"revokeCert": f.base + "/revoke-cert",
		"keyChange":  f.base + "/key-change",
		"meta":       map[string]any{"profiles": f.profiles},
	})
}

func (f *fakeACMEServer) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	payload, err := decodeJWSPayload(r)
	if err != nil {
		http.Error(w, "bad jws", http.StatusBadRequest)
		return
	}
	var onlyExisting bool
	if raw, ok := payload["onlyReturnExisting"]; ok {
		_ = json.Unmarshal(raw, &onlyExisting)
	}
	if onlyExisting && !f.existingAccount {
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Replay-Nonce", "fake-nonce")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":   "urn:ietf:params:acme:error:accountDoesNotExist",
			"detail": "account not found",
			"status": http.StatusBadRequest,
		})
		return
	}
	w.Header().Set("Location", f.base+"/account/1")
	writeFakeJSON(w, http.StatusOK, map[string]any{"status": "valid"})
}

func (f *fakeACMEServer) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	payload, err := decodeJWSPayload(r)
	if err != nil {
		http.Error(w, "bad jws", http.StatusBadRequest)
		return
	}
	var profile string
	if raw, ok := payload["profile"]; ok {
		_ = json.Unmarshal(raw, &profile)
	}
	var ids []fakeIdentifier
	if raw, ok := payload["identifiers"]; ok {
		_ = json.Unmarshal(raw, &ids)
	}
	f.mu.Lock()
	f.orderCreated = true
	f.profile = profile
	if len(ids) > 0 {
		f.identifierType = ids[0].Type
		f.identifierValue = ids[0].Value
	}
	f.mu.Unlock()

	w.Header().Set("Location", f.base+"/order/1")
	writeFakeJSON(w, http.StatusCreated, map[string]any{
		"status":         "pending",
		"identifiers":    ids,
		"authorizations": []string{f.base + "/authz/1"},
		"finalize":       f.base + "/finalize/1",
	})
}

func (f *fakeACMEServer) handleAuthorization(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	challenged := f.challenged
	value := f.identifierValue
	if f.authzIdentifier != "" {
		value = f.authzIdentifier
	}
	f.mu.Unlock()

	status := "pending"
	challengeStatus := "pending"
	if challenged {
		status = "valid"
		challengeStatus = "valid"
	}
	challengeType := "http-01"
	if !f.offerHTTP01 {
		challengeType = "dns-01"
	}
	writeFakeJSON(w, http.StatusOK, map[string]any{
		"status":     status,
		"identifier": fakeIdentifier{Type: "ip", Value: value},
		"challenges": []map[string]any{{
			"type":   challengeType,
			"url":    f.base + "/challenge/1",
			"status": challengeStatus,
			"token":  fakeChallengeToken,
		}},
		"expires": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
}

func (f *fakeACMEServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.challenged = true
	failInitiate := f.failInitiate
	f.mu.Unlock()
	if failInitiate {
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Replay-Nonce", "fake-nonce")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":   "urn:ietf:params:acme:error:serverInternal",
			"detail": "initiate failed raw='external-body'",
			"status": http.StatusInternalServerError,
		})
		return
	}
	writeFakeJSON(w, http.StatusOK, map[string]any{
		"type":   "http-01",
		"url":    f.base + "/challenge/1",
		"status": "processing",
		"token":  fakeChallengeToken,
	})
}

func (f *fakeACMEServer) handleFinalize(w http.ResponseWriter, r *http.Request) {
	payload, err := decodeJWSPayload(r)
	if err != nil {
		http.Error(w, "bad jws", http.StatusBadRequest)
		return
	}
	var csrB64 string
	if raw, ok := payload["csr"]; ok {
		_ = json.Unmarshal(raw, &csrB64)
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(csrB64)
	if err != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	chainPEM, err := fakeChain(csr)
	if err != nil {
		http.Error(w, "cannot issue", http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	f.csr = csr
	f.chainPEM = chainPEM
	f.mu.Unlock()
	writeFakeJSON(w, http.StatusOK, map[string]any{
		"status":      "valid",
		"finalize":    f.base + "/finalize/1",
		"certificate": f.base + "/cert/1",
	})
}

func (f *fakeACMEServer) handleCertificate(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	chainPEM := append([]byte(nil), f.chainPEM...)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Replay-Nonce", "fake-nonce")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chainPEM)
}

// fakeChain signs the CSR subject with a throwaway CA, matching the single IP
// SAN requested in the order.
func fakeChain(csr *x509.CertificateRequest) ([]byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Fake ACME CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(200),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(160 * time.Hour),
		IPAddresses:  csr.IPAddresses,
		DNSNames:     csr.DNSNames,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER}); err != nil {
		return nil, err
	}
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: caDER}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func newTestIssuer(t *testing.T, dirURL string) *Issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}
	issuer, err := NewIssuer(slog.New(slog.NewTextHandler(io.Discard, nil)), dirURL, key)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	return issuer
}

func TestValidateIPIssueOptions(t *testing.T) {
	solver := &fakeSolver{}
	cases := []struct {
		name    string
		opts    IssueOptions
		wantIP  string
		wantErr bool
	}{
		{
			name:   "IPv4 canonical",
			opts:   IssueOptions{IPAddress: "8.8.8.8", RootDomain: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver},
			wantIP: "8.8.8.8",
		},
		{
			name:   "IPv6 canonical",
			opts:   IssueOptions{IPAddress: "2606:4700:4700::1111", RootDomain: "2606:4700:4700::1111", SAN: []string{"2606:4700:4700::1111"}, HTTP01: solver},
			wantIP: "2606:4700:4700::1111",
		},
		{
			name:    "missing solver",
			opts:    IssueOptions{IPAddress: "8.8.8.8", RootDomain: "8.8.8.8", SAN: []string{"8.8.8.8"}},
			wantErr: true,
		},
		{
			name:    "invalid address",
			opts:    IssueOptions{IPAddress: "10.0.0.1", RootDomain: "10.0.0.1", SAN: []string{"10.0.0.1"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "missing root domain",
			opts:    IssueOptions{IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "root domain mismatch",
			opts:    IssueOptions{IPAddress: "8.8.8.8", RootDomain: "1.1.1.1", SAN: []string{"8.8.8.8"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "non-canonical root domain",
			opts:    IssueOptions{IPAddress: "2606:4700:4700::1111", RootDomain: "2606:4700:4700:0:0:0:0:1111", SAN: []string{"2606:4700:4700::1111"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "non-canonical IPAddress",
			opts:    IssueOptions{IPAddress: " 8.8.8.8 ", RootDomain: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "empty SAN",
			opts:    IssueOptions{IPAddress: "8.8.8.8", RootDomain: "8.8.8.8", HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "duplicate SAN",
			opts:    IssueOptions{IPAddress: "8.8.8.8", RootDomain: "8.8.8.8", SAN: []string{"8.8.8.8", "8.8.8.8"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "non-canonical SAN",
			opts:    IssueOptions{IPAddress: "2606:4700:4700::1111", RootDomain: "2606:4700:4700::1111", SAN: []string{"2606:4700:4700:0:0:0:0:1111"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "mixed DNS SAN",
			opts:    IssueOptions{IPAddress: "8.8.8.8", RootDomain: "8.8.8.8", SAN: []string{"example.com"}, HTTP01: solver},
			wantErr: true,
		},
		{
			name:    "wildcard SAN",
			opts:    IssueOptions{IPAddress: "8.8.8.8", RootDomain: "8.8.8.8", SAN: []string{"*.example.com"}, HTTP01: solver},
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ip, err := validateIPIssueOptions(c.opts)
			if c.wantErr {
				if err == nil {
					t.Fatalf("validateIPIssueOptions() = %v, want error", ip)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateIPIssueOptions() error = %v", err)
			}
			if ip.String() != c.wantIP {
				t.Errorf("validateIPIssueOptions() = %s, want %s", ip, c.wantIP)
			}
		})
	}
}

func TestBuildIPCSR(t *testing.T) {
	cases := []struct {
		name    string
		keyType domain.KeyType
		ip      string
	}{
		{name: "IPv4 EC256", keyType: domain.KeyTypeEC256, ip: "8.8.8.8"},
		{name: "IPv6 EC384", keyType: domain.KeyTypeEC384, ip: "2606:4700:4700::1111"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := netip.MustParseAddr(c.ip)
			der, signer, resolved, err := buildIPCSR(c.keyType, want)
			if err != nil {
				t.Fatalf("buildIPCSR: %v", err)
			}
			if resolved != c.keyType {
				t.Errorf("resolved key type = %s, want %s", resolved, c.keyType)
			}
			if signer == nil {
				t.Fatal("buildIPCSR returned nil signer")
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil {
				t.Fatalf("parse CSR: %v", err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatalf("check CSR signature: %v", err)
			}
			if len(csr.IPAddresses) != 1 || !csr.IPAddresses[0].Equal(net.IP(want.AsSlice())) {
				t.Fatalf("IP SAN = %v, want exactly %s", csr.IPAddresses, want)
			}
			if len(csr.DNSNames) != 0 || csr.Subject.CommonName != "" {
				t.Errorf("CSR must not contain DNS names or CN: dns=%v cn=%q", csr.DNSNames, csr.Subject.CommonName)
			}
			keyDER, err := x509.MarshalPKIXPublicKey(signer.Public())
			if err != nil {
				t.Fatalf("marshal signer public key: %v", err)
			}
			csrKeyDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
			if err != nil {
				t.Fatalf("marshal CSR public key: %v", err)
			}
			if !bytes.Equal(keyDER, csrKeyDER) {
				t.Error("CSR public key does not match generated key")
			}
		})
	}
}

// TestBuildCSRDNSCompatibility pins the existing domain path: it must keep
// producing DNS SANs and a CN for the first name.
func TestBuildCSRDNSCompatibility(t *testing.T) {
	der, key, resolved, err := buildCSR(domain.KeyTypeEC256, []string{"example.com", "*.example.com"})
	if err != nil {
		t.Fatalf("buildCSR: %v", err)
	}
	if key == nil || resolved != domain.KeyTypeEC256 {
		t.Fatalf("buildCSR key/resolved = %v/%s", key, resolved)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if len(csr.DNSNames) != 2 || csr.DNSNames[0] != "example.com" || csr.DNSNames[1] != "*.example.com" {
		t.Errorf("DNS SANs = %v", csr.DNSNames)
	}
	if csr.Subject.CommonName != "example.com" {
		t.Errorf("CN = %q, want example.com", csr.Subject.CommonName)
	}
	if len(csr.IPAddresses) != 0 {
		t.Errorf("domain CSR must not contain IP SANs: %v", csr.IPAddresses)
	}
}

func selfSignedCert(t *testing.T, cn string, ips, dns []string, notBefore, notAfter time.Time) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     dns,
	}
	for _, raw := range ips {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(raw))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert, key
}

func TestVerifyIPLeaf(t *testing.T) {
	ip := netip.MustParseAddr("8.8.8.8")
	now := time.Now()
	goodNotBefore := now.Add(-time.Minute)
	goodNotAfter := now.Add(160 * time.Hour)

	t.Run("valid", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", []string{"8.8.8.8"}, nil, goodNotBefore, goodNotAfter)
		if err := verifyIPLeaf(cert, ip, key); err != nil {
			t.Fatalf("verifyIPLeaf() error = %v", err)
		}
	})

	t.Run("DNS SAN impersonating IP", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", nil, []string{"8.8.8.8"}, goodNotBefore, goodNotAfter)
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted a DNS SAN that only looks like an IP")
		}
	})

	t.Run("CN only", func(t *testing.T) {
		cert, key := selfSignedCert(t, "8.8.8.8", nil, nil, goodNotBefore, goodNotAfter)
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted a CN-only certificate")
		}
	})

	t.Run("wrong IP", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", []string{"1.1.1.1"}, nil, goodNotBefore, goodNotAfter)
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted a different IP SAN")
		}
	})

	t.Run("extra DNS SAN", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", []string{"8.8.8.8"}, []string{"example.com"}, goodNotBefore, goodNotAfter)
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted an extra DNS SAN")
		}
	})

	t.Run("multiple IP SANs", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", []string{"8.8.8.8", "1.1.1.1"}, nil, goodNotBefore, goodNotAfter)
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted multiple IP SANs")
		}
	})

	t.Run("expired", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", []string{"8.8.8.8"}, nil, now.Add(-48*time.Hour), now.Add(-time.Hour))
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted an expired certificate")
		}
	})

	t.Run("long-lived", func(t *testing.T) {
		cert, key := selfSignedCert(t, "", []string{"8.8.8.8"}, nil, goodNotBefore, now.Add(30*24*time.Hour))
		if err := verifyIPLeaf(cert, ip, key); err == nil {
			t.Fatal("verifyIPLeaf() accepted a long-lived certificate")
		}
	})

	t.Run("key mismatch", func(t *testing.T) {
		cert, _ := selfSignedCert(t, "", []string{"8.8.8.8"}, nil, goodNotBefore, goodNotAfter)
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate other key: %v", err)
		}
		if err := verifyIPLeaf(cert, ip, other); err == nil {
			t.Fatal("verifyIPLeaf() accepted a leaf that does not match the key")
		}
	})
}

func TestIPIssueWithFakeACME(t *testing.T) {
	cases := []struct {
		name            string
		ip              string
		existingAccount bool
	}{
		{name: "IPv4 existing account", ip: "8.8.8.8", existingAccount: true},
		{name: "IPv4 new account", ip: "1.1.1.1", existingAccount: false},
		{name: "IPv6", ip: "2606:4700:4700::1111", existingAccount: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, c.existingAccount)
			solver := &fakeSolver{}
			issuer := newTestIssuer(t, fake.base+"/dir")

			res, records, err := issuer.Issue(context.Background(), IssueOptions{
				CertID:       "cert-1",
				RootDomain:   c.ip,
				IPAddress:    c.ip,
				SAN:          []string{c.ip},
				HTTP01:       solver,
				DirectoryURL: fake.base + "/dir",
				AccountEmail: "ops@example.com",
				KeyType:      domain.KeyTypeEC256,
				Logf:         t.Logf,
			})
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if len(records) != 0 {
				t.Errorf("IP mode returned DNS records: %v", records)
			}

			capture := fake.capture()
			if capture.profile != "shortlived" {
				t.Errorf("order profile = %q, want shortlived", capture.profile)
			}
			if capture.identifierType != "ip" || capture.identifierValue != c.ip {
				t.Errorf("order identifier = %s/%s, want ip/%s", capture.identifierType, capture.identifierValue, c.ip)
			}
			if capture.csr == nil {
				t.Fatal("finalize did not receive a CSR")
			}
			wantIP := net.ParseIP(c.ip)
			if len(capture.csr.IPAddresses) != 1 || !capture.csr.IPAddresses[0].Equal(wantIP) {
				t.Errorf("CSR IP SANs = %v, want exactly %s", capture.csr.IPAddresses, c.ip)
			}
			if len(capture.csr.DNSNames) != 0 || capture.csr.Subject.CommonName != "" {
				t.Errorf("CSR must not contain DNS names or CN: dns=%v cn=%q", capture.csr.DNSNames, capture.csr.Subject.CommonName)
			}

			present, cleanup, cleanupCtxErr := solver.calls()
			if len(present) != 1 || len(cleanup) != 1 {
				t.Fatalf("solver calls: present=%v cleanup=%v", present, cleanup)
			}
			if present[0] != cleanup[0] {
				t.Errorf("cleanup used different material: present=%q cleanup=%q", present[0], cleanup[0])
			}
			if !strings.HasPrefix(present[0], fakeChallengeToken+".") {
				t.Errorf("presented challenge = %q, want token and key authorization", present[0])
			}
			if cleanupCtxErr != nil {
				t.Errorf("cleanup context was cancelled: %v", cleanupCtxErr)
			}

			block, _ := pem.Decode(res.CertPEM)
			if block == nil {
				t.Fatal("issued certificate PEM is empty")
			}
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("parse issued leaf: %v", err)
			}
			if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(wantIP) {
				t.Errorf("leaf IP SANs = %v, want exactly %s", leaf.IPAddresses, c.ip)
			}
			if res.Serial == "" || len(res.PrivateKey) == 0 || len(res.FullchainPEM) == 0 {
				t.Errorf("issueResult incomplete: serial=%q key=%d fullchain=%d", res.Serial, len(res.PrivateKey), len(res.FullchainPEM))
			}
		})
	}
}

func TestIPIssueRequiresShortLivedProfile(t *testing.T) {
	fake := newFakeACMEServer(t, nil, true)
	solver := &fakeSolver{}
	issuer := newTestIssuer(t, fake.base+"/dir")

	_, _, err := issuer.Issue(context.Background(), IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err == nil || !strings.Contains(err.Error(), "shortlived") {
		t.Fatalf("Issue error = %v, want shortlived profile error", err)
	}
	if fake.capture().orderCreated {
		t.Error("order was created despite missing profile support")
	}
	if present, cleanup, _ := solver.calls(); len(present) != 0 || len(cleanup) != 0 {
		t.Errorf("solver was used without profile support: present=%v cleanup=%v", present, cleanup)
	}
}

func TestIPIssueFailsWithoutHTTP01Challenge(t *testing.T) {
	fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, true)
	fake.offerHTTP01 = false
	solver := &fakeSolver{}
	issuer := newTestIssuer(t, fake.base+"/dir")

	_, _, err := issuer.Issue(context.Background(), IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err == nil {
		t.Fatal("Issue succeeded without an http-01 challenge")
	}
	if present, cleanup, _ := solver.calls(); len(present) != 0 || len(cleanup) != 0 {
		t.Errorf("solver used with no matching challenge: present=%v cleanup=%v", present, cleanup)
	}
}

func TestIPIssuePresentFailureCleansUp(t *testing.T) {
	fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, true)
	solver := &fakeSolver{presentErr: errors.New("agent rejected present")}
	issuer := newTestIssuer(t, fake.base+"/dir")

	_, _, err := issuer.Issue(context.Background(), IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err == nil {
		t.Fatal("Issue succeeded despite a failed Present")
	}
	present, cleanup, cleanupCtxErr := solver.calls()
	if len(present) != 1 || len(cleanup) != 1 || present[0] != cleanup[0] {
		t.Fatalf("cleanup after failed Present: present=%v cleanup=%v", present, cleanup)
	}
	if cleanupCtxErr != nil {
		t.Errorf("cleanup context was cancelled: %v", cleanupCtxErr)
	}
}

func TestIPIssueCancellationCleansUp(t *testing.T) {
	fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, true)
	ctx, cancel := context.WithCancel(context.Background())
	solver := &fakeSolver{cancel: cancel}
	issuer := newTestIssuer(t, fake.base+"/dir")

	_, _, err := issuer.Issue(ctx, IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err == nil {
		t.Fatal("Issue succeeded despite cancellation")
	}
	present, cleanup, cleanupCtxErr := solver.calls()
	if len(present) != 1 || len(cleanup) != 1 || present[0] != cleanup[0] {
		t.Fatalf("cleanup after cancellation: present=%v cleanup=%v", present, cleanup)
	}
	if cleanupCtxErr != nil {
		t.Errorf("cleanup ran with a cancelled context: %v", cleanupCtxErr)
	}
}

func TestIPIssueCleanupFailureKeepsCertificate(t *testing.T) {
	fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, true)
	solver := &fakeSolver{cleanupErr: errors.New("agent cleanup failed")}
	issuer := newTestIssuer(t, fake.base+"/dir")

	res, _, err := issuer.Issue(context.Background(), IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err != nil {
		t.Fatalf("cleanup failure broke issuance: %v", err)
	}
	if res.Serial == "" {
		t.Error("issueResult has no serial after cleanup failure")
	}
}

func TestIPIssueInvalidChallengeIdentifierSkipsCleanup(t *testing.T) {
	fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, true)
	fake.authzIdentifier = "1.1.1.1"
	solver := &fakeSolver{}
	issuer := newTestIssuer(t, fake.base+"/dir")

	_, _, err := issuer.Issue(context.Background(), IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err == nil {
		t.Fatal("Issue succeeded with a mismatched challenge identifier")
	}
	if present, cleanup, _ := solver.calls(); len(present) != 0 || len(cleanup) != 0 {
		t.Errorf("invalid challenge reached the solver: present=%v cleanup=%v", present, cleanup)
	}
}

func TestIPIssueInitiateFailureCleansUp(t *testing.T) {
	fake := newFakeACMEServer(t, map[string]string{"shortlived": "short-lived certificates"}, true)
	fake.failInitiate = true
	solver := &fakeSolver{}
	issuer := newTestIssuer(t, fake.base+"/dir")

	_, _, err := issuer.Issue(context.Background(), IssueOptions{
		RootDomain: "8.8.8.8", IPAddress: "8.8.8.8", SAN: []string{"8.8.8.8"}, HTTP01: solver,
		KeyType: domain.KeyTypeEC256,
	})
	if err == nil {
		t.Fatal("Issue succeeded despite a failed challenge initiation")
	}
	present, cleanup, cleanupCtxErr := solver.calls()
	if len(present) != 1 || len(cleanup) != 1 || present[0] != cleanup[0] {
		t.Fatalf("cleanup after failed initiate: present=%v cleanup=%v", present, cleanup)
	}
	if cleanupCtxErr != nil {
		t.Errorf("cleanup context was cancelled: %v", cleanupCtxErr)
	}
}

func newTestAdapter(t *testing.T, solver HTTP01Solver) *http01Adapter {
	t.Helper()
	return &http01Adapter{
		solver: solver,
		ip:     netip.MustParseAddr("8.8.8.8"),
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestHTTP01AdapterCleanupUsesRecordedMaterial(t *testing.T) {
	solver := &fakeSolver{}
	adapter := newTestAdapter(t, solver)
	presented := acmex.Challenge{
		Type:             acmex.ChallengeTypeHTTP01,
		Token:            "token-1",
		KeyAuthorization: "token-1.thumbprint",
		Identifier:       acmex.Identifier{Type: "ip", Value: "8.8.8.8"},
	}
	if err := adapter.Present(context.Background(), presented); err != nil {
		t.Fatalf("Present: %v", err)
	}
	// ACME servers do not echo keyAuthorization in the initiate response.
	if err := adapter.CleanUp(context.Background(), acmex.Challenge{
		Type:  acmex.ChallengeTypeHTTP01,
		Token: "token-1",
	}); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	present, cleanup, cleanupCtxErr := solver.calls()
	if len(present) != 1 || len(cleanup) != 1 || present[0] != cleanup[0] {
		t.Fatalf("cleanup did not use the recorded material: present=%v cleanup=%v", present, cleanup)
	}
	if cleanupCtxErr != nil {
		t.Errorf("cleanup context was cancelled: %v", cleanupCtxErr)
	}
	if err := adapter.CleanUp(context.Background(), acmex.Challenge{Token: "token-1"}); err != nil {
		t.Fatalf("second CleanUp: %v", err)
	}
	if _, cleanupAgain, _ := solver.calls(); len(cleanupAgain) != 1 {
		t.Errorf("duplicate cleanup calls: %v", cleanupAgain)
	}
}

func TestHTTP01AdapterCleanupRequiresMatchingPresentation(t *testing.T) {
	solver := &fakeSolver{}
	adapter := newTestAdapter(t, solver)

	invalid := acmex.Challenge{
		Type: acmex.ChallengeTypeHTTP01, Token: "bad-token", KeyAuthorization: "bad-token.thumb",
		Identifier: acmex.Identifier{Type: "ip", Value: "1.1.1.1"},
	}
	if err := adapter.Present(context.Background(), invalid); err == nil {
		t.Fatal("Present accepted a mismatched identifier")
	}
	if err := adapter.CleanUp(context.Background(), invalid); err != nil {
		t.Fatalf("CleanUp after rejected Present: %v", err)
	}
	if present, cleanup, _ := solver.calls(); len(present) != 0 || len(cleanup) != 0 {
		t.Fatalf("rejected challenge reached the solver: present=%v cleanup=%v", present, cleanup)
	}

	valid := acmex.Challenge{
		Type: acmex.ChallengeTypeHTTP01, Token: "adapter-token", KeyAuthorization: "adapter-token.thumb",
		Identifier: acmex.Identifier{Type: "ip", Value: "8.8.8.8"},
	}
	if err := adapter.Present(context.Background(), valid); err != nil {
		t.Fatalf("Present: %v", err)
	}
	mismatched := acmex.Challenge{
		Type: acmex.ChallengeTypeHTTP01, Token: "adapter-token", KeyAuthorization: "adapter-token.other",
	}
	if err := adapter.CleanUp(context.Background(), mismatched); err != nil {
		t.Fatalf("CleanUp with mismatched key authorization: %v", err)
	}
	if _, cleanup, _ := solver.calls(); len(cleanup) != 0 {
		t.Fatalf("mismatched key authorization was cleaned: %v", cleanup)
	}
	if err := adapter.CleanUp(context.Background(), acmex.Challenge{
		Type:  acmex.ChallengeTypeHTTP01,
		Token: "adapter-token",
	}); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	present, cleanup, _ := solver.calls()
	if len(present) != 1 || len(cleanup) != 1 || cleanup[0] != present[0] {
		t.Fatalf("matching cleanup = %v, present = %v", cleanup, present)
	}
}

func TestSafeACMEErrorRedactsExternalContent(t *testing.T) {
	problem := acmex.Problem{
		Type:   "urn:ietf:params:acme:error:unauthorized",
		Status: http.StatusForbidden,
		Detail: "raw='external-body-token'",
	}
	message := safeACMEError("obtain IP certificate", problem).Error()
	if strings.Contains(message, "external-body-token") || strings.Contains(message, "raw=") {
		t.Errorf("safeACMEError leaked external content: %q", message)
	}
	if !strings.Contains(message, "unauthorized") || !strings.Contains(message, "403") {
		t.Errorf("safeACMEError lost standard type/status: %q", message)
	}

	plain := errors.New("HTTP 500: raw='external-body'")
	message = safeACMEError("load ACME directory", plain).Error()
	if strings.Contains(message, "external-body") || strings.Contains(message, "raw=") {
		t.Errorf("safeACMEError leaked a raw error: %q", message)
	}

	nonStandard := acmex.Problem{Type: "not-standard external-body", Status: http.StatusBadRequest}
	message = safeACMEError("register ACME account", nonStandard).Error()
	if strings.Contains(message, "external-body") {
		t.Errorf("safeACMEError leaked a non-standard type: %q", message)
	}
	if !strings.Contains(message, "400") {
		t.Errorf("safeACMEError lost status: %q", message)
	}

	if !errors.Is(safeACMEError("obtain IP certificate", context.Canceled), context.Canceled) {
		t.Error("safeACMEError did not preserve context cancellation")
	}
}
