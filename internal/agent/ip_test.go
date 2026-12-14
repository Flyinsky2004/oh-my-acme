package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

const (
	testPublicIPv4 = "8.8.8.8"
	testPublicIPv6 = "2606:4700:4700::1111"
)

// newIPChain builds a leaf whose subject alternative names are exactly the
// given IP addresses and DNS names.
func newIPChain(t *testing.T, ips []net.IP, dnsNames []string) *testChain {
	t.Helper()
	root := newTestCA(t, "IP Root", nil, 0, false)
	inter := newTestCA(t, "IP Intermediate", root, 0, false)
	key := newTestKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          newTestSerial(t),
		Subject:               pkix.Name{CommonName: "ip-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           ips,
		DNSNames:              dnsNames,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter.cert, &key.PublicKey, inter.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pemCert(leaf)
	keyPEM := pemECKey(t, key)
	return &testChain{
		root:         root,
		intermediate: inter,
		leaf:         leaf,
		leafKey:      key,
		certPEM:      certPEM,
		keyPEM:       keyPEM,
		fullchainPEM: certPEM + inter.pem + root.pem,
		caPEM:        inter.pem + root.pem,
	}
}

func TestClassifyCertificateRoot(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		kind deployKind
		want string
		err  bool
	}{
		{name: "domain", raw: "example.com", kind: deployKindDomain, want: "example.com"},
		{name: "subdomain", raw: "a-b.example.co.uk", kind: deployKindDomain, want: "a-b.example.co.uk"},
		{name: "ipv4", raw: testPublicIPv4, kind: deployKindIP, want: testPublicIPv4},
		{name: "ipv6", raw: testPublicIPv6, kind: deployKindIP, want: testPublicIPv6},
		{name: "private ipv4", raw: "192.168.1.10", err: true},
		{name: "private ipv6", raw: "fd00::1", err: true},
		{name: "loopback", raw: "127.0.0.1", err: true},
		{name: "unspecified", raw: "0.0.0.0", err: true},
		{name: "mapped ipv4", raw: "::ffff:8.8.8.8", err: true},
		{name: "documentation ipv4", raw: "192.0.2.1", err: true},
		{name: "documentation ipv6", raw: "2001:db8::1", err: true},
		{name: "cgnat", raw: "100.64.0.1", err: true},
		{name: "link local", raw: "169.254.10.20", err: true},
		{name: "multicast", raw: "224.0.0.1", err: true},
		{name: "zone", raw: "fe80::1%eth0", err: true},
		{name: "bracketed", raw: "[2606:4700::1111]", err: true},
		{name: "with port", raw: "8.8.8.8:443", err: true},
		{name: "with prefix", raw: "8.8.8.8/32", err: true},
		{name: "numeric non-ip", raw: "1.2.3.4.5", err: true},
		{name: "non-canonical ipv6", raw: "2606:4700:4700:0:0:0:0:1111", err: true},
		{name: "surrounding space", raw: " 8.8.8.8", err: true},
		{name: "wildcard", raw: "*.example.com", err: true},
		{name: "empty", raw: "", err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, kind, err := classifyCertificateRoot(tt.raw)
			if tt.err {
				if err == nil {
					t.Fatalf("classifyCertificateRoot(%q) = %q, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("classifyCertificateRoot(%q): %v", tt.raw, err)
			}
			if got != tt.want || kind != tt.kind {
				t.Fatalf("classifyCertificateRoot(%q) = (%q, %v), want (%q, %v)", tt.raw, got, kind, tt.want, tt.kind)
			}
		})
	}
}

func TestCertificateDirStaysUnderCertDir(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{testPublicIPv4, testPublicIPv6, "example.com"} {
		dir, err := certificateDir(root, name)
		if err != nil {
			t.Fatalf("certificateDir(%q): %v", name, err)
		}
		if dir != filepath.Join(root, name) {
			t.Fatalf("certificateDir(%q) = %q, want %q", name, dir, filepath.Join(root, name))
		}
	}
	for _, name := range []string{"../escape", "8.8.8.8/../x", "10.0.0.1"} {
		if _, err := certificateDir(root, name); err == nil {
			t.Fatalf("certificateDir(%q) unexpectedly succeeded", name)
		}
	}
}

func TestCertificateDirRejectsSymlinkedRoot(t *testing.T) {
	certDir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(certDir, testPublicIPv4)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificateDir(certDir, testPublicIPv4); err == nil {
		t.Fatal("expected a symlinked certificate directory to be rejected")
	}
	if _, err := certificateDir(certDir, testPublicIPv6); err != nil {
		t.Fatalf("a missing certificate directory must remain acceptable: %v", err)
	}
}

func TestDeployRefusesSymlinkedIPDirectory(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, testPublicIPv4)); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, dir, (&fakeRunner{}).run)
	resp := a.deploy(newIPChain(t, []net.IP{net.ParseIP(testPublicIPv4)}, nil).request(testPublicIPv4))
	if resp.Success {
		t.Fatal("deploy must refuse a symlinked certificate directory")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("deploy wrote through the symlink: %v", entries)
	}
	if fi, err := os.Lstat(filepath.Join(dir, testPublicIPv4)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink must be preserved: %v", err)
	}
}

func TestVerifyCertMaterialAcceptsIPChains(t *testing.T) {
	v4 := newIPChain(t, []net.IP{net.ParseIP(testPublicIPv4)}, nil)
	if err := verifyCertMaterial(v4.request(testPublicIPv4)); err != nil {
		t.Fatalf("valid IPv4 chain rejected: %v", err)
	}
	v6 := newIPChain(t, []net.IP{net.ParseIP(testPublicIPv6)}, nil)
	if err := verifyCertMaterial(v6.request(testPublicIPv6)); err != nil {
		t.Fatalf("valid IPv6 chain rejected: %v", err)
	}
}

func TestVerifyCertMaterialRejectsBadIPMaterial(t *testing.T) {
	tests := []struct {
		name string
		req  protocol.DeployRequest
		want string
	}{
		{
			name: "wrong IP SAN",
			req:  newIPChain(t, []net.IP{net.ParseIP("9.9.9.9")}, nil).request(testPublicIPv4),
			want: "does not match",
		},
		{
			name: "DNS text instead of IP SAN",
			req:  newIPChain(t, nil, []string{testPublicIPv4}).request(testPublicIPv4),
			want: "non-IP",
		},
		{
			name: "extra DNS SAN",
			req:  newIPChain(t, []net.IP{net.ParseIP(testPublicIPv4)}, []string{"example.com"}).request(testPublicIPv4),
			want: "non-IP",
		},
		{
			name: "multiple IP SANs",
			req: newIPChain(t, []net.IP{
				net.ParseIP(testPublicIPv4), net.ParseIP("1.1.1.1"),
			}, nil).request(testPublicIPv4),
			want: "exactly one",
		},
		{
			name: "private IP root",
			req:  newIPChain(t, []net.IP{net.ParseIP("10.0.0.1")}, nil).request("10.0.0.1"),
			want: "public",
		},
		{
			name: "domain root with IP-only certificate",
			req:  newIPChain(t, []net.IP{net.ParseIP(testPublicIPv4)}, nil).request("example.com"),
			want: "does not cover",
		},
		{
			name: "non-canonical IP root",
			req:  newIPChain(t, []net.IP{net.ParseIP(testPublicIPv6)}, nil).request("2606:4700:4700:0:0:0:0:1111"),
			want: "canonical",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyCertMaterial(tt.req)
			if err == nil {
				t.Fatal("expected verification error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestDeployIPCertificate(t *testing.T) {
	dir := t.TempDir()
	a := newTestAgent(t, dir, (&fakeRunner{}).run)
	resp := a.deploy(newIPChain(t, []net.IP{net.ParseIP(testPublicIPv4)}, nil).request(testPublicIPv4))
	if !resp.Success {
		t.Fatalf("IPv4 deploy failed: %+v", resp)
	}
	for _, name := range []string{"cert.pem", "ca.pem", "fullchain.pem", "privkey.pem"} {
		if _, err := os.Stat(filepath.Join(dir, testPublicIPv4, name)); err != nil {
			t.Fatalf("expected %s: %v", name, err)
		}
	}
	fi, err := os.Stat(filepath.Join(dir, testPublicIPv4, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("privkey mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestDeployIPv6CertificateUsesCanonicalDirectory(t *testing.T) {
	dir := t.TempDir()
	a := newTestAgent(t, dir, (&fakeRunner{}).run)
	resp := a.deploy(newIPChain(t, []net.IP{net.ParseIP(testPublicIPv6)}, nil).request(testPublicIPv6))
	if !resp.Success {
		t.Fatalf("IPv6 deploy failed: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(dir, testPublicIPv6, "fullchain.pem")); err != nil {
		t.Fatalf("expected canonical IPv6 certificate directory: %v", err)
	}
}

func TestHandleDeployRejectsPrivateIPAsDomain(t *testing.T) {
	dir := t.TempDir()
	a := newTestAgent(t, dir, (&fakeRunner{}).run)

	// The certificate would match a DNS interpretation of the private address.
	chain := newTestChain(t, leafSpec{dns: []string{"10.0.0.1", "*.10.0.0.1"}})
	body, err := json.Marshal(chain.request("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	a.handleDeploy(rw, httptest.NewRequest(http.MethodPost, protocol.AgentAPIPrefix+"/deploy", bytes.NewReader(body)))
	if rw.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rw.Code)
	}
	var out protocol.DeployResponse
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Success {
		t.Fatal("private IP must not deploy through the DNS branch")
	}
	if out.Error != "invalid root domain" {
		t.Fatalf("error = %q, want fixed invalid root domain text", out.Error)
	}
	if _, err := os.Stat(filepath.Join(dir, "10.0.0.1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deploy must not create a directory for a rejected root: %v", err)
	}
}
