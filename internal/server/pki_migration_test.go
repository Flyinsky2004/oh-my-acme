package server

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
)

func TestPKIResumesAfterPublishingInitialKey(t *testing.T) {
	seed, err := pki.NewCA("oh-my-acme-ca")
	if err != nil {
		t.Fatal(err)
	}
	control, err := seed.SignServerIdentity([]net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	push, err := seed.SignServerClientIdentity()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("CA key only", func(t *testing.T) {
		dir := t.TempDir()
		writeRotationFixture(t, filepath.Join(dir, "ca.key"), seed.EncodeKey())
		ca, _, _, err := EnsurePKI(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !ca.Key.Equal(seed.Key) || ca.Cert.CheckSignatureFrom(ca.Cert) != nil {
			t.Fatal("initialization did not self-sign with the published CA key")
		}
		assertPKIFile(t, dir, "ca.key", seed.EncodeKey())
		again, _, _, err := EnsurePKI(dir)
		if err != nil || !again.Cert.Equal(ca.Cert) {
			t.Fatalf("second startup did not keep the recovered CA certificate: %v", err)
		}
	})

	for _, tc := range []struct {
		missing string
		key     []byte
		kept    string
		pair    *pki.KeyPair
	}{
		{missing: "server", key: control.KeyPEM, kept: "server-client", pair: push},
		{missing: "server-client", key: push.KeyPEM, kept: "server", pair: control},
	} {
		t.Run(tc.missing+" key only", func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range map[string][]byte{
				"ca.crt": seed.EncodeCA(), "ca.key": seed.EncodeKey(),
				tc.missing + ".key": tc.key, tc.kept + ".crt": tc.pair.CertPEM, tc.kept + ".key": tc.pair.KeyPEM,
			} {
				writeRotationFixture(t, filepath.Join(dir, name), data)
			}
			ca, recoveredControl, recoveredPush, err := EnsurePKI(dir)
			if err != nil {
				t.Fatal(err)
			}
			recovered := recoveredControl
			if tc.missing == "server-client" {
				recovered = recoveredPush
			}
			if !ca.Cert.Equal(seed.Cert) || !bytes.Equal(recovered.KeyPEM, tc.key) ||
				recovered.Cert.CheckSignatureFrom(seed.Cert) != nil {
				t.Fatal("missing identity was not issued with the persisted key and CA")
			}
			assertPKIFile(t, dir, tc.missing+".key", tc.key)
			assertPKIFile(t, dir, tc.kept+".crt", tc.pair.CertPEM)
			assertPKIFile(t, dir, tc.kept+".key", tc.pair.KeyPEM)
		})
	}
}

func TestPKIConcurrentStartupUsesOnePublishedGeneration(t *testing.T) {
	dir := t.TempDir()
	start := make(chan struct{})
	type result struct {
		ca            *pki.CA
		control, push *pki.KeyPair
		err           error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			ca, control, push, err := EnsurePKI(dir)
			results <- result{ca, control, push, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil || second.err != nil {
		t.Fatalf("concurrent startups failed: %v, %v", first.err, second.err)
	}
	if !first.ca.Cert.Equal(second.ca.Cert) || !first.control.Cert.Equal(second.control.Cert) ||
		!first.push.Cert.Equal(second.push.Cert) {
		t.Fatal("concurrent startups used different PKI material")
	}
	assertPKIFile(t, dir, "ca.crt", first.ca.EncodeCA())
	assertPKIFile(t, dir, "server.crt", first.control.CertPEM)
	assertPKIFile(t, dir, "server-client.crt", first.push.CertPEM)
}

func TestPKIRejectsMissingTrustAnchorAndMismatchedIdentity(t *testing.T) {
	ca, control, push := legacyPKI(t, net.ParseIP("127.0.0.1"))
	dir := t.TempDir()
	writeRotationFixture(t, filepath.Join(dir, "ca.key"), ca.EncodeKey())
	writeRotationFixture(t, filepath.Join(dir, "server.crt"), control.CertPEM)
	writeRotationFixture(t, filepath.Join(dir, "server.key"), push.KeyPEM)
	if _, _, _, err := EnsurePKI(dir); err == nil {
		t.Fatal("startup recreated a missing CA for an existing server identity")
	}
	if _, err := os.Lstat(filepath.Join(dir, "ca.crt")); !os.IsNotExist(err) {
		t.Fatalf("startup changed the missing CA path: %v", err)
	}
	writeRotationFixture(t, filepath.Join(dir, "ca.crt"), ca.EncodeCA())
	if _, _, _, err := EnsurePKI(dir); err == nil {
		t.Fatal("startup accepted an existing leaf with the wrong private key")
	}
	assertPKIFile(t, dir, "ca.crt", ca.EncodeCA())
	assertPKIFile(t, dir, "server.crt", control.CertPEM)
	assertPKIFile(t, dir, "server.key", push.KeyPEM)
}

func assertPKIFile(t *testing.T, dir, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("unexpected content in %s: %v", name, err)
	}
}
