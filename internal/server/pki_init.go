package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"

	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
)

const p384IdentityDir = "identities-p384"

// pkiFiles bundles the persisted PKI material paths.
type pkiFiles struct {
	caCert  string
	caKey   string
	srvCert string
	srvKey  string
	cliCert string
	cliKey  string
}

// EnsurePKI keeps the existing CA and selects the server's control and push
// identities. The first run creates a P-384 CA and identities. With an
// existing PKI, rotated identities can be published without replacing the
// original files. This material never enters state.json.
func EnsurePKI(pkiDir string) (*pki.CA, *pki.KeyPair, *pki.KeyPair, error) {
	if err := os.MkdirAll(pkiDir, 0o700); err != nil {
		return nil, nil, nil, err
	}
	f := pkiFiles{
		caCert:  filepath.Join(pkiDir, "ca.crt"),
		caKey:   filepath.Join(pkiDir, "ca.key"),
		srvCert: filepath.Join(pkiDir, "server.crt"),
		srvKey:  filepath.Join(pkiDir, "server.key"),
		cliCert: filepath.Join(pkiDir, "server-client.crt"),
		cliKey:  filepath.Join(pkiDir, "server-client.key"),
	}

	ca, err := loadOrCreateCA(f)
	if err != nil {
		return nil, nil, nil, err
	}

	srvID, err := loadOrCreateIdentity(f.srvCert, f.srvKey, func(key *ecdsa.PrivateKey) (*pki.KeyPair, error) {
		ips, err := serverIPs()
		if err != nil {
			return nil, err
		}
		return ca.SignServerIdentityWithKey(ips, key)
	})
	if err != nil {
		return nil, nil, nil, err
	}

	cliID, err := loadOrCreateIdentity(f.cliCert, f.cliKey, ca.SignServerClientIdentityWithKey)
	if err != nil {
		return nil, nil, nil, err
	}
	// The complete canonical pairs may have been linked by another
	// initializer. Make their directory entries durable before serving.
	if err := syncPKIPath(pkiDir); err != nil {
		return nil, nil, nil, err
	}
	if pki.ECDSACurveName(srvID.Cert.PublicKey) == "P-384" && pki.ECDSACurveName(cliID.Cert.PublicKey) == "P-384" {
		return ca, srvID, cliID, nil
	}
	control, push, err := migrateServerIdentities(pkiDir, ca, srvID, cliID)
	if err != nil {
		slog.Warn("server mTLS identity rotation deferred; using original identities", "err", err)
		return ca, srvID, cliID, nil
	}
	return ca, control, push, nil
}

// Stage both replacement pairs in one private directory. Publishing the
// directory makes the new control and push identities visible together.
func migrateServerIdentities(pkiDir string, ca *pki.CA, control, push *pki.KeyPair) (*pki.KeyPair, *pki.KeyPair, error) {
	path := filepath.Join(pkiDir, p384IdentityDir)
	load := func(dir string) (*pki.KeyPair, *pki.KeyPair, error) {
		nextControl, err := loadMigratedServerIdentity(dir, "server", ca, control, x509.ExtKeyUsageServerAuth)
		if err != nil {
			return nil, nil, err
		}
		nextPush, err := loadMigratedServerIdentity(dir, "server-client", ca, push, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, nil, err
		}
		return nextControl, nextPush, nil
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.IsDir() {
			return nil, nil, fmt.Errorf("%s must be a directory", path)
		}
		return load(path)
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}

	stage, err := os.MkdirTemp(pkiDir, ".identities-p384-*")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(stage)
	for _, identity := range []struct {
		name     string
		previous *pki.KeyPair
		usage    x509.ExtKeyUsage
	}{
		{"server", control, x509.ExtKeyUsageServerAuth},
		{"server-client", push, x509.ExtKeyUsageClientAuth},
	} {
		next := identity.previous
		if pki.ECDSACurveName(next.Cert.PublicKey) != "P-384" {
			next, err = ca.ReissueServerIdentity(next.Cert, identity.usage)
			if err != nil {
				return nil, nil, err
			}
		}
		if err := writeFileMode(filepath.Join(stage, identity.name+".key"), next.KeyPEM, 0o600); err != nil {
			return nil, nil, err
		}
		if err := writeFileMode(filepath.Join(stage, identity.name+".crt"), next.CertPEM, 0o644); err != nil {
			return nil, nil, err
		}
	}
	nextControl, nextPush, err := load(stage)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Rename(stage, path); err != nil {
		// Another startup can publish a complete generation first.
		if info, statErr := os.Lstat(path); statErr == nil && info.IsDir() {
			return load(path)
		}
		return nil, nil, err
	}
	return nextControl, nextPush, nil
}

func loadMigratedServerIdentity(dir, name string, ca *pki.CA, previous *pki.KeyPair, usage x509.ExtKeyUsage) (*pki.KeyPair, error) {
	next, err := loadIdentity(filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"))
	if err != nil {
		return nil, err
	}
	if pki.ECDSACurveName(next.Cert.PublicKey) != "P-384" ||
		!pki.HasIdentityUsage(next.Cert, usage) || !pki.SameIdentityNames(previous.Cert, next.Cert) {
		return nil, fmt.Errorf("rotated %s identity has the wrong key, purpose or names", name)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := next.Cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return nil, fmt.Errorf("verify rotated %s identity: %w", name, err)
	}
	return next, nil
}

func loadOrCreateCA(f pkiFiles) (*pki.CA, error) {
	if _, err := os.Lstat(f.caCert); err == nil {
		return loadCA(f)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	// Nothing can issue a server identity until the CA certificate is
	// committed. A bare key can resume initialization; dependent material
	// means the original trust anchor must be restored.
	generation := filepath.Join(filepath.Dir(f.caCert), p384IdentityDir)
	for _, path := range []string{f.srvCert, f.srvKey, f.cliCert, f.cliKey, generation} {
		if _, err := os.Lstat(path); err == nil {
			// A concurrent startup may have committed the CA and started
			// issuing identities after the first check.
			if _, err := os.Lstat(f.caCert); err == nil {
				return loadCA(f)
			} else if !os.IsNotExist(err) {
				return nil, err
			}
			return nil, fmt.Errorf("CA certificate is missing while %s exists; restore the original CA", path)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	key, err := loadOrCreatePKIKey(f.caKey)
	if err != nil {
		return nil, err
	}
	ca, err := pki.SelfSignCA("oh-my-acme-ca", key)
	if err != nil {
		return nil, err
	}
	if err := publishPKIFile(f.caCert, ca.EncodeCA(), 0o644); err != nil {
		return nil, err
	}
	return loadCA(f)
}

func loadCA(f pkiFiles) (*pki.CA, error) {
	certPEM, err := os.ReadFile(f.caCert)
	if err != nil {
		return nil, err
	}
	cert, err := pki.ParseCACert(certPEM)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(f.caKey)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	key, err := pki.ParseCAKey(keyPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("CA certificate does not match a usable CA key")
	}
	return &pki.CA{Cert: cert, Key: key}, nil
}

func loadOrCreateIdentity(certPath, keyPath string, sign func(*ecdsa.PrivateKey) (*pki.KeyPair, error)) (*pki.KeyPair, error) {
	if _, err := os.Lstat(certPath); err == nil {
		return loadIdentity(certPath, keyPath)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := loadOrCreatePKIKey(keyPath)
	if err != nil {
		return nil, err
	}
	kp, err := sign(key)
	if err != nil {
		return nil, err
	}
	if err := publishPKIFile(certPath, kp.CertPEM, 0o644); err != nil {
		return nil, err
	}
	return loadIdentity(certPath, keyPath)
}

// A certificate is the pair's commit point. Persist and read back the key
// before signing so a restart or a concurrent initializer uses the same key.
func loadOrCreatePKIKey(path string) (*ecdsa.PrivateKey, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := publishPKIFile(path, keyPEM, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseCAKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("cannot resume PKI initialization with %s: %w", path, err)
	}
	// The key may have been written by an older binary, or linked by
	// another startup that has yet to sync the directory.
	if err := syncPKIPath(path); err != nil {
		return nil, err
	}
	if err := syncPKIPath(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return key, nil
}

// Link a synced same-directory temporary file into the live slot. Link fails
// if that name already exists, so concurrent callers can reload the winner.
func publishPKIFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".init-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncPKIPath(dir)
}

func syncPKIPath(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func loadIdentity(certPath, keyPath string) (*pki.KeyPair, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cert, err := pki.ParseCertificatePEM(certPEM)
	if err != nil {
		return nil, err
	}
	pair := &pki.KeyPair{CertPEM: certPEM, KeyPEM: keyPEM, Cert: cert}
	if _, err := pair.TLSCertificate(); err != nil {
		return nil, fmt.Errorf("load identity %s: %w", certPath, err)
	}
	return pair, nil
}

func writeFileMode(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return errors.Join(err, file.Close())
	}
	return errors.Join(file.Sync(), file.Close())
}

// serverIPs returns the non-loopback IPv4 addresses of the host, falling back
// to the loopback address when none is found.
func serverIPs() ([]net.IP, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
			out = append(out, ipnet.IP)
		}
	}
	if len(out) == 0 {
		out = append(out, net.ParseIP("127.0.0.1"))
	}
	return out, nil
}
