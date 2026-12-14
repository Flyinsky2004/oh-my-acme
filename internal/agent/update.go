package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/updater"
)

// Update seams; production always uses the updater's fixed sources.
var (
	updateToFromBase = updater.UpdateToFromBase
	updateToGitHub   = updater.UpdateTo
)

// updateBinary installs one exact target version. The archive digest is
// mandatory for Server distribution: it is sent by the Server over the
// authenticated mTLS update request, whose client certificate is the Server's
// unique ClientAuth identity. An empty digest means an old Server, so the Agent
// uses GitHub only. A wrong or missing archive is then detected end-to-end by
// the digest, independent of which peer served the bytes. Only a missing file
// on the Server (ErrSourceUnavailable) falls back to GitHub; checksum, TLS and
// every other failure stays an error.
func (a *Agent) updateBinary(ctx context.Context, target, archiveSHA256 string) (string, error) {
	archiveSHA256 = strings.TrimSpace(archiveSHA256)
	if archiveSHA256 == "" {
		return updateToGitHub(ctx, updater.ComponentAgent, Version, target)
	}
	base, client, err := a.serverUpdateSource(target)
	if err != nil {
		return "", err
	}
	if base == "" {
		return "", errors.New("server release distribution requires an https server_url")
	}
	defer client.CloseIdleConnections()
	version, err := updateToFromBase(ctx, updater.ComponentAgent, Version, target, base, archiveSHA256, client)
	if err == nil {
		return version, nil
	}
	if !errors.Is(err, updater.ErrSourceUnavailable) {
		return "", err
	}
	if a.log != nil {
		a.log.Warn("server release distribution unavailable; falling back to GitHub", "target", target)
	}
	return updateToGitHub(ctx, updater.ComponentAgent, Version, target)
}

// serverUpdateSource builds the Server distribution base for one target
// version and the internal-CA transport client. An empty base means no usable
// HTTPS Server URL was configured; an error means the configured trust anchor
// is unusable.
func (a *Agent) serverUpdateSource(target string) (string, *http.Client, error) {
	parsed, err := parseServerURL(a.cfg.ServerURL)
	if err != nil {
		return "", nil, err
	}
	if parsed == nil {
		return "", nil, nil
	}
	caPEM, err := os.ReadFile(a.cfg.ServerCAFile)
	if err != nil {
		return "", nil, fmt.Errorf("load server ca for release distribution: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", nil, errors.New("invalid server ca for release distribution")
	}
	// Join on the parsed path so a configured path prefix behaves the same as
	// registration; the cache is version-scoped, matching the control route.
	parsed.Path = path.Join(parsed.Path, "agent-dist", target)
	parsed.RawPath = ""
	return parsed.String(), distributionClient(pool), nil
}

// distributionClient verifies the internal CA chain as transport trust. The
// control URL may be an IP or a name absent from the leaf SAN, so the chain is
// verified without a DNSName; the leaf subject must still be the control
// identity as defense in depth. Peer identity is deliberately not the integrity
// boundary: every Agent also holds a CA-signed ServerAuth certificate, so
// integrity comes from the digest supplied over the Server's authenticated
// mTLS update request. Redirects are never followed and the overall timeout
// bounds the archive download.
func distributionClient(pool *x509.CertPool) *http.Client {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		// Verification happens in VerifyConnection below without a hostname.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("release distribution server presented no certificate")
			}
			// Defense in depth: the control identity keeps this subject across
			// P-384 reissues. End-to-end integrity still comes from the digest
			// supplied over the Server's authenticated mTLS update request.
			if state.PeerCertificates[0].Subject.CommonName != "oh-my-acme-server" {
				return errors.New("release distribution server identity is not the control identity")
			}
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: intermediates,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	}
	return &http.Client{
		Timeout:   3 * time.Minute,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
