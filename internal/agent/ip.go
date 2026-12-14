package agent

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
)

// deployKind selects the certificate-name checks applied to a deployment.
type deployKind int

const (
	deployKindDomain deployKind = iota
	deployKindIP
)

// numericOnly matches strings made of digits and dots. Together with the
// presence of a colon this identifies every form that must be treated as an
// IP address instead of falling through to the DNS-name branch.
var numericOnly = regexp.MustCompile(`^[0-9.]+$`)

// classifyCertificateRoot distinguishes a canonical public IP address from a
// DNS root domain. Anything that looks like an IP address but is not a
// canonical public unicast address is rejected; private, mapped, zoned and
// special-purpose forms never fall back to the DNS-name branch.
func classifyCertificateRoot(raw string) (string, deployKind, error) {
	if raw == "" {
		return "", deployKindDomain, errors.New("root domain is empty")
	}
	if looksLikeIPAddress(raw) {
		normalized, err := domain.NormalizePublicIP(raw)
		if err != nil {
			return "", deployKindDomain, fmt.Errorf("invalid public IP: %w", err)
		}
		if normalized != raw {
			return "", deployKindDomain, errors.New("public IP must use the canonical bare form")
		}
		return normalized, deployKindIP, nil
	}
	if !safeDomain.MatchString(raw) {
		return "", deployKindDomain, errors.New("invalid root domain")
	}
	return raw, deployKindDomain, nil
}

func looksLikeIPAddress(raw string) bool {
	return strings.ContainsRune(raw, ':') || numericOnly.MatchString(raw)
}

// certificateDir returns the certificate directory for a classified root and
// refuses anything that could escape cert_dir. A symbolic link at the final
// component is rejected before any write; a missing directory is fine and is
// created by the deployment later.
func certificateDir(certDir, root string) (string, error) {
	canonical, _, err := classifyCertificateRoot(root)
	if err != nil {
		return "", err
	}
	if canonical != root {
		return "", errors.New("certificate root is not canonical")
	}
	dir := filepath.Join(certDir, canonical)
	if filepath.Dir(dir) != filepath.Clean(certDir) {
		return "", errors.New("certificate directory escapes cert_dir")
	}
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return dir, nil
	}
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("certificate directory is a symbolic link")
	}
	if !fi.IsDir() {
		return "", errors.New("certificate directory is not a directory")
	}
	return dir, nil
}

// checkIPLeafSAN enforces the IP-mode SAN contract: exactly one IP address
// subject alternative name equal to the canonical root, and no other SAN
// entries. A DNS name or CN carrying the same text is never accepted.
func checkIPLeafSAN(leaf *x509.Certificate, want string) error {
	if len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 {
		return errors.New("IP certificate contains a non-IP subject alternative name")
	}
	if len(leaf.IPAddresses) != 1 {
		return fmt.Errorf("IP certificate must contain exactly one IP SAN, got %d", len(leaf.IPAddresses))
	}
	if got := leaf.IPAddresses[0].String(); got != want {
		return fmt.Errorf("certificate IP SAN %s does not match %s", got, want)
	}
	return nil
}
