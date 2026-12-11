package server

import "github.com/Flyinsky2004/oh-my-acme/internal/domain"

// certificateRowWithCA completes the certificate row view model with the
// configured ACME CA name. The state snapshot is read once by the caller, so
// building rows performs no additional I/O.
func certificateRowWithCA(st domain.State, cert *domain.Certificate) certificateRow {
	row := makeCertificateRow(cert)
	row.ACMEName = certificateCAName(st, cert)
	return row
}

// certificateCAName resolves the configured ACME CA display name. It never
// infers an issuer from issued certificate files: when the configured CA is
// missing it falls back to the stored CA ID, and an empty ID means no CA is
// configured.
func certificateCAName(st domain.State, cert *domain.Certificate) string {
	if cert == nil || cert.ACMEID == "" {
		return ""
	}
	if ca := st.CAs[cert.ACMEID]; ca != nil && ca.Name != "" {
		return ca.Name
	}
	return cert.ACMEID
}
