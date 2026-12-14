package server

import (
	"fmt"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
)

// certificateRowWithCA completes the certificate row view model with the
// configured ACME CA name. The state snapshot is read once by the caller, so
// building rows performs no additional I/O.
func certificateRowWithCA(st domain.State, cert *domain.Certificate) certificateRow {
	row := makeCertificateRow(cert)
	row.ACMEName = certificateCAName(st, cert)
	if cert.Kind == domain.CertificateKindIP {
		// The confirmation shows the address, the single bound Agent and the
		// automatic deployment. There is no wildcard SAN to display.
		target := ""
		if len(cert.TargetAgents) == 1 {
			id := cert.TargetAgents[0]
			target = id
			if agent := st.Agents[id]; agent != nil && agent.Name != "" {
				target = agent.Name
			}
		}
		if target == "" {
			target = "未绑定"
		}
		row.IssueConfirm = fmt.Sprintf(
			"警告：是否要对 IP 证书「%s」执行「签发证书」操作？唯一目标 Agent：%s；签发成功后会自动下发到该 Agent。",
			cert.RootDomain, target)
	}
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
