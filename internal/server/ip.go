package server

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/store"
)

// IP certificate invariant errors. They are user-facing (the Web UI renders
// err.Error()), so they explain the fix rather than leaking state.
var (
	errIPAgentRequired       = errors.New("IP 证书必须且只能绑定一台 Agent")
	errIPDuplicate           = errors.New("该 Agent 已存在相同公网 IP 的证书")
	errIPIssuedRebind        = errors.New("IP 证书已签发，不能更换公网 IP 或目标 Agent，请新建证书")
	errIPCA                  = errors.New("IP 证书仅支持已启用的 Let's Encrypt 生产或 staging 目录")
	errIPKindMismatch        = errors.New("证书类型不匹配，不能跨类型编辑")
	errIPDeployTarget        = errors.New("IP 证书只能下发到绑定的唯一 Agent")
	errIPDeployTargetMissing = errors.New("绑定的目标 Agent 已删除，无法下发；旧私钥不可重新绑定")
	errIPTargetChanged       = errors.New("IP 证书目标在签发过程中发生变化，已放弃本次签发")
)

// ipEnabledCA returns an enabled CA that is explicitly allowed for IP
// issuance. Only the exact Let's Encrypt production/staging directory URLs
// qualify; the display name is irrelevant.
func ipEnabledCA(st *domain.State, caID string) (*domain.ACMECA, error) {
	ca := st.CAs[caID]
	if ca == nil {
		return nil, fmt.Errorf("acme ca %q not found", caID)
	}
	if !ca.Enabled {
		return nil, fmt.Errorf("acme ca not enabled")
	}
	if ca.DirectoryURL != caLetsEncryptProd && ca.DirectoryURL != caLetsEncryptTest {
		return nil, errIPCA
	}
	return ca, nil
}

// resolveIPKeyType applies the server default and rejects unknown algorithms.
func resolveIPKeyType(st *domain.State, keyType domain.KeyType) (domain.KeyType, error) {
	if keyType == "" {
		keyType = st.Config.DefaultKeyType
	}
	switch keyType {
	case domain.KeyTypeEC256, domain.KeyTypeEC384, domain.KeyTypeRSA2048, domain.KeyTypeRSA4096:
		return keyType, nil
	}
	return "", fmt.Errorf("unsupported key type %q", keyType)
}

// validateIPAgentTarget checks the registered management address the Server
// will use. The certificate IP is never used to build a management request;
// only the CA validates the public address.
func validateIPAgentTarget(agent *domain.Agent) error {
	if agent == nil {
		return errors.New("目标 Agent 不存在")
	}
	if strings.TrimSpace(agent.Address) == "" {
		return errors.New("目标 Agent 缺少注册地址")
	}
	if net.ParseIP(strings.Trim(strings.TrimSpace(agent.Address), "[]")) == nil {
		return errors.New("目标 Agent 注册地址不是合法 IP")
	}
	if agent.Port <= 0 || agent.Port > 65535 {
		return errors.New("目标 Agent 注册端口不合法")
	}
	return nil
}

// validateIPCertificateForIssue is the final invariant check before an IP
// issuance starts. It returns the bound Agent snapshot the HTTP-01 requests
// will be sent to.
func validateIPCertificateForIssue(st *domain.State, cert *domain.Certificate) (*domain.Agent, error) {
	if cert == nil || cert.Kind != domain.CertificateKindIP {
		return nil, errIPKindMismatch
	}
	normalized, err := domain.NormalizePublicIP(cert.RootDomain)
	if err != nil {
		return nil, fmt.Errorf("IP 证书地址无效: %w", err)
	}
	if normalized != cert.RootDomain {
		return nil, errors.New("IP 证书地址必须是规范形式")
	}
	if cert.CredentialID != "" {
		return nil, errors.New("IP 证书不能使用 Cloudflare 凭据")
	}
	if len(cert.SanDomains) != 1 || cert.SanDomains[0] != normalized {
		return nil, errors.New("IP 证书 SAN 必须恰好是同一个规范公网 IP")
	}
	if _, err := ipEnabledCA(st, cert.ACMEID); err != nil {
		return nil, err
	}
	if _, err := resolveIPKeyType(st, cert.KeyType); err != nil {
		return nil, err
	}
	if len(cert.TargetAgents) != 1 {
		return nil, errIPAgentRequired
	}
	agent := st.Agents[cert.TargetAgents[0]]
	if err := validateIPAgentTarget(agent); err != nil {
		return nil, err
	}
	return agent, nil
}

// CreateIPCertificate records a single public-IP certificate bound to exactly
// one Agent. No Cloudflare credential is required or allowed.
func (s *Server) CreateIPCertificate(ip, agentID, caID string, keyType domain.KeyType) (string, error) {
	normalized, err := domain.NormalizePublicIP(ip)
	if err != nil {
		return "", err
	}
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return "", errIPAgentRequired
	}
	id, err := store.NewID()
	if err != nil {
		return "", err
	}
	err = s.st.WithState(true, func(st *domain.State) error {
		resolved, err := resolveIPKeyType(st, keyType)
		if err != nil {
			return err
		}
		if caID == "" {
			caID = st.Config.DefaultACMEID
		}
		if _, err := ipEnabledCA(st, caID); err != nil {
			return err
		}
		if err := validateIPAgentTarget(st.Agents[agentID]); err != nil {
			return err
		}
		for _, existing := range st.Certificates {
			if existing == nil || existing.Kind != domain.CertificateKindIP {
				continue
			}
			if existing.RootDomain == normalized && len(existing.TargetAgents) == 1 && existing.TargetAgents[0] == agentID {
				return errIPDuplicate
			}
		}
		st.Certificates[id] = &domain.Certificate{
			ID:           id,
			Kind:         domain.CertificateKindIP,
			RootDomain:   normalized,
			SanDomains:   []string{normalized},
			CredentialID: "",
			ACMEID:       caID,
			KeyType:      resolved,
			Enabled:      true,
			TargetAgents: []string{agentID},
			Deploys:      map[string]*domain.AgentDeployState{},
			IssueStatus:  domain.StatusPending,
			CreatedAt:    time.Now(),
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// UpdateIPCertificate edits an unissued IP certificate's address or target and
// any IP certificate's CA, algorithm or enabled flag. Once a version has been
// issued the address and the single target are immutable so an old private key
// can never be pushed to a different machine.
func (s *Server) UpdateIPCertificate(id, ip, agentID, caID string, keyType domain.KeyType, enabled bool) error {
	normalized, err := domain.NormalizePublicIP(ip)
	if err != nil {
		return err
	}
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return errIPAgentRequired
	}
	return s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[id]
		if cert == nil {
			return errNotFound
		}
		if cert.Kind != domain.CertificateKindIP {
			return errIPKindMismatch
		}
		if cert.IssueStatus == domain.StatusRunning {
			return errors.New("certificate is currently issuing, cannot edit")
		}
		if cert.DeployStatus == domain.StatusRunning {
			return errors.New("certificate is currently deploying, cannot edit")
		}
		resolved, err := resolveIPKeyType(st, keyType)
		if err != nil {
			return err
		}
		if caID == "" {
			caID = st.Config.DefaultACMEID
		}
		if _, err := ipEnabledCA(st, caID); err != nil {
			return err
		}
		if err := validateIPAgentTarget(st.Agents[agentID]); err != nil {
			return err
		}
		if cert.Current != nil {
			bound := ""
			if len(cert.TargetAgents) == 1 {
				bound = cert.TargetAgents[0]
			}
			if normalized != cert.RootDomain || agentID != bound {
				return errIPIssuedRebind
			}
		}
		for _, existing := range st.Certificates {
			if existing == nil || existing.ID == id || existing.Kind != domain.CertificateKindIP {
				continue
			}
			if existing.RootDomain == normalized && len(existing.TargetAgents) == 1 && existing.TargetAgents[0] == agentID {
				return errIPDuplicate
			}
		}
		cert.RootDomain = normalized
		cert.SanDomains = []string{normalized}
		cert.CredentialID = ""
		cert.ACMEID = caID
		cert.KeyType = resolved
		cert.Enabled = enabled
		cert.TargetAgents = []string{agentID}
		return nil
	})
}

// validateIPDeployBinding re-checks that an IP certificate is still bound to
// the same registered Agent. It runs before any private key leaves the Server.
// Domain certificates are untouched by this helper.
func validateIPDeployBinding(st domain.State, cert *domain.Certificate, agentID string) error {
	if cert == nil || cert.Kind != domain.CertificateKindIP {
		return nil
	}
	if len(cert.TargetAgents) != 1 || cert.TargetAgents[0] != agentID {
		return errIPDeployTarget
	}
	if err := validateIPAgentTarget(st.Agents[agentID]); err != nil {
		return errIPDeployTargetMissing
	}
	return nil
}
