package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/acme"
	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
	"github.com/Flyinsky2004/oh-my-acme/internal/store"
	"github.com/Flyinsky2004/oh-my-acme/internal/updater"
)

var errNotFound = errors.New("not found")

// --- Certificates ---

// CreateCertificate records a certificate configuration (no issuance yet).
func (s *Server) CreateCertificate(root, credID, caID string, keyType domain.KeyType, targetAgents []string) (string, error) {
	root = normalizeDomain(root)
	if !validDomain(root) {
		return "", fmt.Errorf("invalid root domain %q", root)
	}
	id, err := store.NewID()
	if err != nil {
		return "", err
	}
	san := []string{root, "*." + root}
	err = s.st.WithState(true, func(st *domain.State) error {
		if keyType == "" {
			keyType = st.Config.DefaultKeyType
		}
		if caID == "" {
			caID = st.Config.DefaultACMEID
		}
		if _, ok := st.CAs[caID]; !ok {
			return fmt.Errorf("acme ca %q not found", caID)
		}
		if _, ok := st.Credentials[credID]; !ok {
			return fmt.Errorf("cloudflare credential %q not found", credID)
		}
		st.Certificates[id] = &domain.Certificate{
			ID:           id,
			RootDomain:   root,
			SanDomains:   san,
			CredentialID: credID,
			ACMEID:       caID,
			KeyType:      keyType,
			Enabled:      true,
			TargetAgents: append([]string(nil), targetAgents...),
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

// UpdateCertificate edits an existing certificate's configuration. The issued
// version (if any) is left in place so already-deployed certs stay valid; a
// re-issue after the edit applies the new settings to the target agents.
func (s *Server) UpdateCertificate(id, root, credID, caID string, keyType domain.KeyType, enabled bool, targetAgents []string) error {
	root = normalizeDomain(root)
	if !validDomain(root) {
		return fmt.Errorf("invalid root domain %q", root)
	}
	return s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[id]
		if cert == nil {
			return errNotFound
		}
		if cert.Kind == domain.CertificateKindIP {
			return errIPKindMismatch
		}
		if cert.IssueStatus == domain.StatusRunning {
			return errors.New("certificate is currently issuing, cannot edit")
		}
		if cert.DeployStatus == domain.StatusRunning {
			return errors.New("certificate is currently deploying, cannot edit")
		}
		if keyType == "" {
			keyType = st.Config.DefaultKeyType
		}
		if _, ok := st.CAs[caID]; !ok {
			return fmt.Errorf("acme ca %q not found", caID)
		}
		if _, ok := st.Credentials[credID]; !ok {
			return fmt.Errorf("cloudflare credential %q not found", credID)
		}
		cert.RootDomain = root
		cert.SanDomains = []string{root, "*." + root}
		cert.CredentialID = credID
		cert.ACMEID = caID
		cert.KeyType = keyType
		cert.Enabled = enabled
		cert.TargetAgents = append([]string(nil), targetAgents...)
		return nil
	})
}

// DeleteCertificate removes a certificate from state, cleans up its on-disk PEM
// blobs and drops any tasks that were created for it.
func (s *Server) DeleteCertificate(id string) error {
	if err := s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[id]
		if cert == nil {
			return errNotFound
		}
		if cert.IssueStatus == domain.StatusRunning {
			return errors.New("certificate is currently issuing, cannot delete")
		}
		if cert.DeployStatus == domain.StatusRunning {
			return errors.New("certificate is currently deploying, cannot delete")
		}
		delete(st.Certificates, id)
		for taskID, task := range st.Tasks {
			if task.CertID == id {
				delete(st.Tasks, taskID)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return s.st.RemoveCert(id)
}

const (
	taskTypeIssue = "issue"
	taskTypeRenew = "renew"
)

type issuePlan struct {
	TaskID       string
	TaskType     string
	CertID       string
	Kind         string
	RootDomain   string
	SAN          []string
	Credential   domain.CloudflareCredential
	ACMEID       string
	DirectoryURL string
	AccountEmail string
	KeyType      domain.KeyType
	DNSSleepSecs int
	// IPAddress and HTTP01Agent are set only for Kind == CertificateKindIP.
	// HTTP01Agent is the claim-time snapshot of the single bound Agent.
	IPAddress   string
	HTTP01Agent domain.Agent
}

// StartIssue atomically reserves an issue/renew task and runs it in the Server
// lifecycle, independent of the browser request that initiated it. A duplicate
// start is idempotent and returns the existing active task.
func (s *Server) StartIssue(certID, taskType string) (*domain.Task, bool, error) {
	if taskType != taskTypeIssue && taskType != taskTypeRenew {
		return nil, false, fmt.Errorf("unsupported issue task type %q", taskType)
	}
	plan, task, started, err := s.claimIssue(certID, taskType)
	if err != nil || !started {
		return task, started, err
	}
	if err := s.st.ResetCertificateLog(certID); err != nil {
		s.finishIssueFailure(plan, err)
		return task, false, err
	}
	s.issueLog(certID, "开始%s证书", map[bool]string{true: "自动续期", false: "签发"}[taskType == taskTypeRenew])
	if plan.Kind == domain.CertificateKindIP {
		s.issueLog(certID, "证书类型: IP 证书（短期，约 160 小时）")
		s.issueLog(certID, "公网 IP: %s", plan.RootDomain)
		s.issueLog(certID, "唯一目标 Agent: %s", plan.HTTP01Agent.ID)
	} else {
		s.issueLog(certID, "根域名: %s", plan.RootDomain)
		s.issueLog(certID, "SAN: %s", strings.Join(plan.SAN, ", "))
	}
	s.issueLog(certID, "ACME CA: %s", plan.DirectoryURL)
	s.Go(func(parent context.Context) {
		ctx, cancel := context.WithTimeout(parent, 25*time.Minute)
		defer cancel()
		if err := s.runIssue(ctx, plan); err != nil {
			s.finishIssueFailure(plan, err)
			return
		}
		if plan.Kind == domain.CertificateKindIP {
			// Every successful IP issuance (manual or renewal) is deployed
			// automatically to the single bound Agent. A failure to start the
			// deploy is recorded as a failed deploy, never reported as success.
			s.autoDeployIPAfterIssue(plan)
			return
		}
		if plan.TaskType == taskTypeRenew {
			if _, err := s.StartDeploy(plan.CertID); err != nil {
				s.log.Error("auto-deploy after renew failed", "cert_id", plan.CertID, "err", err)
			}
		}
	})
	return task, true, nil
}

// autoDeployIPAfterIssue starts the automatic deploy after a successful IP
// issuance. A synchronous start failure is persisted as a failed deploy state
// with a log entry; an already-running deploy is left to its owner.
func (s *Server) autoDeployIPAfterIssue(plan issuePlan) {
	started, err := s.StartDeploy(plan.CertID)
	if err == nil {
		if !started {
			s.issueLog(plan.CertID, "IP 证书签发成功；已有下发任务正在运行，未重复启动")
		}
		return
	}
	message := "IP 证书签发成功，但自动下发未能开始: " + err.Error()
	s.issueLog(plan.CertID, "%s", message)
	if s.log != nil {
		s.log.Error("auto-deploy after IP issue failed", "cert_id", plan.CertID, "err", err)
	}
	s.markIPAutoDeployFailed(plan.CertID, plan.HTTP01Agent.ID, message)
}

// markIPAutoDeployFailed persists a failed deploy state for an IP certificate
// whose automatic deploy could not start. A per-Agent row is written only
// while the bound Agent still exists, so a deleted target is never revived.
func (s *Server) markIPAutoDeployFailed(certID, agentID, message string) {
	now := time.Now()
	recorded := false
	err := s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[certID]
		if cert == nil || cert.Kind != domain.CertificateKindIP {
			return nil
		}
		// A manual retry may already own this deployment or have finished it.
		if cert.DeployStatus == domain.StatusRunning || cert.DeployStatus == domain.StatusSuccess {
			return nil
		}
		cert.DeployStatus = domain.StatusFailed
		if len(cert.TargetAgents) != 1 || cert.TargetAgents[0] != agentID || st.Agents[agentID] == nil {
			return nil
		}
		if cert.Deploys == nil {
			cert.Deploys = map[string]*domain.AgentDeployState{}
		}
		d := cert.Deploys[agentID]
		if d == nil {
			d = &domain.AgentDeployState{AgentID: agentID}
			cert.Deploys[agentID] = d
		}
		if cert.Current != nil {
			d.VersionID = cert.Current.ID
		}
		d.Status = domain.StatusFailed
		d.Error = message
		d.LastLog = message
		d.LastAttemptAt = now
		d.RetryCount++
		recorded = true
		return nil
	})
	if err != nil {
		if s.log != nil {
			s.log.Error("persist IP deployment start failure", "cert_id", certID, "err", err)
		}
		return
	}
	if !recorded {
		return
	}
	header := fmt.Sprintf("[%s] cert=%s agent=%s success=false auto-deploy-start\n", now.Format("15:04:05"), certID, agentID)
	if err := s.st.WriteAgentDeployLog(certID, agentID, header+message+"\n"); err != nil && s.log != nil {
		s.log.Warn("write agent deploy log failed", "cert_id", certID, "agent_id", agentID, "err", err)
	}
}

func (s *Server) claimIssue(certID, taskType string) (issuePlan, *domain.Task, bool, error) {
	taskID, err := store.NewID()
	if err != nil {
		return issuePlan{}, nil, false, err
	}
	var plan issuePlan
	var result *domain.Task
	started := false
	err = s.st.WithState(true, func(st *domain.State) error {
		if st.Tasks == nil {
			st.Tasks = map[string]*domain.Task{}
		}
		cert := st.Certificates[certID]
		if cert == nil {
			return errNotFound
		}
		for _, active := range st.Tasks {
			if active.CertID == certID &&
				(active.Type == taskTypeIssue || active.Type == taskTypeRenew) &&
				(active.Status == domain.StatusPending || active.Status == domain.StatusRunning) {
				copy := *active
				result = &copy
				return nil
			}
		}
		if cert.DeployStatus == domain.StatusRunning {
			return errCertDeploying
		}
		var credential domain.CloudflareCredential
		var ipTarget *domain.Agent
		if cert.Kind == domain.CertificateKindIP {
			// IP issuance needs no Cloudflare credential. Validate every
			// invariant before reserving the task, then snapshot the single
			// bound Agent for the HTTP-01 calls.
			target, err := validateIPCertificateForIssue(st, cert)
			if err != nil {
				return err
			}
			ipTarget = target
		} else {
			ca := st.CAs[cert.ACMEID]
			cred := st.Credentials[cert.CredentialID]
			if ca == nil || !ca.Enabled {
				return fmt.Errorf("acme ca not enabled")
			}
			if cred == nil || !cred.Enabled {
				return fmt.Errorf("cloudflare credential not enabled")
			}
			credential = *cred
		}
		now := time.Now()
		task := &domain.Task{
			ID: taskID, Type: taskType, CertID: certID,
			Status: domain.StatusRunning, CreatedAt: now, StartedAt: now,
		}
		st.Tasks[taskID] = task
		cert.IssueStatus = domain.StatusRunning
		cert.LastError = ""
		plan = issuePlan{
			TaskID: taskID, TaskType: taskType, CertID: certID,
			Kind: cert.Kind, RootDomain: cert.RootDomain, SAN: append([]string(nil), cert.SanDomains...),
			Credential: credential, ACMEID: cert.ACMEID, DirectoryURL: st.CAs[cert.ACMEID].DirectoryURL,
			AccountEmail: st.Config.ACMEAccountEmail, KeyType: cert.KeyType,
			DNSSleepSecs: st.Config.DNSSleepSeconds,
		}
		if ipTarget != nil {
			plan.IPAddress = cert.RootDomain
			plan.HTTP01Agent = *ipTarget
		}
		copy := *task
		result = &copy
		started = true
		return nil
	})
	return plan, result, started, err
}

func (s *Server) runIssue(ctx context.Context, plan issuePlan) error {
	issuer, err := s.issuerFor(plan.ACMEID, plan.DirectoryURL, plan.AccountEmail)
	if err != nil {
		return err
	}
	opts := acme.IssueOptions{
		CertID: plan.CertID, RootDomain: plan.RootDomain, SAN: plan.SAN,
		Credential: plan.Credential, DirectoryURL: plan.DirectoryURL,
		AccountEmail: plan.AccountEmail, KeyType: plan.KeyType,
		DNSSleepSecs: plan.DNSSleepSecs,
		Logf: func(format string, args ...any) {
			s.issueLog(plan.CertID, format, args...)
		},
	}
	if plan.Kind == domain.CertificateKindIP {
		opts.IPAddress = plan.IPAddress
		opts.HTTP01 = &agentHTTP01Solver{srv: s, certID: plan.CertID, agent: plan.HTTP01Agent}
	}
	res, _, err := issuer.Issue(ctx, opts)
	if err != nil {
		return fmt.Errorf("issue %s: %w", plan.RootDomain, err)
	}
	s.issueLog(plan.CertID, "正在保存证书文件")
	versionID, err := store.NewID()
	if err != nil {
		return err
	}
	v := domain.CertificateVersion{ID: versionID, IssuedAt: res.IssuedAt, ExpiresAt: res.ExpiresAt, Serial: res.Serial}
	v, err = s.st.WriteCertVersion(plan.CertID, v, res.CertPEM, res.CAPEM, res.FullchainPEM, res.PrivateKey)
	if err != nil {
		return err
	}
	if err := s.commitIssuedVersion(plan, v); err != nil {
		return err
	}
	s.issueLog(plan.CertID, "证书签发成功")
	s.issueLog(plan.CertID, "证书到期时间: %s", res.ExpiresAt.Format(time.RFC3339))
	s.issueLog(plan.CertID, "签发任务完成")
	return nil
}

// commitIssuedVersion publishes a freshly issued version. For IP certificates
// it re-checks the original binding, the Agent's management address/port and
// the certificate IP inside the transaction, and clears the previous deploy
// status so a stale success cannot describe the new version.
func (s *Server) commitIssuedVersion(plan issuePlan, v domain.CertificateVersion) error {
	var oldID string
	err := s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[plan.CertID]
		if plan.Kind == domain.CertificateKindIP {
			if err := validateIPIssueBinding(*st, cert, plan.HTTP01Agent, plan.IPAddress); err != nil {
				return fmt.Errorf("%w: %v", errIPTargetChanged, err)
			}
			// A fresh version cannot inherit the previous deployment result.
			cert.DeployStatus = domain.StatusPending
		}
		if cert == nil {
			return errNotFound
		}
		if cert.Current != nil {
			oldID = cert.Current.ID
		}
		cert.Current = &v
		cert.IssueStatus = domain.StatusSuccess
		cert.LastError = ""
		cert.Deploys = map[string]*domain.AgentDeployState{}
		if task := st.Tasks[plan.TaskID]; task != nil {
			task.Status = domain.StatusSuccess
			task.FinishedAt = time.Now()
			task.Error = ""
		}
		return nil
	})
	if err != nil {
		if plan.Kind == domain.CertificateKindIP && errors.Is(err, errIPTargetChanged) {
			// Do not leave an unbound private key on disk.
			_ = s.st.RemoveCertVersion(plan.CertID, v.ID)
		}
		return err
	}
	if oldID != "" && oldID != v.ID {
		_ = s.st.RemoveCertVersion(plan.CertID, oldID)
	}
	return nil
}

func (s *Server) finishIssueFailure(plan issuePlan, issueErr error) {
	message := issueErr.Error()
	s.issueLog(plan.CertID, "ERROR: %s", message)
	s.issueLog(plan.CertID, "签发任务失败")
	_ = s.st.WithState(true, func(st *domain.State) error {
		if cert := st.Certificates[plan.CertID]; cert != nil {
			cert.IssueStatus = domain.StatusFailed
			cert.LastError = message
		}
		if task := st.Tasks[plan.TaskID]; task != nil {
			task.Status = domain.StatusFailed
			task.FinishedAt = time.Now()
			task.Error = message
		}
		return nil
	})
	s.log.Error("certificate issue failed", "cert_id", plan.CertID, "err", issueErr)
}

func (s *Server) issueLog(certID, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	if err := s.st.AppendCertificateLog(certID, message); err != nil {
		s.log.Warn("append certificate log failed", "cert_id", certID, "err", err)
	}
}

// issuerFor returns an Issuer for a CA, creating and persisting the per-CA ACME
// account key on first use.
func (s *Server) issuerFor(caID, dirURL, accountEmail string) (*acme.Issuer, error) {
	rel := acmeAccountKeyPath(caID)
	keyPEM, err := s.st.ReadFile(rel)
	if err != nil {
		keyPEM, err = acme.GenerateAccountKey()
		if err != nil {
			return nil, err
		}
		if err := s.st.WriteSecretFile(rel, keyPEM); err != nil {
			return nil, err
		}
	}
	signer, err := acme.AccountSigner(keyPEM)
	if err != nil {
		return nil, err
	}
	return acme.NewIssuer(s.log, dirURL, signer)
}

// --- Deployment ---

// Two certificates serialized on one agent each need an nginx restart
// (30s cap). 90s covers that wait plus file swap without a false timeout.
const defaultAgentDeployTimeout = 90 * time.Second

var (
	errCertNotIssued      = errors.New("证书尚未签发，未执行下发")
	errCertIssuing        = errors.New("证书正在签发，请稍后再下发")
	errCertDeploying      = errors.New("证书正在下发，请稍后再签发")
	errNoTargetAgents     = errors.New("未配置目标 Agent，未执行下发")
	errNoSelectedAgents   = errors.New("请至少选择一个 Agent")
	errInvalidTargetAgent = errors.New("所选 Agent 不属于该证书的目标列表，请刷新后重试")
	errTargetAgentRemoved = errors.New("所选 Agent 已被删除，请刷新后重试")
)

func (s *Server) agentDeployTimeout() time.Duration {
	if s.deployTimeout > 0 {
		return s.deployTimeout
	}
	return defaultAgentDeployTimeout
}

func (s *Server) shuttingDown() bool {
	return s.ctx != nil && s.ctx.Err() != nil
}

// StartDeploy claims a per-certificate deploy lock and pushes to every target
// agent in the Server lifecycle. A duplicate start is idempotent.
func (s *Server) StartDeploy(certID string) (bool, error) {
	return s.startDeploy(certID, nil)
}

// StartDeployToAgents pushes only to the selected configured targets for this
// run, without changing the certificate's targets for future renewals.
func (s *Server) StartDeployToAgents(certID string, agentIDs []string) (bool, error) {
	if agentIDs == nil {
		agentIDs = []string{}
	}
	return s.startDeploy(certID, agentIDs)
}

func (s *Server) startDeploy(certID string, selected []string) (bool, error) {
	started := false
	var agents []string
	err := s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[certID]
		if cert == nil {
			return errNotFound
		}
		if cert.Current == nil {
			return errCertNotIssued
		}
		if cert.IssueStatus == domain.StatusRunning {
			return errCertIssuing
		}
		if len(cert.TargetAgents) == 0 {
			return errNoTargetAgents
		}
		if cert.Kind == domain.CertificateKindIP {
			// The single bound Agent is the only legal deploy target. A missing
			// or mismatched certificate/Agent is rejected, never ignored.
			if _, err := validateIPDeployTarget(*st, cert); err != nil {
				return err
			}
		}
		if cert.DeployStatus == domain.StatusRunning {
			return nil
		}
		if selected == nil {
			agents = append([]string(nil), cert.TargetAgents...)
		} else {
			if len(selected) == 0 {
				return errNoSelectedAgents
			}
			targets := make(map[string]bool, len(cert.TargetAgents))
			for _, id := range cert.TargetAgents {
				targets[id] = true
			}
			seen := make(map[string]bool, len(selected))
			for _, id := range selected {
				if !targets[id] {
					return errInvalidTargetAgent
				}
				if st.Agents[id] == nil {
					return errTargetAgentRemoved
				}
				if !seen[id] {
					agents = append(agents, id)
					seen[id] = true
				}
			}
		}
		if cert.Kind == domain.CertificateKindIP {
			if len(agents) != 1 || agents[0] != cert.TargetAgents[0] {
				return errIPDeployTarget
			}
		}
		if cert.Deploys == nil {
			cert.Deploys = map[string]*domain.AgentDeployState{}
		}
		now := time.Now()
		for _, agentID := range agents {
			d := cert.Deploys[agentID]
			if d == nil {
				d = &domain.AgentDeployState{AgentID: agentID}
				cert.Deploys[agentID] = d
			}
			d.Status = domain.StatusRunning
			d.LastAttemptAt = now
		}
		cert.DeployStatus = domain.StatusRunning
		started = true
		return nil
	})
	if err != nil || !started {
		return started, err
	}
	s.Go(func(parent context.Context) {
		ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
		defer cancel()
		if err := s.deployAgents(ctx, certID, agents); err != nil {
			s.log.Error("certificate deploy finished with errors", "cert_id", certID, "err", err)
		}
		s.finishDeploy(certID, agents)
	})
	return true, nil
}

// DeployCert pushes the certificate's current version to a single agent.
func (s *Server) DeployCert(ctx context.Context, certID, agentID string) error {
	st := s.st.State()
	cert := st.Certificates[certID]
	agent := st.Agents[agentID]
	if cert == nil || cert.Current == nil {
		err := errors.New("certificate has no issued version")
		s.recordDeploy(certID, agentID, false, "", "", err.Error(), err.Error())
		return err
	}
	if agent == nil {
		err := errors.New("agent not found")
		s.recordDeploy(certID, agentID, false, "", "", err.Error(), err.Error())
		return err
	}
	if cert.Kind == domain.CertificateKindIP {
		if err := validateIPDeployBinding(st, cert, *agent); err != nil {
			s.recordDeploy(certID, agentID, false, cert.Current.ID, "", err.Error(), err.Error())
			return err
		}
	}
	req, err := buildDeployRequest(s.st, cert)
	if err != nil {
		s.recordDeploy(certID, agentID, false, cert.Current.ID, "", err.Error(), err.Error())
		return err
	}
	if cert.Kind == domain.CertificateKindIP {
		// Final check against the latest state, immediately before the private
		// key leaves the Server: bound Agent, management address/port,
		// certificate IP and the currently published version must all match.
		latest := s.st.State()
		if err := validateIPDeployRequest(latest, latest.Certificates[certID], *agent, cert.Current.ID, cert.RootDomain); err != nil {
			s.recordDeploy(certID, agentID, false, cert.Current.ID, "", err.Error(), err.Error())
			return err
		}
	}
	resp, err := s.pushCert(ctx, agent, req)
	if err != nil {
		s.recordDeploy(certID, agentID, false, cert.Current.ID, "", err.Error(), err.Error())
		return err
	}
	logText := strings.TrimSpace(resp.Log)
	if logText == "" {
		logText = strings.TrimSpace(resp.Error)
	}
	if logText == "" {
		logText = "nginx: " + resp.NginxStatus
	}
	if !resp.Success {
		msg := resp.Error
		if msg == "" {
			msg = "agent deploy failed"
		}
		s.recordDeploy(certID, agentID, false, cert.Current.ID, resp.NginxStatus, msg, logText)
		return fmt.Errorf("agent %s deploy failed: %s", agentLabel(agent), msg)
	}
	s.recordDeploy(certID, agentID, true, cert.Current.ID, resp.NginxStatus, "", logText)
	return nil
}

// DeployAll pushes the current version to every target agent. Each agent uses
// an isolated timeout so one hang or failure cannot cancel the rest.
func (s *Server) DeployAll(ctx context.Context, certID string) error {
	st := s.st.State()
	cert := st.Certificates[certID]
	if cert == nil {
		return errNotFound
	}
	if cert.Kind == domain.CertificateKindIP {
		if _, err := validateIPDeployTarget(st, cert); err != nil {
			return err
		}
	}
	agents := append([]string(nil), cert.TargetAgents...)
	return s.deployAgents(ctx, certID, agents)
}

func (s *Server) deployAgents(ctx context.Context, certID string, agents []string) error {
	var firstErr error
	for _, agentID := range agents {
		if s.shuttingDown() {
			s.recordDeploy(certID, agentID, false, "", "", "server shutting down", "server shutting down")
			if firstErr == nil {
				firstErr = errors.New("server shutting down")
			}
			continue
		}
		agentCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.agentDeployTimeout())
		err := s.DeployCert(agentCtx, certID, agentID)
		cancel()
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) finishDeploy(certID string, agents []string) {
	_ = s.st.WithState(true, func(st *domain.State) error {
		cert := st.Certificates[certID]
		if cert == nil {
			return nil
		}
		if certificateDeploymentCompleteForAgents(cert, agents) {
			cert.DeployStatus = domain.StatusSuccess
			return nil
		}
		cert.DeployStatus = domain.StatusFailed
		return nil
	})
}

func agentLabel(agent *domain.Agent) string {
	if agent == nil {
		return "unknown"
	}
	if agent.Name != "" {
		return agent.Name
	}
	return agent.ID
}

// buildDeployRequest loads version PEM files and assembles a DeployRequest.
func buildDeployRequest(st *store.Store, cert *domain.Certificate) (protocol.DeployRequest, error) {
	certPEM, caPEM, fullchain, priv, err := st.ReadCertVersion(*cert.Current)
	if err != nil {
		return protocol.DeployRequest{}, err
	}
	return protocol.DeployRequest{
		CertificateID: cert.ID,
		RootDomain:    cert.RootDomain,
		VersionID:     cert.Current.ID,
		CertPEM:       string(certPEM),
		CAPEM:         string(caPEM),
		FullchainPEM:  string(fullchain),
		PrivateKeyPEM: string(priv),
	}, nil
}

// pushCert sends the deploy request to the agent over mTLS.
func (s *Server) pushCert(ctx context.Context, agent *domain.Agent, req protocol.DeployRequest) (*protocol.DeployResponse, error) {
	u := agentEndpoint(agent.Address, agent.Port, protocol.AgentAPIPrefix+"/deploy")
	client := s.agentHTTPClient(s.agentDeployTimeout())
	defer client.CloseIdleConnections()
	body, err := encodeJSON(req)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("push to %s: %w", agent.Address, err)
	}
	defer resp.Body.Close()
	var out protocol.DeployResponse
	if err := decodeAgentResponse(resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// recordDeploy persists the per-agent deployment result and last log.
func (s *Server) recordDeploy(certID, agentID string, success bool, versionID, nginxStatus, msg, logText string) {
	logText = strings.TrimSpace(logText)
	if logText == "" {
		logText = strings.TrimSpace(msg)
	}
	if len(logText) > 8192 {
		logText = logText[:8192]
	}
	now := time.Now()
	_ = s.st.WithState(true, func(st *domain.State) error {
		c := st.Certificates[certID]
		if c == nil {
			return nil
		}
		if c.Kind == domain.CertificateKindIP {
			// Never recreate a deploy record for an Agent that is no longer the
			// single bound target or has been deleted. A late async result must
			// not revive the deleted target.
			if len(c.TargetAgents) != 1 || c.TargetAgents[0] != agentID || st.Agents[agentID] == nil {
				return nil
			}
		}
		if c.Deploys == nil {
			c.Deploys = map[string]*domain.AgentDeployState{}
		}
		d := c.Deploys[agentID]
		if d == nil {
			d = &domain.AgentDeployState{AgentID: agentID}
			c.Deploys[agentID] = d
		}
		d.VersionID = versionID
		d.NginxStatus = nginxStatus
		d.LastAttemptAt = now
		d.LastLog = logText
		if success {
			d.Status = domain.StatusSuccess
			d.LastSuccessAt = now
			d.Error = ""
			d.RetryCount = 0
		} else {
			d.Status = domain.StatusFailed
			d.Error = msg
			d.RetryCount++
		}
		return nil
	})
	header := fmt.Sprintf("[%s] cert=%s agent=%s success=%t nginx=%s\n", now.Format("15:04:05"), certID, agentID, success, nginxStatus)
	if err := s.st.WriteAgentDeployLog(certID, agentID, header+logText+"\n"); err != nil {
		s.log.Warn("write agent deploy log failed", "cert_id", certID, "agent_id", agentID, "err", err)
	}
}

// AgentVersions refreshes an Agent's live version/platform and returns stable
// upgrade targets that contain the matching Agent release asset.
func (s *Server) AgentVersions(ctx context.Context, agentID string) ([]string, error) {
	_ = s.RefreshAgent(ctx, agentID)
	agent := s.st.State().Agents[agentID]
	if agent == nil {
		return nil, errNotFound
	}
	if agent.GOOS == "" || agent.GOARCH == "" {
		return nil, errAgentPlatformUnknown
	}
	catalog, err := fetchAgentCatalog(ctx)
	if err != nil {
		return nil, err
	}
	if catalog == nil {
		return nil, errors.New("release catalog is unavailable")
	}
	return catalog.AvailableFor(updater.ComponentAgent, agent.Version, agent.GOOS, agent.GOARCH)
}

// StartAgentUpdate validates the selected target and updates the Agent in a
// lifecycle-bound background task. The wire request contains only Version.
func (s *Server) StartAgentUpdate(agentID, targetVersion string) error {
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	versions, err := s.AgentVersions(ctx, agentID)
	cancel()
	if err != nil {
		return err
	}
	if !containsString(versions, targetVersion) {
		return fmt.Errorf("version %q is not an eligible agent upgrade", targetVersion)
	}
	if err := s.claimAgentUpdate(agentID, targetVersion); err != nil {
		return err
	}
	s.Go(func(parent context.Context) {
		ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
		defer cancel()
		if err := s.updateAgent(ctx, agentID, targetVersion); err != nil {
			_ = s.setAgentUpdateState(agentID, domain.StatusFailed, targetVersion, err.Error())
			s.log.Error("agent update failed", "agent_id", agentID, "target", targetVersion, "err", err)
		}
	})
	return nil
}

func (s *Server) updateAgent(ctx context.Context, agentID, targetVersion string) error {
	agent := s.st.State().Agents[agentID]
	if agent == nil {
		return errNotFound
	}
	// The download source is this Agent's explicit choice or the configured
	// default. Server-source Agents get the exact version materialized first;
	// GitHub-source Agents must not touch the cache or receive a digest. This
	// runs under the caller's five-minute update budget and covers both single
	// and batch updates.
	source := s.effectiveAgentDistSource(agent)
	if source == domain.DistSourceServer {
		if !s.agentDistAvailable() {
			return fmt.Errorf("server distribution is not available for agent %s", agentID)
		}
		if err := s.agentDistEnsure(ctx, targetVersion); err != nil {
			return fmt.Errorf("prepare agent distribution for %s: %w", targetVersion, err)
		}
	}
	u := agentEndpoint(agent.Address, agent.Port, protocol.AgentAPIPrefix+"/update")
	body, err := encodeJSON(protocol.UpdateRequest{Version: targetVersion})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// The expected archive digest travels only over this authenticated mTLS
	// request, whose client certificate is the Server's unique ClientAuth
	// identity. Ordinary Agent ServerAuth certificates cannot establish it, so
	// a compromised Agent cannot forge the digest for another target. Only a
	// server-source Agent receives it; GitHub-source Agents must not be steered
	// to the distribution route.
	if source == domain.DistSourceServer {
		digest, err := s.agentDistArchiveSHA256(targetVersion, agent.GOOS, agent.GOARCH)
		if err != nil {
			return fmt.Errorf("prepare agent distribution digest for %s: %w", targetVersion, err)
		}
		req.Header.Set(protocol.UpdateArchiveSHA256Header, digest)
	}
	client := s.agentHTTPClient(4 * time.Minute)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send update signal: %w", err)
	}
	defer resp.Body.Close()
	var result protocol.UpdateResponse
	if err := decodeAgentResponse(resp, &result); err != nil {
		return err
	}
	if !result.Success {
		return fmt.Errorf("agent rejected update: %s", result.Error)
	}

	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := s.RefreshAgent(ctx, agentID); err != nil {
			continue
		}
		current := s.st.State().Agents[agentID]
		if current != nil && current.Version == targetVersion {
			return s.setAgentUpdateState(agentID, domain.StatusSuccess, targetVersion, "")
		}
	}
	return fmt.Errorf("agent did not restart on %s before timeout", targetVersion)
}

// RefreshAgent calls the fixed health endpoint and records the actual running
// version/platform reported by the Agent binary.
func (s *Server) RefreshAgent(ctx context.Context, agentID string) error {
	agent := s.st.State().Agents[agentID]
	if agent == nil {
		return errNotFound
	}
	u := agentEndpoint(agent.Address, agent.Port, protocol.AgentAPIPrefix+"/health")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	client := s.agentHTTPClient(s.agentDialTimeout())
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var health protocol.HealthResponse
	if err := decodeAgentResponse(resp, &health); err != nil {
		return err
	}
	if health.AgentID != agentID {
		return fmt.Errorf("agent identity mismatch")
	}
	return s.st.WithState(true, func(st *domain.State) error {
		current := st.Agents[agentID]
		if current == nil {
			return errNotFound
		}
		current.Version = health.Version
		current.GOOS = health.GOOS
		current.GOARCH = health.GOARCH
		current.Status = domain.AgentRegistered
		current.LastSeenAt = time.Now()
		current.LastError = ""
		return nil
	})
}

func (s *Server) setAgentUpdateState(agentID string, status domain.OperationStatus, target, message string) error {
	return s.st.WithState(true, func(st *domain.State) error {
		agent := st.Agents[agentID]
		if agent == nil {
			return errNotFound
		}
		agent.UpdateStatus = status
		agent.UpdateTargetVersion = target
		agent.UpdateError = message
		return nil
	})
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// --- Helpers ---

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func validDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || strings.HasPrefix(d, "*.") {
		return false
	}
	// A bare IP literal is never a domain certificate. netip rejects the IPv4
	// forms validDomain's character rules would otherwise accept.
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	for _, part := range strings.Split(d, ".") {
		if part == "" || len(part) > 63 {
			return false
		}
		for _, r := range part {
			if !(r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z')) {
				return false
			}
		}
	}
	return strings.Count(d, ".") >= 1
}

func acmeAccountKeyPath(caID string) string {
	return "acme-accounts/" + sanitizeID(caID) + "/account.key"
}

func sanitizeID(id string) string {
	id = strings.ReplaceAll(id, "/", "-")
	id = strings.ReplaceAll(id, "\\", "-")
	id = strings.ReplaceAll(id, "..", "-")
	if id == "" {
		return "default"
	}
	return id
}
