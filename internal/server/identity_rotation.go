package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/pki"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

const (
	agentIdentityCheckInterval = 5 * time.Minute
	agentIdentityCheckTimeout  = 30 * time.Second
)

var (
	errAgentRotationUnsupported = errors.New("agent does not support identity rotation")
	errAgentIdentityUnchanged   = errors.New("agent certificate expiry already recorded")
)

func (s *Server) maintainAgentIdentities(ctx context.Context) {
	ticker := time.NewTicker(agentIdentityCheckInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.checkAgentIdentities(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) checkAgentIdentities(ctx context.Context) {
	agents := s.st.State().Agents
	if len(agents) == 0 {
		return
	}
	jobs := make(chan *domain.Agent)
	var workers sync.WaitGroup
	for range min(len(agents), agentHealthCheckConcurrency) {
		workers.Go(func() {
			for record := range jobs {
				agentCtx, cancel := context.WithTimeout(ctx, agentIdentityCheckTimeout)
				err := s.checkAgentIdentity(agentCtx, record)
				cancel()
				if err != nil && ctx.Err() == nil && s.log != nil {
					s.log.Warn("agent mTLS identity maintenance will retry", "agent_id", record.ID, "err", err)
				}
			}
		})
	}
	defer func() {
		close(jobs)
		workers.Wait()
	}()
	for _, record := range agents {
		if agentRefreshSkipReason(record) != nil || record.UpdateStatus == domain.StatusRunning ||
			net.ParseIP(record.Address) == nil || record.Port < 1 || record.Port > 65535 {
			continue
		}
		select {
		case jobs <- record:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) checkAgentIdentity(ctx context.Context, record *domain.Agent) error {
	health, previous, err := s.probeAgentIdentity(ctx, record)
	if err != nil {
		// This is independent of reachability and update status. Offline
		// agents, and legacy peers without capability, can be retried later.
		if s.log != nil && ctx.Err() == nil {
			s.log.Debug("agent identity probe skipped", "agent_id", record.ID, "err", err)
		}
		return nil
	}
	if health.IdentityCurve != "P-256" || pki.ECDSACurveName(previous.PublicKey) != "P-256" {
		return s.recordAgentIdentityExpiry(record, previous)
	}

	issued, err := s.rotateAgentIdentity(ctx, record, previous)
	if errors.Is(err, errAgentRotationUnsupported) {
		return s.recordAgentIdentityExpiry(record, previous)
	}
	if err != nil {
		return err
	}
	// This probe uses a new transport and full handshake. The install
	// response itself still comes over a connection using the old leaf.
	_, current, err := s.probeAgentIdentity(ctx, record)
	if err != nil {
		return fmt.Errorf("confirm rotated agent identity: %w", err)
	}
	if !issued.Equal(current) {
		return errors.New("agent did not present the issued certificate on a new handshake")
	}
	if err := s.recordAgentIdentityExpiry(record, current); err != nil {
		return err
	}
	if s.log != nil {
		s.log.Info("confirmed rotated agent mTLS identity", "agent_id", record.ID, "identity_curve", "P-384")
	}
	return nil
}

func (s *Server) probeAgentIdentity(ctx context.Context, record *domain.Agent) (protocol.HealthResponse, *x509.Certificate, error) {
	var health protocol.HealthResponse
	endpoint := agentEndpoint(record.Address, record.Port, protocol.AgentAPIPrefix+"/health")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return health, nil, err
	}
	client := s.agentHTTPClient(s.agentDialTimeout())
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return health, nil, err
	}
	defer resp.Body.Close()
	if err := decodeAgentResponse(resp, &health); err != nil {
		return health, nil, err
	}
	if health.AgentID == "" || health.AgentID != record.ID {
		return health, nil, errors.New("agent health ID does not match registration")
	}
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.VerifiedChains[0]) != 2 ||
		!s.ca.Cert.Equal(resp.TLS.VerifiedChains[0][1]) {
		return health, nil, errors.New("agent identity is not directly issued by the current CA")
	}
	leaf := resp.TLS.VerifiedChains[0][0]
	if !pki.IsAgentIdentityAt(leaf, net.ParseIP(record.Address)) {
		return health, nil, errors.New("agent TLS leaf does not match the registered IP and identity purpose")
	}
	return health, leaf, nil
}

func (s *Server) rotateAgentIdentity(ctx context.Context, record *domain.Agent, previous *x509.Certificate) (*x509.Certificate, error) {
	if !sameAgentRegistration(record, s.st.State().Agents[record.ID]) {
		return nil, errNotFound
	}
	client := s.agentHTTPClient(s.agentDialTimeout())
	defer client.CloseIdleConnections()
	transport := client.Transport.(*http.Transport)
	tlsConfig := transport.TLSClientConfig.Clone()
	verify := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if verify != nil {
			if err := verify(state); err != nil {
				return err
			}
		}
		if len(state.VerifiedChains) == 0 || !previous.Equal(state.VerifiedChains[0][0]) {
			return errors.New("agent changed its TLS identity during rotation")
		}
		return nil
	}
	transport.TLSClientConfig = tlsConfig
	endpoint := agentEndpoint(record.Address, record.Port, protocol.IdentityRotationPath)

	var challenge protocol.IdentityRotationResponse
	if err := postAgentIdentityRotation(ctx, client, endpoint, protocol.IdentityRotationRequest{AgentID: record.ID}, &challenge); err != nil {
		return nil, err
	}
	if challenge.AgentID != record.ID || challenge.Challenge == "" || len(challenge.Challenge) > 128 {
		return nil, errors.New("agent returned an invalid rotation challenge")
	}
	if !sameAgentRegistration(record, s.st.State().Agents[record.ID]) {
		return nil, errNotFound
	}
	issued, err := s.ca.ReissueAgentIdentity([]byte(challenge.CSR), previous, net.ParseIP(record.Address))
	if err != nil {
		return nil, err
	}
	if !sameAgentRegistration(record, s.st.State().Agents[record.ID]) {
		return nil, errNotFound
	}
	install := protocol.IdentityRotationRequest{
		AgentID: record.ID, Challenge: challenge.Challenge, CertPEM: string(issued.CertPEM),
	}
	if err := postAgentIdentityRotation(ctx, client, endpoint, install, nil); err != nil {
		return nil, err
	}
	return issued.Cert, nil
}

func postAgentIdentityRotation(ctx context.Context, client *http.Client, endpoint string, payload protocol.IdentityRotationRequest, challenge *protocol.IdentityRotationResponse) error {
	body, err := encodeJSON(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return errAgentRotationUnsupported
	}
	if challenge != nil {
		return decodeAgentResponse(resp, challenge)
	}
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("agent rejected the replacement identity (HTTP %d)", resp.StatusCode)
	}
	return nil
}

func sameAgentRegistration(previous, current *domain.Agent) bool {
	return agentRefreshSkipReason(current) == nil && current.UpdateStatus != domain.StatusRunning &&
		current.ID == previous.ID && current.Address == previous.Address && current.Port == previous.Port &&
		current.RegisteredAt.Equal(previous.RegisteredAt)
}

func (s *Server) recordAgentIdentityExpiry(record *domain.Agent, leaf *x509.Certificate) error {
	if record.CertExpiresAt.Equal(leaf.NotAfter) {
		return nil
	}
	err := s.st.Update(func(st *domain.State) error {
		current := st.Agents[record.ID]
		if !sameAgentRegistration(record, current) {
			return errNotFound
		}
		if current.CertExpiresAt.Equal(leaf.NotAfter) {
			return errAgentIdentityUnchanged
		}
		current.CertExpiresAt = leaf.NotAfter
		return nil
	})
	if errors.Is(err, errAgentIdentityUnchanged) {
		return nil
	}
	return err
}
