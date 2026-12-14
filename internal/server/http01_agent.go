package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

const (
	http01PresentAction = "present"
	http01CleanupAction = "cleanup"
	// agentHTTP01Timeout bounds one HTTP-01 presentation or cleanup call. The
	// ACME adapter has its own cleanup budget; this is the per-request cap.
	agentHTTP01Timeout     = 20 * time.Second
	http01ErrorDetailLimit = 300
)

// agentHTTP01Solver presents and cleans up a single HTTP-01 challenge on the
// Agent bound to an IP certificate, over the existing trusted mTLS client. The
// token and key authorization always come from the ACME client; the request
// contains no remote path, URL or command.
type agentHTTP01Solver struct {
	srv    *Server
	certID string
	agent  domain.Agent
}

func (h *agentHTTP01Solver) Present(ctx context.Context, token, keyAuthorization string) error {
	return h.call(ctx, http01PresentAction, token, keyAuthorization)
}

func (h *agentHTTP01Solver) CleanUp(ctx context.Context, token, keyAuthorization string) error {
	return h.call(ctx, http01CleanupAction, token, keyAuthorization)
}

func (h *agentHTTP01Solver) call(parent context.Context, action, token, keyAuthorization string) error {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	// Never present to, or clean up on, a machine that is no longer the bound
	// target (for example after a concurrent Agent deletion).
	if err := h.bindingError(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, agentHTTP01Timeout)
	defer cancel()

	endpoint := agentEndpoint(h.agent.Address, h.agent.Port, protocol.HTTP01Path)
	client := h.srv.agentHTTPClient(agentHTTP01Timeout)
	defer client.CloseIdleConnections()
	body, err := encodeJSON(protocol.HTTP01Request{
		AgentID:          h.agent.ID,
		Action:           action,
		Token:            token,
		KeyAuthorization: keyAuthorization,
	})
	if err != nil {
		return errors.New("构造 HTTP-01 请求失败")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return errors.New("构造 HTTP-01 请求失败")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		// Connection errors contain only the fixed endpoint; tokens are never
		// part of the URL. Still redact defensively before writing the log.
		h.note(action, h.redact(fmt.Sprintf("无法连接 Agent: %v", err), token, keyAuthorization))
		return errors.New("无法连接 Agent 执行 HTTP-01 验证")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		h.note(action, "Agent 未提供 HTTP-01 接口，请先升级 Agent")
		return errors.New("Agent 版本过旧：未提供 HTTP-01 接口，请升级 Agent")
	case http.StatusConflict:
		h.note(action, "Agent 未启用 http01_webroot，请在 Agent 配置中启用后重试")
		return errors.New("Agent 未启用 http01_webroot，请检查 Agent 配置")
	default:
		h.note(action, fmt.Sprintf("Agent 返回 HTTP %d，HTTP-01 未完成", resp.StatusCode))
		return fmt.Errorf("Agent 返回 HTTP %d", resp.StatusCode)
	}
	var out protocol.HTTP01Response
	if err := decodeAgentResponse(resp, &out); err != nil {
		h.note(action, "Agent 的 HTTP-01 响应无效")
		return errors.New("Agent 的 HTTP-01 响应无效")
	}
	if out.AgentID != h.agent.ID {
		h.note(action, "Agent 身份与预期不符，已拒绝 HTTP-01 结果")
		return errors.New("Agent 身份与预期不符，已拒绝 HTTP-01 结果")
	}
	if !out.Success {
		detail := h.redact(out.Error, token, keyAuthorization)
		if detail == "" {
			detail = "Agent 未接受 HTTP-01 请求"
		}
		h.note(action, detail)
		return errors.New(detail)
	}
	return nil
}

// bindingError verifies against the latest state that the certificate still
// exists, is an IP certificate, and is bound to this exact Agent.
func (h *agentHTTP01Solver) bindingError() error {
	if h.srv == nil || h.srv.st == nil {
		return errIPTargetChanged
	}
	st := h.srv.st.State()
	cert := st.Certificates[h.certID]
	if cert == nil || cert.Kind != domain.CertificateKindIP {
		return errIPTargetChanged
	}
	if err := validateIPDeployBinding(st, cert, h.agent.ID); err != nil {
		return errIPTargetChanged
	}
	return nil
}

// note writes a local diagnostic to the certificate log. The ACME layer only
// forwards standard problem types, so this is where users learn whether the
// Agent needs an upgrade or http01_webroot enabled. Tokens are never included.
func (h *agentHTTP01Solver) note(action, message string) {
	if h.srv == nil {
		return
	}
	phase := "验证"
	if action == http01CleanupAction {
		phase = "清理"
	}
	h.srv.issueLog(h.certID, "HTTP-01 %s: %s", phase, message)
}

// redact removes the challenge token and key authorization and bounds the
// length of any Agent-supplied detail before it is logged or returned.
func (h *agentHTTP01Solver) redact(text string, secrets ...string) string {
	text = strings.TrimSpace(text)
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	runes := []rune(text)
	if len(runes) > http01ErrorDetailLimit {
		text = string(runes[:http01ErrorDetailLimit]) + "…"
	}
	return text
}
