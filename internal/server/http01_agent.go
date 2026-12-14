package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

const (
	http01PresentAction = "present"
	http01CleanupAction = "cleanup"
	// agentHTTP01Timeout bounds one HTTP-01 presentation or cleanup call. The
	// ACME adapter has its own cleanup budget; this is the per-request cap.
	agentHTTP01Timeout = 20 * time.Second
)

// agentHTTP01Solver presents and cleans up a single HTTP-01 challenge on the
// Agent bound to an IP certificate, over the existing trusted mTLS client. The
// token and key authorization always come from the ACME client; the request
// contains no remote path, URL or command.
//
// Agent responses and transport errors are never echoed: users only see fixed
// local diagnostics, and tokens are never written to logs.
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
		if action == http01CleanupAction {
			h.note(action, "目标 Agent 已删除或绑定已变化，无法清理 HTTP-01（未向缺失目标发起请求）")
		} else {
			h.note(action, "目标 Agent 已删除或绑定已变化，已停止 HTTP-01 验证")
		}
		return errIPTargetChanged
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
		// The underlying transport error may contain endpoint details; keep a
		// fixed local message instead of echoing it.
		const message = "无法连接 Agent 执行 HTTP-01 验证"
		h.note(action, message)
		return errors.New(message)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		const message = "Agent 未提供 HTTP-01 接口，请先升级 Agent"
		h.note(action, message)
		return errors.New("Agent 版本过旧：未提供 HTTP-01 接口，请升级 Agent")
	case http.StatusConflict:
		// 409 can mean http01_webroot is not enabled or that the challenge
		// file conflicts with existing content. Ask the user to check both.
		const message = "Agent 返回 409：可能是 http01_webroot 未启用或 HTTP-01 文件冲突，请检查 Agent 配置与文件后重试"
		h.note(action, message)
		return errors.New(message)
	default:
		message := fmt.Sprintf("Agent 返回 HTTP %d，HTTP-01 未完成", resp.StatusCode)
		h.note(action, message)
		return errors.New(message)
	}
	var out protocol.HTTP01Response
	if err := decodeAgentResponse(resp, &out); err != nil {
		const message = "Agent 的 HTTP-01 响应无效"
		h.note(action, message)
		return errors.New(message)
	}
	if out.AgentID != h.agent.ID {
		const message = "Agent 身份与预期不符，已拒绝 HTTP-01 结果"
		h.note(action, message)
		return errors.New(message)
	}
	if !out.Success {
		// out.Error is untrusted Agent content. Never log or return it.
		const message = "Agent 拒绝 HTTP-01 请求；请检查 Agent 的 http01_webroot 配置与文件权限"
		h.note(action, message)
		return errors.New(message)
	}
	return nil
}

// bindingError verifies against the latest state that the certificate still
// exists, is an IP certificate, and is bound to this exact Agent with the same
// management address and port.
func (h *agentHTTP01Solver) bindingError() error {
	if h.srv == nil || h.srv.st == nil {
		return errIPTargetChanged
	}
	st := h.srv.st.State()
	if err := validateIPDeployBinding(st, st.Certificates[h.certID], h.agent); err != nil {
		return errIPTargetChanged
	}
	return nil
}

// note writes a local diagnostic to the certificate log. The ACME layer only
// forwards standard problem types, so this is where users learn whether the
// Agent needs an upgrade or http01_webroot enabled. It never receives Agent
// response text or tokens.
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
