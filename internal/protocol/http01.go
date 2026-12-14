package protocol

// HTTP01Path is the fixed Agent endpoint used by the Server to present and
// clean up an HTTP-01 challenge. The Agent decides how to serve the token; the
// request carries no URL, path, or command.
const HTTP01Path = AgentAPIPrefix + "/acme/http-01"

// HTTP01Request asks an Agent to present or clean up one HTTP-01 challenge.
// Action is either "present" or "cleanup"; both carry the same token and key
// authorization.
type HTTP01Request struct {
	AgentID          string `json:"agent_id"`
	Action           string `json:"action"`
	Token            string `json:"token"`
	KeyAuthorization string `json:"key_authorization"`
}

// HTTP01Response reports whether the Agent accepted or removed the challenge.
// Error must never echo request material.
type HTTP01Response struct {
	AgentID string `json:"agent_id"`
	Success bool   `json:"success"`
	Error   string `json:"error"`
}
