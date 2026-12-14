package server

// Config is the server's runtime configuration, loaded from config.json
// (written by install.sh) with flags overriding.
type Config struct {
	WebListen     string `json:"web_listen"`
	WebPort       int    `json:"web_port"`
	ControlListen string `json:"control_listen"`
	ControlPort   int    `json:"control_port"`
	DataDir       string `json:"data_dir"`
	PKIDir        string `json:"pki_dir"`
	LogDir        string `json:"log_dir"`
	LogLevel      string `json:"log_level"`

	// TwoFactorEncryptionKey is a Base64-encoded 32-byte AES key. A nonempty
	// TWO_FACTOR_ENCRYPTION_KEY environment variable overrides this value.
	TwoFactorEncryptionKey string `json:"two_factor_encryption_key,omitempty"`

	// External base URL used to build the Web UI / links behind a reverse proxy.
	BaseURL string `json:"base_url,omitempty"`
	// TrustedProxies is a list of IP addresses allowed to set X-Forwarded-*.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`

	// ScanProtectionDisabled turns off passive HTTP scan logging and temporary
	// IP blocking on the Web and control entrypoints when set to true.
	ScanProtectionDisabled bool `json:"scan_protection_disabled,omitempty"`
	// ScanExemptCIDRs lists IP addresses or CIDRs exempted from passive scan
	// scoring and temporary banning (for example, static management hosts or
	// internal health probes). Invalid entries are ignored.
	ScanExemptCIDRs []string `json:"scan_exempt_cidrs,omitempty"`

	// AgentDistEnabled is the default download source for Agents and
	// registration tokens without an explicit per-Agent choice: true selects
	// the Server's cached distribution, false selects GitHub. It is not a
	// feature gate; each Agent can choose either source in the Web UI when the
	// Server can distribute (stable vX.Y.Z build, safe cache directory and a
	// control-port key pin).
	AgentDistEnabled bool `json:"agent_dist_enabled,omitempty"`
	// AgentDistCacheDir overrides where distributed Agent release files are
	// cached. Empty uses <data_dir>/agent-dist.
	AgentDistCacheDir string `json:"agent_dist_cache_dir,omitempty"`
}
