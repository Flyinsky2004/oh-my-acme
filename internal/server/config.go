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

	// AgentDistEnabled downloads official Agent release assets from GitHub
	// once and serves them on the control port, so targets behind restricted
	// networks can install and update without reaching GitHub. Off by default;
	// it also requires a stable Server release version (vX.Y.Z).
	AgentDistEnabled bool `json:"agent_dist_enabled,omitempty"`
	// AgentDistCacheDir overrides where distributed Agent release files are
	// cached. Empty uses <data_dir>/agent-dist.
	AgentDistCacheDir string `json:"agent_dist_cache_dir,omitempty"`
}
