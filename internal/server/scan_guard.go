package server

import (
	"container/list"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ScanSurface identifies which inbound HTTP entrypoint a ScanGuard protects.
// Web and control guards keep completely separate state so a Web ban cannot
// block Agent registration on the control port.
type ScanSurface string

const (
	ScanSurfaceWeb     ScanSurface = "web"
	ScanSurfaceControl ScanSurface = "control"
)

const (
	defaultScanWindow             = 2 * time.Minute
	defaultScanBanDuration        = 10 * time.Minute
	defaultScanWebThreshold       = 5
	defaultScanControlThreshold   = 10
	defaultScanMaxEntries         = 4096
	defaultScanBlockedLogCooldown = time.Minute
	defaultScanLogBurst           = 20
	defaultScanLogRefillInterval  = time.Second
	defaultScanPruneBatch         = 16

	scanWeightHighConfidence = 1
	scanWeightControlProbe   = 2
	scanWeightControlFailure = 1
)

// Fixed, finite reason codes emitted to structured logs. Raw request paths,
// methods, headers, queries, cookies, tokens and bodies are never logged.
const (
	scanReasonDisallowedMethod   = "disallowed_method"
	scanReasonProxyProbe         = "proxy_probe"
	scanReasonPathTraversal      = "path_traversal"
	scanReasonSensitiveDotfile   = "sensitive_dotfile"
	scanReasonProbePath          = "probe_path"
	scanReasonControlUnknownPath = "control_unknown_path"
	scanReasonControlBadMethod   = "control_method_not_allowed"
	scanReasonControlBadRequest  = "control_bad_request"
	scanReasonControlAuthFailed  = "control_auth_failed"
)

// Fixed skip reasons when an inbound probe is logged but intentionally kept out
// of the temporary ban table to avoid self-DoS or shared banning.
const (
	scanSkipTrustedProxy = "trusted_proxy"
	scanSkipLoopback     = "loopback"
	scanSkipInvalid      = "invalid_source"
	scanSkipNonRoutable  = "non_routable"
)

// ScanGuardConfig tunes a ScanGuard instance. Zero values use conservative
// defaults for the selected surface.
type ScanGuardConfig struct {
	Surface            ScanSurface
	Logger             *slog.Logger
	TrustedProxies     []string
	ExemptCIDRs        []string
	Window             time.Duration
	Threshold          int
	BanDuration        time.Duration
	MaxEntries         int
	BlockedLogCooldown time.Duration
	LogBurst           int
	LogRefillInterval  time.Duration
	Now                func() time.Time
}

// ScanGuard is a passive, local, in-memory HTTP entrypoint defense. It emits
// sanitized structured logs for obvious automated scan activity and temporarily
// blocks abusive sources with HTTP 429 and Retry-After without leaking
// classification rules.
type ScanGuard struct {
	surface            ScanSurface
	log                *slog.Logger
	now                func() time.Time
	trustProxies       bool
	trustedProxies     []string
	exemptPrefixes     []netip.Prefix
	window             time.Duration
	threshold          int
	banDuration        time.Duration
	maxEntries         int
	blockedLogCooldown time.Duration
	logBurst           int
	logRefillInterval  time.Duration

	mu             sync.Mutex
	entries        map[string]*scanRecord
	unbanned       *list.List // ordered by lastSeen (most recent at front)
	banned         *list.List // ordered by bannedUntil (newest at front, earliest expiry at back)
	logTokens      float64
	logLastRefill  time.Time
	suppressedLogs uint64
}

type scanRecord struct {
	key            string
	elem           *list.Element
	windowStart    time.Time
	lastSeen       time.Time
	bannedUntil    time.Time
	lastBlockedLog time.Time
	lastReason     string
	count          int
	score          int
	blockedCount   int
	banned         bool
}

type scanSource struct {
	key        string // canonical IPv4 /32 or IPv6 /64 key for tracking/logging, or "unknown"
	skipReason string
	bannable   bool
	exempt     bool
}

type scanLogEvent struct {
	action         string // "observed", "banned", "blocked"
	source         string
	reason         string
	skipReason     string
	banUntil       time.Time
	count          int
	retryAfter     int
	suppressedLogs uint64
	banned         bool
}

// NewScanGuard builds a standalone ScanGuard with bounded memory, bounded log
// rate, and conservative defaults for cfg.Surface.
func NewScanGuard(cfg ScanGuardConfig) *ScanGuard {
	surface := cfg.Surface
	if surface != ScanSurfaceControl {
		surface = ScanSurfaceWeb
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	window := cfg.Window
	if window <= 0 {
		window = defaultScanWindow
	}
	threshold := cfg.Threshold
	if threshold <= 0 {
		if surface == ScanSurfaceControl {
			threshold = defaultScanControlThreshold
		} else {
			threshold = defaultScanWebThreshold
		}
	}
	banDuration := cfg.BanDuration
	if banDuration <= 0 {
		banDuration = defaultScanBanDuration
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultScanMaxEntries
	}
	blockedLogCooldown := cfg.BlockedLogCooldown
	if blockedLogCooldown <= 0 {
		blockedLogCooldown = defaultScanBlockedLogCooldown
	}
	logBurst := cfg.LogBurst
	if logBurst <= 0 {
		logBurst = defaultScanLogBurst
	}
	logRefillInterval := cfg.LogRefillInterval
	if logRefillInterval <= 0 {
		logRefillInterval = defaultScanLogRefillInterval
	}

	var trustedProxies []string
	if surface == ScanSurfaceWeb && len(cfg.TrustedProxies) > 0 {
		trustedProxies = append([]string(nil), cfg.TrustedProxies...)
	}
	exemptPrefixes, invalidExempt := parseScanPrefixes(cfg.ExemptCIDRs)
	if invalidExempt > 0 {
		logger.Warn("ignored invalid scan_exempt_cidrs entries",
			"surface", string(surface),
			"invalid_count", invalidExempt)
	}

	return &ScanGuard{
		surface:            surface,
		log:                logger,
		now:                nowFn,
		trustProxies:       surface == ScanSurfaceWeb,
		trustedProxies:     trustedProxies,
		exemptPrefixes:     exemptPrefixes,
		window:             window,
		threshold:          threshold,
		banDuration:        banDuration,
		maxEntries:         maxEntries,
		blockedLogCooldown: blockedLogCooldown,
		logBurst:           logBurst,
		logRefillInterval:  logRefillInterval,
		entries:            make(map[string]*scanRecord),
		unbanned:           list.New(),
		banned:             list.New(),
		logTokens:          float64(logBurst),
	}
}

// WrapWebHandler installs a Web-scoped passive scan guard around next using
// the server's trusted proxy and optional exemption settings. If
// ScanProtectionDisabled is set in Config, next is returned unchanged.
func (s *Server) WrapWebHandler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	if s == nil {
		return NewScanGuard(ScanGuardConfig{Surface: ScanSurfaceWeb}).Wrap(next)
	}
	if s.cfg.ScanProtectionDisabled {
		return next
	}
	guard := NewScanGuard(ScanGuardConfig{
		Surface:        ScanSurfaceWeb,
		Logger:         s.log,
		TrustedProxies: s.cfg.TrustedProxies,
		ExemptCIDRs:    s.cfg.ScanExemptCIDRs,
	})
	return guard.Wrap(next)
}

// WrapControlHandler installs a control-port-scoped passive scan guard around
// next. It keeps tracking state separate from the Web guard and ignores all
// forwarding headers, relying solely on the TCP/TLS connection peer address.
// If ScanProtectionDisabled is set in Config, next is returned unchanged.
func (s *Server) WrapControlHandler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	if s == nil {
		return NewScanGuard(ScanGuardConfig{Surface: ScanSurfaceControl}).Wrap(next)
	}
	if s.cfg.ScanProtectionDisabled {
		return next
	}
	guard := NewScanGuard(ScanGuardConfig{
		Surface:     ScanSurfaceControl,
		Logger:      s.log,
		ExemptCIDRs: s.cfg.ScanExemptCIDRs,
	})
	return guard.Wrap(next)
}

// Wrap returns an http.Handler protected by this ScanGuard.
func (g *ScanGuard) Wrap(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		g.serveHTTP(next, rw, r)
	})
}

func (g *ScanGuard) serveHTTP(next http.Handler, rw http.ResponseWriter, r *http.Request) {
	src := g.resolveSource(r)
	if src.exempt {
		if g.surface == ScanSurfaceControl {
			setControlHardeningHeaders(rw)
		}
		next.ServeHTTP(rw, r)
		return
	}

	now := g.nowTime()
	if src.bannable {
		if banned, retryAfter, ev := g.checkBan(src.key, now); banned {
			g.emitLog(ev)
			g.writeBlockedResponse(rw, retryAfter)
			return
		}
	}

	preReason := classifyPreHandlerScan(r)
	if preReason != "" {
		weight := scanWeightHighConfidence
		if g.surface == ScanSurfaceControl {
			weight = scanWeightControlProbe
		}
		banned, retryAfter, ev := g.recordSignal(src, preReason, weight, now)
		g.emitLog(ev)
		if banned {
			g.writeBlockedResponse(rw, retryAfter)
			return
		}
	}

	if g.surface != ScanSurfaceControl {
		// Web does not classify based on post-handler status codes, so pass the
		// original ResponseWriter through directly without extra wrapping.
		next.ServeHTTP(rw, r)
		return
	}

	setControlHardeningHeaders(rw)
	obs := &scanStatusObserver{ResponseWriter: rw}
	next.ServeHTTP(obs, r)

	// Avoid double-scoring a single request that already matched a pre-handler
	// high-confidence signature.
	if preReason == "" {
		if reason := classifyControlStatus(r, obs.statusCode()); reason != "" {
			_, _, ev := g.recordSignal(src, reason, scanWeightControlFailure, g.nowTime())
			g.emitLog(ev)
		}
	}
}

func setControlHardeningHeaders(rw http.ResponseWriter) {
	h := rw.Header()
	if h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store")
	}
}

func (g *ScanGuard) writeBlockedResponse(rw http.ResponseWriter, retryAfter int) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	h := rw.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Retry-After", strconv.Itoa(retryAfter))
	if g.surface == ScanSurfaceControl {
		writeJSONErr(rw, http.StatusTooManyRequests, "too many requests")
		return
	}
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	http.Error(rw, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
}

func (g *ScanGuard) nowTime() time.Time {
	if g != nil && g.now != nil {
		return g.now()
	}
	return time.Now()
}

// resolveSource determines the canonical source identity and whether it is
// eligible for temporary banning.
//
//   - On Web, it reuses loginClientIP with the configured trusted_proxies chain.
//     Direct connections ignore forwarding headers. If resolution falls back to
//     a configured trusted proxy address, it is never banned.
//   - On Control, only r.RemoteAddr is considered; forwarding headers are
//     always ignored.
//   - Invalid, zoned, loopback, unspecified, link-local, and multicast sources
//     are never added to the ban table so they cannot cause shared lockouts.
//   - Bannable IPv4 addresses are tracked per /32 host; bannable IPv6 addresses
//     are normalized to their /64 prefix to resist interface-ID rotation and
//     memory/log amplification.
func (g *ScanGuard) resolveSource(r *http.Request) scanSource {
	if r == nil {
		return scanSource{key: "unknown", skipReason: scanSkipInvalid}
	}
	var raw string
	if g.trustProxies {
		raw = loginClientIP(r, g.trustedProxies)
	} else {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		raw = strings.TrimSpace(host)
	}

	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return scanSource{key: "unknown", skipReason: scanSkipInvalid}
	}
	if addr.Zone() != "" {
		return scanSource{key: "unknown", skipReason: scanSkipInvalid}
	}
	addr = addr.Unmap()

	if matchesScanPrefix(addr, g.exemptPrefixes) {
		return scanSource{key: normalizeSourceKey(addr, false), exempt: true}
	}
	if g.trustProxies && trustedProxyIP(addr, g.trustedProxies) {
		return scanSource{key: addr.String(), skipReason: scanSkipTrustedProxy}
	}
	if addr.IsLoopback() {
		return scanSource{key: addr.String(), skipReason: scanSkipLoopback}
	}
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return scanSource{key: addr.String(), skipReason: scanSkipNonRoutable}
	}

	return scanSource{
		key:      normalizeSourceKey(addr, true),
		bannable: true,
	}
}

func normalizeSourceKey(addr netip.Addr, bucketIPv6 bool) string {
	addr = addr.Unmap().WithZone("")
	if bucketIPv6 && addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func parseScanPrefixes(entries []string) ([]netip.Prefix, int) {
	if len(entries) == 0 {
		return nil, 0
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	invalid := 0
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			invalid++
			continue
		}
		addr := prefix.Addr()
		if addr.Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr.Unmap(), bits).Masked())
			continue
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, invalid
}

func matchesScanPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// checkBan reports whether key is currently banned, removing expired entries
// immediately and rate-limiting repeated blocked-request logs.
func (g *ScanGuard) checkBan(key string, now time.Time) (bool, int, *scanLogEvent) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.pruneExpiredLocked(now)
	rec, ok := g.entries[key]
	if !ok || !rec.banned {
		return false, 0, nil
	}
	if !now.Before(rec.bannedUntil) {
		g.deleteRecordLocked(rec)
		return false, 0, nil
	}
	// Guard against a backward wall-clock jump extending a ban past banDuration.
	if rec.bannedUntil.Sub(now) > g.banDuration {
		rec.bannedUntil = now.Add(g.banDuration)
	}
	rec.lastSeen = now
	rec.blockedCount++
	retryAfter := retryAfterSeconds(rec.bannedUntil.Sub(now))

	var ev *scanLogEvent
	if rec.lastBlockedLog.IsZero() || now.Before(rec.lastBlockedLog) || now.Sub(rec.lastBlockedLog) >= g.blockedLogCooldown {
		if allowed, suppressed := g.takeLogTokenLocked(now); allowed {
			rec.lastBlockedLog = now
			ev = &scanLogEvent{
				action:         "blocked",
				source:         rec.key,
				reason:         rec.lastReason,
				count:          rec.blockedCount,
				banned:         true,
				banUntil:       rec.bannedUntil.UTC(),
				retryAfter:     retryAfter,
				suppressedLogs: suppressed,
			}
		}
	}
	return true, retryAfter, ev
}

// recordSignal records a suspicious signal and transitions bannable sources to
// a temporary ban once their score within the active window reaches threshold.
func (g *ScanGuard) recordSignal(src scanSource, reason string, weight int, now time.Time) (bool, int, *scanLogEvent) {
	if weight < 1 {
		weight = 1
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	if !src.bannable {
		var ev *scanLogEvent
		if allowed, suppressed := g.takeLogTokenLocked(now); allowed {
			ev = &scanLogEvent{
				action:         "observed",
				source:         src.key,
				reason:         reason,
				skipReason:     src.skipReason,
				count:          1,
				banned:         false,
				suppressedLogs: suppressed,
			}
		}
		return false, 0, ev
	}

	g.pruneExpiredLocked(now)
	rec, ok := g.entries[src.key]
	if ok && rec.banned {
		if !now.Before(rec.bannedUntil) {
			g.deleteRecordLocked(rec)
			ok = false
			rec = nil
		} else {
			if rec.bannedUntil.Sub(now) > g.banDuration {
				rec.bannedUntil = now.Add(g.banDuration)
			}
			rec.lastSeen = now
			rec.blockedCount++
			retryAfter := retryAfterSeconds(rec.bannedUntil.Sub(now))
			return true, retryAfter, nil
		}
	}

	if ok && (now.Before(rec.windowStart) || now.Sub(rec.windowStart) >= g.window) {
		rec.windowStart = now
		rec.count = 0
		rec.score = 0
		rec.blockedCount = 0
	}

	if !ok {
		if len(g.entries) >= g.maxEntries {
			g.evictOneLocked()
		}
		rec = &scanRecord{
			key:         src.key,
			windowStart: now,
		}
		rec.elem = g.unbanned.PushFront(rec)
		g.entries[src.key] = rec
	} else {
		g.unbanned.MoveToFront(rec.elem)
	}

	rec.count++
	rec.score += weight
	rec.lastSeen = now
	rec.lastReason = reason

	if rec.score >= g.threshold {
		g.unbanned.Remove(rec.elem)
		rec.banned = true
		rec.bannedUntil = now.Add(g.banDuration)
		rec.blockedCount = 0
		rec.lastBlockedLog = now
		rec.elem = g.banned.PushFront(rec)

		retryAfter := retryAfterSeconds(g.banDuration)
		var ev *scanLogEvent
		if allowed, suppressed := g.takeLogTokenLocked(now); allowed {
			ev = &scanLogEvent{
				action:         "banned",
				source:         rec.key,
				reason:         reason,
				count:          rec.count,
				banned:         true,
				banUntil:       rec.bannedUntil.UTC(),
				retryAfter:     retryAfter,
				suppressedLogs: suppressed,
			}
		}
		return true, retryAfter, ev
	}

	var ev *scanLogEvent
	if allowed, suppressed := g.takeLogTokenLocked(now); allowed {
		ev = &scanLogEvent{
			action:         "observed",
			source:         rec.key,
			reason:         reason,
			count:          rec.count,
			banned:         false,
			suppressedLogs: suppressed,
		}
	}
	return false, 0, ev
}

// pruneExpiredLocked removes up to defaultScanPruneBatch expired entries from
// the tails of both lists so every request stays O(1) even under a flood of
// distinct sources.
func (g *ScanGuard) pruneExpiredLocked(now time.Time) {
	for i := 0; i < defaultScanPruneBatch; i++ {
		back := g.banned.Back()
		if back == nil {
			break
		}
		rec := back.Value.(*scanRecord)
		if now.Before(rec.bannedUntil) {
			break
		}
		g.deleteRecordLocked(rec)
	}
	for i := 0; i < defaultScanPruneBatch; i++ {
		back := g.unbanned.Back()
		if back == nil {
			break
		}
		rec := back.Value.(*scanRecord)
		if !now.Before(rec.windowStart) && now.Sub(rec.windowStart) < g.window {
			break
		}
		g.deleteRecordLocked(rec)
	}
}

// evictOneLocked drops the least-recently-seen unbanned record first so a spray
// of single-hit IPs does not easily displace active bans.
func (g *ScanGuard) evictOneLocked() {
	if back := g.unbanned.Back(); back != nil {
		g.deleteRecordLocked(back.Value.(*scanRecord))
		return
	}
	if back := g.banned.Back(); back != nil {
		g.deleteRecordLocked(back.Value.(*scanRecord))
	}
}

func (g *ScanGuard) deleteRecordLocked(rec *scanRecord) {
	if rec == nil {
		return
	}
	delete(g.entries, rec.key)
	if rec.elem != nil {
		if rec.banned {
			g.banned.Remove(rec.elem)
		} else {
			g.unbanned.Remove(rec.elem)
		}
		rec.elem = nil
	}
}

func (g *ScanGuard) takeLogTokenLocked(now time.Time) (bool, uint64) {
	if g.logLastRefill.IsZero() {
		g.logLastRefill = now
		g.logTokens = float64(g.logBurst)
	} else if now.Before(g.logLastRefill) {
		g.logLastRefill = now
	} else {
		elapsed := now.Sub(g.logLastRefill)
		if elapsed > 0 {
			g.logTokens += elapsed.Seconds() / g.logRefillInterval.Seconds()
			if maxTokens := float64(g.logBurst); g.logTokens > maxTokens {
				g.logTokens = maxTokens
			}
			g.logLastRefill = now
		}
	}
	if g.logTokens < 1 {
		g.suppressedLogs++
		return false, 0
	}
	g.logTokens--
	suppressed := g.suppressedLogs
	g.suppressedLogs = 0
	return true, suppressed
}

func (g *ScanGuard) emitLog(ev *scanLogEvent) {
	if ev == nil || g.log == nil {
		return
	}
	attrs := make([]any, 0, 18)
	attrs = append(attrs,
		"surface", string(g.surface),
		"action", ev.action,
		"source", ev.source,
		"reason", ev.reason,
		"count", ev.count,
		"banned", ev.banned,
	)
	if ev.banned && !ev.banUntil.IsZero() {
		attrs = append(attrs,
			"ban_until", ev.banUntil.Format(time.RFC3339),
			"retry_after_seconds", ev.retryAfter,
		)
	}
	if ev.skipReason != "" {
		attrs = append(attrs, "ban_skipped", ev.skipReason)
	}
	if ev.suppressedLogs > 0 {
		attrs = append(attrs, "suppressed_logs", ev.suppressedLogs)
	}
	g.log.Warn("inbound scan guard", attrs...)
}

func retryAfterSeconds(remaining time.Duration) int {
	if remaining <= 0 {
		return 1
	}
	secs := int((remaining + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

// --- Pre-handler high-confidence classification ---

// classifyPreHandlerScan detects high-confidence automated scan probes and
// inapplicable HTTP behaviors without relying on query strings, headers, or
// request bodies. Normal routes, login attempts, static assets, and ordinary
// 404 paths return "".
func classifyPreHandlerScan(r *http.Request) string {
	if r == nil {
		return ""
	}
	if isDisallowedMethod(r.Method) {
		return scanReasonDisallowedMethod
	}
	if isProxyProbe(r) {
		return scanReasonProxyProbe
	}

	rawPath, decodedPath := requestPathsForScan(r)
	rawLower := strings.ToLower(rawPath)
	decodedLower := strings.ToLower(decodedPath)

	if isPathTraversal(rawLower, decodedLower) {
		return scanReasonPathTraversal
	}

	cleanLower := collapseSlashes(decodedLower)
	if isSensitiveDotfile(cleanLower) {
		return scanReasonSensitiveDotfile
	}
	if isHighConfidenceProbePath(cleanLower) {
		return scanReasonProbePath
	}
	return ""
}

// classifyControlStatus maps post-handler client error statuses on the control
// port (which exposes only POST /v1/register) to fixed reason codes. Bare root
// GET/HEAD probes, 2xx responses, and 5xx server errors are not penalized.
func classifyControlStatus(r *http.Request, status int) string {
	if r == nil {
		return ""
	}
	switch status {
	case http.StatusForbidden:
		return scanReasonControlAuthFailed
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return scanReasonControlBadRequest
	case http.StatusMethodNotAllowed:
		return scanReasonControlBadMethod
	case http.StatusNotFound:
		if r.URL != nil && r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			return ""
		}
		return scanReasonControlUnknownPath
	default:
		return ""
	}
}

func isDisallowedMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodConnect, http.MethodTrace, "TRACK",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
		"LOCK", "UNLOCK", "SEARCH", "REPORT", "MKCALENDAR", "CHECKOUT", "PRI":
		return true
	default:
		return false
	}
}

func isProxyProbe(r *http.Request) bool {
	if r.URL == nil || r.URL.Scheme == "" {
		return false
	}
	if !strings.EqualFold(r.URL.Scheme, "http") && !strings.EqualFold(r.URL.Scheme, "https") {
		return true
	}
	if r.URL.Host != "" && r.Host != "" && !strings.EqualFold(r.URL.Host, r.Host) {
		return true
	}
	return false
}

func requestPathsForScan(r *http.Request) (rawPath, decodedPath string) {
	if r.URL != nil {
		decodedPath = r.URL.Path
		rawPath = r.URL.RawPath
		if rawPath == "" {
			rawPath = r.URL.Path
		}
	}
	if strings.HasPrefix(r.RequestURI, "/") {
		uriPath, _, _ := strings.Cut(r.RequestURI, "?")
		rawPath = uriPath
	}
	return rawPath, decodedPath
}

func isPathTraversal(rawLower, decodedLower string) bool {
	if strings.ContainsRune(decodedLower, '\x00') ||
		strings.Contains(rawLower, "%00") ||
		strings.ContainsRune(decodedLower, '\\') ||
		strings.Contains(rawLower, "%5c") ||
		strings.Contains(rawLower, "%2e%2e") ||
		strings.Contains(rawLower, "%2e.") ||
		strings.Contains(rawLower, ".%2e") ||
		strings.Contains(rawLower, "%252e") ||
		strings.Contains(rawLower, "..%2f") ||
		strings.Contains(rawLower, "%2f..") {
		return true
	}
	if hasDotDotSegment(rawLower) || hasDotDotSegment(decodedLower) {
		return true
	}
	for _, target := range []string{"/etc/passwd", "/etc/shadow", "/proc/self/", "/win.ini", "/boot.ini"} {
		if strings.Contains(decodedLower, target) {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func collapseSlashes(p string) string {
	if !strings.Contains(p, "//") {
		return p
	}
	var b strings.Builder
	b.Grow(len(p))
	prevSlash := false
	for i := 0; i < len(p); i++ {
		ch := p[i]
		if ch == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isSensitiveDotfile(cleanLower string) bool {
	if cleanLower == "/.well-known" || strings.HasPrefix(cleanLower, "/.well-known/") {
		return false
	}
	for _, seg := range strings.Split(cleanLower, "/") {
		if seg == "" || seg[0] != '.' {
			continue
		}
		if seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
		switch seg {
		case ".git", ".svn", ".hg", ".bzr",
			".htaccess", ".htpasswd",
			".aws", ".ssh", ".kube", ".docker",
			".npmrc", ".pypirc", ".netrc", ".ds_store",
			".bashrc", ".bash_history", ".profile":
			return true
		}
	}
	return false
}

func isHighConfidenceProbePath(cleanLower string) bool {
	if cleanLower == "" || cleanLower == "/" {
		return false
	}
	for _, prefix := range []string{
		"/wp-admin", "/wp-content", "/wp-includes", "/wp-json",
		"/wp-login.php", "/wp-config.php", "/xmlrpc.php",
		"/phpmyadmin", "/pma", "/myadmin", "/adminer", "/adminer.php",
		"/phpinfo.php", "/info.php", "/vendor/phpunit",
		"/cgi-bin", "/boaform", "/hnap1",
		"/actuator", "/jolokia", "/manager/html", "/solr",
		"/debug/pprof", "/server-status", "/server-info",
		"/telescope", "/_profiler", "/_ignition",
		"/jenkins", "/hudson", "/swagger-ui", "/v2/api-docs",
		"/graphql", "/latest/meta-data",
	} {
		if hasPathPrefix(cleanLower, prefix) {
			return true
		}
	}

	switch cleanLower {
	case "/web.config", "/composer.json", "/composer.lock", "/package.json",
		"/dockerfile", "/docker-compose.yml", "/docker-compose.yaml",
		"/config.json", "/state.json",
		"/backup.sql", "/dump.sql", "/db.sql", "/database.sql":
		return true
	}

	// Foreign server-side script and backup extensions outside embedded /static/.
	if strings.HasPrefix(cleanLower, "/static/") {
		return false
	}
	for _, ext := range []string{
		".php", ".phtml", ".phar",
		".asp", ".aspx", ".ashx", ".asmx",
		".jsp", ".jspx", ".cgi", ".pl", ".cfm",
		".sql", ".bak", ".swp",
	} {
		if strings.HasSuffix(cleanLower, ext) {
			return true
		}
	}
	return false
}

func hasPathPrefix(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// --- ResponseWriter status observer ---

// scanStatusObserver captures the final HTTP response status while preserving
// http.ResponseController access via Unwrap.
type scanStatusObserver struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (o *scanStatusObserver) WriteHeader(code int) {
	if !o.wroteHeader && (code >= 200 || code < 100) {
		o.status = code
		o.wroteHeader = true
	}
	o.ResponseWriter.WriteHeader(code)
}

func (o *scanStatusObserver) Write(b []byte) (int, error) {
	if !o.wroteHeader {
		o.status = http.StatusOK
		o.wroteHeader = true
	}
	return o.ResponseWriter.Write(b)
}

func (o *scanStatusObserver) Unwrap() http.ResponseWriter {
	return o.ResponseWriter
}

func (o *scanStatusObserver) statusCode() int {
	if !o.wroteHeader {
		return http.StatusOK
	}
	return o.status
}
