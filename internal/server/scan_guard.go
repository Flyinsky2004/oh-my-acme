package server

import (
	"container/list"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	scanSurfaceWeb     = "web"
	scanSurfaceControl = "control"

	scanWindow             = 2 * time.Minute
	defaultScanBanDuration = 10 * time.Minute
	scanWebThreshold       = 5
	scanControlThreshold   = 10
	defaultScanMaxEntries  = 4096
	scanBlockedLogCooldown = time.Minute
	defaultScanLogBurst    = 20
	defaultScanLogRefill   = time.Second
	scanPruneBatch         = 16

	scanWeightWebProbe       = 1
	scanWeightControlProbe   = 2
	scanWeightControlFailure = 1

	scanReasonDisallowedMethod   = "disallowed_method"
	scanReasonProxyProbe         = "proxy_probe"
	scanReasonPathTraversal      = "path_traversal"
	scanReasonSensitiveDotfile   = "sensitive_dotfile"
	scanReasonProbePath          = "probe_path"
	scanReasonControlUnknownPath = "control_unknown_path"
	scanReasonControlBadMethod   = "control_method_not_allowed"
	scanReasonControlBadRequest  = "control_bad_request"
	scanReasonControlAuthFailed  = "control_auth_failed"

	scanSkipTrustedProxy = "trusted_proxy"
	scanSkipLoopback     = "loopback"
	scanSkipInvalid      = "invalid_source"
	scanSkipNonRoutable  = "non_routable"
	scanSkipCapacityFull = "capacity_full"
)

var (
	scanTraversalDecoded = []string{"\x00", "\\", "/etc/passwd", "/etc/shadow", "/proc/self/", "/win.ini", "/boot.ini"}
	scanTraversalRaw     = []string{"%00", "%5c", "%2e%2e", "%2e.", ".%2e", "%252e", "..%2f", "%2f.."}
	scanProbePrefixes    = []string{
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
	}
	scanProbeExts = []string{
		".php", ".phtml", ".phar", ".asp", ".aspx", ".ashx", ".asmx",
		".jsp", ".jspx", ".cgi", ".pl", ".cfm", ".sql", ".bak", ".swp",
	}
)

type scanGuard struct {
	surface           string
	log               *slog.Logger
	now               func() time.Time
	trustedProxies    []string
	exemptPrefixes    []netip.Prefix
	threshold         int
	banDuration       time.Duration
	maxEntries        int
	logBurst          int
	logRefillInterval time.Duration

	mu             sync.Mutex
	entries        map[string]*scanRecord
	unbanned       *list.List // most-recently-seen at front
	banned         *list.List // newest ban at front, soonest expiry at back
	logTokens      float64
	logLastRefill  time.Time
	suppressedLogs uint64
}

type scanRecord struct {
	key, lastReason             string
	elem                        *list.Element
	windowStart, lastSeen       time.Time
	bannedUntil, lastBlockedLog time.Time
	count, score, blockedCount  int
	banned                      bool
}

type scanSource struct {
	key, skipReason  string
	bannable, exempt bool
}

// WrapWebHandler wraps next with a Web-scoped passive scan guard unless
// ScanProtectionDisabled is set in Config.
func (s *Server) WrapWebHandler(next http.Handler) http.Handler {
	return s.wrapScanHandler(scanSurfaceWeb, next)
}

// WrapControlHandler wraps next with a control-port-scoped passive scan guard
// unless ScanProtectionDisabled is set in Config. State is isolated from Web
// and forwarding headers are always ignored.
func (s *Server) WrapControlHandler(next http.Handler) http.Handler {
	return s.wrapScanHandler(scanSurfaceControl, next)
}

func (s *Server) wrapScanHandler(surface string, next http.Handler) http.Handler {
	if s.cfg.ScanProtectionDisabled {
		return next
	}
	var trusted []string
	if surface == scanSurfaceWeb {
		trusted = s.cfg.TrustedProxies
	}
	return newScanGuard(surface, s.log, trusted, s.cfg.ScanExemptCIDRs).wrap(next)
}

func newScanGuard(surface string, logger *slog.Logger, trustedProxies, exemptCIDRs []string) *scanGuard {
	if logger == nil {
		logger = slog.Default()
	}
	threshold := scanWebThreshold
	if surface == scanSurfaceControl {
		threshold = scanControlThreshold
	}
	var proxies []string
	if surface == scanSurfaceWeb && len(trustedProxies) > 0 {
		proxies = append([]string(nil), trustedProxies...)
	}
	exempt, invalid := parseScanPrefixes(exemptCIDRs)
	if invalid > 0 {
		logger.Warn("ignored invalid scan_exempt_cidrs entries", "surface", surface, "invalid_count", invalid)
	}
	return &scanGuard{
		surface: surface, log: logger, now: time.Now,
		trustedProxies: proxies, exemptPrefixes: exempt,
		threshold: threshold, banDuration: defaultScanBanDuration,
		maxEntries: defaultScanMaxEntries, logBurst: defaultScanLogBurst,
		logRefillInterval: defaultScanLogRefill,
		entries:           make(map[string]*scanRecord), unbanned: list.New(), banned: list.New(),
		logTokens: defaultScanLogBurst,
	}
}

func (g *scanGuard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		g.serveHTTP(next, rw, r)
	})
}

func (g *scanGuard) serveHTTP(next http.Handler, rw http.ResponseWriter, r *http.Request) {
	src := g.resolveSource(r)
	if src.exempt {
		if g.surface == scanSurfaceControl {
			setHardeningHeaders(rw, false, false)
		}
		next.ServeHTTP(rw, r)
		return
	}

	now := g.now()
	if src.bannable {
		if banned, retryAfter, attrs := g.checkBan(src.key, now); banned {
			g.emitLog(attrs)
			g.writeReject(rw, http.StatusTooManyRequests, retryAfter)
			return
		}
	}

	if reason := classifyPreHandlerScan(r); reason != "" {
		weight := scanWeightWebProbe
		if g.surface == scanSurfaceControl {
			weight = scanWeightControlProbe
		}
		banned, retryAfter, attrs := g.recordSignal(src, reason, weight, now)
		g.emitLog(attrs)
		if banned {
			g.writeReject(rw, http.StatusTooManyRequests, retryAfter)
		} else {
			g.writeReject(rw, http.StatusNotFound, 0)
		}
		return
	}

	if g.surface != scanSurfaceControl {
		next.ServeHTTP(rw, r)
		return
	}

	setHardeningHeaders(rw, false, false)
	obs := &scanStatusObserver{ResponseWriter: rw}
	next.ServeHTTP(obs, r)

	if reason := classifyControlStatus(r, obs.statusCode()); reason != "" {
		_, _, attrs := g.recordSignal(src, reason, scanWeightControlFailure, g.now())
		g.emitLog(attrs)
	}
}

func setHardeningHeaders(rw http.ResponseWriter, web, overwrite bool) {
	h := rw.Header()
	if overwrite || h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
	if overwrite || h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store")
	}
	if web {
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
	}
}

func (g *scanGuard) writeReject(rw http.ResponseWriter, status, retryAfter int) {
	setHardeningHeaders(rw, g.surface == scanSurfaceWeb, true)
	if status == http.StatusTooManyRequests {
		rw.Header().Set("Retry-After", strconv.Itoa(max(retryAfter, 1)))
	}
	if g.surface == scanSurfaceControl {
		msg := "not found"
		if status == http.StatusTooManyRequests {
			msg = "too many requests"
		}
		writeJSONErr(rw, status, msg)
		return
	}
	http.Error(rw, http.StatusText(status), status)
}

func (g *scanGuard) resolveSource(r *http.Request) scanSource {
	var raw string
	if g.surface == scanSurfaceWeb {
		raw = loginClientIP(r, g.trustedProxies)
	} else {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		raw = strings.TrimSpace(host)
	}

	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return scanSource{key: "unknown", skipReason: scanSkipInvalid}
	}
	addr = addr.Unmap()

	if slices.ContainsFunc(g.exemptPrefixes, func(p netip.Prefix) bool { return p.Contains(addr) }) {
		return scanSource{key: addr.String(), exempt: true}
	}
	if g.surface == scanSurfaceWeb && trustedProxyIP(addr, g.trustedProxies) {
		return scanSource{key: addr.String(), skipReason: scanSkipTrustedProxy}
	}
	if addr.IsLoopback() {
		return scanSource{key: addr.String(), skipReason: scanSkipLoopback}
	}
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return scanSource{key: addr.String(), skipReason: scanSkipNonRoutable}
	}
	key := addr.String()
	if addr.Is6() {
		key = netip.PrefixFrom(addr, 64).Masked().String()
	}
	return scanSource{key: key, bannable: true}
}

func parseScanPrefixes(entries []string) ([]netip.Prefix, int) {
	var prefixes []netip.Prefix
	invalid := 0
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			invalid++
			continue
		}
		if addr := prefix.Addr(); addr.Is4In6() {
			prefix = netip.PrefixFrom(addr.Unmap(), max(prefix.Bits()-96, 0))
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, invalid
}

func (g *scanGuard) checkBan(key string, now time.Time) (bool, int, []any) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.pruneExpiredLocked(now)
	rec := g.entries[key]
	retryAfter, active := g.activeBanLocked(rec, now)
	if !active {
		return false, 0, nil
	}
	var attrs []any
	if rec.lastBlockedLog.IsZero() || now.Before(rec.lastBlockedLog) || now.Sub(rec.lastBlockedLog) >= scanBlockedLogCooldown {
		if attrs = g.logAttrsLocked("blocked", rec.key, rec.lastReason, "", rec.blockedCount, true, rec.bannedUntil.UTC(), retryAfter, now); attrs != nil {
			rec.lastBlockedLog = now
		}
	}
	return true, retryAfter, attrs
}

func (g *scanGuard) recordSignal(src scanSource, reason string, weight int, now time.Time) (bool, int, []any) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if !src.bannable {
		return false, 0, g.logAttrsLocked("observed", src.key, reason, src.skipReason, 1, false, time.Time{}, 0, now)
	}

	g.pruneExpiredLocked(now)
	rec, ok := g.entries[src.key]
	if ok && rec.banned {
		if retryAfter, active := g.activeBanLocked(rec, now); active {
			return true, retryAfter, nil
		}
		ok, rec = false, nil
	}
	if ok && (now.Before(rec.windowStart) || now.Sub(rec.windowStart) >= scanWindow) {
		rec.windowStart, rec.count, rec.score, rec.blockedCount = now, 0, 0, 0
	}
	if !ok {
		if len(g.entries) >= g.maxEntries {
			// Never evict active unexpired bans; only reclaim from unbanned records.
			back := g.unbanned.Back()
			if back == nil {
				return false, 0, g.logAttrsLocked("observed", src.key, reason, scanSkipCapacityFull, 1, false, time.Time{}, 0, now)
			}
			g.deleteRecordLocked(back.Value.(*scanRecord))
		}
		rec = &scanRecord{key: src.key, windowStart: now}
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
		attrs := g.logAttrsLocked("banned", rec.key, reason, "", rec.count, true, rec.bannedUntil.UTC(), retryAfter, now)
		return true, retryAfter, attrs
	}
	return false, 0, g.logAttrsLocked("observed", rec.key, reason, "", rec.count, false, time.Time{}, 0, now)
}

func (g *scanGuard) activeBanLocked(rec *scanRecord, now time.Time) (int, bool) {
	if rec == nil || !rec.banned {
		return 0, false
	}
	if !now.Before(rec.bannedUntil) {
		g.deleteRecordLocked(rec)
		return 0, false
	}
	if rec.bannedUntil.Sub(now) > g.banDuration {
		rec.bannedUntil = now.Add(g.banDuration)
	}
	rec.lastSeen = now
	rec.blockedCount++
	return retryAfterSeconds(rec.bannedUntil.Sub(now)), true
}

func (g *scanGuard) pruneExpiredLocked(now time.Time) {
	for range scanPruneBatch {
		back := g.banned.Back()
		if back == nil || now.Before(back.Value.(*scanRecord).bannedUntil) {
			break
		}
		g.deleteRecordLocked(back.Value.(*scanRecord))
	}
	for range scanPruneBatch {
		back := g.unbanned.Back()
		if back == nil {
			break
		}
		rec := back.Value.(*scanRecord)
		if !now.Before(rec.windowStart) && now.Sub(rec.windowStart) < scanWindow {
			break
		}
		g.deleteRecordLocked(rec)
	}
}

func (g *scanGuard) deleteRecordLocked(rec *scanRecord) {
	delete(g.entries, rec.key)
	if rec.elem == nil {
		return
	}
	if rec.banned {
		g.banned.Remove(rec.elem)
	} else {
		g.unbanned.Remove(rec.elem)
	}
	rec.elem = nil
}

func (g *scanGuard) logAttrsLocked(action, source, reason, skipReason string, count int, banned bool, banUntil time.Time, retryAfter int, now time.Time) []any {
	allowed, suppressed := g.takeLogTokenLocked(now)
	if !allowed {
		return nil
	}
	attrs := []any{
		"surface", g.surface, "action", action, "source", source,
		"reason", reason, "count", count, "banned", banned,
	}
	if banned && !banUntil.IsZero() {
		attrs = append(attrs, "ban_until", banUntil.Format(time.RFC3339), "retry_after_seconds", retryAfter)
	}
	if skipReason != "" {
		attrs = append(attrs, "ban_skipped", skipReason)
	}
	if suppressed > 0 {
		attrs = append(attrs, "suppressed_logs", suppressed)
	}
	return attrs
}

func (g *scanGuard) takeLogTokenLocked(now time.Time) (bool, uint64) {
	if g.logLastRefill.IsZero() {
		g.logLastRefill = now
		g.logTokens = float64(g.logBurst)
	} else if now.Before(g.logLastRefill) {
		g.logLastRefill = now
	} else if elapsed := now.Sub(g.logLastRefill); elapsed > 0 {
		g.logTokens = min(g.logTokens+elapsed.Seconds()/g.logRefillInterval.Seconds(), float64(g.logBurst))
		g.logLastRefill = now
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

func (g *scanGuard) emitLog(attrs []any) {
	if attrs != nil {
		g.log.Warn("inbound scan guard", attrs...)
	}
}

func retryAfterSeconds(remaining time.Duration) int {
	return max(int((remaining+time.Second-1)/time.Second), 1)
}

func classifyPreHandlerScan(r *http.Request) string {
	switch strings.ToUpper(strings.TrimSpace(r.Method)) {
	case http.MethodConnect, http.MethodTrace, "TRACK",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
		"LOCK", "UNLOCK", "SEARCH", "REPORT", "MKCALENDAR", "CHECKOUT", "PRI":
		return scanReasonDisallowedMethod
	}
	if r.URL != nil && r.URL.Scheme != "" {
		if !strings.EqualFold(r.URL.Scheme, "http") && !strings.EqualFold(r.URL.Scheme, "https") {
			return scanReasonProxyProbe
		}
		if r.URL.Host != "" && r.Host != "" && !strings.EqualFold(r.URL.Host, r.Host) {
			return scanReasonProxyProbe
		}
	}

	var rawPath, decodedPath string
	if r.URL != nil {
		decodedPath = r.URL.Path
		rawPath = r.URL.RawPath
		if rawPath == "" {
			rawPath = decodedPath
		}
	}
	if strings.HasPrefix(r.RequestURI, "/") {
		rawPath, _, _ = strings.Cut(r.RequestURI, "?")
	}

	rawLower, decodedLower := strings.ToLower(rawPath), strings.ToLower(decodedPath)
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

func classifyControlStatus(r *http.Request, status int) string {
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

func isPathTraversal(rawLower, decodedLower string) bool {
	return containsAny(decodedLower, scanTraversalDecoded) ||
		containsAny(rawLower, scanTraversalRaw) ||
		slices.Contains(strings.Split(rawLower, "/"), "..") ||
		slices.Contains(strings.Split(decodedLower, "/"), "..")
}

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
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
	for i := range len(p) {
		if p[i] == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(p[i])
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
		case ".git", ".svn", ".hg", ".bzr", ".htaccess", ".htpasswd",
			".aws", ".ssh", ".kube", ".docker", ".npmrc", ".pypirc",
			".netrc", ".ds_store", ".bashrc", ".bash_history", ".profile":
			return true
		}
	}
	return false
}

func isHighConfidenceProbePath(cleanLower string) bool {
	if cleanLower == "" || cleanLower == "/" {
		return false
	}
	for _, prefix := range scanProbePrefixes {
		if cleanLower == prefix || strings.HasPrefix(cleanLower, prefix+"/") {
			return true
		}
	}
	switch cleanLower {
	case "/web.config", "/composer.json", "/composer.lock", "/package.json",
		"/dockerfile", "/docker-compose.yml", "/docker-compose.yaml",
		"/config.json", "/state.json", "/backup.sql", "/dump.sql", "/db.sql", "/database.sql":
		return true
	}
	if strings.HasPrefix(cleanLower, "/static/") {
		return false
	}
	for _, ext := range scanProbeExts {
		if strings.HasSuffix(cleanLower, ext) {
			return true
		}
	}
	return false
}

// scanStatusObserver records the final HTTP status while keeping
// http.ResponseController usable via Unwrap.
type scanStatusObserver struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (o *scanStatusObserver) WriteHeader(code int) {
	if !o.wroteHeader && (code >= 200 || code < 100) {
		o.status, o.wroteHeader = code, true
	}
	o.ResponseWriter.WriteHeader(code)
}

func (o *scanStatusObserver) Write(b []byte) (int, error) {
	if !o.wroteHeader {
		o.status, o.wroteHeader = http.StatusOK, true
	}
	return o.ResponseWriter.Write(b)
}

func (o *scanStatusObserver) Unwrap() http.ResponseWriter { return o.ResponseWriter }

func (o *scanStatusObserver) statusCode() int {
	if !o.wroteHeader {
		return http.StatusOK
	}
	return o.status
}
