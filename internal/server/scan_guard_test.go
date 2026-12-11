package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/protocol"
)

func newTestScanLogger(buf *bytes.Buffer) *slog.Logger {
	var out io.Writer = io.Discard
	if buf != nil {
		out = buf
	}
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestScanGuardWebTrustedProxyAndFallbackSafety(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	guard := newScanGuard(
		scanSurfaceWeb,
		newTestScanLogger(&logBuf),
		[]string{"127.0.0.1/32", "10.0.0.0/8"},
		[]string{"198.51.100.250/32", "not-a-cidr"},
	)
	guard.threshold = 3
	guard.now = func() time.Time { return now }

	innerCalls := 0
	handler := guard.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		innerCalls++
		rw.WriteHeader(http.StatusOK)
	}))

	// Direct untrusted peer cannot spoof forwarding headers; high-confidence
	// probes are rejected immediately (404 before threshold, 429 at threshold)
	// without invoking the business handler.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "203.0.113.10:40000"
		req.Header.Set("X-Forwarded-For", "198.51.100.99")
		req.Header.Set("X-Real-IP", "198.51.100.88")
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		want := http.StatusNotFound
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("direct probe %d: status = %d, want %d", i+1, rw.Code, want)
		}
		if rw.Header().Get("X-Content-Type-Options") != "nosniff" || rw.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("direct probe %d missing baseline security headers: %+v", i+1, rw.Header())
		}
	}
	if innerCalls != 0 {
		t.Fatalf("high-confidence probes invoked inner handler %d times", innerCalls)
	}
	// The spoofed IP must remain unaffected.
	reqOther := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqOther.RemoteAddr = "198.51.100.99:40001"
	rwOther := httptest.NewRecorder()
	handler.ServeHTTP(rwOther, reqOther)
	if rwOther.Code != http.StatusOK {
		t.Fatalf("spoofed IP was unexpectedly blocked: status = %d", rwOther.Code)
	}

	// Trusted proxy chain resolves the rightmost untrusted client IP.
	innerBefore := innerCalls
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wp-login.php", nil)
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.20, 10.0.0.5")
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		want := http.StatusNotFound
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("proxied probe %d: status = %d, want %d", i+1, rw.Code, want)
		}
	}
	if innerCalls != innerBefore {
		t.Fatalf("proxied high-confidence probes reached inner handler")
	}

	// Non-bannable sources (proxy fallback, loopback, invalid, zoned) still get
	// immediate 404 on high-confidence probes without invoking inner or banning.
	nonBannable := []struct {
		name, remote, forwarded, realIP string
	}{
		{name: "proxy fallback malformed XFF", remote: "10.0.0.9:51000", forwarded: "malformed"},
		{name: "proxy fallback missing headers", remote: "10.0.0.9:51001"},
		{name: "proxy fallback all trusted hops", remote: "127.0.0.1:51002", forwarded: "10.0.0.2, 10.0.0.3"},
		{name: "loopback forwarded", remote: "127.0.0.1:51003", forwarded: "127.0.0.1"},
		{name: "ipv6 loopback", remote: "[::1]:51004"},
		{name: "invalid remote", remote: "not-an-ip"},
		{name: "zoned ipv6 forwarded", remote: "127.0.0.1:51005", forwarded: "2001:db8::1%eth0"},
	}
	for _, tc := range nonBannable {
		before := innerCalls
		for i := 0; i < 5; i++ {
			req := httptest.NewRequest(http.MethodGet, "/.git/config", nil)
			req.RemoteAddr = tc.remote
			if tc.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tc.forwarded)
			}
			if tc.realIP != "" {
				req.Header.Set("X-Real-IP", tc.realIP)
			}
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)
			if rw.Code != http.StatusNotFound {
				t.Fatalf("%s probe %d: status = %d, want 404", tc.name, i+1, rw.Code)
			}
		}
		if innerCalls != before {
			t.Fatalf("%s probe reached inner handler", tc.name)
		}
		// Normal routes from the same non-bannable source remain accessible.
		reqNormal := httptest.NewRequest(http.MethodGet, "/login", nil)
		reqNormal.RemoteAddr = tc.remote
		if tc.forwarded != "" {
			reqNormal.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		rwNormal := httptest.NewRecorder()
		handler.ServeHTTP(rwNormal, reqNormal)
		if rwNormal.Code != http.StatusOK {
			t.Fatalf("%s normal request blocked with %d", tc.name, rwNormal.Code)
		}
	}

	// Explicit scan_exempt_cidrs bypasses scan rejection and banning.
	reqExempt := httptest.NewRequest(http.MethodGet, "/.git/config", nil)
	reqExempt.RemoteAddr = "127.0.0.1:51006"
	reqExempt.Header.Set("X-Forwarded-For", "198.51.100.250")
	rwExempt := httptest.NewRecorder()
	handler.ServeHTTP(rwExempt, reqExempt)
	if rwExempt.Code != http.StatusOK {
		t.Fatalf("exempt source status = %d, want 200", rwExempt.Code)
	}
}

func TestScanGuardSurfaceIsolationAndControlPeerOnly(t *testing.T) {
	srv := &Server{
		cfg: Config{TrustedProxies: []string{"127.0.0.1/32", "10.0.0.0/8"}},
		log: newTestScanLogger(nil),
	}
	webInnerCalls := 0
	webHandler := srv.WrapWebHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		webInnerCalls++
		rw.WriteHeader(http.StatusOK)
	}))
	ctlInnerCalls := 0
	controlHandler := srv.WrapControlHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		ctlInnerCalls++
		if r.Method == http.MethodPost && r.URL.Path == protocol.ControlAPIPrefix+"/register" {
			rw.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(rw, r)
	}))

	// Trigger a ban on Web from 203.0.113.30.
	for i := 0; i < scanWebThreshold; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "203.0.113.30:41000"
		rw := httptest.NewRecorder()
		webHandler.ServeHTTP(rw, req)
		want := http.StatusNotFound
		if i == scanWebThreshold-1 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("web probe %d: status = %d, want %d", i+1, rw.Code, want)
		}
	}
	if webInnerCalls != 0 {
		t.Fatalf("web probes invoked inner handler %d times", webInnerCalls)
	}
	reqWebBlocked := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqWebBlocked.RemoteAddr = "203.0.113.30:41001"
	rwWebBlocked := httptest.NewRecorder()
	webHandler.ServeHTTP(rwWebBlocked, reqWebBlocked)
	if rwWebBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("web status after ban = %d, want 429", rwWebBlocked.Code)
	}

	// Same IP can still register on the control surface.
	reqCtl := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
	reqCtl.RemoteAddr = "203.0.113.30:41002"
	rwCtl := httptest.NewRecorder()
	controlHandler.ServeHTTP(rwCtl, reqCtl)
	if rwCtl.Code != http.StatusOK {
		t.Fatalf("control registration blocked by web ban: status = %d", rwCtl.Code)
	}
	if rwCtl.Header().Get("X-Content-Type-Options") != "nosniff" || rwCtl.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("control response missing hardening headers: %+v", rwCtl.Header())
	}

	// Control ignores forwarding headers even when peer is in TrustedProxies.
	beforeCtl := ctlInnerCalls
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "10.0.0.7:42000"
		req.Header.Set("X-Forwarded-For", "203.0.113.44")
		req.Header.Set("X-Real-IP", "203.0.113.45")
		rw := httptest.NewRecorder()
		controlHandler.ServeHTTP(rw, req)
		want := http.StatusNotFound
		if i == 4 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("control probe %d: status = %d, want %d", i+1, rw.Code, want)
		}
	}
	if ctlInnerCalls != beforeCtl {
		t.Fatalf("control high-confidence probes reached inner handler")
	}
	reqForwarded := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
	reqForwarded.RemoteAddr = "203.0.113.44:42001"
	rwForwarded := httptest.NewRecorder()
	controlHandler.ServeHTTP(rwForwarded, reqForwarded)
	if rwForwarded.Code != http.StatusOK {
		t.Fatalf("control banned spoofed XFF IP instead of peer: status = %d", rwForwarded.Code)
	}
	reqPeer := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
	reqPeer.RemoteAddr = "10.0.0.7:42002"
	rwPeer := httptest.NewRecorder()
	controlHandler.ServeHTTP(rwPeer, reqPeer)
	if rwPeer.Code != http.StatusTooManyRequests {
		t.Fatalf("control peer status = %d, want 429", rwPeer.Code)
	}
}

func TestScanGuardNormalTrafficAndClassification(t *testing.T) {
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	webGuard := newScanGuard(scanSurfaceWeb, newTestScanLogger(nil), nil, nil)
	webGuard.threshold = 3
	webGuard.now = func() time.Time { return now }
	webHandler := webGuard.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing-page", "/static/missing.js":
			http.NotFound(rw, r)
		default:
			rw.WriteHeader(http.StatusOK)
		}
	}))

	benignPaths := []struct {
		method, path string
		wantStatus   int
	}{
		{http.MethodGet, "/", http.StatusOK},
		{http.MethodGet, "/login", http.StatusOK},
		{http.MethodPost, "/login", http.StatusOK},
		{http.MethodPost, "/setup", http.StatusOK},
		{http.MethodGet, "/static/app.css", http.StatusOK},
		{http.MethodGet, "/static/missing.js", http.StatusNotFound},
		{http.MethodGet, "/favicon.ico", http.StatusOK},
		{http.MethodGet, "/robots.txt", http.StatusOK},
		{http.MethodGet, "/.well-known/acme-challenge/sample", http.StatusOK},
		{http.MethodGet, "/missing-page", http.StatusNotFound},
		{http.MethodGet, "/certificates", http.StatusOK},
		{http.MethodGet, "/agents", http.StatusOK},
	}
	for round := 0; round < 5; round++ {
		for _, tc := range benignPaths {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.RemoteAddr = "203.0.113.50:43000"
			rw := httptest.NewRecorder()
			webHandler.ServeHTTP(rw, req)
			if rw.Code != tc.wantStatus {
				t.Fatalf("benign Web %s %s: status = %d, want %d", tc.method, tc.path, rw.Code, tc.wantStatus)
			}
		}
	}

	ctlGuard := newScanGuard(scanSurfaceControl, newTestScanLogger(nil), nil, nil)
	ctlGuard.now = func() time.Time { return now }
	ctlInnerCalls := 0
	ctlHandler := ctlGuard.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		ctlInnerCalls++
		switch {
		case r.Method == http.MethodPost && r.URL.Path == protocol.ControlAPIPrefix+"/register":
			if r.Header.Get("X-Test-Status") == "403" {
				writeJSONErr(rw, http.StatusForbidden, "invalid token")
				return
			}
			rw.WriteHeader(http.StatusOK)
		case r.URL.Path == protocol.ControlAPIPrefix+"/register":
			rw.WriteHeader(http.StatusMethodNotAllowed)
		default:
			http.NotFound(rw, r)
		}
	}))

	// Repeated root GET / on control does not ban.
	for i := 0; i < 15; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.51:43001"
		rw := httptest.NewRecorder()
		ctlHandler.ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("control root GET %d: status = %d, want 404", i+1, rw.Code)
		}
	}

	// Pre-handler high-confidence probe on control is rejected immediately with
	// generic JSON 404 without invoking inner handler or double-counting.
	beforeProbe := ctlInnerCalls
	reqProbe := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqProbe.RemoteAddr = "203.0.113.52:43002"
	rwProbe := httptest.NewRecorder()
	ctlHandler.ServeHTTP(rwProbe, reqProbe)
	if rwProbe.Code != http.StatusNotFound || ctlInnerCalls != beforeProbe {
		t.Fatalf("control probe status=%d innerDelta=%d, want 404 and 0", rwProbe.Code, ctlInnerCalls-beforeProbe)
	}
	var notFoundBody map[string]string
	if err := json.Unmarshal(rwProbe.Body.Bytes(), &notFoundBody); err != nil || notFoundBody["error"] != "not found" {
		t.Fatalf("unexpected control 404 body: %q", rwProbe.Body.String())
	}
	ctlGuard.mu.Lock()
	rec := ctlGuard.entries["203.0.113.52"]
	var gotCount, gotScore int
	if rec != nil {
		gotCount, gotScore = rec.count, rec.score
	}
	ctlGuard.mu.Unlock()
	if gotCount != 1 || gotScore != scanWeightControlProbe {
		t.Fatalf("control probe count=%d score=%d, want 1 and %d", gotCount, gotScore, scanWeightControlProbe)
	}

	// Repeated control 403 registration failures allow brief retries and ban at threshold.
	for i := 0; i < scanControlThreshold; i++ {
		req := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
		req.RemoteAddr = "203.0.113.53:43003"
		req.Header.Set("X-Test-Status", "403")
		rw := httptest.NewRecorder()
		ctlHandler.ServeHTTP(rw, req)
		if rw.Code != http.StatusForbidden {
			t.Fatalf("control 403 attempt %d: status = %d, want 403", i+1, rw.Code)
		}
	}
	reqNext := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
	reqNext.RemoteAddr = "203.0.113.53:43004"
	rwNext := httptest.NewRecorder()
	ctlHandler.ServeHTTP(rwNext, reqNext)
	if rwNext.Code != http.StatusTooManyRequests || rwNext.Header().Get("Retry-After") == "" {
		t.Fatalf("control post-threshold status=%d retry-after=%q", rwNext.Code, rwNext.Header().Get("Retry-After"))
	}
	var errBody map[string]string
	if err := json.Unmarshal(rwNext.Body.Bytes(), &errBody); err != nil || errBody["error"] != "too many requests" {
		t.Fatalf("unexpected control 429 body: %q", rwNext.Body.String())
	}
}

func TestScanGuardExpiryIPv6AndResponseController(t *testing.T) {
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	guard := newScanGuard(scanSurfaceWeb, newTestScanLogger(nil), nil, nil)
	guard.threshold = 3
	guard.banDuration = 5 * time.Minute
	guard.now = func() time.Time { return now }

	handler := guard.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	// IPv6 addresses in one /64 share a bucket: 404 before threshold, 429 at threshold.
	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/%2e%2e/etc/passwd", nil)
		req.RemoteAddr = "[2001:db8:abcd:1234::" + strconv.Itoa(i) + "]:50000"
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		want := http.StatusNotFound
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("ipv6 probe %d: status = %d, want %d", i, rw.Code, want)
		}
		body := strings.ToLower(rw.Body.String())
		if strings.Contains(body, "traversal") || strings.Contains(body, "scan") || strings.Contains(body, "threshold") {
			t.Fatalf("reject response leaked classification rules: %q", rw.Body.String())
		}
		if i == 3 && rw.Header().Get("Retry-After") != "300" {
			t.Fatalf("Retry-After = %q, want 300", rw.Header().Get("Retry-After"))
		}
	}

	// Automatic unban once banDuration elapses.
	now = now.Add(5 * time.Minute)
	reqAfter := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqAfter.RemoteAddr = "[2001:db8:abcd:1234::99]:50001"
	rwAfter := httptest.NewRecorder()
	handler.ServeHTTP(rwAfter, reqAfter)
	if rwAfter.Code != http.StatusOK {
		t.Fatalf("ipv6 request after ban expiry: status = %d, want 200", rwAfter.Code)
	}

	// http.ResponseController.SetReadDeadline works through both surfaces.
	for _, surface := range []string{scanSurfaceWeb, scanSurfaceControl} {
		g := newScanGuard(surface, newTestScanLogger(nil), nil, nil)
		rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		deadline := now.Add(10 * time.Second)
		wrapped := g.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if err := http.NewResponseController(rw).SetReadDeadline(deadline); err != nil {
				t.Errorf("%s SetReadDeadline error: %v", surface, err)
			}
			rw.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
		req.RemoteAddr = "127.0.0.1:50002"
		wrapped.ServeHTTP(rec, req)
		if len(rec.deadlines) != 1 || !rec.deadlines[0].Equal(deadline) {
			t.Fatalf("%s SetReadDeadline not forwarded: %+v", surface, rec.deadlines)
		}
	}
}

func TestScanGuardBoundsSanitizedLogsAndConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 12, 3, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	guard := newScanGuard(scanSurfaceWeb, newTestScanLogger(&logBuf), nil, nil)
	guard.threshold = 2
	guard.maxEntries = 2
	guard.logBurst = 5
	guard.logRefillInterval = time.Minute
	guard.now = func() time.Time { return now }

	innerCalls := 0
	handler := guard.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		innerCalls++
		rw.WriteHeader(http.StatusOK)
	}))

	// Fill capacity completely with 2 active unexpired bans.
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodGet, "/.env?secret=SUPERSECRET_QUERY_VAL", strings.NewReader("body=SECRET_BODY"))
			req.RemoteAddr = ip + ":52000"
			req.Header.Set("Authorization", "Bearer SECRET_AUTH_TOKEN")
			req.Header.Set("Cookie", "omc_session=SECRET_COOKIE_VAL")
			req.Header.Set("User-Agent", "SECRET_UA_INPUT")
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)
			want := http.StatusNotFound
			if i == 1 {
				want = http.StatusTooManyRequests
			}
			if rw.Code != want {
				t.Fatalf("ban fill %s #%d: status = %d, want %d", ip, i+1, rw.Code, want)
			}
		}
	}

	// Flood distinct new sources while table is full of active bans:
	// - active bans must NOT be evicted early;
	// - new sources hitting high-confidence probes must still be rejected 404.
	for i := 3; i <= 12; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wp-login.php?token=SECRET_TOKEN_"+strconv.Itoa(i), nil)
		req.RemoteAddr = "203.0.113." + strconv.Itoa(i) + ":52000"
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("overflow probe %d: status = %d, want 404", i, rw.Code)
		}
	}
	if innerCalls != 0 {
		t.Fatalf("probes during full ban table invoked inner handler %d times", innerCalls)
	}

	guard.mu.Lock()
	entryCount := len(guard.entries)
	ban1 := guard.entries["203.0.113.1"] != nil && guard.entries["203.0.113.1"].banned
	ban2 := guard.entries["203.0.113.2"] != nil && guard.entries["203.0.113.2"].banned
	guard.mu.Unlock()
	if entryCount != 2 || !ban1 || !ban2 {
		t.Fatalf("active bans displaced: entries=%d ban1=%v ban2=%v", entryCount, ban1, ban2)
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = ip + ":52001"
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		if rw.Code != http.StatusTooManyRequests {
			t.Fatalf("active ban %s lost: status = %d, want 429", ip, rw.Code)
		}
	}

	// Verify log sanitization and global burst cap.
	logs := logBuf.String()
	for _, secret := range []string{"SUPERSECRET_QUERY_VAL", "SECRET_BODY", "SECRET_AUTH_TOKEN", "SECRET_COOKIE_VAL", "SECRET_UA_INPUT", "SECRET_TOKEN_", "/.env", "/wp-login.php"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sanitized log leaked %q: %s", secret, logs)
		}
	}
	if lines := strings.Count(strings.TrimSpace(logs), "\n") + 1; lines > 5 {
		t.Fatalf("log lines = %d, exceeded logBurst 5", lines)
	}
	for _, expected := range []string{"surface=web", "source=203.0.113.1", "reason=sensitive_dotfile", "banned=true", "ban_skipped=capacity_full"} {
		if !strings.Contains(logs, expected) {
			t.Fatalf("structured log missing %q: %s", expected, logs)
		}
	}

	// ScanProtectionDisabled returns the original handler unchanged.
	disabledSrv := &Server{cfg: Config{ScanProtectionDisabled: true}, log: newTestScanLogger(nil)}
	called := 0
	passthrough := disabledSrv.WrapWebHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		called++
		rw.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < scanWebThreshold+2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "203.0.113.99:52002"
		rw := httptest.NewRecorder()
		passthrough.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("disabled guard returned %d", rw.Code)
		}
	}
	if called != scanWebThreshold+2 {
		t.Fatalf("disabled guard called inner %d times, want %d", called, scanWebThreshold+2)
	}

	// Concurrent requests across goroutines remain safe.
	concurrentGuard := newScanGuard(scanSurfaceControl, newTestScanLogger(nil), nil, nil)
	concurrentHandler := concurrentGuard.wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusNotFound)
	}))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				req := httptest.NewRequest(http.MethodGet, "/probe-"+strconv.Itoa(j), nil)
				req.RemoteAddr = "203.0.113." + strconv.Itoa(100+id) + ":53000"
				concurrentHandler.ServeHTTP(httptest.NewRecorder(), req)
			}
		}(g)
	}
	wg.Wait()
}
