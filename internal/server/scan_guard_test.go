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
	guard := NewScanGuard(ScanGuardConfig{
		Surface:        ScanSurfaceWeb,
		Logger:         newTestScanLogger(&logBuf),
		TrustedProxies: []string{"127.0.0.1/32", "10.0.0.0/8"},
		ExemptCIDRs:    []string{"198.51.100.250/32", "not-a-cidr"},
		Threshold:      3,
		Window:         2 * time.Minute,
		BanDuration:    10 * time.Minute,
		Now:            func() time.Time { return now },
	})
	handler := guard.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	// Direct untrusted peer cannot spoof its identity via X-Forwarded-For / X-Real-IP.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "203.0.113.10:40000"
		req.Header.Set("X-Forwarded-For", "198.51.100.99")
		req.Header.Set("X-Real-IP", "198.51.100.88")
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("direct probe %d: status = %d, want %d", i+1, rw.Code, want)
		}
	}
	// The spoofed IP must not be banned.
	reqOther := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqOther.RemoteAddr = "198.51.100.99:40001"
	rwOther := httptest.NewRecorder()
	handler.ServeHTTP(rwOther, reqOther)
	if rwOther.Code != http.StatusOK {
		t.Fatalf("spoofed IP was unexpectedly blocked: status = %d", rwOther.Code)
	}

	// Trusted proxy chain resolves the rightmost untrusted client IP.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wp-login.php", nil)
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.20, 10.0.0.5")
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("proxied probe %d: status = %d, want %d", i+1, rw.Code, want)
		}
	}

	// Fallback to a configured trusted proxy, loopback, invalid, or zoned source
	// must never enter the ban table even past threshold.
	nonBannable := []struct {
		name      string
		remote    string
		forwarded string
		realIP    string
	}{
		{name: "proxy fallback malformed XFF", remote: "10.0.0.9:51000", forwarded: "malformed"},
		{name: "proxy fallback missing headers", remote: "10.0.0.9:51001"},
		{name: "proxy fallback all trusted hops", remote: "127.0.0.1:51002", forwarded: "10.0.0.2, 10.0.0.3"},
		{name: "loopback forwarded", remote: "127.0.0.1:51003", forwarded: "127.0.0.1"},
		{name: "ipv6 loopback", remote: "[::1]:51004"},
		{name: "invalid remote", remote: "not-an-ip"},
		{name: "zoned ipv6 forwarded", remote: "127.0.0.1:51005", forwarded: "2001:db8::1%eth0"},
		{name: "exempt cidr", remote: "127.0.0.1:51006", forwarded: "198.51.100.250"},
	}
	for _, tc := range nonBannable {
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
			if rw.Code != http.StatusOK {
				t.Fatalf("%s attempt %d: unexpectedly blocked with %d", tc.name, i+1, rw.Code)
			}
		}
	}
}

func TestScanGuardSurfaceIsolationAndControlPeerOnly(t *testing.T) {
	srv := &Server{
		cfg: Config{
			TrustedProxies: []string{"127.0.0.1/32", "10.0.0.0/8"},
		},
		log: newTestScanLogger(nil),
	}
	webHandler := srv.WrapWebHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	controlHandler := srv.WrapControlHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == protocol.ControlAPIPrefix+"/register" {
			rw.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(rw, r)
	}))

	// Trigger a ban on the Web surface from 203.0.113.30.
	for i := 0; i < defaultScanWebThreshold; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "203.0.113.30:41000"
		rw := httptest.NewRecorder()
		webHandler.ServeHTTP(rw, req)
	}
	reqWebBlocked := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqWebBlocked.RemoteAddr = "203.0.113.30:41001"
	rwWebBlocked := httptest.NewRecorder()
	webHandler.ServeHTTP(rwWebBlocked, reqWebBlocked)
	if rwWebBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("web status after ban = %d, want 429", rwWebBlocked.Code)
	}

	// The same IP must still be allowed to register on the control surface.
	reqCtl := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
	reqCtl.RemoteAddr = "203.0.113.30:41002"
	rwCtl := httptest.NewRecorder()
	controlHandler.ServeHTTP(rwCtl, reqCtl)
	if rwCtl.Code != http.StatusOK {
		t.Fatalf("control registration blocked by web ban: status = %d", rwCtl.Code)
	}
	if got := rwCtl.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("control X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rwCtl.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("control Cache-Control = %q, want no-store", got)
	}

	// Control surface ignores forwarding headers even when RemoteAddr is in TrustedProxies.
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "10.0.0.7:42000"
		req.Header.Set("X-Forwarded-For", "203.0.113.44")
		req.Header.Set("X-Real-IP", "203.0.113.45")
		rw := httptest.NewRecorder()
		controlHandler.ServeHTTP(rw, req)
	}
	// Forwarded IP 203.0.113.44 must remain unaffected on control; peer 10.0.0.7 is banned.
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
	webGuard := NewScanGuard(ScanGuardConfig{
		Surface:   ScanSurfaceWeb,
		Logger:    newTestScanLogger(nil),
		Threshold: 3,
		Now:       func() time.Time { return now },
	})
	webHandler := webGuard.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing-page", "/static/missing.js":
			http.NotFound(rw, r)
		default:
			rw.WriteHeader(http.StatusOK)
		}
	}))

	// Normal routes, login failures, static assets, well-known paths, and
	// scattered 404s must never trigger Web scan bans.
	benignPaths := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/login"},
		{http.MethodPost, "/login"},
		{http.MethodPost, "/setup"},
		{http.MethodGet, "/static/app.css"},
		{http.MethodGet, "/static/missing.js"},
		{http.MethodGet, "/favicon.ico"},
		{http.MethodGet, "/robots.txt"},
		{http.MethodGet, "/.well-known/acme-challenge/sample"},
		{http.MethodGet, "/missing-page"},
		{http.MethodGet, "/certificates"},
		{http.MethodGet, "/agents"},
	}
	for round := 0; round < 5; round++ {
		for _, tc := range benignPaths {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.RemoteAddr = "203.0.113.50:43000"
			rw := httptest.NewRecorder()
			webHandler.ServeHTTP(rw, req)
			if rw.Code == http.StatusTooManyRequests {
				t.Fatalf("benign Web request %s %s triggered 429", tc.method, tc.path)
			}
		}
	}

	// Control surface: root GET/HEAD, legitimate registration, and scattered
	// failures below threshold do not ban; repeated failures at threshold do.
	ctlGuard := NewScanGuard(ScanGuardConfig{
		Surface:   ScanSurfaceControl,
		Logger:    newTestScanLogger(nil),
		Threshold: defaultScanControlThreshold,
		Now:       func() time.Time { return now },
	})
	ctlHandler := ctlGuard.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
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

	// Repeated GET / and HEAD / on control do not trigger a ban.
	for i := 0; i < 15; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.51:43001"
		rw := httptest.NewRecorder()
		ctlHandler.ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("control root GET %d: status = %d, want 404", i+1, rw.Code)
		}
	}

	// Pre-handler high-confidence probe on control must not double-count with 404.
	reqProbe := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqProbe.RemoteAddr = "203.0.113.52:43002"
	rwProbe := httptest.NewRecorder()
	ctlHandler.ServeHTTP(rwProbe, reqProbe)
	ctlGuard.mu.Lock()
	rec := ctlGuard.entries["203.0.113.52"]
	var gotCount, gotScore int
	if rec != nil {
		gotCount, gotScore = rec.count, rec.score
	}
	ctlGuard.mu.Unlock()
	if gotCount != 1 || gotScore != scanWeightControlProbe {
		t.Fatalf("control pre-handler probe count=%d score=%d, want count=1 score=%d", gotCount, gotScore, scanWeightControlProbe)
	}

	// Repeated control 403 registration failures allow brief retries and ban at threshold.
	for i := 0; i < defaultScanControlThreshold; i++ {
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
	if rwNext.Code != http.StatusTooManyRequests {
		t.Fatalf("control post-threshold status = %d, want 429", rwNext.Code)
	}
	if rwNext.Header().Get("Retry-After") == "" {
		t.Fatal("control 429 missing Retry-After header")
	}
	var errBody map[string]string
	if err := json.Unmarshal(rwNext.Body.Bytes(), &errBody); err != nil || errBody["error"] != "too many requests" {
		t.Fatalf("unexpected control 429 body: %q", rwNext.Body.String())
	}
}

func TestScanGuardExpiryIPv6AndResponseController(t *testing.T) {
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	guard := NewScanGuard(ScanGuardConfig{
		Surface:     ScanSurfaceWeb,
		Logger:      newTestScanLogger(nil),
		Threshold:   3,
		Window:      2 * time.Minute,
		BanDuration: 5 * time.Minute,
		Now:         func() time.Time { return now },
	})
	handler := guard.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	// IPv6 addresses in the same /64 share one counter and ban entry.
	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/%2e%2e/etc/passwd", nil)
		req.RemoteAddr = "[2001:db8:abcd:1234::" + strconv.Itoa(i) + "]:50000"
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if rw.Code != want {
			t.Fatalf("ipv6 probe %d: status = %d, want %d", i, rw.Code, want)
		}
		if i == 3 {
			if got := rw.Header().Get("Retry-After"); got != "300" {
				t.Fatalf("Retry-After = %q, want 300", got)
			}
			body := strings.ToLower(rw.Body.String())
			if strings.Contains(body, "traversal") || strings.Contains(body, "scan") || strings.Contains(body, "threshold") {
				t.Fatalf("429 response leaked classification rules: %q", rw.Body.String())
			}
		}
	}

	// Advance past ban expiry; the /64 prefix automatically unbans.
	now = now.Add(5 * time.Minute)
	reqAfter := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqAfter.RemoteAddr = "[2001:db8:abcd:1234::99]:50001"
	rwAfter := httptest.NewRecorder()
	handler.ServeHTTP(rwAfter, reqAfter)
	if rwAfter.Code != http.StatusOK {
		t.Fatalf("ipv6 request after ban expiry: status = %d, want 200", rwAfter.Code)
	}

	// Verify http.ResponseController.SetReadDeadline works through both Web and
	// Control wrappers (including scanStatusObserver.Unwrap).
	for _, surface := range []ScanSurface{ScanSurfaceWeb, ScanSurfaceControl} {
		g := NewScanGuard(ScanGuardConfig{Surface: surface, Logger: newTestScanLogger(nil)})
		rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		deadline := now.Add(10 * time.Second)
		wrapped := g.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if err := http.NewResponseController(rw).SetReadDeadline(deadline); err != nil {
				t.Errorf("%s SetReadDeadline error: %v", surface, err)
			}
			rw.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodPost, protocol.ControlAPIPrefix+"/register", nil)
		req.RemoteAddr = "127.0.0.1:50002"
		wrapped.ServeHTTP(rec, req)
		if len(rec.deadlines) != 1 || !rec.deadlines[0].Equal(deadline) {
			t.Fatalf("%s SetReadDeadline was not forwarded: %+v", surface, rec.deadlines)
		}
	}
}

func TestScanGuardBoundsSanitizedLogsAndConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 12, 3, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	guard := NewScanGuard(ScanGuardConfig{
		Surface:           ScanSurfaceWeb,
		Logger:            newTestScanLogger(&logBuf),
		Threshold:         2,
		Window:            2 * time.Minute,
		BanDuration:       10 * time.Minute,
		MaxEntries:        4,
		LogBurst:          3,
		LogRefillInterval: time.Minute,
		Now:               func() time.Time { return now },
	})
	handler := guard.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	// Ban one source, then flood more distinct IPs than MaxEntries.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env?secret=SUPERSECRET_QUERY_VAL", strings.NewReader("body=SECRET_BODY"))
		req.RemoteAddr = "203.0.113.1:52000"
		req.Header.Set("Authorization", "Bearer SECRET_AUTH_TOKEN")
		req.Header.Set("Cookie", "omc_session=SECRET_COOKIE_VAL")
		req.Header.Set("User-Agent", "SECRET_UA_INPUT")
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	for i := 2; i <= 12; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wp-login.php?token=SECRET_TOKEN_"+strconv.Itoa(i), nil)
		req.RemoteAddr = "203.0.113." + strconv.Itoa(i) + ":52000"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	guard.mu.Lock()
	entryCount := len(guard.entries)
	bannedPresent := guard.entries["203.0.113.1"] != nil && guard.entries["203.0.113.1"].banned
	guard.mu.Unlock()
	if entryCount > 4 {
		t.Fatalf("entry count = %d, exceeds MaxEntries 4", entryCount)
	}
	if !bannedPresent {
		t.Fatal("active ban was displaced by single-hit unbanned IPs")
	}

	// Verify log sanitization and global burst cap.
	logs := logBuf.String()
	for _, secret := range []string{"SUPERSECRET_QUERY_VAL", "SECRET_BODY", "SECRET_AUTH_TOKEN", "SECRET_COOKIE_VAL", "SECRET_UA_INPUT", "SECRET_TOKEN_", "/.env", "/wp-login.php"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sanitized log leaked %q: %s", secret, logs)
		}
	}
	if lines := strings.Count(strings.TrimSpace(logs), "\n") + 1; lines > 3 {
		t.Fatalf("log lines = %d, exceeded LogBurst 3", lines)
	}
	for _, expected := range []string{"surface=web", "source=203.0.113.1", "reason=sensitive_dotfile", "banned=true"} {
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
	for i := 0; i < defaultScanWebThreshold+2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "203.0.113.99:52001"
		rw := httptest.NewRecorder()
		passthrough.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("disabled guard returned %d", rw.Code)
		}
	}
	if called != defaultScanWebThreshold+2 {
		t.Fatalf("disabled guard called inner %d times, want %d", called, defaultScanWebThreshold+2)
	}

	// Concurrent requests across goroutines remain safe.
	concurrentGuard := NewScanGuard(ScanGuardConfig{
		Surface: ScanSurfaceControl,
		Logger:  newTestScanLogger(nil),
	})
	concurrentHandler := concurrentGuard.Wrap(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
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
