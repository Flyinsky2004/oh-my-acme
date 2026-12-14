package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
	"github.com/go-telegram/bot"
)

func TestFormatTelegramLogin(t *testing.T) {
	record := domain.AdminLogin{
		Username: "admin", Time: time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC),
		IP: "203.0.113.9", Success: true,
		Device: "电脑 / macOS", Browser: "Chrome 140.0.0.0",
		UserAgent: "Mozilla/5.0 test-agent", Fingerprint: strings.Repeat("a", 64),
		FingerprintSource: "浏览器环境与请求头",
	}
	got := formatTelegramLogin(record, browserMetadata{
		Platform: "MacIntel", Language: "zh-CN", Timezone: "Asia/Shanghai",
		Screen: "1920x1080x24", Cores: 8,
	})
	for _, want := range []string{
		"后台登录通知", "用户名：admin", "2026-12-11 13:00:00 UTC", "203.0.113.9",
		"电脑 / macOS", "Chrome 140.0.0.0", record.Fingerprint, "浏览器环境与请求头",
		record.UserAgent, "MacIntel", "zh-CN", "Asia/Shanghai", "1920x1080x24", "8 核",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("login text does not contain %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "触控点") {
		t.Errorf("zero touch points should be omitted:\n%s", got)
	}
	if strings.Contains(formatTelegramLogin(record, browserMetadata{}), "浏览器环境：") {
		t.Error("empty metadata should omit the environment line")
	}
}

type telegramSendCapture struct {
	mu    sync.Mutex
	chats []string
	texts []string
}

func (c *telegramSendCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.texts)
}

func (c *telegramSendCapture) first(t *testing.T) (string, string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		if len(c.texts) > 0 {
			chat, text := c.chats[0], c.texts[0]
			c.mu.Unlock()
			return chat, text
		}
		c.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Telegram sendMessage was not called")
	return "", ""
}

func fakeTelegramServer(t *testing.T) (*httptest.Server, *telegramSendCapture) {
	t.Helper()
	capture := &telegramSendCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/sendMessage") {
			http.NotFound(rw, r)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("parse sendMessage form: %v", err)
			http.Error(rw, "bad form", http.StatusBadRequest)
			return
		}
		capture.mu.Lock()
		capture.chats = append(capture.chats, r.FormValue("chat_id"))
		capture.texts = append(capture.texts, r.FormValue("text"))
		capture.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"ok":true,"result":{"message_id":1,"date":0,"chat":{"id":123}}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, capture
}

func attachTestTelegramBot(t *testing.T, srv *Server, apiURL, token string) {
	t.Helper()
	b, err := bot.New(token, bot.WithServerURL(apiURL), bot.WithSkipGetMe())
	if err != nil {
		t.Fatal(err)
	}
	controller := newTelegramController(srv)
	controller.mu.Lock()
	controller.token = token
	controller.cancel = func() {}
	controller.activeBot = b
	controller.mu.Unlock()
	srv.tg = controller
}

func TestNotifyAdminLoginSendsToConfiguredChat(t *testing.T) {
	const token = "123456:TESTTOKEN"
	api, capture := fakeTelegramServer(t)
	web := loginHistoryWeb(t)
	web.srv.ctx = context.Background()
	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramEnabled = true
		state.Config.TelegramToken = token
		state.Config.TelegramChatID = 123
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	attachTestTelegramBot(t, web.srv, api.URL, token)

	loginRequest := func(success bool) {
		t.Helper()
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = "203.0.113.7:4321"
		r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0 Safari/537.36")
		r.PostForm = url.Values{"browser_metadata": {`{"platform":"Win32","language":"zh-CN","timezone":"Asia/Shanghai","screen":"2560x1440x24","cores":12}`}}
		if err := web.recordAdminLogin(r, "admin", success); err != nil {
			t.Fatal(err)
		}
	}

	loginRequest(true)
	chat, text := capture.first(t)
	record := web.srv.st.State().AdminLogins[0]
	for _, want := range []string{
		"后台登录通知", "用户名：admin", "203.0.113.7", "电脑 / Windows",
		"Chrome 140.0.0.0", record.Fingerprint, "Win32", "Asia/Shanghai", "12 核", "User-Agent",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("notification does not contain %q:\n%s", want, text)
		}
	}
	if chat != "123" {
		t.Fatalf("notification sent to chat %q, want 123", chat)
	}
	if strings.Contains(text, token) {
		t.Fatal("notification leaked the bot token")
	}

	// Failed attempts are recorded but never notified.
	loginRequest(false)
	// A disabled bot drops notifications even while an active bot is attached.
	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramEnabled = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	loginRequest(true)
	time.Sleep(100 * time.Millisecond)
	if got := capture.count(); got != 1 {
		t.Fatalf("sent %d notifications, want exactly 1", got)
	}
}

// A notification is queued under the authorization that existed at login time.
// The send-time check must drop it if the authorized chat or the bot changed,
// instead of delivering to the old chat.
// Exercise the real login handler, not just recordAdminLogin, so a regression
// in the HTTP path or in the success gate is caught.
func TestAdminLoginHandlerNotifiesTelegram(t *testing.T) {
	const token = "123456:TESTTOKEN"
	api, capture := fakeTelegramServer(t)
	web := loginHistoryWeb(t)
	web.srv.ctx = context.Background()
	if err := web.srv.setAdminPassword("admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramEnabled = true
		state.Config.TelegramToken = token
		state.Config.TelegramChatID = 123
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	attachTestTelegramBot(t, web.srv, api.URL, token)

	form := url.Values{
		"username":         {"admin"},
		"password":         {"test-password"},
		"browser_metadata": {`{"platform":"MacIntel","timezone":"Asia/Shanghai"}`},
	}
	r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh) Chrome/140.0.0.0 Safari/537.36")
	rw := httptest.NewRecorder()
	web.Handler().ServeHTTP(rw, r)
	if rw.Code != http.StatusFound {
		t.Fatalf("login returned %d, want 302", rw.Code)
	}

	chat, text := capture.first(t)
	if chat != "123" {
		t.Fatalf("notification sent to chat %q, want 123", chat)
	}
	for _, want := range []string{"后台登录通知", "用户名：admin", "MacIntel", "电脑 / macOS"} {
		if !strings.Contains(text, want) {
			t.Errorf("notification does not contain %q:\n%s", want, text)
		}
	}
}

func TestTelegramSendDropsStaleAuthorization(t *testing.T) {
	const token = "123456:TESTTOKEN"
	api, capture := fakeTelegramServer(t)
	web := loginHistoryWeb(t)
	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramEnabled = true
		state.Config.TelegramToken = token
		state.Config.TelegramChatID = 123
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	attachTestTelegramBot(t, web.srv, api.URL, token)
	controller := web.srv.tg
	oldBot := controller.activeBot

	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramChatID = 456
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	controller.send(context.Background(), oldBot, 123, "stale chat", nil)
	if got := capture.count(); got != 0 {
		t.Fatalf("message was delivered after the authorized chat changed: %d", got)
	}

	replacement, err := bot.New(token, bot.WithServerURL(api.URL), bot.WithSkipGetMe())
	if err != nil {
		t.Fatal(err)
	}
	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramChatID = 123
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	controller.mu.Lock()
	controller.activeBot = replacement
	controller.mu.Unlock()
	controller.send(context.Background(), oldBot, 123, "stale bot", nil)
	if got := capture.count(); got != 0 {
		t.Fatalf("message from the replaced bot was delivered: %d", got)
	}

	controller.send(context.Background(), replacement, 123, "current", nil)
	if _, text := capture.first(t); text != "current" {
		t.Fatalf("current bot delivered %q, want %q", text, "current")
	}
}

func TestNotifyAdminLoginRequiresRunningBot(t *testing.T) {
	const token = "123456:TESTTOKEN"
	api, capture := fakeTelegramServer(t)
	web := loginHistoryWeb(t)
	web.srv.ctx = context.Background()
	if err := web.srv.st.WithState(true, func(state *domain.State) error {
		state.Config.TelegramEnabled = true
		state.Config.TelegramToken = token
		state.Config.TelegramChatID = 123
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	attachTestTelegramBot(t, web.srv, api.URL, token)
	web.srv.tg.cancel = nil // configured, but the poller is not running

	web.srv.tg.NotifyAdminLogin(domain.AdminLogin{Username: "admin", IP: "203.0.113.9"}, browserMetadata{})
	time.Sleep(100 * time.Millisecond)
	if got := capture.count(); got != 0 {
		t.Fatalf("sent %d notifications without a running bot, want 0", got)
	}
}
