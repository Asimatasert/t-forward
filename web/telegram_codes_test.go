package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const cbToken = "111:SECRETBOT"

// fakeBotAPI behaves like the Bot API where it matters here: updates stay until
// a getUpdates call confirms them with a higher offset, a negative offset
// forgets all but the last ones, and message ids of a private chat only grow.
type fakeBotAPI struct {
	mu      sync.Mutex
	updates []tgUpdate
	sent    []cbSent
	polls   int
	lastID  int64          // message ids
	lastUp  int64          // update ids
	fail    map[string]int // method or "sendMessage:<chat>" -> HTTP status
}

type cbSent struct {
	ID   int64
	Chat int64  `json:"chat_id"`
	Text string `json:"text"`
	Mark struct {
		Force bool   `json:"force_reply"`
		Hint  string `json:"input_field_placeholder"`
	} `json:"reply_markup"`
}

func newFakeBotAPI(t *testing.T) *fakeBotAPI {
	t.Helper()
	f := &fakeBotAPI{lastID: 100, lastUp: 7000, fail: map[string]int{}}
	srv := httptest.NewServer(f)
	old, oldPause := telegramAPI, codeBackoff
	telegramAPI, codeBackoff = srv.URL, 20*time.Millisecond
	t.Cleanup(func() {
		telegramAPI, codeBackoff = old, oldPause
		srv.CloseClientConnections()
		srv.Close()
	})
	return f
}

func (f *fakeBotAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	method, ok := strings.CutPrefix(r.URL.Path, "/bot"+cbToken+"/")
	if !ok {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"ok":false,"error_code":401,"description":"Unauthorized"}`)
		return
	}
	var in struct {
		Offset  int64 `json:"offset"`
		Timeout int   `json:"timeout"`
		cbSent
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	f.mu.Lock()
	code := f.fail[method]
	if c := f.fail[fmt.Sprintf("%s:%d", method, in.Chat)]; c != 0 {
		code = c
	}
	if method == "getUpdates" {
		f.polls++
	}
	f.mu.Unlock()
	if code != 0 {
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"ok":false,"error_code":%d,"description":"made to fail"}`, code)
		return
	}
	answer := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": v}) }
	switch method {
	case "getMe":
		answer(map[string]any{"id": 111, "is_bot": true, "username": "example_codes_bot"})
	case "sendMessage":
		f.mu.Lock()
		f.lastID++
		in.cbSent.ID = f.lastID
		f.sent = append(f.sent, in.cbSent)
		f.mu.Unlock()
		answer(map[string]any{"message_id": in.cbSent.ID, "chat": map[string]any{"id": in.Chat, "type": "private"}})
	case "getUpdates":
		end := time.Now().Add(time.Duration(min(in.Timeout, 2)) * time.Second)
		for {
			f.mu.Lock()
			if in.Offset < 0 {
				f.updates = f.updates[max(0, len(f.updates)+int(in.Offset)):]
			} else {
				f.updates = slices.DeleteFunc(f.updates, func(u tgUpdate) bool { return u.ID < in.Offset })
			}
			ups := append([]tgUpdate{}, f.updates...)
			f.mu.Unlock()
			if len(ups) > 0 || !time.Now().Before(end) || r.Context().Err() != nil {
				answer(ups)
				return
			}
			time.Sleep(3 * time.Millisecond)
		}
	default:
		w.WriteHeader(404)
	}
}

// write is a person writing to the bot; replyTo 0 is a plain message.
func (f *fakeBotAPI) write(from int64, name, text string, replyTo int64) {
	f.push(from, from, "private", name, text, replyTo)
}

func (f *fakeBotAPI) push(from, chat int64, kind, name, text string, replyTo int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastID++
	f.lastUp++
	m := &tgMessage{ID: f.lastID, From: &tgUser{ID: from, FirstName: name}, Text: text}
	m.Chat.ID, m.Chat.Type = chat, kind
	if replyTo != 0 {
		m.ReplyTo = &struct {
			ID int64 `json:"message_id"`
		}{replyTo}
	}
	f.updates = append(f.updates, tgUpdate{ID: f.lastUp, Message: m})
}

func (f *fakeBotAPI) set(method string, status int) {
	f.mu.Lock()
	f.fail[method] = status
	f.mu.Unlock()
}

func (f *fakeBotAPI) pollCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

// to returns the messages the bot sent to a chat.
func (f *fakeBotAPI) to(chat int64) []cbSent {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []cbSent
	for _, s := range f.sent {
		if s.Chat == chat {
			out = append(out, s)
		}
	}
	return out
}

// waitSent waits for a message to chat that contains text and returns it.
func (f *fakeBotAPI) waitSent(t *testing.T, chat int64, text string) cbSent {
	t.Helper()
	var got cbSent
	cbWait(t, fmt.Sprintf("message %q to %d", text, chat), func() bool {
		for _, s := range f.to(chat) {
			if strings.Contains(s.Text, text) {
				got = s
				return true
			}
		}
		return false
	}, func() any { return f.to(chat) })
	return got
}

func cbWait(t *testing.T, what string, ok func() bool, show func() any) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(3 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("no %s; have %+v", what, show())
}

// cbEnv is a running bot with the given people connected and a stub CLI.
func cbEnv(t *testing.T, users ...CodeUser) (*actEnv, *fakeBotAPI, string) {
	t.Helper()
	f := newFakeBotAPI(t)
	e := newActEnv(t)
	log := e.useStubCLI(t, 0)
	t.Setenv("PATH", filepath.Dir(e.a.tfPath)+":/usr/bin:/bin") // no docker
	e.a.codes.state = func(string) string { return "on" }
	e.writeSettings(t, Settings{Telegram: TelegramConf{BotToken: cbToken, CodeUsers: users}})
	stop := dlRun(t, e.a.codes.Run)
	t.Cleanup(stop)
	if len(users) > 0 { // the backlog is skipped by the first poll
		cbWait(t, "second poll", func() bool { return f.pollCount() >= 2 }, func() any { return f.pollCount() })
	}
	return e, f, log
}

func cbConnect(t *testing.T, e *actEnv) string {
	t.Helper()
	rec := doReq(e.a.handleNotifyCodes, http.MethodPost, "/notify/codes", `{"do":"connect"}`)
	link, _ := jsonBody(t, rec)["link"].(string)
	key, ok := strings.CutPrefix(link, "https://t.me/example_codes_bot?start=")
	if !ok || len(key) != 32 {
		t.Fatalf("connect = %d %s", rec.Code, rec.Body)
	}
	return key
}

var cbAnna, cbBen = CodeUser{ID: 501, Name: "Anna"}, CodeUser{ID: 502, Name: "Ben"}

// The whole way: connect with the link, get asked, answer, tunnel is up.
func TestCodesFromConnectToTunnel(t *testing.T) {
	e, f, log := cbEnv(t)
	time.Sleep(60 * time.Millisecond)
	if n := f.pollCount(); n != 0 {
		t.Fatalf("%d requests to Telegram although nobody is connected", n)
	}
	f.write(501, "Anna", "/start "+cbConnect(t, e), 0)
	f.waitSent(t, 501, "Connected.")
	if us := e.a.codesUsers(t); len(us) != 1 || us[0] != cbAnna {
		t.Fatalf("saved %+v", us)
	}

	e.a.codes.setWaiting([]string{"office"})
	q := f.waitSent(t, 501, "office is waiting for a verification code")
	if !q.Mark.Force || q.Mark.Hint != "Code for office" {
		t.Errorf("the question does not open the reply field: %+v", q)
	}
	e.a.codes.setWaiting([]string{"office"})
	e.a.codes.setWaiting([]string{"office"})
	f.write(501, "Anna", "Your code is 482913. Never share it.", 0)
	f.waitSent(t, 501, "office is connected.")
	if got := calls(t, log); !slices.Equal(got, []string{"code office 482913"}) {
		t.Errorf("CLI calls %q", got)
	}
	n := 0
	for _, m := range f.to(501) {
		if strings.Contains(m.Text, "is waiting") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("asked %d times", n)
	}
	for _, ev := range dpEvents(e.hub) {
		if s := fmt.Sprint(ev); strings.Contains(s, "482913") || strings.Contains(s, "SECRETBOT") {
			t.Errorf("a secret in the event log: %s", s)
		}
	}
}

func (a *Actions) codesUsers(t *testing.T) []CodeUser {
	t.Helper()
	s, err := a.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	return s.Telegram.CodeUsers
}

func TestCodesLinkWorksOnceAndExpires(t *testing.T) {
	e, f, _ := cbEnv(t)
	old := cbConnect(t, e)
	key := cbConnect(t, e) // a new link replaces the old one
	f.write(502, "Ben", "/start "+old, 0)
	f.write(502, "Ben", "/start", 0)
	f.write(501, "Anna", "/start "+key, 0)
	f.waitSent(t, 501, "Connected.")
	f.write(502, "Ben", "/start "+key, 0)
	time.Sleep(80 * time.Millisecond)
	if us := e.a.codesUsers(t); len(us) != 1 || us[0].ID != 501 || len(f.to(502)) != 0 {
		t.Errorf("users %+v, answers to the stranger %+v", us, f.to(502))
	}
	key = cbConnect(t, e)
	e.a.codes.mu.Lock()
	e.a.codes.pairUntil = time.Now().Add(-time.Second)
	e.a.codes.mu.Unlock()
	f.write(502, "Ben", "/start "+key, 0)
	time.Sleep(80 * time.Millisecond)
	if us := e.a.codesUsers(t); len(us) != 1 {
		t.Errorf("an expired link connected somebody: %+v", us)
	}
}

func TestCodesOnlyFromConnectedPeopleInPrivate(t *testing.T) {
	e, f, log := cbEnv(t, cbAnna)
	e.a.codes.setWaiting([]string{"office"})
	q := f.waitSent(t, 501, "office is waiting")
	f.write(999, "Eve", "111111", 0)
	f.write(999, "Eve", "222222", q.ID)
	f.push(501, -4000, "group", "Anna", "333333", 0) // right person, wrong place
	f.push(999, 501, "private", "Eve", "444444", 0)
	time.Sleep(120 * time.Millisecond)
	if got := calls(t, log); len(got) != 0 || len(f.to(999)) != 0 || len(f.to(-4000)) != 0 {
		t.Fatalf("CLI %q, answers %+v %+v", got, f.to(999), f.to(-4000))
	}
	// disconnecting works at once, also for a question that is open
	rec := doReq(e.a.handleNotifyCodes, http.MethodPost, "/notify/codes", `{"do":"remove","id":"501"}`)
	if rec.Code != 200 || len(e.a.codesUsers(t)) != 0 {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	f.write(501, "Anna", "555555", q.ID)
	time.Sleep(120 * time.Millisecond)
	if got := calls(t, log); len(got) != 0 {
		t.Errorf("a disconnected person delivered %q", got)
	}
}

// What was written while the daemon was down must not answer a later question.
func TestCodesSkipsBacklog(t *testing.T) {
	f := newFakeBotAPI(t)
	e := newActEnv(t)
	log := e.useStubCLI(t, 0)
	e.writeSettings(t, Settings{Telegram: TelegramConf{BotToken: cbToken, CodeUsers: []CodeUser{cbAnna}}})
	f.write(501, "Anna", "111111", 0)
	f.write(501, "Anna", "222222", 0)
	e.a.codes.setWaiting([]string{"office"})
	t.Cleanup(dlRun(t, e.a.codes.Run))
	f.waitSent(t, 501, "office is waiting")
	time.Sleep(100 * time.Millisecond)
	if got := calls(t, log); len(got) != 0 || len(f.to(501)) != 1 {
		t.Errorf("CLI %q, messages %+v", got, f.to(501))
	}
}

// Which tunnel and which code: nothing is tried unless both are certain.
func TestCodesRead(t *testing.T) {
	msg := func(id, reply int64, text string) *tgMessage {
		m := &tgMessage{ID: id, From: &tgUser{ID: 501}, Text: text}
		if reply != 0 {
			m.ReplyTo = &struct {
				ID int64 `json:"message_id"`
			}{reply}
		}
		return m
	}
	one, two := map[string]int64{"office": 10}, map[string]int64{"office": 10, "office-2": 12}
	for _, c := range []struct {
		name  string
		asked map[string]int64
		m     *tgMessage
		tun   string
		code  string
		says  string
	}{
		{"plain", one, msg(20, 0, "123456"), "office", "123456", ""},
		{"reply", two, msg(20, 12, "123456"), "office-2", "123456", ""},
		{"by name", two, msg(20, 0, "Office 123 456"), "office", "123456", ""},
		{"by name with colon", two, msg(20, 0, "office-2: 123456"), "office-2", "123456", ""},
		{"several, no hint", two, msg(20, 0, "123456"), "", "", "Several tunnels wait for a code: office, office-2."},
		{"reply and name differ", two, msg(20, 12, "office 123456"), "", "", "Which one is it for?"},
		{"reply to an old question", one, msg(20, 3, "123456"), "", "", "That question is over."},
		{"written before the question", one, msg(9, 0, "123456"), "", "", "No tunnel is waiting"},
		{"nothing waits", nil, msg(20, 0, "123456"), "", "", "No tunnel is waiting"},
		{"names a tunnel that does not wait", one, msg(20, 0, "depot 123456"), "", "", "depot is not waiting"},
		{"no code", one, msg(20, 0, "hello"), "", "", "Send only the code."},
		{"command", one, msg(20, 0, "/up office"), "", "", "Send only the code."},
	} {
		e := newActEnv(t)
		b := e.a.codes
		if err := os.MkdirAll(e.d.confDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath(e.d.confDir, "depot"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for tun, id := range c.asked {
			b.waits[tun] = &codeWait{asked: map[int64]*codeAsk{501: {msg: id}}}
		}
		tun, code, problem := b.read(c.m, c.m.Text)
		if tun != c.tun || code != c.code || !strings.Contains(problem, c.says) || (problem == "") != (c.says == "") {
			t.Errorf("%s: %q %q %q", c.name, tun, code, problem)
		}
		if tun == "" {
			continue
		}
		if again, _, p := b.read(c.m, c.m.Text); again == tun || p == "" {
			t.Errorf("%s: a second code was taken while the first is on its way", c.name)
		}
	}
}

func TestCodeIn(t *testing.T) {
	for in, want := range map[string]string{
		"123456": "123456", "0042": "0042", "a1B2c3": "a1B2c3", "123 456": "123456", "1234-5678": "12345678",
		"G-482913 is your code": "482913", "Code: 482913\nCode: 482913": "482913", "Kodunuz: 482913.": "482913",
		"": "", "hello": "", "123": "", "12 34": "", "123 4567": "4567", "code 1234 or 5678": "",
		"482913 is valid until 2026": "", "call 05551234567": "", "ab123456": "ab123456", "use ab123456 now": "",
		"123456; rm -rf /": "123456", "-123456": "123456", "１２３４５６": "", strings.Repeat("1", 33): "",
	} {
		if got := codeIn(in); got != want {
			t.Errorf("codeIn(%q) = %q, want %q", in, got, want)
		}
		if got := codeIn(in); got != "" && !codeRe.MatchString(got) {
			t.Errorf("codeIn(%q) = %q would not pass codeRe", in, got)
		}
	}
}

func TestCodesFailedDelivery(t *testing.T) {
	e, f, _ := cbEnv(t, cbAnna)
	e.useStubCLI(t, 1)
	e.a.codes.state = func(string) string { return "failed" }
	e.a.codes.setWaiting([]string{"office"})
	f.waitSent(t, 501, "office is waiting")
	f.write(501, "Anna", "123456", 0)
	f.waitSent(t, 501, "office did not connect with that code")

	// the tunnel still waits: the bot says so and asks again
	e.a.codes.state = func(string) string { return "waiting" }
	e.a.codes.setWaiting([]string{"depot"})
	f.waitSent(t, 501, "depot is waiting")
	f.write(501, "Anna", "123456", 0)
	f.waitSent(t, 501, "depot did not get the code. I will ask again.")
	cbWait(t, "second question", func() bool {
		e.a.codes.setWaiting([]string{"depot"})
		n := 0
		for _, m := range f.to(501) {
			if strings.HasPrefix(m.Text, "depot is waiting") {
				n++
			}
		}
		return n == 2
	}, func() any { return f.to(501) })
}

// Somebody who blocked the bot must not keep the others from being asked, and
// the failure is logged once, not every second.
func TestCodesOnePersonUnreachable(t *testing.T) {
	e, f, _ := cbEnv(t, cbAnna, cbBen)
	f.set("sendMessage:501", 403)
	for i := 0; i < 20; i++ {
		e.a.codes.setWaiting([]string{"office"})
		time.Sleep(5 * time.Millisecond)
	}
	f.waitSent(t, 502, "office is waiting")
	n := 0
	for _, ev := range dpEvents(e.hub) {
		if strings.Contains(fmt.Sprint(ev), "could not ask Anna") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the failure is logged %d times", n)
	}
}

func TestCodesReportsWhyItCannotRead(t *testing.T) {
	e, f, _ := cbEnv(t, cbAnna)
	shown := func() string {
		s, _ := jsonBody(t, doReq(e.a.handleSettings, http.MethodGet, "/settings", ""))["codeError"].(string)
		return s
	}
	f.set("getUpdates", 409)
	cbWait(t, "conflict in the settings", func() bool { return strings.Contains(shown(), "bot of its own") }, func() any { return shown() })
	time.Sleep(150 * time.Millisecond) // several failed polls
	n := 0
	for _, ev := range dpEvents(e.hub) {
		if strings.Contains(fmt.Sprint(ev), "bot of its own") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("logged %d times", n)
	}
	f.set("getUpdates", 0)
	cbWait(t, "recovery", func() bool { return shown() == "" }, func() any { return shown() })

	telegramWas := cbToken
	rec := doReq(e.a.handleSettings, http.MethodPost, "/settings", `{"telegramToken":"222:OTHERSECRET"}`)
	if rec.Code != 200 || len(e.a.codesUsers(t)) != 0 {
		t.Errorf("a new bot keeps the people of the old one: %d %+v", rec.Code, e.a.codesUsers(t))
	}
	m := jsonBody(t, doReq(e.a.handleNotifyCodes, http.MethodPost, "/notify/codes", `{"do":"connect"}`))
	if m["ok"] != false || m["error"] != "Telegram does not accept the bot token" {
		t.Errorf("connect with a bad token: %v (was %s)", m, telegramWas[:3])
	}
	// the same token again is not a new bot
	e.writeSettings(t, Settings{Telegram: TelegramConf{BotToken: cbToken, CodeUsers: []CodeUser{cbAnna}}})
	doReq(e.a.handleSettings, http.MethodPost, "/settings", `{"telegramToken":"`+cbToken+`"}`)
	if len(e.a.codesUsers(t)) != 1 {
		t.Error("saving the same token disconnected everybody")
	}
}

func TestCodesNetworkErrorHidesToken(t *testing.T) {
	old := telegramAPI
	telegramAPI = "http://127.0.0.1:1"
	defer func() { telegramAPI = old }()
	err := tgCall(context.Background(), cbToken, "getMe", struct{}{}, nil)
	if err == nil || strings.Contains(err.Error(), "SECRETBOT") {
		t.Errorf("err = %v", err)
	}
}

func TestCodesHandlerRefusals(t *testing.T) {
	newFakeBotAPI(t)
	e := newActEnv(t)
	for body, want := range map[string]int{
		`{"do":"connect"}`: 400, `{"do":"remove","id":"x"}`: 400, `{"do":"other"}`: 400, `nope`: 400,
	} {
		if rec := doReq(e.a.handleNotifyCodes, http.MethodPost, "/notify/codes", body); rec.Code != want {
			t.Errorf("%s = %d %s, want %d", body, rec.Code, rec.Body, want)
		}
	}
	many := make([]CodeUser, codeMaxUsers)
	for i := range many {
		many[i] = CodeUser{ID: int64(i + 1), Name: "x"}
	}
	e.writeSettings(t, Settings{Telegram: TelegramConf{BotToken: cbToken, CodeUsers: many}})
	if err := e.a.codes.addUser(&tgUser{ID: 77}); err == nil {
		t.Error("the list of people has no limit")
	}
	if err := e.a.codes.addUser(&tgUser{ID: 1, FirstName: "New\u0007 name"}); err != nil || e.a.codesUsers(t)[0].Name != "New name" {
		t.Errorf("connecting again: %v %+v", err, e.a.codesUsers(t)[0])
	}
	// a damaged settings file is never replaced
	if err := os.WriteFile(e.a.settingsPath(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.a.codes.addUser(&tgUser{ID: 1}); err == nil {
		t.Error("no error on a damaged settings file")
	}
	if b, _ := os.ReadFile(e.a.settingsPath()); string(b) != "{broken" {
		t.Errorf("the damaged file was replaced by %s", b)
	}
}

// A tunnel whose own source (IMAP, totp_command) is still looking for the code
// is none of the bot's business until that source gives up.
func TestCodesWaitForAutomaticSource(t *testing.T) {
	dir := dpTools(t)
	d, _ := newTestDocker(t)
	dpConf(t, d, "alpha", `{"name":"Alpha"}`)
	dpOut(t, dir, "ps", dpPS("tf-alpha", "t-forward=1,t-forward.name=alpha"), 0)
	dlWaitDirs(t, d, map[string][]string{"auth-alpha": {"awaiting_code"}})
	d.autoRun["alpha"] = true
	var mu sync.Mutex
	var got [][]string
	d.onWaiting = func(tuns []string) { mu.Lock(); got = append(got, tuns); mu.Unlock() }
	last := func() any { mu.Lock(); defer mu.Unlock(); return fmt.Sprint(got) }
	t.Cleanup(dlRun(t, d.WaitingLoop))
	cbWait(t, "round without alpha", func() bool { return last() == "[[]]" }, last)
	d.mu.Lock()
	delete(d.autoRun, "alpha")
	d.mu.Unlock()
	cbWait(t, "round with alpha", func() bool { return strings.HasSuffix(last().(string), "[alpha]]") }, last)
}
