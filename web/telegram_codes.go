package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Verification codes by Telegram.
//
// When a tunnel waits for a code, the bot asks the connected people for it in
// their private chat and hands the answer to `t-forward code`, exactly like
// POST /code does. That is all the bot can do: it starts and stops nothing.
//
//   - Off until somebody is connected. Connecting takes a one-time link that
//     the panel shows (behind the admin PIN once one is set).
//   - Only a private chat with a connected person counts. Groups are ignored,
//     and strangers get no answer at all.
//   - A code counts only for a tunnel the bot asked about, and only when it was
//     sent after the question. One message is at most one attempt, because
//     gateways lock accounts after a few wrong codes.
//
// Messages are fetched with getUpdates, so the daemon needs no public address.
// Telegram gives the messages of a bot to one reader only: the bot must not be
// shared with another program.

// CodeUser is a person who may answer the bot.
type CodeUser struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

const (
	codeMaxUsers  = 10
	codePairFor   = 10 * time.Minute
	codeAskAgain  = 15 * time.Second // after a question that could not be sent
	codePollFor   = 50               // seconds one getUpdates call may wait
	codeMaxLen    = 32
	tgCallTimeout = 10 * time.Second
)

// codeBackoff is the first pause after a failed poll; it doubles up to a
// minute. A variable so that tests need not wait.
var codeBackoff = 3 * time.Second

var (
	botNameRe = regexp.MustCompile(`^[A-Za-z0-9_]{3,64}$`)
	codeSplit = regexp.MustCompile(`^([0-9]{3,4})[ -]([0-9]{3,4})$`) // "123 456"
)

// ---------------------------------------------------------------- Bot API

// tgError is an answer of the Bot API other than 200.
type tgError struct {
	status int
	msg    string
}

func (e *tgError) Error() string { return e.msg }

// tgCall runs one Bot API method and decodes its result into out (nil: not
// wanted). Errors never contain the bot token.
func tgCall(ctx context.Context, token, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return scrubTelegramErr(err, token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return scrubTelegramErr(err, token)
	}
	defer resp.Body.Close()
	var ans struct {
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&ans)
	if resp.StatusCode != http.StatusOK {
		if ans.Description != "" {
			return &tgError{resp.StatusCode, "telegram: " + ans.Description}
		}
		return &tgError{resp.StatusCode, "telegram api: " + resp.Status}
	}
	if out == nil {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(ans.Result, out)
	}
	if err != nil {
		return scrubTelegramErr(err, token)
	}
	return nil
}

type tgUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type tgMessage struct {
	ID   int64   `json:"message_id"`
	From *tgUser `json:"from"`
	Chat struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"chat"`
	Text    string `json:"text"`
	ReplyTo *struct {
		ID int64 `json:"message_id"`
	} `json:"reply_to_message"`
}

type tgUpdate struct {
	ID      int64      `json:"update_id"`
	Message *tgMessage `json:"message"`
}

// displayName is the person's Telegram name without control characters. It is
// whatever they typed into Telegram, so every reader has to escape it.
func (u *tgUser) displayName() string {
	n := []rune(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, u.FirstName+" "+u.LastName)))
	if len(n) > 64 {
		n = n[:64]
	}
	if len(n) == 0 {
		return strconv.FormatInt(u.ID, 10)
	}
	return string(n)
}

// ---------------------------------------------------------------- the bot

type codeBot struct {
	a *Actions
	// state tells how a tunnel is doing after it got a code
	state func(tun string) string

	mu         sync.Mutex
	pairKey    string // the pending one-time link, "" when there is none
	pairUntil  time.Time
	waits      map[string]*codeWait // tunnels that wait for a code right now
	asking     bool                 // ask() is running
	err        string               // why the bot cannot read messages
	cancelPoll context.CancelFunc
	wake       chan struct{}
}

type codeWait struct {
	asked map[int64]*codeAsk // by person
	busy  bool               // a code is being handed over
}

type codeAsk struct {
	msg  int64 // the question, 0 while it is not sent
	next time.Time
	told bool // the failure is in the event log
}

func newCodeBot(a *Actions) *codeBot {
	return &codeBot{
		a: a, waits: map[string]*codeWait{}, wake: make(chan struct{}, 1),
		state: func(tun string) string {
			for _, t := range a.docker.State() {
				if t.ID == tun {
					return t.State
				}
			}
			return ""
		},
	}
}

func (b *codeBot) event(level, tun, msg string) {
	b.a.hub.Broadcast("event", map[string]any{"ts": time.Now().Format(time.RFC3339), "level": level, "tun": tun, "msg": msg})
}

// kick makes Run look at the settings again at once.
func (b *codeBot) kick() {
	b.mu.Lock()
	if b.cancelPoll != nil {
		b.cancelPoll()
	}
	b.mu.Unlock()
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *codeBot) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-b.wake:
	case <-t.C:
	}
}

// setErr keeps the reason for the settings dialog and logs a new one once.
func (b *codeBot) setErr(msg string) {
	b.mu.Lock()
	changed := msg != b.err
	b.err = msg
	b.mu.Unlock()
	if !changed {
		return
	}
	if msg != "" {
		b.event("error", "", "codes by Telegram: "+msg)
	}
	b.a.hub.Broadcast("settings", map[string]any{})
}

func (b *codeBot) lastErr() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// linkOpen reports whether a connect link waits to be used.
func (b *codeBot) linkOpen() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pairKey != "" && time.Now().Before(b.pairUntil)
}

func pollProblem(err error) string {
	var te *tgError
	if errors.As(err, &te) {
		switch te.status {
		case http.StatusConflict:
			return "another program already reads the messages of this bot; give t-forward a bot of its own"
		case http.StatusUnauthorized, http.StatusNotFound:
			return "Telegram does not accept the bot token"
		}
	}
	return err.Error()
}

// Run reads the bot's messages for as long as somebody is connected or a
// connect link is open. It makes no request at all otherwise.
func (b *codeBot) Run(ctx context.Context) {
	var (
		token  string
		offset int64
		fresh  bool
		pause  = codeBackoff
	)
	for ctx.Err() == nil {
		// registered before the settings are read, so that a kick is never lost
		pctx, cancel := context.WithTimeout(ctx, (codePollFor+15)*time.Second)
		b.mu.Lock()
		b.cancelPoll = cancel
		b.mu.Unlock()
		pairing := b.linkOpen()
		tg := loadSettingsFor(b.a.docker.confDir).Telegram
		if tg.BotToken == "" || len(tg.CodeUsers) == 0 && !pairing {
			cancel()
			token = ""
			b.setErr("")
			b.sleep(ctx, time.Minute)
			continue
		}
		if tg.BotToken != token {
			token, offset, fresh = tg.BotToken, 0, true
		}
		in := map[string]any{"offset": offset, "timeout": codePollFor, "allowed_updates": []string{"message"}}
		// Messages from the time before the daemon listened answer nothing that
		// is asked now: skip them.
		skip := fresh && !pairing
		if skip {
			in["offset"], in["timeout"] = -1, 0
		}
		var ups []tgUpdate
		err := tgCall(pctx, token, "getUpdates", in, &ups)
		kicked := errors.Is(pctx.Err(), context.Canceled)
		cancel()
		if err != nil {
			if kicked {
				continue
			}
			b.setErr(pollProblem(err))
			b.sleep(ctx, pause)
			pause = min(pause*2, time.Minute)
			continue
		}
		fresh, pause = false, codeBackoff
		b.setErr("")
		for _, u := range ups {
			offset = max(offset, u.ID+1)
			if !skip {
				b.handle(token, u.Message)
			}
		}
	}
}

// say sends text to a person and returns the message id. ask names the tunnel
// when the message is a question: the app then opens its reply field, so the
// answer says which tunnel it is for.
func (b *codeBot) say(token string, to int64, text, ask string) (int64, error) {
	in := map[string]any{"chat_id": to, "text": text}
	if ask != "" {
		in["reply_markup"] = map[string]any{"force_reply": true, "input_field_placeholder": truncate("Code for "+ask, 64)}
	}
	ctx, cancel := context.WithTimeout(b.a.opCtx(), tgCallTimeout)
	defer cancel()
	var m tgMessage
	err := tgCall(ctx, token, "sendMessage", in, &m)
	return m.ID, err
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// ---------------------------------------------------------------- asking

// setWaiting is told every second which tunnels wait for a code that only a
// person can supply.
func (b *codeBot) setWaiting(tuns []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := make(map[string]bool, len(tuns))
	for _, t := range tuns {
		if !validName(t) {
			continue
		}
		now[t] = true
		if b.waits[t] == nil {
			b.waits[t] = &codeWait{asked: map[int64]*codeAsk{}}
		}
	}
	for t, w := range b.waits {
		if !now[t] && !w.busy {
			delete(b.waits, t)
		}
	}
	if len(b.waits) > 0 && !b.asking {
		b.asking = true
		go b.ask()
	}
}

// ask sends the questions that are still missing.
func (b *codeBot) ask() {
	defer func() {
		b.mu.Lock()
		b.asking = false
		b.mu.Unlock()
	}()
	tg := loadSettingsFor(b.a.docker.confDir).Telegram
	if tg.BotToken == "" {
		return
	}
	for _, u := range tg.CodeUsers {
		for _, o := range b.unasked(u.ID) {
			tun, q := o.tun, o.ask
			id, err := b.say(tg.BotToken, u.ID, tun+" is waiting for a verification code.\nSend me the code, or paste the whole message it came in.", tun)
			b.mu.Lock()
			// The wait may be over by now, or replaced by a new one that needs a
			// question of its own. Then this only touches the old record.
			told := q.told
			if err == nil {
				q.msg = id
			} else {
				q.next, q.told = time.Now().Add(codeAskAgain), true
			}
			b.mu.Unlock()
			if err != nil && !told {
				b.event("error", tun, "could not ask "+u.Name+" for the code: "+err.Error())
			}
		}
	}
}

type openAsk struct {
	tun string
	ask *codeAsk
}

func (b *codeBot) unasked(user int64) []openAsk {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []openAsk
	for t, w := range b.waits {
		q := w.asked[user]
		if q == nil {
			q = &codeAsk{}
			w.asked[user] = q
		}
		if !w.busy && q.msg == 0 && !time.Now().Before(q.next) {
			out = append(out, openAsk{t, q})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].tun < out[j].tun })
	return out
}

// ---------------------------------------------------------------- answers

func (b *codeBot) handle(token string, m *tgMessage) {
	if m == nil || m.From == nil || m.From.IsBot || m.Chat.Type != "private" || m.Chat.ID != m.From.ID {
		return
	}
	text := strings.TrimSpace(m.Text)
	if key, ok := strings.CutPrefix(text, "/start "); ok && b.takeKey(strings.TrimSpace(key)) {
		reply := "Connected. When a tunnel waits for a verification code, I ask you here."
		if err := b.addUser(m.From); err != nil {
			reply = "That did not work: " + err.Error() + "."
		}
		_, _ = b.say(token, m.From.ID, reply, "")
		return
	}
	known := false
	for _, u := range loadSettingsFor(b.a.docker.confDir).Telegram.CodeUsers {
		known = known || u.ID == m.From.ID
	}
	if !known {
		return
	}
	tun, code, problem := b.read(m, text)
	if problem != "" {
		_, _ = b.say(token, m.From.ID, problem, "")
		return
	}
	go b.deliver(token, m.From.ID, tun, code)
}

// read finds out which tunnel a message is for and which code it holds, and
// reserves the tunnel. Whenever that is not certain it says so in problem and
// nothing is tried.
func (b *codeBot) read(m *tgMessage, text string) (tun, code, problem string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var open, busy []string // asked before this message was written
	for t, w := range b.waits {
		q := w.asked[m.From.ID]
		if q == nil || q.msg == 0 || q.msg >= m.ID {
			continue
		}
		if w.busy {
			busy = append(busy, t)
			continue
		}
		open = append(open, t)
		if m.ReplyTo != nil && m.ReplyTo.ID == q.msg {
			tun = t
		}
	}
	sort.Strings(open)
	sort.Strings(busy)
	switch {
	case len(open) == 0 && len(busy) > 0:
		return "", "", busy[0] + " has a code already. I tell you in a moment how it went."
	case len(open) == 0:
		return "", "", "No tunnel is waiting for a code from you right now."
	case tun == "" && m.ReplyTo != nil:
		return "", "", "That question is over. Reply to the newest one, or send the code without replying."
	}

	// "office 123456". A pasted message can mention a tunnel by accident, so a
	// name decides between several only when nothing but the code is left.
	names, rest := b.mentioned(text)
	for _, n := range names {
		if !slices.Contains(open, n) {
			return "", "", "That mentions " + n + ", which is not waiting for a code. If the code is for another tunnel, send only the code."
		}
	}
	code = codeIn(rest)
	switch {
	case len(names) == 1 && tun != "" && tun != names[0]:
		return "", "", "You answered the question about " + tun + " but wrote " + names[0] + ". Which one is it for?"
	case tun != "" && len(names) < 2:
	case len(names) == 1 && (len(open)+len(busy) == 1 || isOnlyCode(rest)):
		tun = names[0]
	case len(names) == 0 && len(open)+len(busy) == 1:
		tun = open[0]
	case len(open) == 1:
		return "", "", "I am still passing a code to " + strings.Join(busy, ", ") + ". If this one is for " + open[0] + ", write: " + open[0] + " 123456"
	default:
		return "", "", "Several tunnels wait for a code: " + strings.Join(open, ", ") + ". Reply to the question of the right one, or write: " + open[0] + " 123456"
	}
	if code == "" {
		return "", "", "I could not tell which part of that is the code. Send only the code."
	}
	b.waits[tun].busy = true
	return tun, code, ""
}

// mentioned returns the tunnels named in text, and text without those names.
// Callers hold b.mu. A name glued to digits ("office123456") could be a code as
// well, so that word is taken out and nothing is left to try.
func (b *codeBot) mentioned(text string) (names []string, rest string) {
	known := map[string]bool{}
	for t := range b.waits {
		known[t] = true
	}
	files, _ := os.ReadDir(b.a.docker.confDir)
	for _, f := range files {
		if n, ok := strings.CutSuffix(f.Name(), ".yaml"); ok && validName(n) {
			known[n] = true
		}
	}
	all := make([]string, 0, len(known))
	for n := range known {
		all = append(all, n)
	}
	// longest first: "office-2" is not a mention of "office"
	sort.Slice(all, func(i, j int) bool {
		return len(all[i]) > len(all[j]) || len(all[i]) == len(all[j]) && all[i] < all[j]
	})
	rest = text
	for _, n := range all {
		q := regexp.QuoteMeta(n)
		// Go has no lookaround: the characters around the name are put back
		re := regexp.MustCompile(`(?i)(^|[^\pL\pN])` + q + `($|[^\pL\pN])`)
		if re.MatchString(rest) {
			names = append(names, n)
		}
		for re.MatchString(rest) {
			rest = re.ReplaceAllString(rest, "$1 $2")
		}
		if strings.Trim(n, "0123456789") == "" {
			continue // a tunnel called "10" says nothing about the code 102938
		}
		glued := regexp.MustCompile(`(?i)(^|[^\pL\pN])(?:` + q + `[0-9]+|[0-9]+` + q + `)($|[^\pL\pN])`)
		for glued.MatchString(rest) {
			rest = glued.ReplaceAllString(rest, "$1 $2")
		}
	}
	return names, strings.TrimSpace(rest)
}

var (
	wordRe = regexp.MustCompile(`[\pL\pN]+`)
	// "24.12.2026", "24/12/2026", "2026-12-24"
	dateRe = regexp.MustCompile(`\b(?:[0-3]?[0-9][./-][01]?[0-9][./-]20[0-9]{2}|20[0-9]{2}-[01][0-9]-[0-3][0-9])\b`)
)

// isOnlyCode reports whether text holds a code and nothing else.
func isOnlyCode(text string) bool {
	text = strings.Trim(text, " \t\r\n:;,.-/")
	return codeSplit.MatchString(text) || codeRe.MatchString(text)
}

// codeIn returns the verification code in text: the text itself when it is one
// word with a digit in it, or else the only thing in it that looks like a code.
// That is a number of 4 to 8 digits, also written as "123 456" or "123-456".
// "" when there is none or when anything else could be the code too, because a
// wrong attempt can lock an account.
func codeIn(text string) string {
	text = strings.Trim(text, " \t\r\n:;,.-/")
	if codeRe.MatchString(text) && len(text) <= codeMaxLen && strings.ContainsAny(text, "0123456789") {
		return text
	}
	text = dateRe.ReplaceAllString(text, " / ")
	found := map[string]bool{} // what looks like a code -> can be used
	add := func(s string, usable bool) { found[s] = found[s] || usable }
	words := wordRe.FindAllStringIndex(text, -1)
	digits := func(i int) bool { return strings.Trim(text[words[i][0]:words[i][1]], "0123456789") == "" }
	for i := 0; i < len(words); i++ {
		w := text[words[i][0]:words[i][1]]
		if !digits(i) {
			// "AB3K9Q" may be the real code. Shorter ones are mostly the
			// sender's own marks, like "B002" at the end of Turkish messages.
			if strings.ContainsFunc(w, unicode.IsDigit) && utf8.RuneCountInString(w) >= 5 {
				add(w, false)
			}
			continue
		}
		// digit groups with one space or hyphen between them
		j, joined, short := i, w, len(w) <= 4
		for j+1 < len(words) && digits(j+1) && (text[words[j][1]:words[j+1][0]] == " " || text[words[j][1]:words[j+1][0]] == "-") {
			j++
			g := text[words[j][0]:words[j][1]]
			joined, short = joined+g, short && len(g) <= 4
		}
		if j > i && short {
			if len(joined) >= 4 && len(joined) <= 8 {
				add(joined, codeSplit.MatchString(text[words[i][0]:words[j][1]]) && len(joined) == 2*len(w))
			}
		} else {
			for k := i; k <= j; k++ {
				if g := text[words[k][0]:words[k][1]]; len(g) >= 4 && len(g) <= 8 {
					add(g, true)
				}
			}
		}
		i = j
	}
	if len(found) != 1 {
		return ""
	}
	for s, usable := range found {
		if usable {
			return s
		}
	}
	return ""
}

// deliver hands the code over. It takes up to 20 seconds, because the CLI
// waits a little to see whether the tunnel comes up.
func (b *codeBot) deliver(token string, user int64, tun, code string) {
	// Forget the wait in any case: if the tunnel still waits afterwards, the
	// next round asks again, with a question of its own.
	defer func() {
		b.mu.Lock()
		delete(b.waits, tun)
		b.mu.Unlock()
	}()
	if !b.a.takeRun() {
		_, _ = b.say(token, user, "Too much is going on right now, "+tun+" did not get the code. I will ask again.", "")
		return
	}
	_, _ = b.say(token, user, "Passing the code to "+tun+".", "")
	err := b.a.runTF(b.a.opCtx(), tun, "code", tun, code)
	b.a.releaseRun()
	b.a.docker.broadcastState()
	reply, now := tun+" has the code and is still connecting.", b.state(tun)
	switch {
	case err != nil && now == "waiting":
		reply = tun + " did not get the code. I will ask again."
	case err != nil:
		reply = tun + " did not connect with that code. The panel shows the reason. Start the tunnel again to get a new code."
	case now == "on":
		reply = tun + " is connected."
	}
	_, _ = b.say(token, user, reply, "")
}

// ---------------------------------------------------------------- people

// takeKey reports whether key is the open connect link and uses it up.
func (b *codeBot) takeKey(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pairKey == "" || !time.Now().Before(b.pairUntil) || subtle.ConstantTimeCompare([]byte(key), []byte(b.pairKey)) != 1 {
		return false
	}
	b.pairKey = ""
	return true
}

// editUsers changes the list of connected people in settings.json.
func (b *codeBot) editUsers(edit func([]CodeUser) ([]CodeUser, error)) error {
	b.a.mu.Lock()
	defer b.a.mu.Unlock()
	s, err := b.a.readSettings()
	if err != nil {
		return errors.New("the settings file cannot be read")
	}
	if s.Telegram.CodeUsers, err = edit(s.Telegram.CodeUsers); err != nil {
		return err
	}
	if err := b.a.saveSettings(s); err != nil {
		return errors.New("the settings file cannot be written")
	}
	return nil
}

func (b *codeBot) addUser(u *tgUser) error {
	name := u.displayName()
	err := b.editUsers(func(us []CodeUser) ([]CodeUser, error) {
		for i := range us {
			if us[i].ID == u.ID {
				us[i].Name = name
				return us, nil
			}
		}
		if len(us) >= codeMaxUsers {
			return nil, fmt.Errorf("%d people are connected already", codeMaxUsers)
		}
		return append(us, CodeUser{ID: u.ID, Name: name}), nil
	})
	if err != nil {
		b.event("error", "", "codes by Telegram: "+name+" could not be connected: "+err.Error())
		return err
	}
	b.event("auth", "", "codes by Telegram: "+name+" can answer now")
	b.a.hub.Broadcast("settings", map[string]any{})
	return nil
}

// handleNotifyCodes: POST {do: "connect"} returns a one-time link that connects
// whoever opens it first; {do: "remove", id} disconnects a person. Privileged.
func (a *Actions) handleNotifyCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fail := func(status int, msg string) {
		writeJSON(w, status, map[string]any{"ok": false, "error": msg})
	}
	body := decodeBody(r)
	switch body["do"] {
	case "connect":
		s, err := a.readSettings()
		if err != nil {
			settingsUnavailable(w)
			return
		}
		if s.Telegram.BotToken == "" {
			fail(http.StatusBadRequest, "save a bot token first")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), tgCallTimeout)
		defer cancel()
		var me tgUser
		if err := tgCall(ctx, s.Telegram.BotToken, "getMe", struct{}{}, &me); err != nil {
			fail(http.StatusOK, pollProblem(err))
			return
		}
		if !botNameRe.MatchString(me.Username) {
			fail(http.StatusOK, "Telegram did not name the bot")
			return
		}
		var key [16]byte
		if _, err := rand.Read(key[:]); err != nil {
			fail(http.StatusInternalServerError, "no random numbers")
			return
		}
		a.codes.mu.Lock()
		a.codes.pairKey, a.codes.pairUntil = hex.EncodeToString(key[:]), time.Now().Add(codePairFor)
		link := "https://t.me/" + me.Username + "?start=" + a.codes.pairKey
		a.codes.mu.Unlock()
		a.codes.kick()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "link": link, "minutes": int(codePairFor / time.Minute)})
	case "remove":
		id, err := strconv.ParseInt(body["id"], 10, 64)
		if err != nil {
			fail(http.StatusBadRequest, "invalid id")
			return
		}
		name := ""
		err = a.codes.editUsers(func(us []CodeUser) ([]CodeUser, error) {
			left := []CodeUser{}
			for _, u := range us {
				if u.ID == id {
					name = u.Name
				} else {
					left = append(left, u)
				}
			}
			return left, nil
		})
		if err != nil {
			fail(http.StatusInternalServerError, err.Error())
			return
		}
		if name != "" {
			a.codes.event("auth", "", "codes by Telegram: "+name+" is disconnected")
		}
		a.codes.kick()
		a.hub.Broadcast("settings", map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		fail(http.StatusBadRequest, "bad json")
	}
}
