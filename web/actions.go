package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	// nameRe must forbid a leading '-' so a name can never be parsed as a CLI
	// option (the t-forward CLI has no '--' end-of-options separator: its arg
	// loop dies on any unknown '-*' token). The first char is restricted to
	// alnum/underscore; '.' and '-' are only allowed after it.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	codeRe = regexp.MustCompile(`^[0-9A-Za-z]{4,}$`)
)

// validName reports whether s is a safe tunnel name to hand to the CLI as an
// argv token: matches nameRe and contains no ".." path/traversal sequence.
func validName(s string) bool {
	return nameRe.MatchString(s) && !strings.Contains(s, "..")
}

// Actions holds the HTTP handlers that shell out to the t-forward CLI.
type Actions struct {
	hub     *Hub
	docker  *Docker
	scanner *Scanner
	tfPath  string // path to the t-forward CLI

	// mu serializes the persisted read-modify-write blobs owned by Actions
	// (settings.json, panel-layout.json, inventory.json) so concurrent POSTs can't interleave.
	mu sync.Mutex

	// gate holds admin sessions and the failed-PIN lockout (see admin.go).
	gate adminGate

	// baseCtx is the daemon-lifetime context (set once in main before serving).
	// Tunnel mutations (up/down/code) run on it, NOT the HTTP request context, so
	// a client disconnect mid-request doesn't SIGKILL the CLI partway through.
	baseCtx context.Context

	// runSlots bounds concurrent CLI runs started by handlers (see acquireRun).
	runOnce  sync.Once
	runSlots chan struct{}

	codes *codeBot // verification codes by Telegram
}

// maxConcurrentRuns caps the t-forward CLI invocations the handlers run at the
// same time. Each one is a process that talks to the docker daemon; unbounded,
// a flood of requests exhausts file descriptors, goroutines or dockerd. 8 is
// well above what an operator starting several tunnels at once needs.
const maxConcurrentRuns = 8

// acquireRun takes a CLI slot without waiting. When none is free it answers
// 429 with Retry-After and returns false; otherwise the caller must call
// releaseRun when the run is over.
func (a *Actions) acquireRun(w http.ResponseWriter) bool {
	if a.takeRun() {
		return true
	}
	w.Header().Set("Retry-After", "5")
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "too many operations in progress, retry shortly"})
	return false
}

// takeRun is acquireRun without the HTTP answer.
func (a *Actions) takeRun() bool {
	a.runOnce.Do(func() { a.runSlots = make(chan struct{}, maxConcurrentRuns) })
	select {
	case a.runSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (a *Actions) releaseRun() { <-a.runSlots }

// opCtx returns the context that a state-changing CLI invocation should run on:
// the daemon-lifetime context, so it survives the HTTP client going away.
func (a *Actions) opCtx() context.Context {
	if a.baseCtx != nil {
		return a.baseCtx
	}
	return context.Background()
}

func NewActions(hub *Hub, d *Docker, sc *Scanner, tfPath string) *Actions {
	a := &Actions{hub: hub, docker: d, scanner: sc, tfPath: tfPath}
	a.codes = newCodeBot(a)
	return a
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeBody(r *http.Request) map[string]string {
	m := make(map[string]string)
	if r.Body == nil {
		return m
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	_ = dec.Decode(&m)
	return m
}

// runTF executes the CLI, streaming each output line as a classified 'event'
// broadcast, and returns the command error (if any).
func (a *Actions) runTF(ctx context.Context, tun string, args ...string) error {
	cmd := exec.CommandContext(ctx, a.tfPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	stream := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 32*1024), 512*1024)
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			if line == "" {
				continue
			}
			a.hub.Broadcast("event", map[string]any{
				"ts":    time.Now().Format(time.RFC3339),
				"level": classify(line),
				"tun":   tun,
				"msg":   line,
			})
		}
		// The scanner may stop early (e.g. bufio.ErrTooLong on a line larger than
		// the 512KB token cap) while the child keeps writing. If we stop reading,
		// the child blocks once the OS pipe buffer fills, the other stream never
		// sees EOF, and cmd.Wait() below hangs forever, pinning the HTTP handler
		// goroutine and leaving the child unreaped. Drain the rest so the child
		// can always make progress to exit (mirrors tailLogs in docker.go).
		_, _ = io.Copy(io.Discard, r)
	}
	done := make(chan struct{}, 2)
	go func() { stream(stdout); done <- struct{}{} }()
	go func() { stream(stderr); done <- struct{}{} }()
	<-done
	<-done
	return cmd.Wait()
}

// handleUp: POST /up {name}
func (a *Actions) handleUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := decodeBody(r)["name"]
	if !validName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid name"})
		return
	}
	if !a.acquireRun(w) {
		return
	}
	err := a.runTF(a.opCtx(), name, "up", name, "--no-prompt")
	a.releaseRun()
	a.docker.broadcastState()
	if err != nil && exitCode(err) != 3 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// exit 3 = detached-TOTP handoff: the container is up and awaiting a
	// verification code (not a failure). The panel shows a code entry.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "waiting": exitCode(err) == 3})
}

// exitCode returns the process exit code from a run error, or -1 if it isn't one.
func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// handleLayout stores/serves the panel's hand-arranged node positions so a
// layout dragged on one machine shows the same on every other. GET returns the
// saved JSON ({} if none); POST replaces it (atomic write, mode 600). It is not
// per-tunnel config, just a UI blob, so it lives beside the confs.
func (a *Actions) handleLayout(w http.ResponseWriter, r *http.Request) {
	// beside the config tree, NOT inside conf.d (which is only tunnel *.yaml)
	path := filepath.Join(filepath.Dir(a.docker.confDir), "panel-layout.json")
	switch r.Method {
	case http.MethodGet:
		b, err := os.ReadFile(path)
		if err != nil {
			b = []byte("{}")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MB cap
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read"})
			return
		}
		var v any
		if json.Unmarshal(body, &v) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		// Unique temp name in the same dir (os.CreateTemp yields mode 0600) so
		// concurrent writers never clobber a shared ".tmp"; a.mu serializes them.
		a.mu.Lock()
		f, err := os.CreateTemp(filepath.Dir(path), ".panel-layout-*.tmp")
		if err != nil {
			a.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write"})
			return
		}
		tmp := f.Name()
		if _, err := f.Write(body); err != nil {
			f.Close()
			os.Remove(tmp)
			a.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write"})
			return
		}
		if err := f.Close(); err != nil {
			os.Remove(tmp)
			a.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write"})
			return
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			a.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "rename"})
			return
		}
		a.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDown: POST /down {name|"all"}
func (a *Actions) handleDown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := decodeBody(r)["name"]
	if name != "all" && !validName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid name"})
		return
	}
	if !a.acquireRun(w) {
		return
	}
	err := a.runTF(a.opCtx(), name, "down", name)
	a.releaseRun()
	a.docker.broadcastState()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleCode: POST /code {name,code}
func (a *Actions) handleCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body := decodeBody(r)
	a.deliverCode(w, r, body["name"], body["code"])
}

// handleTotp: POST /totp/<name>, code from JSON body {code} or ?code=. A phone
// that cannot pick the code out of an SMS sends the whole message as {text}.
func (a *Actions) handleTotp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/totp/")
	name = strings.Trim(name, "/")
	code := r.URL.Query().Get("code")
	if code == "" {
		body := decodeBody(r)
		code = body["code"]
		if text := strings.TrimSpace(body["text"]); code == "" && text != "" {
			if code = codeIn(text); code == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "no code, or more than one, in the text"})
				return
			}
		}
	}
	a.deliverCode(w, r, name, code)
}

func (a *Actions) deliverCode(w http.ResponseWriter, r *http.Request, name, code string) {
	if !validName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid name"})
		return
	}
	if !codeRe.MatchString(code) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid code"})
		return
	}
	if !a.acquireRun(w) {
		return
	}
	err := a.runTF(a.opCtx(), name, "code", name, code)
	a.releaseRun()
	a.docker.broadcastState()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
