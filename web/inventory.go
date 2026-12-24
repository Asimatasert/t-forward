package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The inventory is the operator's own list of machines and devices. The panel
// shows it together with what it knows anyway (hosts behind tunnels, devices
// found by the LAN scan), so it is useful without any tunnel at all.
//
// It is one JSON file, inventory.json, next to settings.json. An item is either
// written by hand, or it adds details to something the panel discovers; then
// Ref names that thing ("host|<tunnel>|<ip>" or "dev|<mac or ip:...>").
// There is no field for credentials on purpose: this is a plain text file.
type invItem struct {
	ID      string   `json:"id"`
	Ref     string   `json:"ref,omitempty"`
	Name    string   `json:"name,omitempty"`
	Address string   `json:"address,omitempty"`
	Kind    string   `json:"kind,omitempty"`
	Place   string   `json:"place,omitempty"`
	Note    string   `json:"note,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

type inventoryDoc struct {
	Items []invItem `json:"items"`
}

const (
	invMaxItems = 5000
	invMaxTags  = 20
)

var (
	invIDRe   = regexp.MustCompile(`^[a-z0-9]{8,32}$`)
	invKindRe = regexp.MustCompile(`^[a-z]{0,20}$`)
	invRefRe  = regexp.MustCompile(`^(host\|[^|]+\|[^|]+|dev\|[^|]+)$`)
)

func (a *Actions) inventoryPath() string {
	return filepath.Join(filepath.Dir(a.docker.confDir), "inventory.json")
}

// readInventory loads the file. Only a missing file is an empty inventory; one
// that cannot be read or parsed is an error, so that no save replaces it.
func (a *Actions) readInventory() (inventoryDoc, error) {
	doc := inventoryDoc{Items: []invItem{}}
	path := a.inventoryPath()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(b, &doc); err != nil || bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return inventoryDoc{}, fmt.Errorf("parse %s: not a valid inventory (%d bytes)", path, len(b))
	}
	if doc.Items == nil {
		doc.Items = []invItem{}
	}
	// items typed into the file by hand need no id: give them one that stays the
	// same until the next save writes it down
	seen := map[string]bool{}
	for i := range doc.Items {
		it := &doc.Items[i]
		if !invIDRe.MatchString(it.ID) || seen[it.ID] {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s", i, it.Ref, it.Name, it.Address)))
			it.ID = hex.EncodeToString(sum[:8])
		}
		seen[it.ID] = true
	}
	return doc, nil
}

// saveInventory replaces the file atomically (temp file in the same directory,
// synced, renamed; CreateTemp makes it mode 0600). Callers hold a.mu.
func (a *Actions) saveInventory(doc inventoryDoc) error {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	path := a.inventoryPath()
	f, err := os.CreateTemp(filepath.Dir(path), ".inventory-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // a no-op after the rename
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// invText trims s, drops control characters (a note keeps its line breaks) and
// refuses what is longer than max characters.
func invText(field, s string, max int, multiline bool) (string, error) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t')) {
			return -1
		}
		return r
	}, s))
	if utf8.RuneCountInString(s) > max {
		return "", fmt.Errorf("%s is longer than %d characters", field, max)
	}
	return s, nil
}

// clean validates and normalises an item sent by the panel.
func (it *invItem) clean() error {
	if it.ID != "" && !invIDRe.MatchString(it.ID) {
		return errors.New("invalid id")
	}
	if it.Ref != "" && (len(it.Ref) > 512 || !invRefRe.MatchString(it.Ref)) {
		return errors.New("invalid ref")
	}
	if !invKindRe.MatchString(it.Kind) {
		return errors.New("invalid kind")
	}
	for _, f := range []struct {
		name string
		v    *string
		max  int
		ml   bool
	}{
		{"name", &it.Name, 120, false}, {"address", &it.Address, 255, false},
		{"place", &it.Place, 120, false}, {"note", &it.Note, 4000, true},
	} {
		s, err := invText(f.name, *f.v, f.max, f.ml)
		if err != nil {
			return err
		}
		*f.v = s
	}
	tags, seen := []string{}, map[string]bool{}
	for _, t := range it.Tags {
		t, err := invText("tag", strings.TrimLeft(strings.TrimSpace(t), "#"), 40, false)
		if err != nil {
			return err
		}
		if t != "" && !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	if len(tags) > invMaxTags {
		return fmt.Errorf("more than %d tags", invMaxTags)
	}
	it.Tags = tags
	if it.Ref == "" && it.Name == "" && it.Address == "" {
		return errors.New("a name or an address is needed")
	}
	return nil
}

// handleInventory: GET returns {items}; POST {item} adds or replaces one item,
// POST {remove: id} deletes one. Writes are privileged (see main.go).
func (a *Actions) handleInventory(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, msg string) {
		writeJSON(w, status, map[string]any{"ok": false, "error": msg})
	}
	unusable := func(err error) {
		log.Printf("inventory: %v", err) // names the path; stays out of the answer
		fail(http.StatusInternalServerError, "inventory.json cannot be read or written (see the daemon log)")
	}
	switch r.Method {
	case http.MethodGet:
		doc, err := a.readInventory()
		if err != nil {
			unusable(err)
			return
		}
		writeJSON(w, http.StatusOK, doc)
	case http.MethodPost:
		var body struct {
			Item   *invItem `json:"item"`
			Remove string   `json:"remove"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body) != nil || (body.Item == nil) == (body.Remove == "") {
			fail(http.StatusBadRequest, "bad json")
			return
		}
		if body.Item != nil {
			if err := body.Item.clean(); err != nil {
				fail(http.StatusBadRequest, err.Error())
				return
			}
		}
		a.mu.Lock()
		doc, id, status, err := a.editInventory(body.Item, body.Remove)
		a.mu.Unlock()
		if status == http.StatusInternalServerError {
			unusable(err)
			return
		}
		if err != nil {
			fail(status, err.Error())
			return
		}
		a.hub.Broadcast("inventory", doc)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// editInventory applies one change under a.mu and returns the new document. The
// file is read again every time, so an edit made by hand is never lost.
func (a *Actions) editInventory(item *invItem, remove string) (doc inventoryDoc, id string, status int, err error) {
	doc, err = a.readInventory()
	if err != nil {
		return doc, "", http.StatusInternalServerError, err
	}
	at := -1
	for i, it := range doc.Items {
		// one item per discovered thing: a second save of the same ref replaces it
		if item == nil && it.ID == remove || item != nil && (item.ID != "" && it.ID == item.ID || item.ID == "" && item.Ref != "" && it.Ref == item.Ref) {
			at = i
			break
		}
	}
	switch {
	case item == nil && at < 0, item != nil && item.ID != "" && at < 0:
		return doc, "", http.StatusNotFound, errors.New("no such item; it may have been removed on another screen")
	case item == nil:
		id = remove
		doc.Items = append(doc.Items[:at], doc.Items[at+1:]...)
	case at >= 0:
		id = doc.Items[at].ID
		item.ID, item.Ref = id, doc.Items[at].Ref
		doc.Items[at] = *item
	default:
		if len(doc.Items) >= invMaxItems {
			return doc, "", http.StatusBadRequest, fmt.Errorf("the inventory is full (%d items)", invMaxItems)
		}
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return doc, "", http.StatusInternalServerError, err
		}
		id = hex.EncodeToString(b[:])
		item.ID = id
		doc.Items = append(doc.Items, *item)
	}
	if err := a.saveInventory(doc); err != nil {
		return doc, "", http.StatusInternalServerError, err
	}
	return doc, id, http.StatusOK, nil
}
