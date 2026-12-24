package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func invPost(t *testing.T, e *actEnv, body string) (int, map[string]any) {
	t.Helper()
	rec := doReq(e.a.handleInventory, http.MethodPost, "/inventory", body)
	return rec.Code, jsonBody(t, rec)
}

func invItems(t *testing.T, e *actEnv) []invItem {
	t.Helper()
	rec := doReq(e.a.handleInventory, http.MethodGet, "/inventory", "")
	var doc inventoryDoc
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
		t.Fatalf("GET /inventory = %d %s", rec.Code, rec.Body)
	}
	return doc.Items
}

func TestInventoryAddChangeRemove(t *testing.T) {
	e := newActEnv(t)
	if got := invItems(t, e); got == nil || len(got) != 0 {
		t.Fatalf("without a file: %#v, want an empty list", got)
	}
	code, r := invPost(t, e, `{"item":{"name":" Core switch ","address":"192.0.2.2","kind":"network","place":"Rack 1","note":"24 ports\r\nspare PSU\u0007","tags":["#infra","infra"," ","lab"]}}`)
	id, _ := r["id"].(string)
	if code != 200 || !invIDRe.MatchString(id) {
		t.Fatalf("add = %d %v", code, r)
	}
	want := invItem{ID: id, Name: "Core switch", Address: "192.0.2.2", Kind: "network", Place: "Rack 1", Note: "24 ports\nspare PSU", Tags: []string{"infra", "lab"}}
	if got := invItems(t, e); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Fatalf("stored %#v, want %#v", got, want)
	}
	fi, err := os.Stat(e.a.inventoryPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("inventory.json: %v %v, want mode 0600", fi, err)
	}
	if code, r = invPost(t, e, `{"item":{"id":"`+id+`","name":"Switch","ref":"dev|ip:192.0.2.9"}}`); code != 200 || r["id"] != id {
		t.Fatalf("change = %d %v", code, r)
	}
	if got := invItems(t, e); len(got) != 1 || got[0].Name != "Switch" || got[0].Place != "" || got[0].Ref != "" {
		t.Errorf("a change replaces the fields and never the ref: %#v", got)
	}
	if code, _ = invPost(t, e, `{"remove":"`+id+`"}`); code != 200 || len(invItems(t, e)) != 0 {
		t.Errorf("remove = %d, left %v", code, invItems(t, e))
	}
	for _, body := range []string{`{"remove":"` + id + `"}`, `{"item":{"id":"` + id + `","name":"x"}}`} {
		if code, _ = invPost(t, e, body); code != 404 {
			t.Errorf("%s on a removed item = %d, want 404", body, code)
		}
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(e.a.inventoryPath()), ".inventory-*"))
	if len(left) != 0 {
		t.Errorf("temp files left behind: %v", left)
	}
}

// Details of a discovered host or device are kept once per ref.
func TestInventoryOneItemPerRef(t *testing.T) {
	e := newActEnv(t)
	_, a := invPost(t, e, `{"item":{"ref":"host|office|10.0.0.20","place":"Rack 1"}}`)
	_, b := invPost(t, e, `{"item":{"ref":"host|office|10.0.0.20","place":"Rack 2"}}`)
	_, c := invPost(t, e, `{"item":{"ref":"host|depot|10.0.0.20","place":"Hall"}}`)
	got := invItems(t, e)
	if a["id"] != b["id"] || a["id"] == c["id"] || len(got) != 2 || got[0].Place != "Rack 2" || got[1].Place != "Hall" {
		t.Errorf("ids %v %v %v, items %#v", a["id"], b["id"], c["id"], got)
	}
}

func TestInventoryRefusesBadItems(t *testing.T) {
	e := newActEnv(t)
	long := strings.Repeat("ş", 121) // counted in characters, not bytes
	for name, body := range map[string]string{
		"not json": `{`, "neither": `{}`, "both": `{"item":{"name":"x"},"remove":"y"}`,
		"empty": `{"item":{"place":"somewhere"}}`, "blank name": `{"item":{"name":" \u0000 "}}`,
		"long name": `{"item":{"name":"` + long + `"}}`, "kind": `{"item":{"name":"x","kind":"\"><b>"}}`,
		"ref": `{"item":{"ref":"file|/etc/passwd"}}`, "id": `{"item":{"id":"../../x","name":"x"}}`,
		"tags": `{"item":{"name":"x","tags":["1","2","3","4","5","6","7","8","9","10","11","12","13","14","15","16","17","18","19","20","21"]}}`,
	} {
		if code, r := invPost(t, e, body); code != 400 || r["ok"] != false {
			t.Errorf("%s: %d %v, want 400", name, code, r)
		}
	}
	if code, r := invPost(t, e, `{"item":{"name":"`+long[:240]+`"}}`); code != 200 {
		t.Errorf("120 two-byte characters fit: %d %v", code, r)
	}
}

// A damaged file must survive: no answer that looks like an empty inventory,
// and no save on top of it.
func TestInventoryNeverReplacesDamagedFile(t *testing.T) {
	for _, content := range []string{`{"items":[{"name":"precious"`, `null`, `[]`, ``} {
		e := newActEnv(t)
		if err := os.WriteFile(e.a.inventoryPath(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if rec := doReq(e.a.handleInventory, http.MethodGet, "/inventory", ""); rec.Code != 500 || strings.Contains(rec.Body.String(), e.root) {
			t.Errorf("%q: GET = %d %s, want 500 without the path", content, rec.Code, rec.Body)
		}
		if code, _ := invPost(t, e, `{"item":{"name":"x"}}`); code != 500 {
			t.Errorf("%q: POST = %d, want 500", content, code)
		}
		if b, _ := os.ReadFile(e.a.inventoryPath()); string(b) != content {
			t.Errorf("%q was replaced by %q", content, b)
		}
	}
}

// Items typed into the file by hand have no id; they must still be editable.
func TestInventoryHandWrittenItems(t *testing.T) {
	e := newActEnv(t)
	if err := os.WriteFile(e.a.inventoryPath(), []byte(`{"items":[{"name":"A"},{"name":"A"},{"id":"X!","name":"B"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	first := invItems(t, e)
	if !reflect.DeepEqual(first, invItems(t, e)) {
		t.Error("the given ids change between two reads")
	}
	if first[0].ID == first[1].ID || !invIDRe.MatchString(first[2].ID) {
		t.Errorf("ids are not usable: %#v", first)
	}
	if code, _ := invPost(t, e, `{"item":{"id":"`+first[1].ID+`","name":"A2"}}`); code != 200 {
		t.Fatalf("edit = %d", code)
	}
	if got := invItems(t, e); len(got) != 3 || got[0].Name != "A" || got[1].Name != "A2" || got[2].Name != "B" {
		t.Errorf("after the edit: %#v", got)
	}
}

func TestInventoryConcurrentAdds(t *testing.T) {
	e := newActEnv(t)
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			doReq(e.a.handleInventory, http.MethodPost, "/inventory", `{"item":{"name":"x"}}`)
		}()
	}
	wg.Wait()
	if n := len(invItems(t, e)); n != 25 {
		t.Errorf("%d items after 25 concurrent adds", n)
	}
}
