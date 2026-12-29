package main

// Static guards for the panel's innerHTML output escaping. The panel
// (panel/index.html) renders daemon/config-derived text (tunnel ids, notes,
// hosts, SSE event text, scan results) through innerHTML, so every such value
// must pass through esc() first. TestTEscInnerHTMLSiteCount holds the audited
// number of innerHTML sites.
//
// All identifiers carry the tEsc prefix to stay clear of other test files.

import (
	"regexp"
	"strings"
	"testing"
)

func tEscPanel(t *testing.T) string {
	t.Helper()
	b, err := panelFS.ReadFile("panel/index.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// esc() must cover & < > " ' (text AND attribute contexts), with & first so
// the entities it produces are not double-escaped.
func TestTEscFuncCoversFiveChars(t *testing.T) {
	src := tEscPanel(t)
	m := regexp.MustCompile(`(?s)function esc\(s\) \{(.*?)\n\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("function esc(s) not found in panel/index.html")
	}
	body := m[1]
	steps := []struct{ char, from, to string }{
		{"&", `/&/g`, `"&amp;"`},
		{"<", `/</g`, `"&lt;"`},
		{">", `/>/g`, `"&gt;"`},
		{`"`, `/"/g`, `"&quot;"`},
		{"'", `/'/g`, `"&#39;"`},
	}
	last := -1
	for _, s := range steps {
		re := regexp.MustCompile(`\.replace\(` + regexp.QuoteMeta(s.from) + `,\s*` + regexp.QuoteMeta(s.to) + `\)`)
		loc := re.FindStringIndex(body)
		if loc == nil {
			t.Errorf("esc() does not escape %s (want .replace(%s, %s))", s.char, s.from, s.to)
			continue
		}
		if s.char == "&" {
			last = loc[0]
		} else if last >= 0 && loc[0] < last {
			t.Errorf("esc() must escape & first, but %s is replaced before it", s.char)
		}
	}
	if !strings.Contains(body, `s == null ? ""`) {
		t.Error("esc() must map null/undefined to the empty string")
	}
}

// The one gap found by the audit: the tunnel state came from the daemon
// (mapState passes unknown values through) and landed raw in a class attribute.
func TestTEscTunnelStateNotRawInAttribute(t *testing.T) {
	src := tEscPanel(t)
	if strings.Contains(src, "${t.state}") {
		t.Error("raw ${t.state} interpolated into innerHTML; wrap it in esc()")
	}
	if !strings.Contains(src, `<span class="dot ${esc(t.state)}">`) {
		t.Error(`renderTunnel must use class="dot ${esc(t.state)}"`)
	}
	// the type is just as free: a conf or a container label can hold anything
	if strings.Contains(src, "${typeName(t)}") {
		t.Error("raw ${typeName(t)} interpolated into innerHTML; wrap it in esc()")
	}
}

// Every daemon/config-derived value that reaches innerHTML, pinned by its
// escaped form. Removing an esc( call makes the matching entry go missing.
func TestTEscPinnedInterpolations(t *testing.T) {
	src := tEscPanel(t)
	pinned := []string{
		// events (SSE text)
		"${esc(e.ts)}", "${esc(e.lvl)}", "${esc(e.tun)}", "${esc(e.msg)}", "${esc(last.msg)}",
		// view bar: tags, LAN interfaces and port chips
		`"#" + esc(tag)`, `data-v="${esc(tag)}"`, `segBtn("laniface", esc(i.name), esc(lanIface), esc(i.name))`,
		`data-port="${esc(String(port))}"`,
		// port chips, shared by every view
		`title="${esc(portTip(t, f, r))}"`, `title="Open ${esc(uri)}"`, "${hl(fwdLabel(f))}", "${hl(showLocal(f))}",
		// map
		"${hl(tunTitle(t))}", "${hl(tunSub(t))}", "tcard s-${esc(st)}", `data-host="${esc(h)}"`, "${hl(name || h)}",
		`data-cidr="${esc(g.cidr)}"`, "${hl(g.cidr)}", "${hl(note)}", "you ${esc(t.tunIP)}", "<b>${hl(t.sshHost)}</b>",
		"through ${esc(t.jump.tun)}", "[esc(c.proc || (c.ip === \"127.0.0.1\" ? \"localhost\" : c.ip)), ",
		// folding: keys hold tunnel names, CIDRs and inventory group names
		`data-act="fold" data-k="${esc(k)}" data-fk="f|${esc(k)}"`, `aria-label="Details of ${esc(what)}"`, "<span>${esc(label)}</span>",
		`<button class="sum" data-act="fold" data-k="${esc(k)}"`, "${sep}${esc(tunTitle(k))} ",
		`Not answering: ${esc(bad.slice(0, 2).join(", "))}`, `data-k="${esc(netKey(t, g))}"`,
		// tree
		`data-fk="${esc(o.fk)}"`, `data-key="${esc(o.key)}"`, "through ${esc(t.jump.tun)} @ ${esc(t.jump.host)}",
		`.map((x) => hl(x)).join(" → ")`, `hl(t.server || "")`, `${hl(f.service || "port " + portOf(f.remote))}`, "${hl(f.note)}",
		// LAN list + device panel
		`data-rescan="${esc(i.name)}"`, `${esc(i.cidr || "")}`, "<h1>${esc(ip)}</h1>", `data-fwd="${esc(String(p.port))}"`,
		"${esc(dev.name || dev.host || dev.ip)}", "${esc(dev.ip)}", "esc(dev.host)", "esc(dev.mac)", "${esc(deviceKey(dev))}",
		// inventory: rows, details, places
		`data-id="${esc(e.item.id)}"`, "hl(e.name)", "${hl(e.addr)}", "hl(e.place)", `title="${esc(e.note)}"`,
		`${hl(e.note.split("\n")[0])}`, `data-ref="${esc(ref)}"`, "${esc(it.name || it.address || \"No name\")}", `["Place", esc(it.place)]`,
		`<p class="inote">${esc(s)}</p>`, "<b>${esc(from[1])}</b>", `data-v="${esc(p)}"><b>${esc(p)}</b>`, `<h2>${foldHead("i|" + k, k, es.length)}</h2>`, "${esc(invError)}",
		// tunnel panel
		"<h1>${esc(tunTitle(t))}</h1>", "<span>${esc(typeName(t))}</span>", "esc(t.tunSubnet)", "esc(t.server)", "esc(t.proto)",
		"${esc(t.socks)}", "t-forward logs ${esc(t.id)}", ":${esc(portOf(f.remote))}", "hl(f.remote)", `${esc(live ? f.local : "port " + showLocal(f))}`,
		`${esc(c.proc || c.mac || "")} :${esc(String(c.port))}`, `${esc(t.user ? t.user + "@" : "")}${esc(t.sshHost)}`,
		// host / subnet panels, tag lists
		"<h1>${esc(name || host)}", "<h1>${esc(note || cidr)}", "${esc(nm || ip)}", "#${esc(x)}",
		// pubHost banner
		"${esc(pubHost())}",
		// settings (server-provided values in value="")
		"<b>${esc(u.name)}</b>", `aria-label="Remove ${esc(u.name)}"`, `data-id="${esc(u.id)}"`, "${esc(s.codeError)}", `href="${esc(codeLink)}"`, "<code>${esc(codeLink)}</code>",
		`value="${esc(topics[k] || "")}"`, `value="${esc(s.telegramChatId || "")}"`,
	}
	for _, p := range pinned {
		if !strings.Contains(src, p) {
			t.Errorf("escaped interpolation missing from panel/index.html: %s", p)
		}
	}
}

// hl() marks the search term. Everything it returns must have gone through
// esc(), or a host name could smuggle markup in while a search is active.
func TestTEscHighlightEscapes(t *testing.T) {
	m := regexp.MustCompile(`(?s)function hl\(s\) \{(.*?)\n\}`).FindStringSubmatch(tEscPanel(t))
	if m == nil {
		t.Fatal("function hl(s) not found in panel/index.html")
	}
	for _, want := range []string{
		"return esc(str);",
		`out += esc(str.slice(i, at)) + "<mark>" + esc(str.slice(at, at + query.length)) + "</mark>";`,
		"return out + esc(str.slice(i));",
	} {
		if !strings.Contains(m[1], want) {
			t.Errorf("hl() must keep %q", want)
		}
	}
}

// The audited counts below cover exactly the current HTML sinks: the views all
// go through setHTML(), the settings dialog still assigns innerHTML itself. A
// new one must be audited on purpose, then the number updated.
func TestTEscInnerHTMLSiteCount(t *testing.T) {
	src := tEscPanel(t)
	for _, c := range []struct {
		what, re string
		audited  int
	}{
		{"innerHTML assignments", `\.innerHTML\s*=`, 5},
		{"setHTML() mentions", `\bsetHTML\(`, 25},
	} {
		if n := len(regexp.MustCompile(c.re).FindAllStringIndex(src, -1)); n != c.audited {
			t.Errorf("panel/index.html has %d %s, audited %d: audit the new/removed site for esc() and update this count and the pinned list in TestTEscPinnedInterpolations", n, c.what, c.audited)
		}
	}
	for _, sink := range []string{".outerHTML", "insertAdjacentHTML", "document.write(", "eval("} {
		if strings.Contains(src, sink) {
			t.Errorf("unaudited HTML sink %q in panel/index.html", sink)
		}
	}
}

// kind comes out of inventory.json, which can be edited by hand. It is only
// ever used through kindOf(), which maps anything unknown to "other".
func TestTEscInventoryKindIsMapped(t *testing.T) {
	src := tEscPanel(t)
	if n := strings.Count(src, "KINDS[it.kind]") + strings.Count(src, "${it.kind"); n != 0 {
		t.Errorf("raw item kind used %d times; go through kindOf()", n)
	}
	if !strings.Contains(src, `const kindOf = (k) => (Object.prototype.hasOwnProperty.call(KINDS, k) ? k : "other");`) {
		t.Error("kindOf() must map unknown kinds to other")
	}
}
