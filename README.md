# t-forward

[![CI](https://github.com/Asimatasert/t-forward/actions/workflows/ci.yml/badge.svg)](https://github.com/Asimatasert/t-forward/actions/workflows/ci.yml)
[![Docker Hub](https://img.shields.io/docker/v/asimatasert/t-forward?label=docker%20hub&logo=docker)](https://hub.docker.com/r/asimatasert/t-forward)
[![Image size](https://img.shields.io/docker/image-size/asimatasert/t-forward/latest?logo=docker&label=image)](https://hub.docker.com/r/asimatasert/t-forward/tags)
[![Release](https://img.shields.io/github/v/release/Asimatasert/t-forward?logo=github)](https://github.com/Asimatasert/t-forward/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)

**Docker-based tunnel & port-forward manager.** Define your VPNs / SSH jumps /
relays as small YAML files, bring them up with one command (each in its own
isolated container), and reach everything through stable `localhost` ports — with
an optional live web panel that maps your tunnels and even discovers your LAN.

![t-forward web panel, Map view: tunnels with live traffic, and behind each one the networks with their hosts and ports](docs/map-view.png)

<sub>The web panel's **Map** (all data shown is synthetic). Click a port to copy a ready-made connection string.</sub>

The panel has three more views:

![t-forward Tree view: tunnels, networks, hosts and ports as an outline with aligned columns, and a detail pane](docs/tree-view.png)

<sub>**Tree**: the same data as an outline, with the far side and the local port in columns (all data synthetic).</sub>

![t-forward LAN view: an address map per network interface and the list of discovered devices with their open ports](docs/lan-view.png)

<sub>**LAN**: optional `nmap` discovery, with an address map per interface and every device's open ports; click a port to forward it (all data synthetic).</sub>

![t-forward Inventory view: devices found on the LAN, hosts behind tunnels and items added by hand in one list with kind, place and note](docs/inventory-view.png)

<sub>**Inventory**: everything you know in one list, with or without a tunnel (all data synthetic).</sub>


One tool, three tunnel types:

| `type` | What runs in the container | Use it for |
|---|---|---|
| `vpn` | [openconnect](https://www.infradead.org/openconnect/) (fortinet / gp / anyconnect / …) **or** [strongSwan](https://strongswan.org/) IPsec/IKE (`protocol: ipsec`) | corporate & site VPNs, including out-of-band TOTP codes; SSL-VPN portals *and* native IPsec (FortiGate dialup: PSK + XAuth) |
| `ssh` | `ssh -N` with `-L` forwards / `-D` SOCKS, optional multi-hop `ProxyJump` | anything behind a bastion / jump host |
| `local` | plain `socat` relays | pinning a LAN/remote service to a stable localhost port |

### Why one-container-per-tunnel

Every tunnel runs in its **own container on its own Docker network**, which buys
you, for free:

- **No route conflicts** — two VPNs pushing overlapping `10.x` subnets simply
  cannot collide; every tunnel lives in its own network namespace.
- **No cross-tunnel reachability** — one tunnel's container (and its remote side)
  can never reach another's. Listeners bind to the Docker side only, and a `vpn`
  container refuses connections that the far side of the tunnel opens to that
  address and forwards nothing, so the far side can reach neither the listeners
  nor your Docker-side network.
- **Host DNS untouched** — a VPN's DNS applies only inside its container (forward
  targets resolve through it), so Tailscale / mDNS / your resolver never break.
- **No sudo on the host** — only `vpn` tunnels get root, and only inside the
  container (see [Privileges](#privileges)).
- **Concurrent tunnels** — bring up as many as you like at once.

Access goes through **published port forwards** and an optional per-tunnel
**SOCKS5 proxy**, e.g. `ssh -p 2222 user@127.0.0.1` or
`curl --proxy socks5h://127.0.0.1:1080 http://10.0.0.20/`.

---

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Configure](#configure)
- [CLI usage](#cli-usage)
- [TOTP flow](#totp-flow-vpn)
- [Unattended / server mode](#unattended--server-mode)
- [Web panel](#web-panel)
- [Architecture](#architecture)
- [Privileges](#privileges)
- [Security notes](#security-notes)
- [License](#license)

## Requirements

| Where | Dependency |
|---|---|
| Host | `bash` ≥ 3.2, `docker` (Docker Desktop / OrbStack / Linux dockerd), `yq` ([mikefarah](https://github.com/mikefarah/yq) v4 — reads the YAML configs) |
| Web panel (optional) | `go` ≥ 1.21 to build the daemon; `nmap` only for the LAN view |
| Container image (built for you) | Alpine + `openconnect` + `strongswan` + `openssh-client` + `socat` + `microsocks` + `nftables` |
| Docker host kernel (`vpn` tunnels only) | nftables (`nf_tables`) with connection tracking, usable from a container with `NET_ADMIN`; for `protocol: ipsec` also the nftables IPsec match (`meta ipsec`). A `vpn` container that cannot load its filter stops with an error instead of running unfiltered; `ssh` and `local` tunnels need none of this. |

## Install

```sh
git clone https://github.com/Asimatasert/t-forward && cd t-forward
ln -s "$PWD/t-forward" /usr/local/bin/t-forward       # or anywhere on PATH
```

The container image is pulled automatically from
[Docker Hub](https://hub.docker.com/r/asimatasert/t-forward) (multi-arch:
amd64 + arm64) on first `up`. To build it locally instead, run
`./t-forward build` — or set `T_FORWARD_HUB_IMAGE=""` to always build.

### Image updates

A locally built image is labelled with a hash of its build inputs (`Dockerfile`
and `entrypoint.sh`). On `up`, the CLI compares it with the files next to the
script; after you update the repo and the hash differs, it prints one line
(`Image ... is out of date ... rebuilding`) and rebuilds before starting. When
nothing changed there is no rebuild and no extra delay. Notes:

- Tunnels that are already running keep using the old image until you restart
  them (`t-forward down NAME`, then `up`).
- An image without the label that was built locally before this check existed
  is treated as stale and rebuilt once.
- An image that was pulled from the registry (the default install) is current
  only while it is the same image as the local `asimatasert/t-forward:<CLI
  version>`; the check is two local `docker image inspect` calls, no network.
  After a CLI update to a newer version the old image is stale: the CLI prints
  one line (`Image ... belongs to another version ...`), pulls the new version
  and re-tags it. If the pull fails it builds locally when the repo files are
  next to the script, otherwise it warns and keeps the existing image.
- A failed check or refresh never blocks starting a tunnel: the CLI warns and
  starts with the existing image. `t-forward build` forces a local rebuild at any
  time.
- CLI versions 0.9.0 and 0.9.1 can do this check only with Docker 29 or newer.
  With an older Docker they keep using the old image without a message: update
  the CLI, or run `t-forward build` once.
- A custom `T_FORWARD_IMAGE` name follows the same rules: the CLI only ever
  creates that image itself (by `build` or by tagging the pulled image), so an
  unlabeled one is an old build or a pulled image and is refreshed as above.
  With `T_FORWARD_HUB_IMAGE=""` nothing is ever pulled.
- The only network access of this check is that `docker pull` of the published
  image; nothing is pushed.

### Verifying a release download

If you download the `t-forward` script or the `t-forward-web-linux-*` binaries
from a [release](https://github.com/Asimatasert/t-forward/releases) instead of
cloning, check them against the `SHA256SUMS` file attached to the same release
(releases published before it existed have none):

```sh
sha256sum -c --ignore-missing SHA256SUMS      # checks the files you downloaded
gh attestation verify t-forward-web-linux-amd64 --repo Asimatasert/t-forward
```

The second command checks the signed build provenance (needs the GitHub CLI).
Published assets are never replaced: re-running the release for an existing
tag does not overwrite them.

## Configure

One YAML file per tunnel in `~/.config/t-forward/conf.d/` — the file name is the
tunnel name (`conf.d/office.yaml` → `t-forward up office`). Files are read with
`yq` (**never sourced**, so values need no shell quoting); mode `600` is enforced.
Fully-commented templates live in [`examples/`](examples/).

```yaml
# vpn
name: Example VPN
type: vpn                     # vpn | ssh | local
tags: [example]
vpn:
  server: vpn.example.com:10443
  protocol: fortinet          # fortinet | gp | anyconnect | nc | pulse | f5 | array
  user: username1
  password: ""                # omit -> prompted; a wrong servercert makes the log print the real pin
  totp: false                 # true -> code prompted after the password is sent
  totp_secret: ""             # optional base32 secret -> code generated automatically
socks: 1080                   # optional SOCKS5 port ("any" = random free port)
hosts:                        # forwards grouped by host, each self-describing
  - ip: 10.0.0.20
    name: app server          # shown in the panel; optional
    tags: [db, web]           # optional
    forwards:
      - { remote: 22,   local: 2222, service: ssh, user: root }
      - { remote: 5432, local: any }             # local port auto-picked; service auto-detected
      - { remote: 8080, local: 0.0.0.0:8080 }    # bind on the LAN, not just localhost
```

```yaml
# ssh — optionally multi-hop via ProxyJump
name: DB via bastion
type: ssh
ssh:
  host: 10.0.0.30             # the host you land on; forwards resolve from here
  user: username1
  key: ~/.ssh/id_ed25519      # key auth (required when `jump` is set); omit for a password prompt
  # strict_host_key: true     # optional: refuse a never-seen host key (pre-seed known_hosts/<name>)
  jump: [10.0.0.10]           # ordered hops before `host`: you -> 10.0.0.10 -> 10.0.0.30
hosts:
  - { ip: 10.0.0.40, name: db, forwards: [ { remote: 5432, local: 5433, service: postgres } ] }
```

```yaml
# local — no tunnel; use host.docker.internal for services on this machine
name: LAN printer
type: local
hosts:
  - { ip: 192.0.2.77, forwards: [ { remote: 9100, local: 9100 } ] }
```

**Fields.** `remote` is the server's port; `local` is your localhost port — a
number, `any` for an auto-picked free port, or `BIND:PORT` (e.g. `0.0.0.0:8080`
to expose on the LAN). `service` is auto-detected from the remote port when
omitted (22→ssh, 80→http, 5432→postgres, …); `user` feeds the panel's
ready-to-run copy string. Optional `subnets:` and per-device labels are used by
the web panel (below). Full schema: [`docs/CONFIG_NOTES.md`](docs/CONFIG_NOTES.md).

## CLI usage

```sh
t-forward                 # interactive menu
t-forward up office       # bring up (by file name, list index, or unique substring)
t-forward up office prod  # several tunnels at once
t-forward status          # active tunnels + their published ports
t-forward list            # every configured tunnel and its state
t-forward down office     # tear one down
t-forward down all        # tear everything down
t-forward logs -f office  # follow a tunnel's logs
```

Ad-hoc, without any config file:

```sh
t-forward up --server vpn.example.com --user username1 --protocol gp \
  --forward 2222:10.0.0.5:22 --socks any
t-forward up --ssh-host bastion.example.com --ssh-user username1 \
  --ssh-key ~/.ssh/id_ed25519 --forward 5433:10.0.0.20:5432
t-forward up --type local --name printer --forward 9100:192.0.2.77:9100
```

**Shell completion.** Completes verbs and tunnel names (`up`/`down`/`code`/`logs`/`events`):

```sh
source <(t-forward completion bash)                 # bash — add to ~/.bashrc
t-forward completion zsh > "${fpath[1]}/_t-forward" # zsh — then restart the shell
```

## TOTP flow (vpn)

For `totp: true` VPNs the password is sent automatically; the CLI then waits:

```
Verification code for 'office' (arrives via SMS / mail / Telegram): _
```

Type the code when it lands (usually 10–30 s later) and press Enter — the tunnel
comes up and forwards start. If `totp_secret` is set, openconnect generates the
code itself and no prompt appears.

With the web daemon running, a code can also come from somewhere else, and no
secret is stored:

- **Telegram** — the bot asks you when a tunnel waits, you answer in the chat.
  See [Codes by Telegram](#codes-by-telegram).
- **Your phone** — an automation sends the SMS to `POST /totp/<name>`, as
  `{"code": "123456"}` or the whole message as `{"text": "…"}`. The
  [wiki](https://github.com/Asimatasert/t-forward/wiki) shows it step by step for
  the iPhone.
- **A mailbox or a command** — `vpn.totp_imap`, or `totp_command:` whose stdout
  supplies the code.

A **rejected password fails fast** with a clear error instead of hanging on the
code prompt — so a wrong credential never masquerades as “still waiting”.

## Connecting to awkward gateways (vpn)

Options that smooth over real-world gateways:

- **Certificate trust (openconnect).** By default the gateway certificate must be
  valid for a public CA, exactly like a browser: a self-signed or private-CA
  gateway is refused with an error that tells you what to set, and your password
  is never sent. For such a gateway, pick one:
  - `servercert: pin-sha256:...` — pin the certificate. This is enforced on every
    connect; a different certificate is refused. (A failed connect prints the pin
    the server presented, so you can copy it after checking it out of band.)
  - `tofu: true` — trust on first use: the first successful connect learns the
    gateway's pin and stores it in `~/.config/t-forward/pins/<name>` (outside the
    auth dir, mode 600). From then on that pin is enforced, so a changed
    certificate is **rejected** instead of silently re-trusted; delete the file to
    learn again. With `restart: true` the learned pin is also kept across the
    container's automatic restarts, so a reboot or crash never re-trusts a changed
    certificate. The very first connection cannot detect a man-in-the-middle, so
    use `servercert` where you can verify the pin first. Only meaningful for
    gateways with a self-signed/private certificate (a CA-signed one is verified
    normally and nothing is pinned).
- **GlobalProtect without secure renegotiation.** Some gateways do not confirm
  secure renegotiation (RFC 5746) to current OpenSSL versions, which then refuse
  the connection (`unsafe legacy renegotiation disabled`). With `protocol: gp`
  such a gateway is accepted, and renegotiation is switched off for every `gp`
  tunnel; there is nothing to configure. The certificate check, TLS versions and
  ciphers do not change, and the other protocols still refuse such a gateway.
  The remaining risk: if the gateway really lacks this protection, an attacker on
  the path can put data of his own in front of your session (CVE-2009-3555), and
  a certificate pin does not prevent that. Only an update of the gateway does.
- **`no_dtls: true`** → tunnel over TLS only. Some gateways complete the DTLS
  (UDP) handshake but then black-hole the tunnel, stalling the connection; this
  skips UDP entirely.

## Unattended / server mode

`t-forward up office --restart` (or `restart: true` in the conf) sets the
container's restart policy to `unless-stopped`: the tunnel reconnects by itself
after a crash, a drop, or a host reboot, and published ports stay stable (`any`
ports are resolved to fixed free ports up front). Credentials are kept in the
private auth dir so the container can re-authenticate; `t-forward down` removes
them. Not allowed for manual-TOTP VPNs — unattended reconnection needs
`totp_secret` (or no TOTP).

## Web panel

An optional, self-contained Go daemon (`web/`, **stdlib only**) serves a live
control panel over Server-Sent Events. It drives this same CLI and reads Docker
state — no database, no framework.

```sh
cd web && go build -o t-forward-web .
TF_WEB_TOKEN=$(openssl rand -hex 24) ./t-forward-web --addr 127.0.0.1:8787
# open http://127.0.0.1:8787/?token=<the token above>
```

Flags: `--addr` (bind address), `--token-file <path>` (read the token from a
file), `--config-dir`, `--tf <path to CLI>`, `--no-auth` (disable the token
check — only on a trusted private bind). The token may also come from the
`TF_WEB_TOKEN` env var; if none is given a random one is printed at startup.
Unauthenticated liveness probing is available at `GET /healthz` (`200 ok`) for
systemd or uptime monitoring. The build version can be checked at `GET /version`
(requires authentication).

VPN, SSH, and local tunnels can be started and stopped from their tunnel or
host detail panels, including SSH tunnels nested under a jump host. Host actions
control the whole tunnel; **Tunnel details** opens its status and connection view.

The panel has four views. They share the search box (`/` focuses
it), which finds tunnels, hosts, IPs, ports, tags, places and notes, and the detail
pane on the right (a drawer on small screens).

**Map**: your tunnels, and behind each one the networks with their hosts and
ports.
- the chevron on the left folds a tunnel, one of its networks, or the groups at
  the end to a single line, **Collapse all** does it for everything the filters
  show. The line still says what is inside, which ports do not answer and
  whether a code is needed. Every browser remembers its own state; a search
  shows its matches either way;
- the **clients** button in the bar lists the programs and devices that use the
  tunnels right now;
- every port is a button: a click copies the ready-made connection string
  (`ssh -p … user@host`, `psql …`, `redis-cli …`), the arrow next to it opens
  http/vnc/rdp addresses;
- moving dots and a sparkline per tunnel show the real throughput
  (`docker stats`); a port or host that does not answer turns red;
- a tunnel that waits for a verification code asks for it on its own card, a
  failed one offers a retry;
- idle tunnels and single-port relays are collected in compact groups;
- an ssh tunnel that rides another tunnel's forward is drawn inside that
  network, under the host it jumps from; a multi-hop ssh route is spelled out
  above its hosts;
- scrolling scrolls, pinch or `ctrl`+wheel zooms, dragging pans. **Arrange**
  lets you move the boxes by hand; the result is saved **server-side** and looks
  the same on every machine, **Reset layout** drops it. (A layout made with
  0.9.3 or older is not applied to the new map, but stays in the file.)

**Tree**: the same tunnels as an outline with columns for the far side and the
local port. A search opens what it finds and hides the rest. Keyboard: arrow
keys move and fold, `Enter` selects, `c` copies.

Both show the tunnels by state (connected, needs attention, idle), type and tag.
**Needs attention** means: waits for a code, failed, or has a port that does not
answer.
Names, notes and tags can be edited in the detail pane and are written safely
back to the YAML. The **Events** bar at the bottom opens into a filterable
console (connections, tunnels, auth, errors).

**LAN** — network discovery. Point [`scan.yaml`](examples/scan.example.yaml) at
one or more interfaces and the daemon uses `nmap` to map reachable devices and
their open ports, on an interval, cached (memory + a JSON file, optionally
Redis via `redis-cli`). Features:
- root scan (ARP + SYN, fast, resolves MACs) when a `NOPASSWD` sudoers entry for
  nmap exists, otherwise an unprivileged connect-scan — no root required. Be
  aware that `NOPASSWD: nmap` is **root-equivalent** (`nmap --script` /
  `--interactive` run arbitrary commands), so anyone who controls the daemon's
  user gets root. Only grant it on a dedicated, single-purpose host; the
  default connect-scan needs nothing;
- an address map per interface, port and forward filters, sorting; scan events in
  the console;
- per-device **name/tags**, keyed by a stable identity (MAC when known, else IP),
  persisted and re-applied on every scan;
- one-click **forward** of any discovered open port to localhost (spins up an
  `any`-port `local` relay), per-port or all-at-once;
- per-adapter rescan that updates one interface in place.

**Inventory**: a list of every machine and device you know. It needs no tunnel,
so the panel is also useful as nothing but an inventory.
- LAN devices and the hosts behind your tunnels are listed by themselves; add
  anything else by hand: a switch, a disk in a drawer, a web page;
- every entry can have a kind, a place (rack, room, site) and a note; the kind of
  a discovered entry is guessed from its ports and name until you set it;
- an entry with details stays in the list, marked "Not seen any more", when its
  tunnel is deleted or a scan does not find it;
- filter by source and kind, group by source, kind or place, fold the groups you
  do not need, save the list as CSV.

Items are stored in `inventory.json` next to `conf.d/` (mode `600`, readable JSON;
an item you type in by hand needs no `id`). Changes need the admin PIN once one is
set. **It is plain text: do not keep passwords in it.** There is no field for them
on purpose. `GET /inventory` returns the list, `POST /inventory` takes
`{"item": {…}}` to add or replace and `{"remove": "<id>"}` to delete.

### Codes by Telegram

When a tunnel waits for a verification code, a Telegram bot can ask you for it.
Your phone does not need to reach the panel, and the daemon needs no public
address: it fetches the messages itself.

1. Create a bot with [@BotFather](https://t.me/BotFather) (`/newbot`) and save its
   token under **Settings → Telegram** in the panel. Use a bot of its own for
   t-forward, because Telegram gives the messages of a bot to one program only.
2. Press **Connect my Telegram**, open the link and press **Start**. The link works
   once and for 10 minutes.
3. Start a tunnel that needs a code. The bot asks; answer with the code or paste the
   whole message it came in.

What to know:

- It is off until somebody is connected, and passing on a code is all it can do.
- Only the private chat of a connected person counts. Groups and strangers are
  ignored without an answer.
- A code is used only for a tunnel the bot has asked about, and only when it was
  sent after the question. When it is not clear which tunnel or which number is
  meant, the bot asks back instead of trying, because gateways lock accounts after
  a few wrong codes. With several tunnels waiting, reply to the right question or
  write `office 123456`.
- A tunnel with `totp_imap` or `totp_command` is asked about only after that source
  has failed.
- The code passes through Telegram's servers, and a bot chat is not end-to-end
  encrypted. It is a one-time code, but if your rules forbid that, use the panel or
  the webhook.

## Architecture

Two planes. A **control plane** — the `t-forward` bash CLI (and the optional Go
web daemon) — that only ever talks to Docker and `yq`; and a **data plane** —
one container per tunnel — that holds the actual tunnel and the forwards. The
control plane keeps no state of its own: **state _is_ Docker**.

### Connection flow

What `t-forward up office` actually does, start to finish:

```mermaid
flowchart TD
    A["t-forward up office"] --> B["① read office.yaml (yq)<br/>write creds → /auth (tmpdir 700;<br/>password / totp_secret / ssh_key each 600)"]
    B --> C["② docker run tf-office<br/>own network · NET_ADMIN + /dev/net/tun (vpn only; ssh/local run as uid 10001, no caps)<br/>-v /auth · -p host:port · non-secret env only"]
    C --> D["③ entrypoint: openconnect<br/>← password over a stdin FIFO (never in ps/env)"]
    D --> E{"totp?"}
    E -- "no" --> G["④ tun0 comes up"]
    E -- "yes" --> F["drop /auth/awaiting_code, wait for the code<br/>(auto from secret · SMS / mail typed in panel or CLI)"]
    F -- "code fed" --> G
    G --> H["⑤ start forwards (socat on eth0 / ssh -L)<br/>+ optional SOCKS5"]
    H --> I["⑥ wipe /auth · drop the ready marker"]
    I --> J(["office is up — reach services at host:port"])
    D -. "credentials rejected" .-> X["abort with a clear error<br/>(never hangs at the code prompt)"]
```

`down` is just `docker rm -f tf-office` — the network namespace (routes, `tun0`,
listeners) dies with the container, so there is nothing to unwind.

### The data path

Each tunnel is one container (`tf-<name>`) on its own Docker network. Inside it,
the tunnel comes up and a small relay publishes each service on a host port:

```mermaid
flowchart LR
    you["you"] -->|"host:2222 (published)"| socat
    subgraph tf["tf-office · own network namespace"]
        socat["socat :10001<br/>(or ssh -N -L)"] --> oc["openconnect<br/>tun0"]
    end
    oc -->|"VPN"| gw["vpn.example.com"]
    gw --> target["10.0.0.20:22"]
```

- **vpn** — `openconnect` (fortinet/gp/anyconnect/…) on `tun0`; `socat` listeners
  forward each `host:port → tun0 → remote`.
- **ssh** — `ssh -N` with native `-L` forwards / `-D` SOCKS, optionally through a
  multi-hop `ProxyJump` chain.
- **local** — no tunnel; plain `socat` relays (pin a LAN/remote host:port to a
  stable local port).

Listeners bind the container's `eth0` address (the Docker-published side)
**only**. Linux would still deliver a packet for that address when it arrives
through the tunnel, and the container's network namespace routes packets
(`ip_forward=1`), so a `vpn` container loads an nftables filter before the
tunnel starts:

- replies to connections the container opened itself are accepted (connection
  tracking), together with the ICMP errors related to them (path-MTU discovery,
  unreachables), so the tunnel's own traffic is not affected; no other kind of
  related packet is accepted from the tunnel side;
- anything else addressed to the `eth0` address is dropped unless it came in on
  `eth0` (for IPsec, which has no tunnel interface: unless it came in outside
  the IPsec tunnel);
- nothing is forwarded: packets from the tunnel for other hosts on the Docker
  side are dropped.

The far side of a tunnel can therefore neither open a connection to a forward or
the SOCKS proxy nor send packets through the container. If the filter cannot be
loaded the container refuses to start (see [Requirements](#requirements)). A host
whose kernel cannot load the filter therefore cannot run `vpn` tunnels at all,
and there is deliberately no option to run without it; `ssh` and `local` tunnels
are not affected. The
filter ships in the image. A locally built image from before the filter existed
is rebuilt automatically on the next `up` (see
[Image updates](#image-updates)); tunnels that are already running keep the old
image until you restart them. The
host port is `127.0.0.1` by default, or `T_FORWARD_BIND` (e.g. a Tailscale IP)
to share forwards on a trusted network.

Answers from the listeners leave through `eth0` again, whatever routes the
gateway pushes. With a full-tunnel gateway (one that pushes a default route) they
would otherwise follow that route into the tunnel: a client on another machine
would never get a reply, and the far side would receive the stray packets. An
openconnect tunnel therefore sends packets from the listener ports through a
routing table that holds only the `eth0` routes. The routing rules match on the
port, which needs Linux ≥ 4.17 on the Docker host.

### The auth bridge

Credentials never sit on the host command line or in the container's env. `up`
writes them into a private `700` tmpdir mounted at `/auth` (`password`,
`totp_secret`, or an `ssh_key`, each `600`). The entrypoint feeds the password to
openconnect over a stdin **FIFO** (so it never appears in `ps`), handles the TOTP
code (auto from a secret, or waits for the host to drop `/auth/code`), then —
once the tunnel is up — **wipes `/auth`** and drops a `ready` marker the CLI
waits on. Only non-secret operands (`VPN_SERVER`, `VPN_USER`, the public
`SERVERCERT` pin, `FORWARDS`, …) are passed as env.

openconnect's own output goes through a filter before it reaches the container
log (`t-forward logs`, the panel): the value of every `key=value` whose key names
a cookie, token, secret or password, and AnyConnect's `webvpn` cookie, is shown as
`<redacted>`. A GlobalProtect login, for example, prints its
`portal-userauthcookie`, which can log in again without the password or the code.
Lines written before this change stay in the log of a running container until it
is recreated.

### State = Docker

There is no database and no daemon-of-record. A tunnel’s existence, status and
metadata live in the `tf-<name>` container and its labels, so `status`, `logs`
and `down` are thin wrappers over `docker ps` / `logs` / `rm -f`, and a crash or
reboot leaves nothing to reconcile. `up --restart` sets `unless-stopped` so the
container reconnects itself.

### The web daemon (optional)

A dependency-free Go binary (`web/`) that **reconciles**, never owns: it reads
the same YAML (via `yq -o=json`, never sourcing it) and live `docker ps/stats/
logs`, streams them to the panel over SSE (with a `/state` + `/evlog` polling
fallback for proxies that buffer SSE), and turns panel clicks into the same CLI
verbs. Config edits go through `yq -i` with values passed **only** as environment
variables — so a crafted value can't inject yq/shell syntax — and never touch the
credential keys. It binds loopback with a token by default; `--no-auth` is for a
trusted private bind (e.g. a tailnet IP), still behind a Host-header /
cross-site / JSON-only guard.

## Privileges

The image runs as an unprivileged user (`tforward`, uid/gid `10001`) by default.
What each tunnel type gets from the CLI:

| type | situation | container user | capabilities / devices |
|---|---|---|---|
| `ssh`, `local` | normal host user | `10001:10001` + host gid | none (`--cap-drop=ALL`, `no-new-privileges`) |
| `ssh`, `local` | host user is root (gid 0) or rootless Docker | root (`--user 0`) | none (`--cap-drop=ALL`, `no-new-privileges`) |
| `ssh`, `local` | image built before this change (no `USER`) | root (`--user 0`) | `NET_ADMIN` + `/dev/net/tun` (old behaviour; run `t-forward build`) |
| `vpn` (openconnect, strongSwan) | any | root (`--user 0`) | `NET_ADMIN` + `/dev/net/tun` |

`vpn` must stay root: openconnect/charon create `tun0` or XFRM state and install
routes. If you start the image by hand for a vpn tunnel, pass
`--user 0 --cap-add NET_ADMIN --device /dev/net/tun`; without them the entrypoint
stops with a clear error. Root exists only inside that container (own network
namespace), never on the host.

For `ssh`/`local` the host auth dir (`$STATE_DIR/auth-<name>`) is shared with the
container user through the host user's primary group (`--group-add`; dir `770`,
files `660`). The entrypoint works from a private `0600` copy of the ssh key.
The ssh `known_hosts` is seeded from `~/.config/t-forward/known_hosts/<name>`
(outside the auth dir, so it survives every `up`) and saved back once the tunnel
is up; a host key accepted once is therefore verified on every later connect,
`--restart` restarts included. `$STATE_DIR` itself stays `700`.

**Rootless Docker:** container uids are remapped to sub-ids, so neither uid
`10001` nor the host gid reaches the host-owned auth dir. The CLI detects this
(`docker info` security options contain `rootless`) and runs `ssh`/`local` as
container root instead - still with all capabilities dropped. (Not verified on a
real rootless daemon.) `userns-remap` is **not supported** (it was not on `main`
either): the CLI also takes the root path when it sees `userns`, but this is
untested and the host-owned auth dir may still be unreadable there.

A CLI and an image from different sides of this change can still be mixed:

- this CLI + an older image: falls back to the root behaviour above.
- an older CLI + this image: the old CLI passes no `--user`, so `ssh`/`local`
  start as uid `10001` with `NET_ADMIN` and `/dev/net/tun` and no `--group-add`.
  On Linux this can stop with "/auth is missing or not writable" until the CLI
  is updated.

Update the CLI; a locally built image is then rebuilt automatically on the next `up`
(`t-forward build` does it explicitly; a pulled image is re-pulled for the new version).

## Security notes

- The web daemon is meant to bind a **trusted address** (localhost, or a private
  overlay like a Tailscale IP) and is protected by a bearer token; it has **no
  TLS** and the token can appear in a URL, so never expose it on a public
  interface or behind a logging proxy. `--no-auth` removes the token entirely —
  only use it on a private bind where everyone who can reach it is trusted.
- **Server identity is verified, not assumed.** openconnect refuses a
  certificate that is not valid for a public CA unless you pin it
  (`vpn.servercert`) or opt in to a persistent trust-on-first-use pin
  (`vpn.tofu`, see [Connecting to awkward gateways](#connecting-to-awkward-gateways-vpn)).
  ssh remembers a server's host key across connects in
  `~/.config/t-forward/known_hosts/<name>`: it is trusted only the first time it
  is ever seen and a *changed* key is refused (`ssh.strict_host_key: true` also
  refuses the first-seen key until you add it yourself).
- Don't pass secrets as `--password PW` / `--totp-secret S`: they show up in `ps`
  and shell history. Use `--password-file PATH`, `--password-stdin` or
  `--totp-secret-file PATH`, or keep them in the (mode `600`) config.
- Configs hold plaintext credentials; they are kept at mode `600` and the
  `.gitignore` excludes real config directories. Keep them out of version control.
- **Credentials inside the container.** The mounted auth dir files (`password`,
  `psk`, `totp_secret`, `ssh_key`, `code`) are removed as soon as they are
  consumed and again on every exit path (failed start, `docker stop`, tunnel
  ended), unless a restart policy (`--restart`) needs them to reconnect. For
  `protocol: ipsec` strongSwan reads its credentials from `/etc/ipsec.secrets`
  inside the container (mode `0600`, root only; the PSK and the XAuth
  password). That file has to exist while the tunnel runs, so it stays until the
  container process ends and is then removed; it is rewritten on every start. A
  TOTP seed is handed to the code generator on stdin, never on a command line.
- Panel config edits are whitelisted and injection-safe, and never modify the
  password / servercert / totp_secret / ssh key.
- The admin PIN (settings / config writes) must be at least 6 characters. It is
  stored as a salted PBKDF2 hash, unlocking issues a random 8-hour session
  (never the PIN itself in the cookie), and repeated wrong PINs lock the unlock
  endpoint out with an increasing delay. The delay is tracked per client
  address (the peer address of the connection; `X-Forwarded-For` and similar
  headers are ignored, IPv6 peers are grouped by /64), so one client guessing
  cannot lock the operator out from another address. A global ceiling of 50
  consecutive failures across all clients still locks everyone out, with the
  same growing delay. Behind a reverse proxy, or on a loopback bind, all callers
  share the proxy's (or loopback) address and therefore one counter. Replacing an existing PIN also needs
  the current one (`currentPin` in the `POST /settings` body; the panel has a
  "Current PIN" field), so a live session alone cannot take the PIN over; a
  wrong current PIN counts towards the same lockout. Setting the first PIN is
  unchanged. Hashes written by older versions are
  upgraded on the next successful unlock. Only a missing `settings.json` counts
  as "no PIN set yet": if the file exists but cannot be read or parsed, the
  panel refuses every PIN-protected action (HTTP 503) and will not set a new
  PIN until you repair or restore the file; the daemon log says why.
- The panel's browser session is a cookie **plus** a key held in the panel's own
  origin storage and sent as a request header. Cookies are scoped by host, not
  by port, so the browser also sends the daemon's cookies to every forwarded
  HTTP service you open on the same hostname; a cookie alone therefore
  cannot call the API or start a session (it only gets the static panel page
  from `GET /`, without key or data), and no cookie carries the daemon token.
  Sessions survive a daemon restart only with a fixed token (`TF_WEB_TOKEN` or
  `--token-file`); a token generated at startup signs every browser out when
  the daemon restarts. The key is
  readable by script in the panel origin, and key plus cookie replayed outside
  the browser is a valid session that does not expire until the token is
  rotated. See [web/README.md](web/README.md).
- **Upgrading from v0.8.0 or earlier:** those versions stored the daemon token
  itself in a cookie, so it was sent to every forwarded HTTP service opened on
  the same hostname. If you run the panel with a fixed token (`TF_WEB_TOKEN` or
  `--token-file`), rotate it after upgrading, then open the panel once through
  its `/?token=` link.
- The local SOCKS5 proxy (`socks:`) has no authentication and is published on
  `127.0.0.1`: every user/process on that host can use it to reach the tunnel's
  network. Fine on a single-user workstation; on a shared host, don't enable it.
- Whoever can start containers (Docker socket access) is effectively root on the
  host, and so is the web daemon's user. Run the daemon as a dedicated account
  and treat its compromise as a host compromise.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to
build, test, and open a PR. Good places to start:

- [`good first issue`](https://github.com/Asimatasert/t-forward/labels/good%20first%20issue)
  — small, self-contained tasks.
- [`help wanted`](https://github.com/Asimatasert/t-forward/labels/help%20wanted)
  — larger items on the roadmap.

Have a question or an idea? Open a
[Discussion](https://github.com/Asimatasert/t-forward/discussions). Found a
security issue? See [SECURITY.md](SECURITY.md).

## Use Cases

T-Forward is designed for managing multiple VPN connections and network tunnels from a centralized environment.

Common use cases include:

- Managing multiple VPN connections simultaneously.
- Connecting to multiple remote networks through isolated VPN environments.
- Running multiple VPN tunnels on a single server.
- Managing SSH tunnels and SOCKS5 proxies.
- Building multi-VPN gateway infrastructures.
- Centralized VPN and tunnel management.
- Preventing routing and DNS conflicts between multiple VPN connections.

## Why T-Forward?

Unlike traditional VPN server solutions that primarily focus on providing VPN access to users, T-Forward focuses on managing multiple VPN connections simultaneously.

Its container-based architecture helps isolate VPN connections and provides centralized management for multiple tunnels.

## Project Categories

- Multi-VPN Management
- VPN Orchestration
- VPN Gateway
- Multi-Tunnel Management
- SSH Tunnel Management
- SOCKS5 Proxy Management
- Network Isolation

## Keywords

Multi-VPN, VPN Management, VPN Orchestration, Docker VPN, VPN Gateway, Multiple VPN Connections, SSH Tunnels, SOCKS5 Proxy, Network Isolation.

## License

[MIT](LICENSE)
