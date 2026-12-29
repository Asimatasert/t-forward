# Changelog

Notable changes to t-forward. Notes for 0.9.3 and earlier are on the
[releases page](https://github.com/Asimatasert/t-forward/releases).

## 0.11.1 - 2026-12-29

### Changed

- Panel: folded tunnels on the map line up in columns: name, counts, trouble,
  state with its buttons, rates, switch. Ports that do not answer are named by
  their service instead of the note of the forward. (#100)

### Security

- CLI: the ssh host keys of a tunnel are kept only when the file the container
  leaves holds host keys and nothing else. (#96)

## 0.11.0 - 2026-12-24

### Added

- Panel: a Telegram bot can ask you for the verification code of a waiting tunnel
  and pass your answer on. Off until you connect yourself with a one-time link.
  When the tunnel or the code is not certain it asks back and tries nothing.
  (#91, #93, #94)
- `POST /totp/<name>` takes the whole SMS as `{"text": "…"}` and finds the code in
  it, so a phone automation needs a single step. A text in which something else
  could be the code too is refused. (#91, #93, #94)

### Security

- Image: session cookies and tokens that openconnect prints during the login, for
  example `portal-userauthcookie` of GlobalProtect, are masked in the container
  log. A tunnel gets this with the new image and a fresh `up`; lines already in
  the log of a running container stay there. (#89, #90, #92)

## 0.10.0 - 2026-12-24

0.9.4 was prepared but never published; its two changes (#82, #83) are part of
this release.

### Added

- Panel: an Inventory view that lists LAN devices, the hosts behind your tunnels
  and items added by hand, with a kind, a place and a note for each, and a CSV
  export. It needs no tunnel. Stored in `inventory.json`, served at
  `/inventory`. (#86)
- Panel: tunnels, networks and groups fold to a single line that still names the
  ports that do not answer. (#87)

### Security

- CLI: the file that hands a verification code to the tunnel container is now
  created fresh on every hand-off. Update if you use tunnels that ask for a
  verification code. (#83)

### Changed

- Panel: the Map, Tree and LAN views are new. A click on a port copies its
  connection string, the panel works on a phone, and "Needs attention" also
  covers ports that do not answer. A map layout made by hand with an older
  version is not applied; its entries stay in the file. (#85, #87)
- Tunnel image: a `protocol: gp` tunnel logs one line per start about the
  relaxed secure renegotiation check, and the README describes the remaining
  risk. (#82)
