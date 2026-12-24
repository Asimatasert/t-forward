# Changelog

Notable changes to t-forward. Notes for 0.9.3 and earlier are on the
[releases page](https://github.com/Asimatasert/t-forward/releases).

## 0.9.4 - 2026-12-24

### Security

- CLI: the file that hands a verification code to the tunnel container is now
  created fresh on every hand-off. Update if you use tunnels that ask for a
  verification code. (#83)

### Changed

- Tunnel image: a `protocol: gp` tunnel logs one line per start about the
  relaxed secure renegotiation check, and the README describes the remaining
  risk. (#82)
