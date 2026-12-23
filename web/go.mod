module t-forward-web

go 1.26

// Standard-library patch floor: go1.26.9/1.26.10/1.26.11/1.26.12 fix stdlib
// vulnerabilities reachable from the daemon (net/textproto, crypto/x509,
// net/http incl. GO-2026-6859, ...).
toolchain go1.26.12
