# AGENTS.md

Non-obvious invariants and Snap packaging gotchas for `https-forward`.

## Snap Confinement & Privilege Dropping

- The Snap daemon runs with `confinement: strict` and `system-usernames: snap_daemon: shared`. It starts as `root`, binds HTTP/HTTPS ports, then drops privileges to `snap_daemon` via `syscall.Setgroups(nil)` / `Setgid` / `Setuid` (`setcap` is not supported in Snaps).
- Snap's AppArmor profile grants `CAP_CHOWN` / `CAP_SETUID` / `CAP_SETGID`, **not** `CAP_DAC_OVERRIDE`. As `root`, `https-forward` cannot traverse or `mkdir` inside a `0700 snap_daemon`-owned directory without temporarily `os.Chown(dir, 0, 0)` first.
- Keep `prepareCacheDir` recursively owning `$SNAP_DATA/cache` to `snap_daemon`, and always create CA subdirectories (like `cache/gts`) **after** `dropPrivileges`.
- Config is read at startup as `root` before dropping privileges so `0600 root:root` config files still load cleanly; `SIGHUP` reloads must log errors and keep serving instead of crashing.

## Certificate & Privacy Invariants

- **Per-CA cache layout:** Default `-ca=letsencrypt` uses `$SNAP_DATA/cache` (`acme_account+key`), while non-default CAs (`gts`, `letsencrypt-staging`) use isolated subdirectories (`cache/gts`, `cache/le-staging`) so account keys and certs don't mix across CAs.
- **Wildcard fail-closed:** Entries under `*.domain` (suffix group or inline `*.domain target`) use ACME `dns-persist-01` and **must fail closed** in both `GetCertificate` and `hostPolicy`—never fall back to `http-01` / `tls-alpn-01`, which would leak private subdomains to public Certificate Transparency logs.
- **Single-level wildcards only:** Multi-level prefixes (e.g. `foo.bar`) under a `*.domain` suffix must warn and be skipped/unhandled. When `-wildcard-fallback` is enabled (default `false`), unmatched single-level hosts under any configured `*.domain` wildcard zone serve the fallback page/404 using the wildcard cert so TLS handshakes don't reveal which subdomains exist.
- **GTS registration:** Google Trust Services (`-ca=gts`) requires `-email`, `-eab-kid`, and `-eab-hmac` on initial account registration only; subsequent restarts reuse the cached `acme_account+key` without EAB.
- **Snap options:** All runtime flags supported in Snap must be listed in `snapConfigKeys` (`sys.go`); `snap/hooks/configure` restarts the daemon when `snap set` changes options.

## Build, Test & Release

- Run `gofmt -s -w .`, `go vet ./...`, and `go test -count=1 ./...`.
- Commit changes **before** building a Snap—`snap/snapcraft.yaml` derives the Snap version from `git rev-parse --short HEAD` (`0+git.<sha>`).
- Build locally with `snapcraft pack --destructive-mode` (uses the host Go toolchain without LXD), then remove the generated `parts/`, `stage/`, and `prime/` directories (`*.snap` is gitignored).
- Test locally with `sudo snap install --dangerous ./https-forward_*.snap` and verify via `sudo journalctl -u snap.https-forward.https-forward -n 30 --no-pager`.
