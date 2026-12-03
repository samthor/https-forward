[![https-forward](https://snapcraft.io//https-forward/badge.svg)](https://snapcraft.io/https-forward)
[![https-forward](https://snapcraft.io//https-forward/trending.svg?name=0)](https://snapcraft.io/https-forward)

(Watch [a video about https-forward](https://www.youtube.com/watch?v=CL0fC1hD54M)!)

Provides a forwarding HTTPS server which transparently fetches and caches certificates [via Let's Encrypt](https://godoc.org/golang.org/x/crypto/acme/autocert).
This must run on 443 and 80 (http:// just forwards to https://, no forwarding happens unencrypted) and can't coexist with any other web server on your machine.

## Why

This is so you can host random and long-lived services publicly on the internet—perfect for _other_ services which are served on http://, don't care about certificates or HTTPS at all, and might be provided by Node or Go on a random high port (e.g., some dumb service running on `localhost:8080`).

**Note!** This doesn't magic up domain names.
You would use this service only if you're able to point DNS records to the IP address of a machine you're running this on, and that the machine is able to handle incoming requests on port 443 and 80 (e.g., on a home network, you'd have to set up port forwarding on your router).

## Install

⚠️ You should probably install this via [Snap](https://snapcraft.io/https-forward) if you're using Ubuntu or something like it.

Otherwise, you can build the Go binary and see `--help` for flags.
You _should_ restrict the binary's permissions or run it as `nobody` with a `setcap` configuration that lets it listen on low ports.

## Configuration

If you're using Snap, the configuration file is at `/var/snap/https-forward/common/config` (which is empty after install).
Otherwise, the default configuration is read at `/etc/https-forward`.

Either way, it should be authored like this:

    # hostname            forward-to                      optional-basic-auth
    host.example.com      localhost:8080
    blah.example.com      192.168.86.24:7999              user:pass
    user-only.example.com localhost:9002                  user       # accepts any password

    # Redirects (start forward-to with https:// or http://)
    old.example.com       https://new.example.com                    # preserves path & query
    docs.example.com      https://github.com/samthor/https-forward   # redirects to fixed URL
   
    # Specify host with '.' to suffix all following (per-host certificates)
    .example.com
    test                  localhost:9000
    under-example         any-hostname-here.com:9000
    *                     localhost:9003             # catch-all glob using per-host certs

    # Specify host with '*.' to suffix all following using a wildcard certificate (via dns-persist-01)
    *.private.example.com
    secret-app            localhost:8096
    *                     localhost:9001

    # Clear the current suffix with a single "." (otherwise below would be "*.example.com.example.com")
    .

    # Inline '*.domain' rules also use a wildcard cert; partial globs ('?'/'*') use per-host certs
    *.other.example.com   localhost:9000
    test-v?*.example.com  localhost:9999    # matches "test-v1", "test-v100", but NOT "test-v" or "test-vx-123"

    # serves a blank dummy page (but generate https cert, perhaps as a placeholder)
    serves-nothing.example.com

(example.com used above purely as an _example_.
You'd replace it with a domain name you controlled, preferably with a [wildcard DNS](https://en.wikipedia.org/wiki/Wildcard_DNS_record) record like `*.example.com`.)

Restart or send `SIGHUP` to the binary to reread the config file.

## Snap Options & Custom Ports

When installed via Snap, you can configure flags using `sudo snap set https-forward`:

```bash
sudo snap set https-forward http-port=":80" https-port=":443"
sudo snap set https-forward log="true" email="you@example.com"
sudo snap set https-forward ca="gts" eab-kid="<kid>" eab-hmac="<b64-hmac>"
```

## Wildcard Certificates (`*.example.com`) & Google Trust Services (`dns-persist-01`)

By default (`-ca=letsencrypt`), `https-forward` uses Let's Encrypt with per-host `http-01` / `tls-alpn-01` certificates. Because public CAs log issued certificates to public **Certificate Transparency (CT) logs**, individual subdomains (`secret.example.com`) become publicly visible.

To obtain a single **wildcard certificate** (`*.example.com`) without exposing DNS API keys or running a DNS server, `https-forward` supports the ACME **`dns-persist-01`** challenge using a single static DNS `TXT` record. **Google Trust Services (`-ca=gts`)** is free and supports `dns-persist-01` in production today (Let's Encrypt can also be tested via `-ca=letsencrypt-staging`, and will work automatically once enabled in Let's Encrypt production).

### Setup Steps (Google Trust Services)

1. **Generate one-time free EAB credentials** in Google Cloud:
   ```bash
   gcloud services enable publicca.googleapis.com
   gcloud publicca external-account-keys create
   ```
2. **Switch `https-forward` to GTS** (via Snap or CLI flags; GTS requires a contact `email` on initial registration):
   ```bash
   sudo snap set https-forward ca=gts email="you@example.com" eab-kid="<keyId>" eab-hmac="<b64MacKey>"
   ```
   *(After initial account registration succeeds, the GTS account key is saved in cache and `eab-kid`/`eab-hmac` are no longer needed for renewals and can be unset via `sudo snap unset https-forward eab-kid eab-hmac`.)*
3. **Add a `*.domain` wildcard suffix group (or inline `*.domain target` rule)** in `/var/snap/https-forward/common/config`:
   ```text
   *.example.com
   jellyfin    localhost:8096
   *           localhost:9000
   ```
   - Multi-level hostnames (like `foo.bar` under `*.example.com`) are invalid for single-level wildcards and will be warned and skipped.
   - Pass `-wildcard-fallback` (or `sudo snap set https-forward wildcard-fallback=true`) to also serve the fallback page / `404` over the wildcard cert for any unmatched single-level subdomain under a configured `*.example.com` zone (e.g., `anything.example.com`) so probing doesn't reveal which subdomains are active.
   - To match arbitrary subdomains with *per-host* `http-01` certs instead of a wildcard cert, place `* localhost:9000` under a `.example.com` suffix (without `*.`).
   - Wildcard entries fail closed if `dns-persist-01` fails, so private subdomains are never leaked to CT logs via `http-01`.
4. **Restart and copy the required static DNS `TXT` record from the logs:**
   ```bash
   sudo snap restart https-forward
   sudo journalctl -u snap.https-forward.https-forward -n 30 --no-pager
   ```
   `https-forward` will log the exact static DNS record you need to create once in your DNS provider:
   ```text
   _validation-persist.example.com.  IN  TXT  "pki.goog; accounturi=https://dv.acme-v02.api.pki.goog/account/<id>; policy=wildcard"
   ```
   **Note:** Initial HTTPS requests to `*.example.com` will fail until this `TXT` record has been created and propagated to your authoritative DNS servers (there is a 30-second retry cooldown after a failed attempt).

## Notes

If incoming HTTPS requests take a long time and then fail, Let's Encrypt might have throttled you.
Unfortunately, the `autocert` client in Go isn't very verbose about this.
This happens on a per-domain basis (rather than say, from your client IP), so just try a new domain (even a subdomain).

This service only forwards _to_ `http://` hosts, not secure hosts.

## Release Instructions

Follow the guide for [Go applications](https://snapcraft.io/docs/go-applications).
Run `snapcraft` and it will probably just build.

