[![https-forward](https://snapcraft.io//https-forward/badge.svg)](https://snapcraft.io/https-forward)
[![https-forward](https://snapcraft.io//https-forward/trending.svg?name=0)](https://snapcraft.io/https-forward)

(Watch [a video about https-forward](https://www.youtube.com/watch?v=CL0fC1hD54M)!)

Provides a forwarding HTTPS server which transparently fetches and caches certificates through ACME.
This supports [Let's Encrypt](https://letsencrypt.org/) as well as [Google Trust Services](https://pki.goog/).

This requires that you can surface https-forward on ports 443 and 80.
You can either host this directly (e.g., via `setcap`) or port forward to a safe high port.

## Why

This is so you can host random and long-lived services publicly on the internet—perfect for _other_ services which are served on http://, don't care about certificates or HTTPS at all, and might be provided by Node or Go on a random high port (e.g., some dumb service running on `localhost:8080`).

There are a lot of ways to solve this problem, but https-forward is a relatively simple one.
It support installing via [Snap](https://snapcraft.io/https-forward) on Ubuntu, and supports wildcard certificates (with GTS) to avoid showing up in the Certificate Transparency log, which is a good place for nefarious people to find hostnames to attack.

**Note!** This doesn't magic up domain names.
You would use this service only if you're able to point DNS records to the IP address of a machine you're running this on, and that the machine is able to handle incoming requests on port 443 and 80.

## Install

⚠️ You should probably install this via [Snap](https://snapcraft.io/https-forward) if you're using Ubuntu or something like it.

Otherwise, you can build the Go binary and see `--help` for flags.
You _should_ restrict the binary's permissions or run it as `nobody` with a `setcap` configuration that lets it listen on low ports.

## Configuration

If you're using Snap, the configuration file is at "/var/snap/https-forward/common/config" (which is empty after install).
Otherwise, the default configuration is read at "/etc/https-forward".

Either way, it should be authored like this:

```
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
```

(example.com used above purely as an _example_.
You'd replace it with a domain name you controlled, preferably with a [wildcard DNS](https://en.wikipedia.org/wiki/Wildcard_DNS_record) record like `*.example.com`.)

Restart or send `SIGHUP` to the binary to reread the config file.

## Snap Options & Custom Ports

When installed via Snap, you can configure flags using `sudo snap set https-forward`:

```bash
sudo snap set https-forward http-port=":80" https-port=":443"
sudo snap set https-forward log="true" email="you@example.com"
```

If you're using [GTS](https://pki.goog/), you can configure it like so:

```bash
gcloud services enable publicca.googleapis.com
gcloud publicca external-account-keys create # this outputs the two values you need for below
sudo snap set https-forward ca="gts" eab-hmac="<b64-hmac>" eab-kid="<kid>" 
```

All these flags could also be passed via e.g., `-ca=...`, if you're running https-forward directly.

## Wildcard Certificates (`*.example.com`)

By default (`-ca=letsencrypt`), https-forward uses Let's Encrypt with per-host `http-01` / `tls-alpn-01` certificates.
Because public CAs log issued certificates to public **Certificate Transparency (CT) logs**, individual subdomains (e.g., secret.example.com) become publicly visible.

As of December 2026, [Google Trust Services](https://pki.goog/) supports `dns-persist-01` which lets you obtain wildcard certificates without much effort.
You will have to add a single static DNS `TXT` record to your domain, but this is a one-time step.

First, follow the configuration steps above to set up GTS via `gcloud`.
Once you do this, add a `*.domain` wildcard suffix group:

```
*.example.com
jellyfin    localhost:8096
*           localhost:9000
```

Restart the server and try to access one of your domains.
This will fail, _but_ https-forward's logs will announce the TXT record you have to add.
Add it, and retry after ~30 seconds.

## Notes

If incoming HTTPS requests take a long time and then fail, the certificate authorities might have throttled you.
Unfortunately, the `autocert` client in Go isn't very verbose about this.
This happens on a per-domain basis (rather than say, from your client IP), so just try a new domain (even a subdomain).

This service only forwards _to_ `http://` hosts, not secure hosts.

## Release Instructions

Follow the guide for [Go applications](https://snapcraft.io/docs/go-applications).
Run `snapcraft` and it will probably just build.
