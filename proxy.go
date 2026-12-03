package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

const (
	fallbackHTML = `<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="google" value="notranslate" />
</head>
<body>
<div align="center"><code>¯\_(ツ)_/¯</code></div>
<!-- powered by https://github.com/samthor/https-forward -->
</body>`
)

// newHostRouter returns an HTTP handler that applies HSTS, auth, redirects, and reverse proxying.
func newHostRouter(config *configHolder, hsts time.Duration, logReq bool) http.HandlerFunc {
	hstsHeader := fmt.Sprintf("max-age=%d; includeSubDomains", int(hsts.Seconds()))

	return func(w http.ResponseWriter, r *http.Request) {
		if logReq {
			log.Printf("req: https://%v%v (remote=%v)", r.Host, r.URL.Path, r.RemoteAddr)
		}

		host := stripPort(r.Host)
		hc, ok := config.For(host)
		if !ok {
			if logReq {
				log.Printf("bad host lookup: %v", host)
			}
			// should never get here: SSL cert should not be generated
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Strict-Transport-Security", hstsHeader)

		if hc.auth && !authorizeRequest(w, r, host, hc) {
			return
		}
		if hc.redirect != "" {
			http.Redirect(w, r, hc.RedirectURL(r), http.StatusFound)
			return
		}
		if hc.proxy != nil {
			hc.proxy.ServeHTTP(w, r)
			return
		}

		serveFallback(w, r)
	}
}

// authorizeRequest validates HTTP Basic Auth credentials and writes a 401 challenge on failure.
func authorizeRequest(w http.ResponseWriter, r *http.Request, host string, hc *hostConfig) bool {
	username, password, ok := r.BasicAuth()
	if ok && hc.Allow(username, password) {
		return true
	}
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q", host))
	http.Error(w, "", http.StatusUnauthorized)
	return false
}

// serveFallback writes 404 Not Found, including the placeholder HTML page for browser requests to "/".
func serveFallback(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" && strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, fallbackHTML)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

// buildProxy creates a ReverseProxy forwarding requests over HTTP to target.
func buildProxy(target string, auth bool, transport http.RoundTripper) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)

			forwardParts := []string{
				"proto=https",
				fmt.Sprintf("host=%s", pr.In.Host),
			}
			if pr.In.RemoteAddr != "" {
				isV6 := !strings.Contains(pr.In.RemoteAddr, ".")
				if isV6 {
					forwardParts = append(forwardParts, fmt.Sprintf("for=%q", pr.In.RemoteAddr))
				} else {
					forwardParts = append(forwardParts, fmt.Sprintf("for=%s", pr.In.RemoteAddr))
				}
			}
			pr.Out.Header.Set("Forwarded", strings.Join(forwardParts, ";"))

			if auth {
				// if we use auth, don't pass on Authorization header
				pr.Out.Header.Del("Authorization")
			}

			pr.Out.Host = target
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = target
		},
	}
}
