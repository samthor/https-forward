package main

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
)

type hostConfig struct {
	target       string
	redirect     string
	redirectPath bool
	auth         bool
	username     string
	password     string
	proxy        *httputil.ReverseProxy
}

func (hc *hostConfig) Allow(username, password string) bool {
	if hc.username != "" && subtle.ConstantTimeCompare([]byte(hc.username), []byte(username)) != 1 {
		return false
	}
	if hc.password != "" && subtle.ConstantTimeCompare([]byte(hc.password), []byte(password)) != 1 {
		return false
	}
	return true
}

// RedirectURL builds the target redirect location for an incoming HTTP request.
func (hc *hostConfig) RedirectURL(r *http.Request) string {
	if hc.redirectPath {
		return hc.redirect
	}
	return strings.TrimRight(hc.redirect, "/") + r.URL.RequestURI()
}

type configHolder struct {
	lock        sync.RWMutex
	configFixed map[string]*hostConfig
	configMatch []func(string) *hostConfig
	transport   *http.Transport
}

func (ch *configHolder) For(host string) (*hostConfig, bool) {
	ch.lock.RLock()
	defer ch.lock.RUnlock()

	out, ok := ch.configFixed[host]
	if ok {
		return out, true
	}

	for _, m := range ch.configMatch {
		config := m(host)
		if config != nil {
			return config, true
		}
	}

	return nil, false
}

func (ch *configHolder) Read(f string) error {
	b, err := os.ReadFile(f)
	if err != nil {
		return err
	}

	var suffix string

	configFixed := make(map[string]*hostConfig)
	configMatch := make([]func(string) *hostConfig, 0)

	lines := bytes.Split(b, []byte("\n"))
	for _, line := range lines {
		comment := bytes.IndexRune(line, '#')
		if comment > -1 {
			line = line[:comment]
		}
		fields := bytes.Fields(line)
		if len(fields) == 0 {
			continue
		}

		// line like ".foo.bar.com", start new hostname group
		if len(fields) == 1 && fields[0][0] == '.' {
			suffix = string(fields[0])
			if suffix == "." {
				suffix = ""
				log.Printf("config- reset suffix")
			} else {
				log.Printf("config- found suffix: %s", suffix)
			}
			continue
		}

		// otherwise we expect "blah localhost:8080 opt_user:and_pass"
		if len(fields) > 3 {
			continue
		}

		hc, qualified, ok := ch.parseEntry(fields, suffix)
		if !ok {
			continue
		}

		if !strings.ContainsAny(qualified, "*?") {
			configFixed[qualified] = hc
			log.Printf("config- matched: %s => %s", qualified, hc.target)
			continue
		}

		match := buildMatch(qualified)
		matchHostConfig := func(q string) *hostConfig {
			if match(q) {
				return hc
			}
			return nil
		}
		configMatch = append(configMatch, matchHostConfig)
		log.Printf("config- matched: %s => %s", qualified, hc.target)
	}

	ch.lock.Lock()
	ch.configFixed = configFixed
	ch.configMatch = configMatch
	ch.lock.Unlock()

	log.Printf("config- DONE, %d valid entries", len(configFixed)+len(configMatch))

	return nil
}

// parseEntry constructs a hostConfig from a tokenized config line.
func (ch *configHolder) parseEntry(fields [][]byte, suffix string) (hc *hostConfig, qualified string, ok bool) {
	qualified = string(fields[0]) + suffix
	if !isValidDomain(qualified) {
		log.Printf("config- skipping invalid domain: %s", qualified)
		return nil, "", false
	}

	hc = &hostConfig{}
	if len(fields) > 2 {
		parts := bytes.SplitN(fields[2], []byte{byte(':')}, 2)
		hc.username = string(parts[0])
		if len(parts) == 2 {
			hc.password = string(parts[1])
		}
		hc.auth = true
	}

	if len(fields) > 1 {
		hc.target = string(fields[1])
		if isRedirectTarget(hc.target) {
			u, err := url.Parse(hc.target)
			if err != nil || u.Host == "" {
				log.Printf("config- skipping invalid redirect target for %s: %s", qualified, hc.target)
				return nil, "", false
			}
			hc.redirect = hc.target
			hc.redirectPath = (u.Path != "" && u.Path != "/") || u.RawQuery != ""
		} else {
			hc.proxy = buildProxy(hc.target, hc.auth, ch.transport)
		}
	}

	return hc, qualified, true
}

// isRedirectTarget reports whether the target string is an HTTP or HTTPS redirect URL.
func isRedirectTarget(target string) bool {
	return strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://")
}

// Checks domain for validity. Allows * and ? for globbing.
func isValidDomain(q string) bool {
	index := strings.IndexFunc(q, func(r rune) bool {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '*' || r == '?'
		return !ok
	})
	return index == -1
}

func buildMatch(q string) func(string) bool {
	if !strings.ContainsAny(q, "*?") {
		return func(check string) bool {
			return check == q
		}
	}

	re := q
	re = strings.ReplaceAll(re, ".", "\\.")
	re = strings.ReplaceAll(re, "?", "[a-z0-9]")   // this means a single char
	re = strings.ReplaceAll(re, "*", "[a-z0-9]*?") // this means any number of chars
	re = fmt.Sprintf("^%s$", re)

	log.Printf("compiling regexp for domain=%v re=%v", q, re)

	r := regexp.MustCompile(re)

	return func(check string) bool {
		return r.MatchString(check)
	}
}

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
