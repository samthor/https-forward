package main

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"os"
	"regexp"
	"strings"
	"sync"
)

type hostConfig struct {
	target   string
	auth     bool
	username string
	password string
	proxy    *httputil.ReverseProxy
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
		f := bytes.Fields(line)

		// line like ".foo.bar.com", start new hostname group
		if len(f) == 1 && f[0][0] == '.' {
			suffix = string(f[0])
			if suffix == "." {
				suffix = ""
				log.Printf("config- reset suffix")
			} else {
				log.Printf("config- found suffix: %s", suffix)
			}
			continue
		}

		// otherwise we expect "blah localhost:8080 opt_user:and_pass"
		if len(f) > 3 || len(f) == 0 {
			continue
		}
		qualified := string(f[0]) + suffix
		hc := &hostConfig{}

		if len(f) > 2 {
			parts := bytes.SplitN(f[2], []byte{byte(':')}, 2)
			hc.username = string(parts[0])
			if len(parts) == 2 {
				hc.password = string(parts[1])
			}
			hc.auth = true
		}

		if len(f) > 1 {
			hc.target = string(f[1])
			hc.proxy = buildProxy(hc.target, hc.auth, ch.transport)
		}

		if !isValidDomain(qualified) {
			log.Printf("config- skipping invalid domain: %s", qualified)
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
