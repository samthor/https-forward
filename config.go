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
	"slices"
	"strings"
	"sync"
)

type hostConfig struct {
	target       string
	redirect     string
	redirectPath bool
	wildcardBase string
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
	lock             sync.RWMutex
	configFixed      map[string]*hostConfig
	configMatch      []func(string) *hostConfig
	wildcardBases    []string
	wildcardBaseSet  map[string]*hostConfig
	wildcardFallback bool
	transport        *http.Transport
}

func (ch *configHolder) For(host string) (*hostConfig, bool) {
	ch.lock.RLock()
	defer ch.lock.RUnlock()

	if out, ok := ch.configFixed[host]; ok {
		return out, true
	}

	for _, m := range ch.configMatch {
		if config := m(host); config != nil {
			return config, true
		}
	}

	if ch.wildcardFallback {
		return ch.matchWildcardFallback(host)
	}
	return nil, false
}

// matchWildcardFallback matches any single-level subdomain of an active *.domain wildcard zone.
func (ch *configHolder) matchWildcardFallback(host string) (hc *hostConfig, ok bool) {
	label, base, hasDot := strings.Cut(host, ".")
	if !hasDot || !isValidLabel(label) {
		return nil, false
	}
	hc, ok = ch.wildcardBaseSet[base]
	return hc, ok
}

// WildcardBases returns the sorted base domains that require wildcard certificates.
func (ch *configHolder) WildcardBases() (bases []string) {
	ch.lock.RLock()
	defer ch.lock.RUnlock()
	return append([]string(nil), ch.wildcardBases...)
}

func (ch *configHolder) Read(f string) error {
	b, err := os.ReadFile(f)
	if err != nil {
		return err
	}

	var (
		suffix       string
		wildcardBase string
	)

	configFixed := make(map[string]*hostConfig)
	configMatch := make([]func(string) *hostConfig, 0)
	wildcardBaseSet := make(map[string]*hostConfig)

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

		// line like ".foo.bar.com" or "*.foo.bar.com", start new hostname group
		if newSuffix, newWildcard, isGroup := parseSuffixGroup(fields); isGroup {
			suffix = newSuffix
			wildcardBase = newWildcard
			if newWildcard != "" {
				wildcardBaseSet[newWildcard] = &hostConfig{wildcardBase: newWildcard}
			}
			continue
		}

		// otherwise we expect "blah localhost:8080 opt_user:and_pass"
		if len(fields) > 3 {
			continue
		}

		hc, qualified, ok := ch.parseEntry(fields, suffix, wildcardBase)
		if !ok {
			continue
		}

		if hc.wildcardBase != "" {
			wildcardBaseSet[hc.wildcardBase] = &hostConfig{wildcardBase: hc.wildcardBase}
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

	wildcardBases := make([]string, 0, len(wildcardBaseSet))
	for base := range wildcardBaseSet {
		wildcardBases = append(wildcardBases, base)
	}
	slices.Sort(wildcardBases)

	ch.lock.Lock()
	ch.configFixed = configFixed
	ch.configMatch = configMatch
	ch.wildcardBases = wildcardBases
	ch.wildcardBaseSet = wildcardBaseSet
	ch.lock.Unlock()

	log.Printf("config- DONE, %d valid entries (%d wildcard zones)", len(configFixed)+len(configMatch), len(wildcardBases))

	return nil
}

// parseSuffixGroup checks whether fields defines a ".domain", ".", or "*.domain" suffix header.
func parseSuffixGroup(fields [][]byte) (suffix, wildcardBase string, isGroup bool) {
	if len(fields) != 1 {
		return "", "", false
	}
	first := string(fields[0])
	if first == "." {
		log.Printf("config- reset suffix")
		return "", "", true
	}
	if strings.HasPrefix(first, ".") {
		log.Printf("config- found suffix: %s", first)
		return first, "", true
	}
	if strings.HasPrefix(first, "*.") {
		base := strings.TrimPrefix(first, "*.")
		if !isValidDomain(base) || !strings.Contains(base, ".") || strings.ContainsAny(base, "*?") {
			log.Printf("config- skipping invalid wildcard suffix: %s", first)
			return "", "", true
		}
		log.Printf("config- found wildcard suffix: *.%s", base)
		return "." + base, base, true
	}
	return "", "", false
}

// parseEntry constructs a hostConfig from a tokenized config line.
func (ch *configHolder) parseEntry(fields [][]byte, suffix, wildcardBase string) (hc *hostConfig, qualified string, ok bool) {
	prefix := string(fields[0])
	if wildcardBase != "" && strings.Contains(prefix, ".") {
		log.Printf("config- warning: skipping %s under *.%s (multi-level hostnames are invalid under a wildcard suffix)", prefix, wildcardBase)
		return nil, "", false
	}

	qualified = prefix + suffix
	if !isValidDomain(qualified) {
		log.Printf("config- skipping invalid domain: %s", qualified)
		return nil, "", false
	}

	// inline "*.domain target" rules also use a wildcard certificate
	if suffix == "" && strings.HasPrefix(prefix, "*.") {
		base := strings.TrimPrefix(prefix, "*.")
		if !strings.Contains(base, ".") || strings.ContainsAny(base, "*?") {
			log.Printf("config- warning: skipping invalid wildcard rule: %s", prefix)
			return nil, "", false
		}
		wildcardBase = base
	}

	hc = &hostConfig{
		wildcardBase: wildcardBase,
	}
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

// isValidLabel reports whether label is a non-empty single DNS hostname label.
func isValidLabel(label string) bool {
	if label == "" {
		return false
	}
	index := strings.IndexFunc(label, func(r rune) bool {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
		return !ok
	})
	return index == -1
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
