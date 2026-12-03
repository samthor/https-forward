package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	persistLabelPrefix = "_validation-persist."
)

// caProfile describes an ACME certificate authority endpoint and its cache layout.
type caProfile struct {
	name         string
	directoryURL string
	issuerDomain string
	cacheSubdir  string
	requiresEAB  bool
}

// resolveCAProfile maps a -ca flag value to a supported CA profile.
func resolveCAProfile(name string) (profile caProfile, err error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "letsencrypt", "le":
		return caProfile{
			name:         "letsencrypt",
			directoryURL: acme.LetsEncryptURL,
			issuerDomain: "letsencrypt.org",
		}, nil
	case "letsencrypt-staging", "le-staging":
		return caProfile{
			name:         "letsencrypt-staging",
			directoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
			issuerDomain: "letsencrypt.org",
			cacheSubdir:  "le-staging",
		}, nil
	case "gts", "google":
		return caProfile{
			name:         "gts",
			directoryURL: "https://dv.acme-v02.api.pki.goog/directory",
			issuerDomain: "pki.goog",
			cacheSubdir:  "gts",
			requiresEAB:  true,
		}, nil
	default:
		return caProfile{}, fmt.Errorf("unknown -ca %q (expected letsencrypt, gts, or letsencrypt-staging)", name)
	}
}

// decodeEAB builds an acme.ExternalAccountBinding from flag values if provided.
func decodeEAB(kid, hmacStr string) (eab *acme.ExternalAccountBinding, err error) {
	kid = strings.TrimSpace(kid)
	hmacStr = strings.TrimSpace(hmacStr)
	if kid == "" && hmacStr == "" {
		return nil, nil
	}
	if kid == "" || hmacStr == "" {
		return nil, errors.New("both -eab-kid and -eab-hmac must be set together")
	}

	key, err := decodeBase64Flexible(hmacStr)
	if err != nil {
		return nil, fmt.Errorf("invalid -eab-hmac base64 value: %w", err)
	}
	return &acme.ExternalAccountBinding{
		KID: kid,
		Key: key,
	}, nil
}

// decodeBase64Flexible decodes standard or URL-safe base64 with or without padding.
func decodeBase64Flexible(s string) (out []byte, err error) {
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		out, err = enc.DecodeString(s)
		if err == nil {
			return out, nil
		}
	}
	return nil, err
}

// persistTXTValue formats the static dns-persist-01 TXT value for wildcard authorization.
func persistTXTValue(issuerDomain, accountURI string) string {
	return fmt.Sprintf("%s; accounturi=%s; policy=wildcard", issuerDomain, accountURI)
}

// hasPersistTXT checks whether DNS currently publishes a matching persistent validation record.
func hasPersistTXT(ctx context.Context, recordName, issuerDomain, acctURI string) bool {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	records, err := net.DefaultResolver.LookupTXT(lookupCtx, recordName)
	if err != nil {
		return false
	}
	for _, rec := range records {
		if matchesPersistTXT(rec, issuerDomain, acctURI) {
			return true
		}
	}
	return false
}

// matchesPersistTXT checks whether a DNS TXT value authorizes issuerDomain, acctURI, and wildcards.
func matchesPersistTXT(value, issuerDomain, acctURI string) bool {
	lower := strings.ToLower(value)
	hasIssuer := strings.Contains(lower, strings.ToLower(issuerDomain))
	hasAccount := strings.Contains(value, "accounturi="+acctURI)
	hasWildcard := strings.Contains(lower, "policy=wildcard")
	return hasIssuer && hasAccount && hasWildcard
}
