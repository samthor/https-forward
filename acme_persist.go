package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const (
	persistLabelPrefix  = "_validation-persist."
	wildcardCachePrefix = "_wildcard_."
	accountKeyCacheName = "acme_account+key"
	certRenewBefore     = 30 * 24 * time.Hour
	issueFailCooldown   = 30 * time.Second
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

// loadOrCreateAccountKey loads the ACME account key from cache or generates a new ECDSA P-256 key.
func loadOrCreateAccountKey(ctx context.Context, cache autocert.Cache) (signer crypto.Signer, err error) {
	if cache != nil {
		data, err := cache.Get(ctx, accountKeyCacheName)
		if err == nil {
			signer, err = parsePrivateKeyPEM(data)
			if err == nil {
				return signer, nil
			}
			log.Printf("warning: could not parse cached account key, generating new one: %v", err)
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if cache != nil {
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := cache.Put(ctx, accountKeyCacheName, pemBytes); err != nil {
			return nil, fmt.Errorf("could not save account key to cache: %w", err)
		}
	}
	return key, nil
}

// parsePrivateKeyPEM decodes an EC, PKCS8, or RSA private key from PEM bytes.
func parsePrivateKeyPEM(data []byte) (signer crypto.Signer, err error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("parsed PKCS8 key does not implement crypto.Signer")
	}
	return signer, nil
}

// persistTXTValue formats the static dns-persist-01 TXT value for wildcard authorization.
func persistTXTValue(issuerDomain, accountURI string) string {
	return fmt.Sprintf("%s; accounturi=%s; policy=wildcard", issuerDomain, accountURI)
}

type flightCall struct {
	done chan struct{}
	cert *tls.Certificate
	err  error
}

type failRecord struct {
	until time.Time
	err   error
}

// persistManager obtains, caches, and renews wildcard certificates via ACME dns-persist-01.
type persistManager struct {
	profile caProfile
	cache   autocert.Cache
	client  *acme.Client
	eab     *acme.ExternalAccountBinding
	email   string
	logReq  bool

	lock       sync.Mutex
	accountURI string
	certs      map[string]*tls.Certificate
	flights    map[string]*flightCall
	failures   map[string]failRecord
}

// EnsureAccount registers or fetches the ACME account and returns its permanent account URI.
func (pm *persistManager) EnsureAccount(ctx context.Context) (uri string, err error) {
	pm.lock.Lock()
	if pm.accountURI != "" {
		uri = pm.accountURI
		pm.lock.Unlock()
		return uri, nil
	}
	pm.lock.Unlock()

	// try existing account first so EAB is not required after initial registration
	acct, err := pm.client.GetReg(ctx, "")
	if err == nil && acct.URI != "" {
		return pm.saveAccountURI(acct.URI), nil
	}

	if pm.profile.requiresEAB && (pm.eab == nil || pm.email == "") {
		return "", fmt.Errorf("CA %s requires -email, -eab-kid, and -eab-hmac for initial account registration", pm.profile.name)
	}

	reg := &acme.Account{
		ExternalAccountBinding: pm.eab,
	}
	if pm.email != "" {
		reg.Contact = []string{"mailto:" + pm.email}
	}

	acct, err = pm.client.Register(ctx, reg, autocert.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		acct, err = pm.client.GetReg(ctx, "")
	}
	if err != nil {
		return "", fmt.Errorf("ACME account registration failed for %s: %w", pm.profile.name, err)
	}
	if acct.URI == "" {
		return "", fmt.Errorf("ACME CA %s returned empty account URI", pm.profile.name)
	}
	return pm.saveAccountURI(acct.URI), nil
}

func (pm *persistManager) saveAccountURI(uri string) string {
	pm.lock.Lock()
	pm.accountURI = uri
	pm.lock.Unlock()
	return uri
}

// LogWildcardInstructions prints the required _validation-persist TXT records for configured zones.
func (pm *persistManager) LogWildcardInstructions(ctx context.Context, bases []string) {
	if len(bases) == 0 {
		return
	}

	acctURI, err := pm.EnsureAccount(ctx)
	if err != nil {
		log.Printf("warning: could not fetch ACME account URI for wildcard DNS setup: %v", err)
		return
	}
	log.Printf("acme account registered (ca=%s uri=%s)", pm.profile.name, acctURI)

	expected := persistTXTValue(pm.profile.issuerDomain, acctURI)
	for _, base := range bases {
		recordName := persistLabelPrefix + base
		if hasPersistTXT(ctx, recordName, pm.profile.issuerDomain, acctURI) {
			log.Printf("wildcard DNS verified for *.%s (%s)", base, recordName)
			continue
		}
		log.Printf("wildcard DNS required for *.%s: create static TXT record:\n  %s.  IN  TXT  %q", base, recordName, expected)
	}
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

// Certificate returns a valid wildcard certificate for *.baseDomain.
func (pm *persistManager) Certificate(ctx context.Context, baseDomain string) (cert *tls.Certificate, err error) {
	baseDomain = strings.ToLower(strings.TrimSuffix(baseDomain, "."))

	flight, owner, cached, waitErr := pm.beginFlight(baseDomain)
	if cached != nil || waitErr != nil {
		return cached, waitErr
	}
	if !owner {
		select {
		case <-flight.done:
			return flight.cert, flight.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	issueCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cert, err = pm.loadOrIssue(issueCtx, baseDomain)
	pm.finishFlight(baseDomain, flight, cert, err)
	return cert, err
}

func (pm *persistManager) beginFlight(baseDomain string) (flight *flightCall, owner bool, cached *tls.Certificate, err error) {
	pm.lock.Lock()
	defer pm.lock.Unlock()

	if pm.certs == nil {
		pm.certs = make(map[string]*tls.Certificate)
	}
	if pm.flights == nil {
		pm.flights = make(map[string]*flightCall)
	}
	if pm.failures == nil {
		pm.failures = make(map[string]failRecord)
	}

	if existing := pm.certs[baseDomain]; isCertFresh(existing) {
		return nil, false, existing, nil
	}
	if f, ok := pm.flights[baseDomain]; ok {
		return f, false, nil, nil
	}
	if fail, ok := pm.failures[baseDomain]; ok && time.Now().Before(fail.until) {
		return nil, false, nil, fail.err
	}

	flight = &flightCall{done: make(chan struct{})}
	pm.flights[baseDomain] = flight
	return flight, true, nil, nil
}

// loadOrIssue loads a cached wildcard certificate from disk or issues a new one via dns-persist-01.
func (pm *persistManager) loadOrIssue(ctx context.Context, baseDomain string) (cert *tls.Certificate, err error) {
	cacheKey := wildcardCachePrefix + baseDomain
	if pm.cache != nil {
		data, err := pm.cache.Get(ctx, cacheKey)
		if err == nil {
			cached, err := parsePEMCert(data)
			if err == nil && isCertFresh(cached) {
				if pm.logReq {
					log.Printf("loaded cached wildcard cert for *.%s (expires %v)", baseDomain, cached.Leaf.NotAfter)
				}
				return cached, nil
			}
		}
	}

	acctURI, err := pm.EnsureAccount(ctx)
	if err != nil {
		return nil, err
	}

	log.Printf("issuing wildcard certificate for *.%s via dns-persist-01 (ca=%s)", baseDomain, pm.profile.name)
	cert, pemData, err := pm.issuePersist(ctx, baseDomain)
	if err != nil {
		expected := persistTXTValue(pm.profile.issuerDomain, acctURI)
		return nil, fmt.Errorf("wildcard dns-persist-01 for *.%s failed (expected TXT %s. %q): %w",
			baseDomain, persistLabelPrefix+baseDomain, expected, err)
	}

	if pm.cache != nil {
		if err := pm.cache.Put(ctx, cacheKey, pemData); err != nil {
			log.Printf("warning: could not cache wildcard cert for *.%s: %v", baseDomain, err)
		}
	}
	log.Printf("successfully issued wildcard certificate for *.%s (expires %v)", baseDomain, cert.Leaf.NotAfter)
	return cert, nil
}

func (pm *persistManager) finishFlight(baseDomain string, flight *flightCall, cert *tls.Certificate, err error) {
	flight.cert = cert
	flight.err = err

	pm.lock.Lock()
	if err == nil && cert != nil {
		pm.certs[baseDomain] = cert
		delete(pm.failures, baseDomain)
	} else if err != nil {
		pm.failures[baseDomain] = failRecord{
			until: time.Now().Add(issueFailCooldown),
			err:   err,
		}
	}
	delete(pm.flights, baseDomain)
	pm.lock.Unlock()

	close(flight.done)
}

// issuePersist performs the ACME v2 order and dns-persist-01 challenge flow for *.baseDomain.
func (pm *persistManager) issuePersist(ctx context.Context, baseDomain string) (cert *tls.Certificate, pemData []byte, err error) {
	wildcardDomain := "*." + baseDomain
	order, err := pm.client.AuthorizeOrder(ctx, acme.DomainIDs(wildcardDomain))
	if err != nil {
		return nil, nil, err
	}

	for _, authzURL := range order.AuthzURLs {
		if err := pm.solvePersistAuthz(ctx, baseDomain, authzURL); err != nil {
			return nil, nil, err
		}
	}

	order, err = pm.client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, err
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{wildcardDomain},
	}, certKey)
	if err != nil {
		return nil, nil, err
	}

	derChain, _, err := pm.client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, nil, err
	}

	pemData, err = encodePEMCert(certKey, derChain)
	if err != nil {
		return nil, nil, err
	}
	cert, err = parsePEMCert(pemData)
	if err != nil {
		return nil, nil, err
	}
	return cert, pemData, nil
}

// solvePersistAuthz fulfills a single ACME authorization using the dns-persist-01 challenge.
func (pm *persistManager) solvePersistAuthz(ctx context.Context, baseDomain, authzURL string) error {
	authz, err := pm.client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return err
	}
	if authz.Status == acme.StatusValid {
		return nil
	}

	var chal *acme.Challenge
	for _, c := range authz.Challenges {
		if c.Type == "dns-persist-01" {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("CA %s did not offer dns-persist-01 challenge for *.%s (try -ca=gts)", pm.profile.name, baseDomain)
	}

	if _, err := pm.client.Accept(ctx, chal); err != nil {
		return err
	}
	_, err = pm.client.WaitAuthorization(ctx, authz.URI)
	return err
}

// encodePEMCert encodes an ECDSA private key and DER certificate chain into a single PEM bundle.
func encodePEMCert(key *ecdsa.PrivateKey, derChain [][]byte) (pemData []byte, err error) {
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return nil, err
	}
	for _, der := range derChain {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// parsePEMCert decodes a PEM bundle containing a private key and certificate chain.
func parsePEMCert(data []byte) (cert *tls.Certificate, err error) {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil, err
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	return &pair, nil
}

// isCertFresh reports whether cert is non-nil and valid for at least certRenewBefore.
func isCertFresh(cert *tls.Certificate) bool {
	if cert == nil || cert.Leaf == nil {
		return false
	}
	return time.Now().Add(certRenewBefore).Before(cert.Leaf.NotAfter)
}
