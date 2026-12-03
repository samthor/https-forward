package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const (
	issueFailCooldown = 30 * time.Second
)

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
	if cached, ok := loadCachedWildcardCert(ctx, pm.cache, baseDomain); ok {
		if pm.logReq {
			log.Printf("loaded cached wildcard cert for *.%s (expires %v)", baseDomain, cached.Leaf.NotAfter)
		}
		return cached, nil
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

	if err := saveCachedWildcardCert(ctx, pm.cache, baseDomain, pemData); err != nil {
		log.Printf("warning: could not cache wildcard cert for *.%s: %v", baseDomain, err)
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
