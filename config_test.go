package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestConfigRedirectsAndWildcardSuffix(t *testing.T) {
	cfgText := `
# Global redirects
old.example.com https://new.example.com
docs.example.com https://github.com/samthor/https-forward user:pass

# Direct suffix (per-host certs)
.public.dev
blog localhost:8080
a.b localhost:8081
* localhost:8082

# Wildcard suffix (*.glebe.dev via dns-persist-01)
*.glebe.dev
jellyfin localhost:8096
foo.bar localhost:9999

# Reset suffix
.
*.inline.dev localhost:9002
`
	tmpFile := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(tmpFile, []byte(cfgText), 0600); err != nil {
		t.Fatal(err)
	}

	ch := &configHolder{wildcardFallback: true}
	if err := ch.Read(tmpFile); err != nil {
		t.Fatal(err)
	}

	// Verify path-preserving redirect.
	hcOld, ok := ch.For("old.example.com")
	if !ok || hcOld.redirect != "https://new.example.com" {
		t.Fatalf("expected redirect for old.example.com, got %+v", hcOld)
	}
	req1 := httptest.NewRequest("GET", "https://old.example.com/hello/world?foo=bar", nil)
	if got := hcOld.RedirectURL(req1); got != "https://new.example.com/hello/world?foo=bar" {
		t.Errorf("unexpected RedirectURL: %s", got)
	}

	// Verify fixed-path redirect with auth.
	hcDocs, ok := ch.For("docs.example.com")
	if !ok || !hcDocs.auth || !hcDocs.redirectPath {
		t.Fatalf("expected fixed redirect with auth for docs.example.com, got %+v", hcDocs)
	}
	if got := hcDocs.RedirectURL(req1); got != "https://github.com/samthor/https-forward" {
		t.Errorf("unexpected fixed RedirectURL: %s", got)
	}

	// Verify normal .public.dev suffix allows multi-label and catch-all globs with direct certs.
	hcMultiPublic, ok := ch.For("a.b.public.dev")
	if !ok || hcMultiPublic.wildcardBase != "" {
		t.Fatalf("expected direct cert for a.b.public.dev, got %+v", hcMultiPublic)
	}
	hcPublicGlob, ok := ch.For("anything.public.dev")
	if !ok || hcPublicGlob.wildcardBase != "" || hcPublicGlob.target != "localhost:8082" {
		t.Fatalf("expected direct cert glob for anything.public.dev, got %+v", hcPublicGlob)
	}

	// Verify *.glebe.dev wildcard suffix applies to explicit single-level entries.
	hcJelly, ok := ch.For("jellyfin.glebe.dev")
	if !ok || hcJelly.wildcardBase != "glebe.dev" || hcJelly.target != "localhost:8096" {
		t.Fatalf("expected wildcardBase=glebe.dev for jellyfin.glebe.dev, got %+v", hcJelly)
	}

	// Verify unmatched single-level host under *.glebe.dev gets wildcard fallback when enabled.
	hcUnmatched, ok := ch.For("whatever.glebe.dev")
	if !ok || hcUnmatched.wildcardBase != "glebe.dev" || hcUnmatched.proxy != nil || hcUnmatched.redirect != "" {
		t.Fatalf("expected fallback hostConfig for whatever.glebe.dev, got %+v", hcUnmatched)
	}

	// Verify multi-level entry under *.glebe.dev is rejected and not matched by fallback.
	if hcInvalid, ok := ch.For("foo.bar.glebe.dev"); ok {
		t.Fatalf("expected foo.bar.glebe.dev to be skipped/unhandled, got %+v", hcInvalid)
	}

	// Verify apex domain is not matched by wildcard fallback.
	if hcApex, ok := ch.For("glebe.dev"); ok {
		t.Fatalf("expected apex glebe.dev to be unhandled, got %+v", hcApex)
	}

	// Verify disabling wildcardFallback stops matching unlisted hosts.
	chNoFallback := &configHolder{wildcardFallback: false}
	if err := chNoFallback.Read(tmpFile); err != nil {
		t.Fatal(err)
	}
	if hc, ok := chNoFallback.For("whatever.glebe.dev"); ok {
		t.Fatalf("expected whatever.glebe.dev unhandled with wildcardFallback=false, got %+v", hc)
	}
	if _, ok := chNoFallback.For("jellyfin.glebe.dev"); !ok {
		t.Fatalf("expected explicit jellyfin.glebe.dev still handled with wildcardFallback=false")
	}

	// Verify inline 2-column *.inline.dev uses a wildcard certificate.
	hcInline, ok := ch.For("sub.inline.dev")
	if !ok || hcInline.wildcardBase != "inline.dev" || hcInline.target != "localhost:9002" {
		t.Fatalf("expected wildcard cert for sub.inline.dev, got %+v", hcInline)
	}

	// Verify active wildcard bases list.
	if got := ch.WildcardBases(); !slices.Equal(got, []string{"glebe.dev", "inline.dev"}) {
		t.Fatalf("expected WildcardBases=[glebe.dev inline.dev], got %v", got)
	}
}

func TestCAProfileAndPersistTXT(t *testing.T) {
	gts, err := resolveCAProfile("gts")
	if err != nil {
		t.Fatal(err)
	}
	if !gts.requiresEAB || gts.issuerDomain != "pki.goog" || gts.cacheSubdir != "gts" {
		t.Fatalf("unexpected gts profile: %+v", gts)
	}

	le, err := resolveCAProfile("letsencrypt")
	if err != nil {
		t.Fatal(err)
	}
	if le.requiresEAB || le.issuerDomain != "letsencrypt.org" || le.cacheSubdir != "" {
		t.Fatalf("unexpected letsencrypt profile: %+v", le)
	}

	txt := persistTXTValue("pki.goog", "https://dv.acme-v02.api.pki.goog/account/12345")
	if !matchesPersistTXT(txt, "pki.goog", "https://dv.acme-v02.api.pki.goog/account/12345") {
		t.Fatalf("expected TXT %q to match", txt)
	}

	eab, err := decodeEAB("my-kid", "dGVzdC1obWFjLWtleQ")
	if err != nil {
		t.Fatal(err)
	}
	if eab.KID != "my-kid" || string(eab.Key) != "test-hmac-key" {
		t.Fatalf("unexpected EAB: %+v", eab)
	}
}

func TestStorageRoundTrip(t *testing.T) {
	ctx := t.Context()
	cacheDir := filepath.Join(t.TempDir(), "gts")
	cache, err := openCertCache(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	// Verify account key generation and reload.
	key1, err := loadOrCreateAccountKey(ctx, cache)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := loadOrCreateAccountKey(ctx, cache)
	if err != nil {
		t.Fatal(err)
	}
	if key1.Public().(*ecdsa.PublicKey).X.Cmp(key2.Public().(*ecdsa.PublicKey).X) != 0 {
		t.Fatalf("expected reloaded account key to match generated key")
	}

	// Verify wildcard cert PEM encoding, caching, and freshness check.
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "*.glebe.dev"},
		DNSNames:     []string{"*.glebe.dev"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := encodePEMCert(certKey, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	if err := saveCachedWildcardCert(ctx, cache, "glebe.dev", pemBytes); err != nil {
		t.Fatal(err)
	}
	loaded, ok := loadCachedWildcardCert(ctx, cache, "glebe.dev")
	if !ok || loaded.Leaf.Subject.CommonName != "*.glebe.dev" {
		t.Fatalf("expected fresh cached wildcard cert, got ok=%v cert=%+v", ok, loaded)
	}
}

func TestHostRouterFallbackAndRedirects(t *testing.T) {
	cfgText := `
old.example.com https://new.example.com
secret.example.com https://dest.example.com/fixed user:pass

*.glebe.dev
jellyfin localhost:8096
`
	tmpFile := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(tmpFile, []byte(cfgText), 0600); err != nil {
		t.Fatal(err)
	}
	ch := &configHolder{wildcardFallback: true}
	if err := ch.Read(tmpFile); err != nil {
		t.Fatal(err)
	}

	router := newHostRouter(ch, 24*time.Hour, false)

	// Unmatched wildcard host serves 404 with HTML fallback on "/" and empty 404 on other paths.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "https://whatever.glebe.dev/", nil)
	req.Header.Set("Accept", "text/html")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "¯\\_(ツ)_/¯") {
		t.Fatalf("expected 404 fallback HTML for whatever.glebe.dev, got code=%d body=%q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("unexpected Content-Type header: %q", ct)
	}
	if hsts := rec.Header().Get("Strict-Transport-Security"); hsts != "max-age=86400; includeSubDomains" {
		t.Fatalf("unexpected HSTS header: %q", hsts)
	}

	rec404 := httptest.NewRecorder()
	req404 := httptest.NewRequest("GET", "https://whatever.glebe.dev/api", nil)
	router.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unmatched wildcard non-root path, got %d", rec404.Code)
	}

	// Protected redirect rejects missing auth and redirects with valid auth.
	recUnauth := httptest.NewRecorder()
	reqAuth := httptest.NewRequest("GET", "https://secret.example.com/x", nil)
	router.ServeHTTP(recUnauth, reqAuth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without credentials, got %d", recUnauth.Code)
	}

	recAuth := httptest.NewRecorder()
	reqAuth.SetBasicAuth("user", "pass")
	router.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusFound || recAuth.Header().Get("Location") != "https://dest.example.com/fixed" {
		t.Fatalf("expected 302 to fixed URL, got code=%d loc=%q", recAuth.Code, recAuth.Header().Get("Location"))
	}
}
