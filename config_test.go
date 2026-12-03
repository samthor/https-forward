package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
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
* localhost:9001
foo.bar localhost:9999

# Reset suffix
.
*.inline.dev localhost:9002
`
	tmpFile := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(tmpFile, []byte(cfgText), 0600); err != nil {
		t.Fatal(err)
	}

	ch := &configHolder{}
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

	// Verify *.glebe.dev wildcard suffix applies to single-level entries and globs.
	hcJelly, ok := ch.For("jellyfin.glebe.dev")
	if !ok || hcJelly.wildcardBase != "glebe.dev" {
		t.Fatalf("expected wildcardBase=glebe.dev for jellyfin.glebe.dev, got %+v", hcJelly)
	}
	hcGlob, ok := ch.For("random.glebe.dev")
	if !ok || hcGlob.wildcardBase != "glebe.dev" || hcGlob.target != "localhost:9001" {
		t.Fatalf("expected wildcardBase=glebe.dev glob for random.glebe.dev, got %+v", hcGlob)
	}

	// Verify multi-level entry under *.glebe.dev is rejected and not handled.
	if hcInvalid, ok := ch.For("foo.bar.glebe.dev"); ok {
		t.Fatalf("expected foo.bar.glebe.dev to be skipped/unhandled, got %+v", hcInvalid)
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
