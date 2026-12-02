package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigRedirects(t *testing.T) {
	cfgText := `
# Global entry
old.example.com https://new.example.com
docs.example.com https://github.com/samthor/https-forward user:pass

.glebe.dev
jellyfin localhost:8096
* localhost:9001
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

	// Verify normal proxy entries under suffix.
	hcJelly, ok := ch.For("jellyfin.glebe.dev")
	if !ok || hcJelly.proxy == nil || hcJelly.redirect != "" {
		t.Fatalf("expected proxy for jellyfin.glebe.dev, got %+v", hcJelly)
	}
	hcGlob, ok := ch.For("random.glebe.dev")
	if !ok || hcGlob.proxy == nil || hcGlob.target != "localhost:9001" {
		t.Fatalf("expected glob proxy for random.glebe.dev, got %+v", hcGlob)
	}
}
