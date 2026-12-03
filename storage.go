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
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

const (
	wildcardCachePrefix = "_wildcard_."
	accountKeyCacheName = "acme_account+key"
	certRenewBefore     = 30 * 24 * time.Hour
)

// resolveCacheDir returns the per-CA cache path under rootCacheDir, or empty if disabled.
func resolveCacheDir(rootCacheDir string, profile caProfile) string {
	if rootCacheDir == "" || profile.cacheSubdir == "" {
		return rootCacheDir
	}
	return path.Join(rootCacheDir, profile.cacheSubdir)
}

// openCertCache ensures cacheDir exists and returns a DirCache, or nil when cacheDir is empty.
func openCertCache(cacheDir string) (cache autocert.Cache, err error) {
	if cacheDir == "" {
		return nil, nil
	}
	// create CA cache subdirectory after dropping privileges so it is owned by the runtime user
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return nil, fmt.Errorf("could not create cache directory %s: %w", cacheDir, err)
	}
	return autocert.DirCache(cacheDir), nil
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

// parsePrivateKeyPEM decodes an EC, PKCS1 RSA, or PKCS8 private key from PEM bytes.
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

// loadCachedWildcardCert loads a fresh wildcard certificate for baseDomain from cache if present.
func loadCachedWildcardCert(ctx context.Context, cache autocert.Cache, baseDomain string) (cert *tls.Certificate, ok bool) {
	if cache == nil {
		return nil, false
	}
	data, err := cache.Get(ctx, wildcardCachePrefix+baseDomain)
	if err != nil {
		return nil, false
	}
	cached, err := parsePEMCert(data)
	if err != nil || !isCertFresh(cached) {
		return nil, false
	}
	return cached, true
}

// saveCachedWildcardCert persists a PEM-encoded wildcard certificate bundle to cache.
func saveCachedWildcardCert(ctx context.Context, cache autocert.Cache, baseDomain string, pemData []byte) error {
	if cache == nil {
		return nil
	}
	return cache.Put(ctx, wildcardCachePrefix+baseDomain, pemData)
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
