package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

var (
	flagHSTS             = flag.Duration("hsts", time.Hour*24, "duration for HSTS header")
	flagTimeout          = flag.Duration("timeout", time.Minute, "timeout for proxied hosts")
	flagLog              = flag.Bool("log", false, "set to log all network requests")
	flagEmail            = flag.String("email", "", "email to provide to autocert")
	flagHTTPPort         = flag.String("http-port", ":http", "address or port for HTTP server")
	flagHTTPSPort        = flag.String("https-port", ":https", "address or port for HTTPS server")
	flagCA               = flag.String("ca", "letsencrypt", "ACME CA to use: letsencrypt, gts, or letsencrypt-staging")
	flagEABKID           = flag.String("eab-kid", "", "ACME External Account Binding key ID (for initial GTS registration)")
	flagEABHMAC          = flag.String("eab-hmac", "", "ACME External Account Binding base64 HMAC key (for initial GTS registration)")
	flagWildcardFallback = flag.Bool("wildcard-fallback", false, "serve fallback page/404 for unmatched single-level hosts under *.domain wildcards")
)

func main() {
	var (
		flagConfig *string
		flagCache  *string
		flagUser   *string
	)

	// configure flagConfig, in snap use common across revisions
	if snapCommon := os.Getenv("SNAP_COMMON"); snapCommon != "" {
		configPath := path.Join(snapCommon, "config")
		flagConfig = &configPath
	} else {
		flagConfig = flag.String("config", "/etc/https-forward", "config file to read")
	}

	// configure *flagCache, in SNAP mode just use its semi-permanent cache
	if snapData := os.Getenv("SNAP_DATA"); snapData != "" {
		cachePath := path.Join(snapData, "cache")
		flagCache = &cachePath
	} else {
		flagCache = flag.String("cache", "/tmp/autocert", "cert cache directory, blank for memory")
	}

	defaultUser := ""
	if os.Getenv("SNAP_DATA") != "" {
		defaultUser = "snap_daemon"
	}
	flagUser = flag.String("user", defaultUser, "user to drop privileges to after binding ports")

	applySnapConfig()
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, *flagConfig, *flagCache, *flagUser); err != nil {
		log.Fatal(err)
	}
}

// run initializes listeners, drops privileges, sets up ACME/TLS, and serves HTTP and HTTPS until ctx ends.
func run(ctx context.Context, configPath, rootCacheDir, username string) error {
	profile, err := resolveCAProfile(*flagCA)
	if err != nil {
		return err
	}
	eab, err := decodeEAB(*flagEABKID, *flagEABHMAC)
	if err != nil {
		return err
	}

	httpAddr := normalizeAddr(*flagHTTPPort)
	httpsAddr := normalizeAddr(*flagHTTPSPort)
	caCacheDir := resolveCacheDir(rootCacheDir, profile)

	log.Printf("config=%v, cache=%v, ca=%v, user=%v, http=%v, https=%v, wildcard-fallback=%v",
		configPath, caCacheDir, profile.name, username, httpAddr, httpsAddr, *flagWildcardFallback)

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = *flagTimeout

	config := &configHolder{
		wildcardFallback: *flagWildcardFallback,
		transport:        transport,
	}
	if err := config.Read(configPath); err != nil {
		return fmt.Errorf("could not read config: %w", err)
	}

	httpListener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("could not listen on %s: %w", httpAddr, err)
	}
	defer httpListener.Close()

	httpsListener, err := net.Listen("tcp", httpsAddr)
	if err != nil {
		return fmt.Errorf("could not listen on %s: %w", httpsAddr, err)
	}
	defer httpsListener.Close()

	if err := dropPrivileges(username, rootCacheDir); err != nil {
		return fmt.Errorf("could not drop privileges: %w", err)
	}

	cache, err := openCertCache(caCacheDir)
	if err != nil {
		return err
	}

	acctKey, err := loadOrCreateAccountKey(ctx, cache)
	if err != nil {
		return fmt.Errorf("could not prepare ACME account key: %w", err)
	}
	acmeClient := &acme.Client{
		Key:          acctKey,
		DirectoryURL: profile.directoryURL,
	}

	persistMgr := &persistManager{
		profile: profile,
		cache:   cache,
		client:  acmeClient,
		eab:     eab,
		email:   *flagEmail,
		logReq:  *flagLog,
	}
	logStartupAccount(ctx, profile, config, persistMgr)
	watchConfigReload(ctx, configPath, config, persistMgr)

	certManager := &autocert.Manager{
		Prompt:                 autocert.AcceptTOS,
		HostPolicy:             buildHostPolicy(config, *flagLog),
		Email:                  *flagEmail,
		Cache:                  cache,
		Client:                 acmeClient,
		ExternalAccountBinding: eab,
	}
	tlsConfig := buildTLSConfig(certManager, config, persistMgr, *flagLog)

	return serveHTTPAndHTTPS(ctx, httpListener, httpsListener, certManager, tlsConfig, config)
}

// logStartupAccount eagerly checks account registration for GTS or configured wildcard zones.
func logStartupAccount(ctx context.Context, profile caProfile, config *configHolder, persistMgr *persistManager) {
	startupBases := config.WildcardBases()
	if len(startupBases) > 0 {
		persistMgr.LogWildcardInstructions(ctx, startupBases)
		return
	}
	if !profile.requiresEAB {
		return
	}
	if uri, err := persistMgr.EnsureAccount(ctx); err != nil {
		log.Printf("warning: ACME account check failed: %v", err)
	} else {
		log.Printf("acme account ready (ca=%s uri=%s)", profile.name, uri)
	}
}

// watchConfigReload reloads configPath whenever SIGHUP is received until ctx is cancelled.
func watchConfigReload(ctx context.Context, configPath string, config *configHolder, persistMgr *persistManager) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		defer signal.Stop(c)
		for {
			select {
			case <-ctx.Done():
				return
			case <-c:
				if err := config.Read(configPath); err != nil {
					log.Printf("could not reload config: %v", err)
					continue
				}
				persistMgr.LogWildcardInstructions(ctx, config.WildcardBases())
			}
		}
	}()
}

// buildHostPolicy returns an autocert.HostPolicy that rejects unknown and wildcard-only hosts.
func buildHostPolicy(config *configHolder, logReq bool) autocert.HostPolicy {
	return func(ctx context.Context, host string) error {
		hc, ok := config.For(host)
		if !ok {
			return fmt.Errorf("disallowing host: %v", host)
		}
		if hc.wildcardBase != "" {
			// prevent direct http-01/tls-alpn-01 cert issuance from leaking wildcard hostnames
			return fmt.Errorf("disallowing direct cert for wildcard host: %v", host)
		}
		if logReq {
			log.Printf("allowing host: %v", host)
		}
		return nil
	}
}

// buildTLSConfig wraps certManager's TLSConfig with localhost self-signed and dns-persist-01 wildcards.
func buildTLSConfig(certManager *autocert.Manager, config *configHolder, persistMgr *persistManager, logReq bool) *tls.Config {
	tlsConfig := certManager.TLSConfig()
	getCertificate := tlsConfig.GetCertificate
	tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "localhost" {
			if logReq {
				log.Printf("using self-signed cert")
			}
			return &selfSignedCert, nil
		}
		if logReq {
			log.Printf("tls init %+v", hello)
		}
		if hc, ok := config.For(hello.ServerName); ok && hc.wildcardBase != "" {
			// fail closed for wildcard zones so private hostnames are never leaked via http-01
			return persistMgr.Certificate(hello.Context(), hc.wildcardBase)
		}
		return getCertificate(hello)
	}
	return tlsConfig
}

// serveHTTPAndHTTPS runs the HTTP redirect/ACME listener and HTTPS proxy listener until ctx or an error occurs.
func serveHTTPAndHTTPS(ctx context.Context, httpListener, httpsListener net.Listener, certManager *autocert.Manager, tlsConfig *tls.Config, config *configHolder) error {
	hostRouter := newHostRouter(config, *flagHSTS, *flagLog)

	httpsServer := &http.Server{
		Handler:           certManager.HTTPHandler(hostRouter),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// must call this outside handler; _enables_ http-01
	autocertHTTPHandler := certManager.HTTPHandler(nil) // automatically redirects
	httpServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if *flagLog {
				log.Printf("http req: http://%v%v (remote=%v)", r.Host, r.URL.Path, r.RemoteAddr)
			}
			autocertHTTPHandler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- httpServer.Serve(httpListener)
	}()
	go func() {
		errCh <- httpsServer.ServeTLS(httpsListener, "", "")
	}()

	select {
	case err := <-errCh:
		shutdownServers(httpServer, httpsServer)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownServers(httpServer, httpsServer)
		return nil
	}
}

// shutdownServers performs a best-effort graceful shutdown of both HTTP servers.
func shutdownServers(httpServer, httpsServer *http.Server) {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	_ = httpsServer.Shutdown(shutdownCtx)
}
