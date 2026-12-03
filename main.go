package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

var (
	flagHSTS      = flag.Duration("hsts", time.Hour*24, "duration for HSTS header")
	flagTimeout   = flag.Duration("timeout", time.Minute, "timeout for proxied hosts")
	flagLog       = flag.Bool("log", false, "set to log all network requests")
	flagEmail     = flag.String("email", "", "email to provide to autocert")
	flagHTTPPort  = flag.String("http-port", ":http", "address or port for HTTP server")
	flagHTTPSPort = flag.String("https-port", ":https", "address or port for HTTPS server")
	flagCA        = flag.String("ca", "letsencrypt", "ACME CA to use: letsencrypt, gts, or letsencrypt-staging")
	flagEABKID    = flag.String("eab-kid", "", "ACME External Account Binding key ID (for initial GTS registration)")
	flagEABHMAC   = flag.String("eab-hmac", "", "ACME External Account Binding base64 HMAC key (for initial GTS registration)")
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

	profile, err := resolveCAProfile(*flagCA)
	if err != nil {
		log.Fatalf("%v", err)
	}
	eab, err := decodeEAB(*flagEABKID, *flagEABHMAC)
	if err != nil {
		log.Fatalf("%v", err)
	}

	httpAddr := normalizeAddr(*flagHTTPPort)
	httpsAddr := normalizeAddr(*flagHTTPSPort)
	caCacheDir := *flagCache
	if caCacheDir != "" && profile.cacheSubdir != "" {
		caCacheDir = path.Join(caCacheDir, profile.cacheSubdir)
	}

	log.Printf("config=%v, cache=%v, ca=%v, user=%v, http=%v, https=%v",
		*flagConfig, caCacheDir, profile.name, *flagUser, httpAddr, httpsAddr)

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = *flagTimeout

	config := &configHolder{
		transport: transport,
	}
	err = config.Read(*flagConfig)
	if err != nil {
		log.Fatalf("could not read config: %v", err)
	}

	hostPolicy := func(c context.Context, host string) error {
		hc, ok := config.For(host)
		if !ok {
			return fmt.Errorf("disallowing host: %v", host)
		}
		if hc.wildcardBase != "" {
			// prevent direct http-01/tls-alpn-01 cert issuance from leaking wildcard hostnames
			return fmt.Errorf("disallowing direct cert for wildcard host: %v", host)
		}
		if *flagLog {
			log.Printf("allowing host: %v", host)
		}
		return nil
	}

	hostRouter := func(w http.ResponseWriter, r *http.Request) {
		if *flagLog {
			log.Printf("req: https://%v%v (remote=%v)", r.Host, r.URL.Path, r.RemoteAddr)
		}

		host := stripPort(r.Host)
		hc, ok := config.For(host)
		if !ok {
			if *flagLog {
				log.Printf("bad host lookup: %v", host)
			}

			// should never get here: SSL cert should not be generated
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		// set https-only
		sec := int((*flagHSTS).Seconds())
		w.Header().Set("Strict-Transport-Security", fmt.Sprintf("max-age=%d; includeSubDomains", sec))

		// auth if needed
		if hc.auth {
			username, password, ok := r.BasicAuth()
			if !ok || !hc.Allow(username, password) {
				v := fmt.Sprintf("Basic realm=%q", host)
				w.Header().Set("WWW-Authenticate", v)
				http.Error(w, "", http.StatusUnauthorized)
				return
			}
		}

		// redirect if configured
		if hc.redirect != "" {
			http.Redirect(w, r, hc.RedirectURL(r), http.StatusFound)
			return
		}

		// success
		if hc.proxy != nil {
			hc.proxy.ServeHTTP(w, r)
			return
		}

		// top-level domains don't do anything
		if r.URL.Path == "/" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="google" value="notranslate" />
</head>
<body>
<div align="center"><code>¯\_(ツ)_/¯</code></div>
<!-- powered by https://github.com/samthor/https-forward -->
</body>`)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}

	httpListener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		log.Fatalf("could not listen on %s: %v", httpAddr, err)
	}
	httpsListener, err := net.Listen("tcp", httpsAddr)
	if err != nil {
		log.Fatalf("could not listen on %s: %v", httpsAddr, err)
	}

	err = dropPrivileges(*flagUser, *flagCache)
	if err != nil {
		log.Fatalf("could not drop privileges: %v", err)
	}

	var cache autocert.Cache
	if caCacheDir != "" {
		// create CA cache subdirectory after dropping privileges so it is owned by the runtime user
		if err := os.MkdirAll(caCacheDir, 0700); err != nil {
			log.Fatalf("could not create cache directory %s: %v", caCacheDir, err)
		}
		cache = autocert.DirCache(caCacheDir)
	}

	acctKey, err := loadOrCreateAccountKey(context.Background(), cache)
	if err != nil {
		log.Fatalf("could not prepare ACME account key: %v", err)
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

	// eagerly register/log account URI for GTS or when wildcard zones are configured
	startupBases := config.WildcardBases()
	if len(startupBases) > 0 {
		persistMgr.LogWildcardInstructions(context.Background(), startupBases)
	} else if profile.requiresEAB {
		if uri, err := persistMgr.EnsureAccount(context.Background()); err != nil {
			log.Printf("warning: ACME account check failed: %v", err)
		} else {
			log.Printf("acme account ready (ca=%s uri=%s)", profile.name, uri)
		}
	}

	// listen to SIGHUP for config changes
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		for range c {
			err := config.Read(*flagConfig)
			if err != nil {
				log.Printf("could not reload config: %v", err)
				continue
			}
			persistMgr.LogWildcardInstructions(context.Background(), config.WildcardBases())
		}
	}()

	// setup normal certManager sharing the same CA client and account key
	certManager := autocert.Manager{
		Prompt:                 autocert.AcceptTOS,
		HostPolicy:             hostPolicy,
		Email:                  *flagEmail,
		Cache:                  cache,
		Client:                 acmeClient,
		ExternalAccountBinding: eab,
	}

	// configure tlsConfig to allow self-signed on "localhost" and dns-persist-01 wildcards
	tlsConfig := certManager.TLSConfig()
	getCertificate := tlsConfig.GetCertificate
	tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "localhost" {
			if *flagLog {
				log.Printf("using self-signed cert")
			}
			return &selfSignedCert, nil
		}
		if *flagLog {
			log.Printf("tls init %+v", hello)
		}
		if hc, ok := config.For(hello.ServerName); ok && hc.wildcardBase != "" {
			// fail closed for wildcard zones so private hostnames are never leaked via http-01
			return persistMgr.Certificate(hello.Context(), hc.wildcardBase)
		}
		return getCertificate(hello)
	}

	// include certManager's HTTP in https?
	server := &http.Server{
		Handler:           certManager.HTTPHandler(http.HandlerFunc(hostRouter)),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// must call this outside handler; _enables_ http-01
	autocertHTTPHandler := certManager.HTTPHandler(nil) // automatically redirects
	go func() {
		var h http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
			if *flagLog {
				log.Printf("http req: http://%v%v (remote=%v)", r.Host, r.URL.Path, r.RemoteAddr)
			}
			autocertHTTPHandler.ServeHTTP(w, r)
		}
		httpServer := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		log.Fatal(httpServer.Serve(httpListener))
	}()

	log.Fatal(server.ServeTLS(httpsListener, "", ""))
}

// applySnapConfig reads snap configuration values via snapctl when running inside a Snap.
func applySnapConfig() {
	if os.Getenv("SNAP") == "" {
		return
	}
	keys := []string{"http-port", "https-port", "ca", "eab-kid", "eab-hmac", "email", "log", "hsts", "timeout"}
	for _, key := range keys {
		out, err := exec.Command("snapctl", "get", key).Output()
		if err != nil {
			continue
		}
		val := strings.TrimSpace(string(out))
		if val != "" {
			_ = flag.Set(key, val)
		}
	}
}

// normalizeAddr ensures a bare port number like "8080" is formatted as ":8080".
func normalizeAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == "0" {
		return ""
	}
	if !strings.Contains(addr, ":") {
		return ":" + addr
	}
	return addr
}

// dropPrivileges switches the current process to the specified system user.
func dropPrivileges(username, rootCacheDir string) error {
	if username == "" {
		return nil
	}
	u, err := user.Lookup(username)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}

	if rootCacheDir != "" {
		if err := prepareCacheDir(rootCacheDir, uid, gid); err != nil {
			return err
		}
	}

	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	log.Printf("dropped privileges to user=%s (uid=%d gid=%d)", username, uid, gid)
	return nil
}

// prepareCacheDir recursively ensures the cache directory and all entries are owned by uid and gid.
func prepareCacheDir(cacheDir string, uid, gid int) error {
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return err
	}
	// temporarily own cacheDir as root so we can traverse it without CAP_DAC_OVERRIDE
	if err := os.Chown(cacheDir, 0, 0); err != nil {
		return err
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		child := path.Join(cacheDir, entry.Name())
		if entry.IsDir() {
			if err := prepareCacheDir(child, uid, gid); err != nil {
				return err
			}
			continue
		}
		if err := os.Chown(child, uid, gid); err != nil {
			return err
		}
	}
	return os.Chown(cacheDir, uid, gid)
}

func stripPort(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return host
}
