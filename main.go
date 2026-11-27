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
	"os/signal"
	"os/user"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

var (
	flagHSTS    = flag.Duration("hsts", time.Hour*24, "duration for HSTS header")
	flagTimeout = flag.Duration("timeout", time.Minute, "timeout for proxied hosts")
	flagLog     = flag.Bool("log", false, "set to log all network requests")
	flagEmail   = flag.String("email", "", "email to provide to autocert")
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

	flag.Parse()
	log.Printf("config=%v, cache=%v, user=%v", *flagConfig, *flagCache, *flagUser)

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = *flagTimeout

	config := &configHolder{
		transport: transport,
	}
	err := config.Read(*flagConfig)
	if err != nil {
		log.Fatalf("could not read config: %v", err)
	}

	// listen to SIGHUP for config changes
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		for range c {
			err := config.Read(*flagConfig)
			if err != nil {
				log.Printf("could not reload config: %v", err)
			}
		}
	}()

	hostPolicy := func(c context.Context, host string) error {
		if _, ok := config.For(host); !ok {
			return fmt.Errorf("disallowing host: %v", host)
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

	// setup normal certManager
	certManager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: hostPolicy,
		Email:      *flagEmail,
	}
	if *flagCache != "" {
		certManager.Cache = autocert.DirCache(*flagCache)
	}

	// configure tlsConfig to allow self-signed on "localhost" which comes from e.g. Cloudflare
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
		return getCertificate(hello)
	}

	httpListener, err := net.Listen("tcp", ":http")
	if err != nil {
		log.Fatalf("could not listen on :http: %v", err)
	}
	httpsListener, err := net.Listen("tcp", ":https")
	if err != nil {
		log.Fatalf("could not listen on :https: %v", err)
	}

	err = dropPrivileges(*flagUser, *flagCache)
	if err != nil {
		log.Fatalf("could not drop privileges: %v", err)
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

// dropPrivileges switches the current process to the specified system user.
func dropPrivileges(username, cacheDir string) error {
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

	if cacheDir != "" {
		err = prepareCacheDir(cacheDir, uid, gid)
		if err != nil {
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

// prepareCacheDir ensures the cache directory and its existing entries are owned by uid and gid.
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
		err = os.Chown(path.Join(cacheDir, entry.Name()), uid, gid)
		if err != nil {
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
