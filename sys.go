package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path"
	"strconv"
	"strings"
	"syscall"
)

var (
	snapConfigKeys = []string{
		"http-port",
		"https-port",
		"ca",
		"eab-kid",
		"eab-hmac",
		"email",
		"log",
		"hsts",
		"timeout",
		"wildcard-fallback",
	}
)

// applySnapConfig reads snap configuration values via snapctl when running inside a Snap.
func applySnapConfig() {
	if os.Getenv("SNAP") == "" {
		return
	}
	for _, key := range snapConfigKeys {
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

// stripPort removes a trailing port from a host:port string if present.
func stripPort(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return host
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
