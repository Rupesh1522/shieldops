package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr      string
	TLSCert, TLSKey string
	Upstream        string
	PreserveHost    bool
	RedisAddr       string
	RedisPassword   string
	RedisPool       int
	EventChannel    string
	RateLimit       int
	RateWindow      time.Duration
	RateFailOpen    bool
	WAFMode         string // "block" | "detect"
	MaxInspectBytes int64  // bytes of request body scanned
	MaxBodyBytes    int64  // hard cap on request body size (413 above)
	TrustedProxies  []netip.Prefix
	BotBlockScore   int
	BotExempt       []string // path prefixes skipped by bot scoring (e.g. /api/)
}

func envStr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int64) int64 {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envBool(k string, def bool) bool {
	if v := os.Getenv(k); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envDur(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func LoadConfig() (*Config, error) {
	c := &Config{
		ListenAddr:      envStr("LISTEN_ADDR", ":8080"),
		TLSCert:         envStr("TLS_CERT_FILE", ""),
		TLSKey:          envStr("TLS_KEY_FILE", ""),
		Upstream:        envStr("UPSTREAM_URL", ""),
		PreserveHost:    envBool("PRESERVE_HOST", true),
		RedisAddr:       envStr("REDIS_ADDR", "redis:6379"),
		RedisPassword:   envStr("REDIS_PASSWORD", ""),
		RedisPool:       int(envInt("REDIS_POOL", 64)),
		EventChannel:    envStr("EVENT_CHANNEL", "netarmor:events"),
		RateLimit:       int(envInt("RATE_LIMIT", 100)),
		RateWindow:      envDur("RATE_WINDOW", time.Minute),
		RateFailOpen:    envBool("RATE_FAIL_OPEN", true),
		WAFMode:         strings.ToLower(envStr("WAF_MODE", "block")),
		MaxInspectBytes: envInt("MAX_INSPECT_BYTES", 1<<20),
		MaxBodyBytes:    envInt("MAX_BODY_BYTES", 32<<20),
		BotBlockScore:   int(envInt("BOT_BLOCK_SCORE", 5)),
		BotExempt:       splitCSV(envStr("BOT_EXEMPT_PREFIXES", "")),
	}
	if c.Upstream == "" {
		return nil, fmt.Errorf("UPSTREAM_URL is required")
	}
	if c.WAFMode != "block" && c.WAFMode != "detect" {
		return nil, fmt.Errorf("WAF_MODE must be block or detect")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return nil, fmt.Errorf("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	for _, tok := range splitCSV(envStr("TRUSTED_PROXIES", "")) {
		var p netip.Prefix
		var err error
		if strings.Contains(tok, "/") {
			p, err = netip.ParsePrefix(tok)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(tok); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES: %q: %w", tok, err)
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}
	return c, nil
}
