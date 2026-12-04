package main

import (
	"context"
	"html"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// Go's regexp package is RE2: matching is linear-time, so attacker-supplied
// input cannot trigger catastrophic backtracking (ReDoS) in the rule engine.

const (
	TPath uint8 = 1 << iota
	TQuery
	THeaders
	TBody
	TAll = TPath | TQuery | THeaders | TBody
)

const RulesKey = "netarmor:rules"

type Rule struct {
	ID      string // unique rule id (logged)
	Group   string // toggle id used by the console (sqli, xss, rce, lfi)
	Threat  string // tag shown in analytics
	Targets uint8
	Re      *regexp.Regexp
}

func mk(id, group, threat string, targets uint8, pattern string) *Rule {
	return &Rule{ID: id, Group: group, Threat: threat, Targets: targets, Re: regexp.MustCompile(pattern)}
}

var defaultRules = []*Rule{
	// ---- SQL injection ----
	mk("sqli-union", "sqli", "SQLi", TAll, `(?i)\bunion\b[\s/*()]+(all[\s/*()]+|distinct[\s/*()]+)?select\b`),
	mk("sqli-tautology", "sqli", "SQLi", TAll, `(?i)\b(or|and)\b\s+['"]?\d+['"]?\s*(=|<|>|<>|like)\s*['"]?\d+`),
	mk("sqli-quote-break", "sqli", "SQLi", TAll, `(?i)['"]\s*(or|and|\|\||&&)\s+['"]?[\w.]+['"]?\s*(=|<|>|like\b)`),
	mk("sqli-comment-tail", "sqli", "SQLi", TAll, `'\s*(--|/\*)`),
	mk("sqli-stacked", "sqli", "SQLi", TAll, `(?i);\s*(select|insert|update|delete|drop|alter|truncate|exec|execute|declare|create|shutdown)\b`),
	mk("sqli-time-based", "sqli", "SQLi", TAll, `(?i)\b(sleep|benchmark|pg_sleep|dbms_pipe\.receive_message)\s*\(|\bwaitfor\s+delay\b`),
	mk("sqli-metadata", "sqli", "SQLi", TAll, `(?i)\b(information_schema|pg_catalog|sqlite_master|sysobjects|mysql\.user)\b`),
	mk("sqli-functions", "sqli", "SQLi", TAll, `(?i)\b(load_file|extractvalue|updatexml)\s*\(|\binto\s+(out|dump)file\b|\bxp_cmdshell\b`),

	// ---- Cross-site scripting ----
	mk("xss-script-tag", "xss", "XSS", TAll, `(?i)<\s*/?\s*script\b`),
	mk("xss-event-handler", "xss", "XSS", TAll, `(?i)[\s"'/]on(abort|blur|change|click|dblclick|error|focus|input|keydown|keypress|keyup|load|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|pointerover|pointerenter|reset|resize|scroll|select|submit|toggle|unload|animationstart|beforeunload|begin|start|finish|wheel|touchstart|auxclick|contextmenu)\s*=`),
	mk("xss-js-uri", "xss", "XSS", TAll, `(?i)(^|[=("'\s])\s*(javascript|vbscript|livescript)\s*:`),
	mk("xss-dangerous-tag", "xss", "XSS", TAll, `(?i)<\s*(iframe|object|embed|applet|svg|math|marquee|isindex)\b`),
	mk("xss-tag-handler", "xss", "XSS", TAll, `(?i)<\s*(img|body|video|audio|details|input|source|a)\b[^>]{0,200}\bon[a-z]+\s*=`),
	mk("xss-dom-sink", "xss", "XSS", TAll, `(?i)\b(document|window)\s*\.\s*(cookie|location|write|domain|open)\b`),
	mk("xss-data-uri", "xss", "XSS", TAll, `(?i)\bdata\s*:\s*text/html`),

	// ---- Remote code execution / injection ----
	mk("rce-cmd-args", "rce", "RCE", TAll, `(?i)(;|\|\||\||&&|\x60|\$\()\s*(cat|ls|wget|curl|nc|ncat|netcat|bash|sh|zsh|python[23]?|perl|ruby|php|ping|nslookup|chmod|chown|rm|echo|powershell|cmd)\s+[-/.\w$"']`),
	mk("rce-cmd-bare", "rce", "RCE", TAll, `(?i)(;|\|\||\||&&|\x60|\$\()\s*(whoami|uname|ifconfig|ipconfig|hostname)\b|(;|\||&&)\s*id\s*($|;|\||&)`),
	mk("rce-shell-path", "rce", "RCE", TAll, `(?i)(/bin/(ba|z|c|k|da)?sh\b|/usr/bin/(env|python|perl)\b|\bcmd\.exe\b|\bpowershell(\.exe)?\s+-)`),
	mk("rce-log4shell", "rce", "RCE", TAll, `(?i)\$\{\s*(jndi|env|sys|java|lower|upper|date|ctx|main|bundle|k8s|docker|spring|web|marker|sd|log4j)\s*:|\$\{[^}]{0,40}j[^}]{0,15}n[^}]{0,15}d[^}]{0,15}i[^}]{0,15}:`),
	mk("rce-php-func", "rce", "RCE", TAll, `(?i)\b(eval|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*[$"'\w]`),
	mk("rce-shellshock", "rce", "RCE", THeaders, `\(\)\s*\{[^}]*\}\s*;`),
	mk("rce-expression", "rce", "RCE", TAll, `(?i)\bclass\.(module\.)?classloader\b|\{\{[^}]{0,60}(__class__|__globals__|__builtins__|\.constructor|config\.items)|#\{[^}]{0,60}T\(java\.lang|\bjava\.lang\.(runtime|processbuilder)\b|\bruntime\.getruntime\(\)`),
	mk("rce-deserialization", "rce", "RCE", THeaders|TBody|TQuery, `rO0AB[A-Za-z0-9+/]{20,}|O:\d{1,3}:"[\w\\]{1,100}":\d{1,3}:\{`),

	// ---- Path traversal / LFI / SSRF ----
	mk("lfi-traversal", "lfi", "LFI", TAll, `(?:^|[/\\=\s'"])\.\.(?:[/\\]|;/)`),
	mk("lfi-sensitive-file", "lfi", "LFI", TAll, `(?i)/etc/(passwd|shadow|hosts|group|sudoers)\b|/proc/self/(environ|cmdline|fd|maps)|\b(boot|win)\.ini\b|/(\.env|\.git/config|\.aws/credentials|wp-config\.php)\b`),
	mk("lfi-wrapper", "lfi", "LFI", TAll, `(?i)\b(php|expect|phar|zip|gopher|dict|jar|glob|file)://`),
	mk("ssrf-metadata", "lfi", "SSRF", TAll, `(?i)\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b`),
	mk("scan-admin-paths", "lfi", "LFI", TPath, `(?i)^/(phpmyadmin|wp-login\.php|xmlrpc\.php|\.git/)`),
}

// ---------------------------------------------------------------------------

type Inspectable struct{ Path, Query, Headers, Body string }

type Match struct {
	Rule   *Rule
	Target string
}

// Engine holds immutable compiled rules plus an atomically-swapped map of
// per-group enable overrides (synced from Redis). Lock-free on the hot path.
type Engine struct {
	rules     []*Rule
	overrides atomic.Pointer[map[string]bool]
}

func NewEngine() *Engine {
	e := &Engine{rules: defaultRules}
	m := map[string]bool{}
	e.overrides.Store(&m)
	return e
}

// Enabled reports whether a toggle (sqli, xss, rce, lfi, bot_mitigation,
// rate_limit) is active. Unknown/unset toggles default to enabled.
func (e *Engine) Enabled(id string) bool {
	if v, ok := (*e.overrides.Load())[id]; ok {
		return v
	}
	return true
}

func (e *Engine) Inspect(in *Inspectable) *Match {
	ov := *e.overrides.Load()
	for _, rule := range e.rules {
		if v, ok := ov[rule.Group]; ok && !v {
			continue
		}
		if rule.Targets&TPath != 0 && in.Path != "" && rule.Re.MatchString(in.Path) {
			return &Match{rule, "path"}
		}
		if rule.Targets&TQuery != 0 && in.Query != "" && rule.Re.MatchString(in.Query) {
			return &Match{rule, "query"}
		}
		if rule.Targets&THeaders != 0 && in.Headers != "" && rule.Re.MatchString(in.Headers) {
			return &Match{rule, "headers"}
		}
		if rule.Targets&TBody != 0 && in.Body != "" && rule.Re.MatchString(in.Body) {
			return &Match{rule, "body"}
		}
	}
	return nil
}

// SyncFromRedis polls the rule toggle hash. On Redis errors the last known
// state is kept (no flapping to "all enabled" during an outage).
func (e *Engine) SyncFromRedis(ctx context.Context, rdb *redis.Client, every time.Duration) {
	refresh := func() {
		c, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		kv, err := rdb.HGetAll(c, RulesKey).Result()
		if err != nil {
			slog.Warn("rule sync failed", "err", err)
			return
		}
		m := make(map[string]bool, len(kv))
		for k, v := range kv {
			m[k] = v == "1" || v == "true"
		}
		e.overrides.Store(&m)
	}
	refresh()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			refresh()
		}
	}
}

// ---------------------------------------------------------------------------
// Normalisation: defeat common encoding evasions before matching.

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// lenientUnescape decodes valid %XX sequences and leaves malformed ones
// intact, so a stray "%zz" cannot be used to stop decoding of the rest.
func lenientUnescape(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func decodeUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+6 <= len(s) && s[i+1] == 'u' {
			if n, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(n))
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func normalize(s string, plusAsSpace bool) string {
	if s == "" {
		return s
	}
	if plusAsSpace {
		s = strings.ReplaceAll(s, "+", " ")
	}
	for i := 0; i < 3; i++ { // multi-pass handles double/triple encoding
		d := lenientUnescape(s)
		if d == s {
			break
		}
		s = d
	}
	if strings.IndexByte(s, '&') >= 0 {
		s = html.UnescapeString(s)
	}
	s = decodeUnicodeEscapes(s)
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return s
}
