package main

import (
	"net/http"
	"regexp"
	"strings"
)

var (
	toolUA = regexp.MustCompile(`(?i)(curl/|wget/|python-requests|python-urllib|aiohttp|httpx|scrapy|go-http-client|^java/|okhttp|libwww|apache-httpclient|node-fetch|axios/|undici|postmanruntime|insomnia|httpie|sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|wfuzz|hydra|acunetix|nessus|burpsuite)`)
	headlessUA = regexp.MustCompile(`(?i)(headlesschrome|phantomjs|puppeteer|playwright|selenium|webdriver|slimerjs|htmlunit)`)
)

// BotDetector scores a request on header-level heuristics. Server-side signals
// only catch unsophisticated automation; pair with a JS/TLS-fingerprint
// challenge for stealth browsers.
type BotDetector struct{ BlockScore int }

func (b *BotDetector) Score(r *http.Request) (score int, reason string) {
	add := func(n int, why string) {
		score += n
		if reason == "" {
			reason = why
		}
	}
	ua := r.UserAgent()
	switch {
	case ua == "":
		add(5, "empty-user-agent")
	case len(ua) < 10:
		add(2, "short-user-agent")
	case len(ua) > 512:
		add(3, "oversized-user-agent")
	}
	if ua != "" {
		if toolUA.MatchString(ua) {
			add(5, "automation-tool")
		}
		if headlessUA.MatchString(ua) {
			add(5, "headless-browser")
		}
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Sec-CH-UA")), "headlesschrome") {
		add(5, "headless-client-hint")
	}
	if strings.HasPrefix(ua, "Mozilla/") { // claims to be a browser; browsers always send these
		if r.Header.Get("Accept-Language") == "" {
			add(2, "missing-accept-language")
		}
		if r.Header.Get("Accept") == "" {
			add(2, "missing-accept")
		}
		if r.Header.Get("Accept-Encoding") == "" {
			add(1, "missing-accept-encoding")
		}
	}
	if r.ProtoMajor == 1 && r.ProtoMinor == 0 {
		add(1, "http-1.0")
	}
	return
}
