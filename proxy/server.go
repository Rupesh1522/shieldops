package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Server struct {
	cfg     *Config
	engine  *Engine
	limiter *RateLimiter
	bots    *BotDetector
	events  *EventPublisher
	proxy   *httputil.ReverseProxy
}

type apiError struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
	Threat    string `json:"threat,omitempty"`
}

func NewServer(cfg *Config, engine *Engine, limiter *RateLimiter, bots *BotDetector, events *EventPublisher) (*Server, error) {
	target, err := url.Parse(cfg.Upstream)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("invalid UPSTREAM_URL %q", cfg.Upstream)
	}
	s := &Server{cfg: cfg, engine: engine, limiter: limiter, bots: bots, events: events}

	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	s.proxy = &httputil.ReverseProxy{
		Transport: transport,
		// Rewrite (not Director) strips client-supplied Forwarded/X-Forwarded-*
		// headers first, so they cannot be spoofed to the origin.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if cfg.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-For", s.clientIP(pr.In))
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			rid := r.Header.Get("X-Request-Id")
			var mbe *http.MaxBytesError
			switch {
			case errors.As(err, &mbe):
				writeJSON(w, http.StatusRequestEntityTooLarge, apiError{"payload_too_large", "Request body exceeds the permitted size", rid, ""})
			case errors.Is(err, context.Canceled):
				w.WriteHeader(499) // client went away
			default:
				slog.Warn("upstream error", "request_id", rid, "err", err)
				writeJSON(w, http.StatusBadGateway, apiError{"bad_gateway", "Origin server is unavailable", rid, ""})
			}
		},
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_netarmor/healthz" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	start := time.Now()
	id := newRequestID()
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	ip := s.clientIP(r)
	ev := Event{ID: id, IP: ip, Method: r.Method, Host: r.Host, Path: truncate(r.URL.Path, 256), Action: "ALLOW"}
	defer func() {
		ev.Timestamp = time.Now().UnixMilli()
		ev.Status = sw.status
		ev.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
		s.events.Emit(ev)
	}()

	sw.Header().Set("X-NetArmor-Request-ID", id)
	r.Header.Set("X-Request-Id", id) // propagated to origin; overwrites any client value

	// 1. Rate limiting (cheapest check first)
	if s.engine.Enabled("rate_limit") {
		res, err := s.limiter.Allow(r.Context(), ip)
		if err != nil {
			slog.Warn("rate limiter unavailable", "err", err, "fail_open", s.cfg.RateFailOpen)
		} else {
			sw.Header().Set("X-RateLimit-Limit", strconv.Itoa(s.cfg.RateLimit))
			sw.Header().Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
		}
		if !res.Allowed {
			secs := int((res.RetryAfter + time.Second - 1) / time.Second)
			if secs < 1 {
				secs = 1
			}
			sw.Header().Set("Retry-After", strconv.Itoa(secs))
			ev.Action, ev.Threat, ev.Rule = "RATE_LIMIT", "Rate Limit", "rate-limit"
			writeJSON(sw, http.StatusTooManyRequests, apiError{"too_many_requests", "Rate limit exceeded. Retry after the indicated delay.", id, ""})
			return
		}
	}

	// 2. Bot mitigation
	if s.engine.Enabled("bot_mitigation") && !s.botExempt(r.URL.Path) {
		if score, reason := s.bots.Score(r); score >= s.bots.BlockScore {
			ev.Action, ev.Threat, ev.Rule = "BLOCK", "Bot", "bot-"+reason
			writeJSON(sw, http.StatusForbidden, apiError{"forbidden", "Automated traffic is not permitted", id, "Bot"})
			return
		}
	}

	// 3. Signature inspection
	if s.cfg.MaxBodyBytes > 0 && r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(sw, r.Body, s.cfg.MaxBodyBytes)
	}
	in, err := s.buildInspectable(r)
	if err != nil {
		status := http.StatusBadRequest
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			status = http.StatusRequestEntityTooLarge
		}
		ev.Action, ev.Threat, ev.Rule = "BLOCK", "Malformed Request", "body-read"
		writeJSON(sw, status, apiError{"bad_request", "Request could not be read", id, ""})
		return
	}
	if m := s.engine.Inspect(in); m != nil {
		ev.Threat, ev.Rule = m.Rule.Threat, m.Rule.ID
		slog.Info("waf match", "request_id", id, "ip", ip, "rule", m.Rule.ID, "target", m.Target, "mode", s.cfg.WAFMode)
		if s.cfg.WAFMode == "block" {
			ev.Action = "BLOCK"
			writeJSON(sw, http.StatusForbidden, apiError{"forbidden", "Request blocked by NetArmor WAF: attack signature detected", id, m.Rule.Threat})
			return
		}
		ev.Action = "DETECT"
	}

	// 4. Forward to origin
	s.proxy.ServeHTTP(sw, r)
}

var skipBodyPrefixes = []string{"image/", "video/", "audio/", "font/"}

// buildInspectable normalises every attack surface. The body prefix is read
// into a fresh buffer (not pooled: the transport may still read it after
// ServeHTTP returns) and replayed to the origin followed by the unread tail.
func (s *Server) buildInspectable(r *http.Request) (*Inspectable, error) {
	in := &Inspectable{
		Path:  normalize(r.URL.EscapedPath(), false),
		Query: normalize(r.URL.RawQuery, true),
	}
	var hb strings.Builder
	for k, vs := range r.Header {
		if k == "Authorization" || k == "Proxy-Authorization" || k == "X-Request-Id" {
			continue
		}
		for _, v := range vs {
			hb.WriteString(v)
			hb.WriteByte('\n')
		}
	}
	in.Headers = normalize(hb.String(), false)

	if r.Body == nil || r.Body == http.NoBody {
		return in, nil
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	for _, p := range skipBodyPrefixes {
		if strings.HasPrefix(ct, p) {
			return in, nil
		}
	}
	capHint := s.cfg.MaxInspectBytes
	if r.ContentLength > 0 && r.ContentLength < capHint {
		capHint = r.ContentLength
	}
	buf := bytes.NewBuffer(make([]byte, 0, capHint))
	if _, err := io.Copy(buf, io.LimitReader(r.Body, s.cfg.MaxInspectBytes)); err != nil {
		return nil, err
	}
	orig := r.Body
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf.Bytes()), orig), Closer: orig}
	in.Body = normalize(buf.String(), strings.Contains(ct, "x-www-form-urlencoded"))
	return in, nil
}

func (s *Server) botExempt(path string) bool {
	for _, p := range s.cfg.BotExempt {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func (s *Server) isTrusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP returns the TCP peer unless it is a configured trusted proxy, in
// which case X-Forwarded-For is walked right-to-left to the first untrusted hop.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if len(s.cfg.TrustedProxies) == 0 || !s.isTrusted(peer) {
		return peer.String()
	}
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return peer.String()
	}
	parts := strings.Split(strings.Join(xff, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		if a = a.Unmap(); !s.isTrusted(a) {
			return a.String()
		}
	}
	return peer.String()
}

// ---------------------------------------------------------------------------

type replayBody struct {
	io.Reader
	io.Closer
}

// statusWriter records the status code while remaining compatible with
// streaming, SSE and WebSocket upgrades (via Flush/Unwrap).
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
