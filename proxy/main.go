package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(healthcheck())
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	cfg, err := LoadConfig()
	if err != nil {
		slog.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:         cfg.RedisAddr,
		Password:     cfg.RedisPassword,
		PoolSize:     cfg.RedisPool,
		MinIdleConns: 8,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  500 * time.Millisecond,
		WriteTimeout: 500 * time.Millisecond,
	})
	defer rdb.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	if err := rdb.Ping(pctx).Err(); err != nil {
		slog.Warn("redis unreachable at startup; continuing", "err", err, "rate_limit_fail_open", cfg.RateFailOpen)
	}
	cancel()

	engine := NewEngine()
	go engine.SyncFromRedis(ctx, rdb, 2*time.Second)

	events := NewEventPublisher(rdb, cfg.EventChannel, 16384, 4)
	limiter := NewRateLimiter(rdb, cfg.RateLimit, cfg.RateWindow, cfg.RateFailOpen)
	srv, err := NewServer(cfg, engine, limiter, &BotDetector{BlockScore: cfg.BotBlockScore}, events)
	if err != nil {
		slog.Error("server init failed", "err", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// WriteTimeout intentionally unset: it would kill long downloads, SSE
		// and WebSocket tunnels. Bound slow readers at your edge LB instead.
	}

	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			errCh <- httpSrv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
			return
		}
		errCh <- httpSrv.ListenAndServe()
	}()
	slog.Info("netarmor proxy started", "listen", cfg.ListenAddr, "upstream", cfg.Upstream,
		"tls", cfg.TLSCert != "", "mode", cfg.WAFMode, "rules", len(engine.rules))

	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			slog.Error("listener failed", "err", err)
		}
	}
	sctx, scancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer scancel()
	_ = httpSrv.Shutdown(sctx)
	events.Close()
}

func healthcheck() int {
	addr := envStr("LISTEN_ADDR", ":8080")
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	scheme := "http"
	if envStr("TLS_CERT_FILE", "") != "" {
		scheme = "https"
	}
	c := &http.Client{
		Timeout: 2 * time.Second,
		// loopback-only probe; certificate name will not match 127.0.0.1
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec
	}
	resp, err := c.Get(scheme + "://" + addr + "/_netarmor/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
