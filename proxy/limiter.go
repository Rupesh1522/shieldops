package main

import (
	"context"
	"net/netip"
	"time"

	"github.com/redis/go-redis/v9"
)

// Sliding Window Counter: two adjacent fixed-window counters are blended by how
// far we are into the current window:
//     estimate = prev * (1 - elapsed/window) + current
// O(1) memory per client, atomic (single Lua script), and uses Redis TIME so
// every proxy replica shares one clock. Denied requests are not counted.
//
// The hash tag in the key ({ip}) keeps both counters in one Redis Cluster slot.
var slidingWindow = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local idx = math.floor(now / window)
local curKey = KEYS[1] .. ':' .. idx
local prevKey = KEYS[1] .. ':' .. (idx - 1)
local cur = tonumber(redis.call('GET', curKey) or '0')
local prev = tonumber(redis.call('GET', prevKey) or '0')
local elapsed = (now % window) / window
local est = prev * (1 - elapsed) + cur
if est + 1 > limit then
  return {0, 0, window - (now % window)}
end
redis.call('INCR', curKey)
redis.call('PEXPIRE', curKey, window * 2)
return {1, math.floor(limit - est - 1), 0}
`)

type RateLimiter struct {
	rdb      *redis.Client
	limit    int
	window   time.Duration
	failOpen bool
	timeout  time.Duration
}

type RateResult struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

func NewRateLimiter(rdb *redis.Client, limit int, window time.Duration, failOpen bool) *RateLimiter {
	return &RateLimiter{rdb: rdb, limit: limit, window: window, failOpen: failOpen, timeout: 50 * time.Millisecond}
}

// rateKey buckets IPv6 clients by /64 so a single host can't rotate through
// its address space to evade the limit.
func rateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a.Is6() && !a.Is4In6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

func (l *RateLimiter) Allow(ctx context.Context, ip string) (RateResult, error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	out, err := slidingWindow.Run(ctx, l.rdb,
		[]string{"netarmor:rl:{" + rateKey(ip) + "}"},
		l.window.Milliseconds(), l.limit).Int64Slice()
	if err != nil || len(out) < 3 {
		return RateResult{Allowed: l.failOpen}, err
	}
	return RateResult{
		Allowed:    out[0] == 1,
		Remaining:  int(out[1]),
		RetryAfter: time.Duration(out[2]) * time.Millisecond,
	}, nil
}
