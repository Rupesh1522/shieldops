package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

type Event struct {
	Timestamp int64   `json:"ts"`
	ID        string  `json:"id"`
	IP        string  `json:"ip"`
	Method    string  `json:"method"`
	Host      string  `json:"host"`
	Path      string  `json:"path"`
	Status    int     `json:"status"`
	LatencyMs float64 `json:"latency_ms"`
	Action    string  `json:"action"` // ALLOW | BLOCK | RATE_LIMIT | DETECT
	Threat    string  `json:"threat"`
	Rule      string  `json:"rule,omitempty"`
}

// EventPublisher decouples request handling from Redis: Emit never blocks (it
// drops and counts when the buffer is full), and workers batch events into
// pipelined PUBLISH calls.
type EventPublisher struct {
	ch      chan Event
	rdb     *redis.Client
	channel string
	dropped atomic.Uint64
	wg      sync.WaitGroup
}

func NewEventPublisher(rdb *redis.Client, channel string, buffer, workers int) *EventPublisher {
	p := &EventPublisher{ch: make(chan Event, buffer), rdb: rdb, channel: channel}
	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	go func() { // surface drops without logging per event
		var last uint64
		for range time.Tick(30 * time.Second) {
			if d := p.dropped.Load(); d != last {
				slog.Warn("analytics events dropped", "total", d)
				last = d
			}
		}
	}()
	return p
}

func (p *EventPublisher) Emit(ev Event) {
	select {
	case p.ch <- ev:
	default:
		p.dropped.Add(1)
	}
}

func (p *EventPublisher) worker() {
	defer p.wg.Done()
	batch := make([]Event, 0, 256)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		pipe := p.rdb.Pipeline()
		for i := range batch {
			if b, err := json.Marshal(&batch[i]); err == nil {
				pipe.Publish(ctx, p.channel, b)
			}
		}
		if _, err := pipe.Exec(ctx); err != nil {
			slog.Warn("event publish failed", "err", err, "batch", len(batch))
		}
		cancel()
		batch = batch[:0]
	}
	for {
		select {
		case ev, ok := <-p.ch:
			if !ok {
				flush()
				return
			}
			if batch = append(batch, ev); len(batch) >= 256 {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

// Close drains the buffer. Call only after the HTTP server has stopped.
func (p *EventPublisher) Close() {
	close(p.ch)
	p.wg.Wait()
}
