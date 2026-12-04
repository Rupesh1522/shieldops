'use strict';

const http = require('http');
const crypto = require('crypto');
const express = require('express');
const Redis = require('ioredis');
const { WebSocketServer, WebSocket } = require('ws');

// ---------------------------------------------------------------- config
const PORT = Number(process.env.PORT) || 4000;
const REDIS_URL = process.env.REDIS_URL || 'redis://redis:6379';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const EVENT_CHANNEL = process.env.EVENT_CHANNEL || 'netarmor:events';
const RULES_KEY = 'netarmor:rules';
const ORIGINS = new Set((process.env.CORS_ORIGIN || 'http://localhost:3000').split(',').map((s) => s.trim()).filter(Boolean));
const MAX_CLIENTS = Number(process.env.MAX_WS_CLIENTS) || 200;
const FLUSH_MS = 100;           // event batching interval
const MAX_ALLOW_PER_TICK = 100; // sample ALLOW events under load; threats are never sampled
const MAX_BUFFERED = 1 << 20;   // per-client backpressure threshold (bytes)

if (ADMIN_TOKEN.length < 16) {
  console.error('ADMIN_TOKEN must be set and at least 16 characters');
  process.exit(1);
}

const RULES = [
  { id: 'sqli', name: 'SQL injection', description: 'UNION, tautology, stacked and time-based query signatures' },
  { id: 'xss', name: 'Cross-site scripting', description: 'Script tags, inline handlers, javascript: URIs, DOM sinks' },
  { id: 'rce', name: 'Remote code execution', description: 'Command injection, Log4Shell, Shellshock, deserialization' },
  { id: 'lfi', name: 'Path traversal and SSRF', description: 'Directory traversal, sensitive files, URL wrappers, cloud metadata' },
  { id: 'bot_mitigation', name: 'Bot mitigation', description: 'Scripted clients and headless browsers' },
  { id: 'rate_limit', name: 'Rate limiting', description: 'Sliding window per client IP' },
];
const RULE_IDS = new Set(RULES.map((r) => r.id));

const tokenHash = crypto.createHash('sha256').update(ADMIN_TOKEN).digest();
function validToken(t) {
  if (typeof t !== 'string' || t.length > 256) return false;
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(t).digest(), tokenHash);
}

// ---------------------------------------------------------------- stats
class Stats {
  constructor() {
    this.startedAt = Date.now();
    this.total = 0;
    this.blocked = 0;
    this.latencySum = 0;
    this.byThreat = new Map();
    this.buckets = Array.from({ length: 64 }, () => ({ sec: 0, count: 0 }));
    this.recent = [];
  }
  record(ev) {
    this.total++;
    this.latencySum += ev.latency_ms;
    if (ev.action === 'BLOCK' || ev.action === 'RATE_LIMIT') this.blocked++;
    if (ev.action !== 'ALLOW' && ev.threat) {
      if (this.byThreat.has(ev.threat) || this.byThreat.size < 32) {
        this.byThreat.set(ev.threat, (this.byThreat.get(ev.threat) || 0) + 1);
      }
    }
    const sec = Math.floor(Date.now() / 1000);
    const b = this.buckets[sec % 64];
    if (b.sec !== sec) { b.sec = sec; b.count = 0; }
    b.count++;
    this.recent.push(ev);
    if (this.recent.length > 100) this.recent.shift();
  }
  countAt(sec) {
    const b = this.buckets[sec % 64];
    return b.sec === sec ? b.count : 0;
  }
  snapshot() {
    const now = Math.floor(Date.now() / 1000);
    const history = [];
    for (let s = now - 60; s < now; s++) history.push(this.countAt(s));
    const rps = (history[59] + history[58] + history[57]) / 3; // last 3 completed seconds
    return {
      rps: Math.round(rps * 10) / 10,
      total: this.total,
      blocked: this.blocked,
      allowed: this.total - this.blocked,
      avgLatencyMs: this.total ? Math.round((this.latencySum / this.total) * 100) / 100 : 0,
      byThreat: Object.fromEntries(this.byThreat),
      history,
      uptimeSec: Math.floor((Date.now() - this.startedAt) / 1000),
    };
  }
}
const stats = new Stats();

function sanitize(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const str = (v, n) => String(v ?? '').slice(0, n);
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  return {
    ts: num(raw.ts) || Date.now(),
    id: str(raw.id, 32),
    ip: str(raw.ip, 45),
    method: str(raw.method, 10),
    host: str(raw.host, 255),
    path: str(raw.path, 256),
    status: num(raw.status),
    latency_ms: num(raw.latency_ms),
    action: str(raw.action, 12),
    threat: str(raw.threat, 32),
    rule: str(raw.rule, 48),
  };
}

// ---------------------------------------------------------------- redis
const sub = new Redis(REDIS_URL, { maxRetriesPerRequest: null });
const cmd = new Redis(REDIS_URL, { maxRetriesPerRequest: 2 });
for (const [n, c] of [['sub', sub], ['cmd', cmd]]) c.on('error', (e) => console.error(`redis(${n}):`, e.message));

let pending = [];
sub.subscribe(EVENT_CHANNEL).catch((e) => console.error('subscribe failed:', e.message));
sub.on('message', (_ch, message) => {
  let ev;
  try { ev = sanitize(JSON.parse(message)); } catch { return; }
  if (!ev) return;
  stats.record(ev);
  if (pending.length < 20000) pending.push(ev);
});

// ---------------------------------------------------------------- http api
const app = express();
app.disable('x-powered-by');

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && (ORIGINS.has(origin) || ORIGINS.has('*'))) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.json({ limit: '1kb' }));

app.get('/healthz', (_req, res) => res.json({ status: 'ok', redis: cmd.status }));

const requireAuth = (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!m || !validToken(m[1])) return res.status(401).json({ error: 'unauthorized' });
  next();
};
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.use('/api', requireAuth);

app.get('/api/rules', wrap(async (_req, res) => {
  const stored = await cmd.hgetall(RULES_KEY);
  res.json(RULES.map((r) => ({ ...r, enabled: stored[r.id] === undefined ? true : stored[r.id] === '1' })));
}));

app.put('/api/rules/:id', wrap(async (req, res) => {
  const { id } = req.params;
  if (!RULE_IDS.has(id)) return res.status(404).json({ error: 'unknown rule' });
  if (typeof req.body?.enabled !== 'boolean') return res.status(400).json({ error: '"enabled" must be a boolean' });
  await cmd.hset(RULES_KEY, id, req.body.enabled ? '1' : '0'); // proxies pick this up within ~2s
  res.json({ id, enabled: req.body.enabled });
}));

app.get('/api/stats', (_req, res) => res.json(stats.snapshot()));

// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  console.error(err.message);
  res.status(err.status || 500).json({ error: err.status ? err.message : 'internal error' });
});

// ---------------------------------------------------------------- websocket
const server = http.createServer(app);
const wss = new WebSocketServer({
  server,
  path: '/ws',
  maxPayload: 4096,
  perMessageDeflate: false,
  verifyClient: (info, done) => {
    if (wss.clients.size >= MAX_CLIENTS) return done(false, 503, 'Too many clients');
    const origin = info.origin;
    if (ORIGINS.has('*') || (origin && ORIGINS.has(origin))) return done(true);
    done(false, 403, 'Forbidden origin');
  },
});

const send = (ws, payload) => {
  if (ws.readyState === WebSocket.OPEN && ws.bufferedAmount < MAX_BUFFERED) ws.send(payload);
};
const broadcast = (payload) => {
  for (const ws of wss.clients) if (ws.authed) send(ws, payload);
};

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.authed = false;
  const authTimer = setTimeout(() => { if (!ws.authed) ws.close(4401, 'auth timeout'); }, 5000);
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('close', () => clearTimeout(authTimer));
  ws.on('error', () => ws.terminate());
  ws.on('message', (data) => {
    if (ws.authed) return; // clients are receive-only after auth
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return ws.close(4400, 'bad message'); }
    if (msg?.type !== 'auth' || !validToken(msg.token)) return ws.close(4401, 'unauthorized');
    ws.authed = true;
    clearTimeout(authTimer);
    ws.send(JSON.stringify({ type: 'hello', stats: stats.snapshot(), recent: stats.recent }));
  });
});

setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, 30000).unref();

// batch events: threats always pass, ALLOW traffic is sampled when a tick is large
setInterval(() => {
  if (!pending.length) return;
  let batch = pending;
  pending = [];
  if (batch.length > MAX_ALLOW_PER_TICK * 2) {
    let allow = 0;
    batch = batch.filter((e) => e.action !== 'ALLOW' || allow++ < MAX_ALLOW_PER_TICK);
  }
  if (wss.clients.size) broadcast(JSON.stringify({ type: 'events', data: batch.slice(-300) }));
}, FLUSH_MS).unref();

setInterval(() => {
  if (wss.clients.size) broadcast(JSON.stringify({ type: 'stats', data: stats.snapshot() }));
}, 1000).unref();

server.listen(PORT, () => console.log(`netarmor analytics listening on :${PORT}`));

const shutdown = () => {
  console.log('shutting down');
  wss.close();
  server.close(() => { sub.disconnect(); cmd.disconnect(); process.exit(0); });
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
