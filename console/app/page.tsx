'use client';

import { useCallback, useEffect, useState } from 'react';

const API = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:4000';
const WS_URL = process.env.NEXT_PUBLIC_WS_URL ?? 'ws://localhost:4000/ws';

interface TrafficEvent {
  ts: number; id: string; ip: string; method: string; path: string;
  status: number; latency_ms: number; action: string; threat: string; rule?: string;
}
interface Stats {
  rps: number; total: number; blocked: number; allowed: number;
  avgLatencyMs: number; byThreat: Record<string, number>; history: number[];
}
interface Rule { id: string; name: string; description: string; enabled: boolean }

const EMPTY: Stats = { rps: 0, total: 0, blocked: 0, allowed: 0, avgLatencyMs: 0, byThreat: {}, history: [] };

// ------------------------------------------------------------------ data hooks

function useLiveTraffic(token: string | null, onAuthFail: () => void) {
  const [connected, setConnected] = useState(false);
  const [stats, setStats] = useState<Stats>(EMPTY);
  const [events, setEvents] = useState<TrafficEvent[]>([]);

  useEffect(() => {
    if (!token) return;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let attempt = 0;
    let closed = false;

    const connect = () => {
      ws = new WebSocket(WS_URL);
      ws.onopen = () => ws?.send(JSON.stringify({ type: 'auth', token }));
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data as string);
        if (msg.type === 'hello') {
          attempt = 0;
          setConnected(true);
          setStats(msg.stats);
          setEvents([...msg.recent].reverse());
        } else if (msg.type === 'stats') {
          setStats(msg.data);
        } else if (msg.type === 'events') {
          setEvents((prev) => [...[...msg.data].reverse(), ...prev].slice(0, 100));
        }
      };
      ws.onclose = (e) => {
        setConnected(false);
        if (closed) return;
        if (e.code === 4401) return onAuthFail();
        timer = setTimeout(connect, Math.min(1000 * 2 ** attempt++, 15000));
      };
      ws.onerror = () => ws?.close();
    };
    connect();
    return () => { closed = true; clearTimeout(timer); ws?.close(); };
  }, [token, onAuthFail]);

  return { connected, stats, events };
}

function useRules(token: string | null) {
  const [rules, setRules] = useState<Rule[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!token) return;
    fetch(`${API}/api/rules`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((r) => { setRules(r); setError(null); })
      .catch((e) => setError(`Could not load rules: ${e.message}`));
  }, [token]);

  const toggle = useCallback(async (id: string, enabled: boolean) => {
    setError(null);
    setRules((rs) => rs.map((r) => (r.id === id ? { ...r, enabled } : r))); // optimistic
    try {
      const res = await fetch(`${API}/api/rules/${id}`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch (e) {
      setRules((rs) => rs.map((r) => (r.id === id ? { ...r, enabled: !enabled } : r)));
      setError(`Could not update rule: ${(e as Error).message}`);
    }
  }, [token]);

  return { rules, toggle, error };
}

// ------------------------------------------------------------------ UI pieces

const PALETTE = ['#ff6b5b', '#f2b84b', '#a78bfa', '#4fd1c5', '#60a5fa', '#f472b6', '#94a3b8'];
const nf = new Intl.NumberFormat();

function Panel({ title, children, className = '' }: { title: string; children: React.ReactNode; className?: string }) {
  return (
    <section className={`rounded-lg border border-edge bg-panel p-5 ${className}`}>
      <h2 className="mb-4 text-sm font-semibold text-mist">{title}</h2>
      {children}
    </section>
  );
}

function Sparkline({ values }: { values: number[] }) {
  if (values.length < 2) return <div className="h-12" />;
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * 100},${30 - (v / max) * 28}`).join(' ');
  return (
    <svg viewBox="0 0 100 30" preserveAspectRatio="none" className="h-12 w-full" aria-label="Requests per second, last 60 seconds">
      <polyline points={pts} fill="none" stroke="#4fd1c5" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

function Donut({ data }: { data: Record<string, number> }) {
  const entries = Object.entries(data).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, [, v]) => s + v, 0);
  let acc = 0;
  if (total === 0) return <p className="py-10 text-center text-sm text-mist">No threats detected yet. Blocked requests will appear here by attack type.</p>;
  return (
    <div className="flex flex-wrap items-center gap-6">
      <svg viewBox="0 0 42 42" className="h-44 w-44 -rotate-90" role="img" aria-label="Attack vector distribution">
        <circle cx="21" cy="21" r="15.9155" fill="none" stroke="#1f3a47" strokeWidth="6" />
        {entries.map(([k, v], i) => {
          const pct = (v / total) * 100;
          const el = (
            <circle key={k} cx="21" cy="21" r="15.9155" fill="none" stroke={PALETTE[i % PALETTE.length]}
              strokeWidth="6" strokeDasharray={`${pct} ${100 - pct}`} strokeDashoffset={-acc} />
          );
          acc += pct;
          return el;
        })}
      </svg>
      <ul className="space-y-1.5 text-sm">
        {entries.map(([k, v], i) => (
          <li key={k} className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-sm" style={{ background: PALETTE[i % PALETTE.length] }} />
            <span className="w-32 text-mist">{k}</span>
            <span className="tabular-nums">{nf.format(v)}</span>
            <span className="text-mist">({Math.round((v / total) * 100)}%)</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Switch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)}
      className={`relative h-6 w-11 shrink-0 rounded-full transition-colors ${checked ? 'bg-sea' : 'bg-edge'}`}>
      <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-deep transition-all ${checked ? 'left-[22px]' : 'left-0.5'}`} />
    </button>
  );
}

const ACTION_STYLE: Record<string, string> = {
  ALLOW: 'border-transparent',
  BLOCK: 'border-coral bg-coral/10',
  RATE_LIMIT: 'border-amber bg-amber/10',
  DETECT: 'border-[#a78bfa] bg-[#a78bfa]/10',
};

// ------------------------------------------------------------------ pages

function Login({ onSubmit }: { onSubmit: (t: string) => void }) {
  const [value, setValue] = useState('');
  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center gap-4 p-6">
      <h1 className="text-2xl font-semibold">NetArmor</h1>
      <p className="text-sm text-mist">Enter the admin token to open the console.</p>
      <input type="password" value={value} onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => e.key === 'Enter' && value && onSubmit(value)}
        className="rounded-md border border-edge bg-panel px-3 py-2" placeholder="Admin token" autoFocus />
      <button onClick={() => value && onSubmit(value)} className="rounded-md bg-sea px-3 py-2 font-medium text-deep">Sign in</button>
    </main>
  );
}

export default function Page() {
  const [token, setToken] = useState<string | null | undefined>(undefined); // undefined = not yet read
  const [authError, setAuthError] = useState(false);

  useEffect(() => setToken(sessionStorage.getItem('na_token')), []);
  const signOut = useCallback((failed = false) => {
    sessionStorage.removeItem('na_token');
    setAuthError(failed);
    setToken(null);
  }, []);
  const onAuthFail = useCallback(() => signOut(true), [signOut]);

  const { connected, stats, events } = useLiveTraffic(token ?? null, onAuthFail);
  const { rules, toggle, error } = useRules(token ?? null);

  if (token === undefined) return null;
  if (!token) {
    return (
      <>
        <Login onSubmit={(t) => { sessionStorage.setItem('na_token', t); setAuthError(false); setToken(t); }} />
        {authError && <p className="-mt-24 text-center text-sm text-coral">That token was rejected. Check ADMIN_TOKEN and try again.</p>}
      </>
    );
  }

  const blockedPct = stats.total ? ((stats.blocked / stats.total) * 100).toFixed(1) : '0.0';

  return (
    <main className="mx-auto max-w-7xl space-y-5 p-5 md:p-8">
      <header className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">NetArmor</h1>
        <div className="flex items-center gap-4 text-sm text-mist">
          <span className="flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${connected ? 'bg-sea' : 'bg-amber'}`} />
            {connected ? 'Live' : 'Reconnecting'}
          </span>
          <button onClick={() => signOut()} className="underline-offset-2 hover:underline">Sign out</button>
        </div>
      </header>

      <div className="grid gap-5 lg:grid-cols-3">
        <Panel title="Requests per second" className="lg:col-span-1">
          <p className="text-5xl font-semibold tabular-nums text-sea">{stats.rps.toFixed(1)}</p>
          <div className="mt-3"><Sparkline values={stats.history} /></div>
          <p className="mt-1 text-xs text-mist">Last 60 seconds · avg latency {stats.avgLatencyMs} ms</p>
        </Panel>
        <Panel title="Blocked threats" className="lg:col-span-1">
          <p className="text-5xl font-semibold tabular-nums text-coral">{nf.format(stats.blocked)}</p>
          <p className="mt-3 text-sm text-mist">
            {blockedPct}% of {nf.format(stats.total)} requests since the analytics service started.
          </p>
        </Panel>
        <Panel title="Rules" className="lg:row-span-2">
          {error && <p className="mb-3 rounded-md bg-coral/10 p-2 text-sm text-coral">{error}</p>}
          <ul className="divide-y divide-edge">
            {rules.map((r) => (
              <li key={r.id} className="flex items-center justify-between gap-4 py-3">
                <div>
                  <p className="font-medium">{r.name}</p>
                  <p className="text-xs text-mist">{r.description}</p>
                </div>
                <Switch checked={r.enabled} onChange={(v) => toggle(r.id, v)} label={`${r.name} ${r.enabled ? 'on' : 'off'}`} />
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-mist">Changes reach every proxy within about two seconds.</p>
        </Panel>
        <Panel title="Attack vector distribution" className="lg:col-span-2">
          <Donut data={stats.byThreat} />
        </Panel>
      </div>

      <Panel title="Live traffic">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-sm">
            <thead className="text-mist">
              <tr><th className="pb-2 font-medium">Time</th><th className="pb-2 font-medium">Client</th><th className="pb-2 font-medium">Request</th>
                <th className="pb-2 font-medium">Status</th><th className="pb-2 font-medium">Latency</th><th className="pb-2 font-medium">Action</th><th className="pb-2 font-medium">Threat</th></tr>
            </thead>
            <tbody>
              {events.length === 0 && <tr><td colSpan={7} className="py-6 text-center text-mist">Waiting for traffic. Send a request through the proxy on port 8080.</td></tr>}
              {events.map((e) => (
                <tr key={e.id} className={`border-l-2 ${ACTION_STYLE[e.action] ?? 'border-transparent'}`}>
                  <td className="py-1.5 pl-2 tabular-nums text-mist">{new Date(e.ts).toLocaleTimeString()}</td>
                  <td className="tabular-nums">{e.ip}</td>
                  <td className="max-w-[280px] truncate font-mono text-xs"><span className="text-mist">{e.method}</span> {e.path}</td>
                  <td className="tabular-nums">{e.status}</td>
                  <td className="tabular-nums">{e.latency_ms.toFixed(1)} ms</td>
                  <td>{e.action.replace('_', ' ').toLowerCase()}</td>
                  <td className="text-mist">{e.threat || '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </main>
  );
}
