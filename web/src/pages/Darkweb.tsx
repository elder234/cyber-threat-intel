import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError } from '../lib/api';
import { useHasPerm } from '../lib/auth';
import { clsx, relTime } from '../lib/ui';
import { EmptyState, ErrorState, Panel, SeverityChip, Spinner } from '../components/primitives';
import { PageHeader } from './Iocs';
import type {
  DarkwebHit, DarkwebHitStatus, DarkwebInvestigation, DarkwebSource,
  DarkwebSearchResponse, Severity, WatchEntry, WatchKind,
} from '../lib/types';

const WATCH_KINDS: { value: WatchKind; label: string }[] = [
  { value: 'domain', label: 'Domain' },
  { value: 'email', label: 'Email' },
  { value: 'keyword', label: 'Keyword' },
  { value: 'brand', label: 'Brand' },
  { value: 'bin', label: 'Card BIN' },
];
const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const HIT_STATUS: { value: DarkwebHitStatus; label: string }[] = [
  { value: 'new', label: 'New' },
  { value: 'reviewed', label: 'Reviewed' },
  { value: 'actioned', label: 'Actioned' },
  { value: 'false_positive', label: 'False positive' },
];
const PRESETS = [
  { value: 'threat_intel', label: 'Threat intelligence' },
  { value: 'corporate_espionage', label: 'Corporate / data leaks' },
  { value: 'personal_identity', label: 'Personal / identity exposure' },
  { value: 'ransomware_malware', label: 'Ransomware / malware' },
];

export default function DarkwebPage(): JSX.Element {
  const canWrite = useHasPerm('watchlist:write');
  const canRun = useHasPerm('darkweb:run');
  return (
    <div className="space-y-4">
      <PageHeader
        title="Dark-web Monitor"
        subtitle="Module 12 · read-only · Tor-routed · snippets redacted before storage"
      />
      <HealthPanel canRun={canRun} />
      <InvestigationPanel canRun={canRun} />
      <HitsPanel />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <WatchlistPanel canWrite={canWrite} />
        <SourcesPanel canRun={canRun} />
      </div>
    </div>
  );
}

// ── Health ────────────────────────────────────────────────────────────────────
function HealthPanel({ canRun }: { canRun: boolean }): JSX.Element {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ['darkweb-health'], queryFn: () => api.darkweb.health() });
  const h = query.data;
  const live = useMutation({
    mutationFn: () => api.darkweb.health(true),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['darkweb-health'] }),
  });
  const tone = (v: string | undefined) => v === 'up' ? 'text-good'
    : v === 'starting' || v === 'configured' ? 'text-signal'
    : v === 'down' ? 'text-sev-critical' : 'text-ink-faint';

  return (
    <Panel title="Tor & discovery health"
      action={canRun && (
        <button onClick={() => live.mutate()}
          disabled={live.isPending}
          className="rounded border border-base-600 px-2 py-1 font-mono text-[10px] uppercase tracking-wide text-ink-dim transition hover:border-signal hover:text-signal disabled:opacity-50">
          {live.isPending ? 'Checking…' : 'Run live check'}
        </button>
      )}>
      {query.isLoading ? <Spinner label="Checking Tor" />
        : query.error ? <ErrorState error={query.error} retry={() => query.refetch()} />
          : !h ? <EmptyState title="Health unavailable" />
            : (
              <div className="space-y-2">
                <div className="flex flex-wrap gap-x-6 gap-y-2 font-mono text-[11px]">
                  <span>Tor: <strong className={tone(h.tor)}>{h.tor}</strong></span>
                  <span>Robin bridge: <strong className={tone(h.bridge)}>{h.bridge}</strong></span>
                  <span>Onion engines: <strong className={h.enginesUp > 0 ? 'text-good' : 'text-ink-faint'}>
                    {h.enginesUp}/{h.enginesTotal}
                  </strong></span>
                  <span>LLM: <strong className={tone(h.llm)}>{h.llm}</strong>
                    {h.llmModel ? ` (${h.llmModel})` : ''}</span>
                </div>
                {h.message && <p className="font-mono text-[10px] text-ink-faint">{h.message}</p>}
                {h.tor !== 'up' && (
                  <p className="rounded border border-sev-critical/30 bg-sev-critical/10 px-2 py-1.5 font-mono text-[10px] text-sev-critical">
                    Tor is not bootstrapped — onion sources fail closed and no clearnet fallback is used.
                    Engine outages are reported as outages, never as “no exposure”.
                  </p>
                )}
                {h.engines && h.enginesUp === 0 && h.bridge === 'up' && (
                  <p className="rounded border border-signal/30 bg-signal/10 px-2 py-1.5 font-mono text-[10px] text-signal">
                    No onion search engines answered over Tor. Check Tor connectivity before concluding there are no hits.
                  </p>
                )}
                {h.engines && h.enginesUp > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {h.engines.map((e) => (
                      <span key={e.name}
                        className={clsx('rounded px-1.5 py-0.5 font-mono text-[9px]',
                          e.status === 'up' ? 'bg-good/15 text-good' : 'bg-base-700 text-ink-faint')}>
                        {e.name}: {e.status}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
    </Panel>
  );
}

// ── AI investigation / live search ────────────────────────────────────────────
function InvestigationPanel({ canRun }: { canRun: boolean }): JSX.Element {
  const qc = useQueryClient();
  const [query, setQuery] = useState('');
  const [preset, setPreset] = useState('threat_intel');
  const [mode, setMode] = useState<'search' | 'investigate'>('search');
  const [result, setResult] = useState<DarkwebInvestigation | DarkwebSearchResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['darkweb-hits'] });
    qc.invalidateQueries({ queryKey: ['darkweb-sources'] });
    qc.invalidateQueries({ queryKey: ['darkweb-investigations'] });
  };

  const run = useMutation<DarkwebInvestigation | DarkwebSearchResponse, Error, void>({
    mutationFn: () => mode === 'search'
      ? api.darkweb.search(query.trim())
      : api.darkweb.investigate({ query: query.trim(), preset }),
    onSuccess: (data) => { setResult(data); setErr(null); invalidate(); },
    onError: (e) => setErr(
      e instanceof ApiError && e.status === 503
        ? 'Robin sidecar or LLM is not available. Start with `docker compose --profile robin up -d` and configure a model key.'
        : e instanceof ApiError && e.status === 429 ? 'Rate limited or an investigation is already running.'
          : e instanceof Error ? e.message : 'Discovery failed.',
    ),
  });

  const history = useQuery({
    queryKey: ['darkweb-investigations'],
    queryFn: () => api.darkweb.investigations(10),
  });

  function onSubmit(e: FormEvent): void {
    e.preventDefault();
    if (query.trim()) run.mutate();
  }

  return (
    <Panel title="Live onion discovery (Robin)"
      action={<span className="font-mono text-[10px] uppercase tracking-wide text-ink-faint">
        read-only · no raw dumps stored
      </span>}>
      <div className="space-y-3">
        {!canRun ? (
          <p className="text-xs text-ink-faint">Requires the <span className="font-mono">darkweb:run</span> permission.</p>
        ) : (
          <form onSubmit={onSubmit} className="flex flex-wrap items-end gap-2">
            <label className="min-w-[220px] flex-1">
              <span className="eyebrow">Discovery query</span>
              <input value={query} onChange={(e) => setQuery(e.target.value)}
                placeholder="acme.com breach / brand name / leak"
                className="input mt-1 font-mono py-1.5" maxLength={200} />
            </label>
            <label>
              <span className="eyebrow">Mode</span>
              <select value={mode} onChange={(e) => setMode(e.target.value as 'search' | 'investigate')}
                className="input mt-1 py-1.5">
                <option value="search">Search only (free)</option>
                <option value="investigate">AI investigation</option>
              </select>
            </label>
            {mode === 'investigate' && (
              <label>
                <span className="eyebrow">Preset</span>
                <select value={preset} onChange={(e) => setPreset(e.target.value)}
                  className="input mt-1 py-1.5">
                  {PRESETS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
                </select>
              </label>
            )}
            <button type="submit" disabled={run.isPending || !query.trim()}
              className="rounded-md bg-signal px-3 py-1.5 font-display text-sm font-semibold text-base-900 transition hover:bg-signal-soft disabled:opacity-50">
              {run.isPending ? 'Running…' : mode === 'search' ? 'Search onion engines' : 'Investigate'}
            </button>
          </form>
        )}
        {err && <p className="rounded border border-sev-critical/30 bg-sev-critical/10 px-2 py-1.5 text-xs text-sev-critical">{err}</p>}
        {result && <ResultCard result={result} onPivot={(q) => { setQuery(q); setMode('search'); }} />}
        {history.data && history.data.data.length > 0 && !result && (
          <div className="border-t border-base-700 pt-2">
            <p className="eyebrow mb-1">Recent investigations</p>
            <ul className="space-y-1">
              {history.data.data.slice(0, 5).map((inv) => (
                <li key={inv.id}>
                  <button onClick={() => setResult(inv)}
                    className="flex w-full items-center gap-2 rounded px-2 py-1 text-left font-mono text-[11px] text-ink-dim transition hover:bg-base-800">
                    <span className="min-w-0 flex-1 truncate">{inv.query}</span>
                    <span className="text-[10px] text-ink-faint">{inv.status}</span>
                    <span className="text-[10px] text-ink-faint">{relTime(inv.created_at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Panel>
  );
}

function ResultCard({ result, onPivot }: {
  result: DarkwebInvestigation | DarkwebSearchResponse;
  onPivot: (q: string) => void;
}): JSX.Element {
  const isInvestigation = 'summary' in result;
  const stats = isInvestigation ? result.search_stats : result.stats;
  const sources = isInvestigation ? result.sources : result.results;
  const enginesAnswered = Number(stats?.engines_answered ?? 0);
  const enginesQueried = Number(stats?.engines_queried ?? 0);
  return (
    <div className="space-y-2 rounded border border-base-700 bg-base-900/40 p-3">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 font-mono text-[10px]">
        <span className="uppercase tracking-wide text-ink-faint">Status: <strong className="text-ink-dim">{result.status}</strong></span>
        <span className="text-ink-faint">Engines: {enginesAnswered}/{enginesQueried} answered</span>
        <span className="text-ink-faint">Kept: {Number(stats?.results_kept ?? sources.length)}</span>
        <span className="text-ink-faint">New hits: {result.hitsCreated ?? 0}</span>
      </div>
      {enginesAnswered === 0 && (
        <p className="rounded border border-signal/30 bg-signal/10 px-2 py-1 font-mono text-[10px] text-signal">
          Engines unreachable — this is a Tor/outage condition, not evidence of no exposure.
        </p>
      )}
      {isInvestigation && (
        <>
          {result.refined_query && (
            <p className="font-mono text-[11px] text-ink-dim">Refined query: <span className="text-ink">{result.refined_query}</span></p>
          )}
          {result.model && <p className="font-mono text-[10px] text-ink-faint">Model: {result.model}</p>}
          {result.summary && (
            <p className="whitespace-pre-wrap break-words rounded border border-base-700 bg-base-900/60 p-2 text-xs leading-relaxed text-ink-dim">
              {result.summary}
            </p>
          )}
          {result.pivots.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="eyebrow">Pivots</span>
              {result.pivots.map((p) => (
                <button key={p} onClick={() => onPivot(p)}
                  className="rounded border border-base-600 px-1.5 py-0.5 font-mono text-[10px] text-ink-dim transition hover:border-signal hover:text-signal">
                  {p}
                </button>
              ))}
            </div>
          )}
        </>
      )}
      {sources.length > 0 && (
        <ul className="max-h-48 space-y-1 overflow-y-auto">
          {sources.map((s, i) => (
            <li key={`${s.link}-${i}`} className="break-all font-mono text-[10px] text-ink-faint">
              <span className="text-ink-dim">{s.title || '(untitled)'}</span> · {s.link}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ── Hits ──────────────────────────────────────────────────────────────────────
function HitsPanel(): JSX.Element {
  const qc = useQueryClient();
  const canWrite = useHasPerm('watchlist:write');
  const query = useQuery({ queryKey: ['darkweb-hits'], queryFn: () => api.darkweb.hits(100) });
  const hits = query.data?.data ?? [];

  const triage = useMutation({
    mutationFn: ({ id, status }: { id: string; status: DarkwebHitStatus }) => api.darkweb.triageHit(id, status),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['darkweb-hits'] }),
  });

  return (
    <Panel title="Exposure hits" bodyClassName="p-0">
      {query.isLoading ? <Spinner label="Loading hits" />
        : query.error ? <ErrorState error={query.error} retry={() => query.refetch()} />
          : hits.length === 0
            ? <EmptyState title="No exposure detected" hint="Watchlisted values have not been seen on any monitored source." />
            : (
              <ul className="divide-y divide-base-700">
                {hits.map((h) => (
                  <HitRow key={h.id} h={h} canWrite={canWrite}
                    onTriage={(status) => triage.mutate({ id: h.id, status })} />
                ))}
              </ul>
            )}
    </Panel>
  );
}

function HitRow({ h, canWrite, onTriage }: {
  h: DarkwebHit; canWrite: boolean; onTriage: (s: DarkwebHitStatus) => void;
}): JSX.Element {
  return (
    <li className="px-4 py-3">
      <div className="flex items-start gap-3">
        <SeverityChip severity={h.severity} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline gap-x-2">
            <span className="font-mono text-sm text-ink">{h.matched_value}</span>
            <span className="font-mono text-[10px] uppercase tracking-wide text-ink-faint">{h.source_name}</span>
            <span className="font-mono text-[10px] text-ink-faint">{relTime(h.observed_at)}</span>
          </div>
          {h.snippet && (
            <p className="mt-1 break-words rounded border border-base-700 bg-base-900/50 px-2 py-1 font-mono text-[11px] leading-relaxed text-ink-dim">
              {h.snippet}
            </p>
          )}
          <p className="mt-1 break-all font-mono text-[10px] text-ink-faint">{h.url}</p>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          <HitStatusBadge status={h.status} />
          {canWrite && (
            <select
              value={h.status}
              onChange={(e) => onTriage(e.target.value as DarkwebHitStatus)}
              className="rounded border border-base-600 bg-base-800 px-1.5 py-0.5 font-mono text-[10px] text-ink-dim"
            >
              {HIT_STATUS.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
          )}
        </div>
      </div>
    </li>
  );
}

function HitStatusBadge({ status }: { status: DarkwebHitStatus }): JSX.Element {
  const tone = status === 'new' ? 'bg-signal/15 text-signal'
    : status === 'actioned' ? 'bg-good/15 text-good'
      : status === 'false_positive' ? 'bg-base-700 text-ink-faint'
        : 'bg-base-700 text-ink-dim';
  const label = HIT_STATUS.find((s) => s.value === status)?.label ?? status;
  return <span className={clsx('rounded px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wide', tone)}>{label}</span>;
}

// ── Watchlist ────────────────────────────────────────────────────────────────
function WatchlistPanel({ canWrite }: { canWrite: boolean }): JSX.Element {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ['darkweb-watchlist'], queryFn: () => api.darkweb.watchlist() });
  const entries = query.data?.data ?? [];
  const invalidate = () => qc.invalidateQueries({ queryKey: ['darkweb-watchlist'] });

  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => api.darkweb.updateWatch(id, { enabled }),
    onSuccess: invalidate,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.darkweb.removeWatch(id),
    onSuccess: invalidate,
  });

  return (
    <Panel title="Watchlist" bodyClassName="p-0">
      {canWrite && <WatchForm onCreated={invalidate} />}
      {query.isLoading ? <Spinner label="Loading watchlist" />
        : query.error ? <ErrorState error={query.error} retry={() => query.refetch()} />
          : entries.length === 0
            ? <EmptyState title="Nothing watched" hint={canWrite ? 'Add a domain, email, brand or BIN above.' : 'No watchlist entries.'} />
            : (
              <ul className="divide-y divide-base-700">
                {entries.map((w) => (
                  <WatchRow key={w.id} w={w} canWrite={canWrite}
                    onToggle={() => toggle.mutate({ id: w.id, enabled: !w.enabled })}
                    onRemove={() => remove.mutate(w.id)} />
                ))}
              </ul>
            )}
    </Panel>
  );
}

function WatchRow({ w, canWrite, onToggle, onRemove }: {
  w: WatchEntry; canWrite: boolean; onToggle: () => void; onRemove: () => void;
}): JSX.Element {
  return (
    <li className="flex items-center gap-3 px-4 py-2">
      <SeverityChip severity={w.severity} />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-sm text-ink">{w.value}</span>
        <span className="font-mono text-[10px] uppercase tracking-wide text-ink-faint">
          {WATCH_KINDS.find((k) => k.value === w.kind)?.label ?? w.kind}
          {w.label ? ` · ${w.label}` : ''}
        </span>
      </span>
      {canWrite ? (
        <>
          <button onClick={onToggle}
            className={clsx('rounded px-2 py-0.5 font-mono text-[10px] uppercase tracking-wide transition',
              w.enabled ? 'bg-good/15 text-good hover:bg-good/25' : 'bg-base-700 text-ink-faint hover:bg-base-600')}>
            {w.enabled ? 'On' : 'Off'}
          </button>
          <button onClick={onRemove}
            className="rounded border border-base-600 px-2 py-0.5 text-[10px] text-ink-dim transition hover:border-sev-critical/50 hover:text-sev-critical">
            Remove
          </button>
        </>
      ) : (
        <span className={clsx('rounded px-2 py-0.5 font-mono text-[10px] uppercase',
          w.enabled ? 'text-good' : 'text-ink-faint')}>{w.enabled ? 'On' : 'Off'}</span>
      )}
    </li>
  );
}

function WatchForm({ onCreated }: { onCreated: () => void }): JSX.Element {
  const [kind, setKind] = useState<WatchKind>('domain');
  const [value, setValue] = useState('');
  const [severity, setSeverity] = useState<Severity>('high');
  const [err, setErr] = useState<string | null>(null);

  const add = useMutation({
    mutationFn: () => api.darkweb.addWatch({ kind, value: value.trim(), severity }),
    onSuccess: () => { setValue(''); setErr(null); onCreated(); },
    onError: (e) => setErr(
      e instanceof ApiError && e.status === 409 ? 'That value is already watched.'
        : e instanceof ApiError && e.status === 400 ? 'Invalid entry — check the value.'
          : 'Could not add entry.',
    ),
  });

  function onSubmit(e: FormEvent): void {
    e.preventDefault();
    if (value.trim()) add.mutate();
  }

  return (
    <form onSubmit={onSubmit} className="border-b border-base-700 p-3 space-y-2">
      <div className="flex flex-wrap items-end gap-2">
        <label>
          <span className="eyebrow">Kind</span>
          <select value={kind} onChange={(e) => setKind(e.target.value as WatchKind)}
            className="input mt-1 py-1.5">
            {WATCH_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </select>
        </label>
        <label className="min-w-[180px] flex-1">
          <span className="eyebrow">Value</span>
          <input value={value} onChange={(e) => setValue(e.target.value)}
            placeholder="acme.com / user@acme.com / Acme"
            className="input mt-1 font-mono py-1.5" />
        </label>
        <label>
          <span className="eyebrow">Severity</span>
          <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}
            className="input mt-1 py-1.5 capitalize">
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <button type="submit" disabled={add.isPending || !value.trim()}
          className="rounded-md bg-signal px-3 py-1.5 font-display text-sm font-semibold text-base-900 transition hover:bg-signal-soft disabled:opacity-50">
          {add.isPending ? 'Adding…' : 'Add'}
        </button>
      </div>
      {err && <p className="rounded border border-sev-critical/30 bg-sev-critical/10 px-2 py-1 text-xs text-sev-critical">{err}</p>}
    </form>
  );
}

// ── Sources ──────────────────────────────────────────────────────────────────
function SourcesPanel({ canRun }: { canRun: boolean }): JSX.Element {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ['darkweb-sources'], queryFn: () => api.darkweb.sources() });
  const sources = query.data?.data ?? [];
  const [err, setErr] = useState<string | null>(null);
  const invalidate = () => qc.invalidateQueries({ queryKey: ['darkweb-sources'] });

  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Parameters<typeof api.darkweb.updateSource>[1] }) =>
      api.darkweb.updateSource(id, body),
    onSuccess: () => { setErr(null); invalidate(); },
    onError: (e) => setErr(e instanceof Error ? e.message : 'Source update failed.'),
  });
  const promote = useMutation({
    mutationFn: (s: DarkwebSource) => api.darkweb.addSource({
      name: s.name.replace(/^Robin:\s*/, '').slice(0, 120),
      kind: 'leak_site',
      url: s.url,
      enabled: false,
    }),
    onSuccess: () => { setErr(null); invalidate(); },
    onError: (e) => setErr(e instanceof ApiError && e.status === 409
      ? 'That source name already exists.' : e instanceof Error ? e.message : 'Could not add source.'),
  });

  return (
    <Panel title="Monitored sources" bodyClassName="p-0">
      {err && <p className="border-b border-sev-critical/30 bg-sev-critical/10 px-4 py-1.5 text-xs text-sev-critical">{err}</p>}
      {query.isLoading ? <Spinner label="Loading sources" />
        : query.error ? <ErrorState error={query.error} retry={() => query.refetch()} />
          : sources.length === 0
            ? <EmptyState title="No sources configured" hint="Sources are provisioned by the operator." />
            : (
              <ul className="divide-y divide-base-700">
                {sources.map((s) => (
                  <SourceRow key={s.id} s={s} canRun={canRun}
                    onUpdate={(body) => update.mutate({ id: s.id, body })}
                    onPromote={() => promote.mutate(s)} />
                ))}
              </ul>
            )}
      <p className="border-t border-base-700 px-4 py-2 font-mono text-[10px] leading-relaxed text-ink-faint">
        Tor runs default-on and bootstraps before polling. Two public clearnet indexers are enabled
        (ransomware.live, WikiLeaks V2); onion sources still fail closed with no clearnet fallback.
        Robin-discovered candidates stay disabled until you promote and enable them.
      </p>
    </Panel>
  );
}

function SourceRow({ s, canRun, onUpdate, onPromote }: {
  s: DarkwebSource;
  canRun: boolean;
  onUpdate: (body: Parameters<typeof api.darkweb.updateSource>[1]) => void;
  onPromote: () => void;
}): JSX.Element {
  const [editing, setEditing] = useState(false);
  const [url, setUrl] = useState(s.url);
  const health = (s.health ?? 'unknown').toLowerCase();
  const tone = health === 'ok' ? 'text-good'
    : health === 'error' || health === 'unreachable' || health === 'tor_unavailable' ? 'text-sev-critical'
      : 'text-ink-faint';
  const isDiscovery = s.kind === 'discovery';

  return (
    <li className="px-4 py-2">
      <div className="flex items-center gap-3">
        <span className={clsx('h-2 w-2 shrink-0 rounded-full',
          s.enabled ? 'bg-good' : 'bg-base-500')} />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm text-ink">{s.name}</span>
          <span className="block truncate font-mono text-[10px] text-ink-faint">{s.url}</span>
          <span className="font-mono text-[10px] uppercase tracking-wide text-ink-faint">
            {s.kind} · {s.is_onion ? 'onion/Tor' : 'clearnet'}
            {s.discovered_via === 'robin' ? ' · Robin candidate' : ''}
            {' · '}every {Math.round(s.poll_interval_secs / 60)}m
            {s.last_polled_at ? ` · polled ${relTime(s.last_polled_at)}` : ' · never polled'}
          </span>
        </span>
        <span className={clsx('font-mono text-[10px] uppercase', tone)}>{health}</span>
        {canRun && !isDiscovery && (
          <>
            <button onClick={() => { setUrl(s.url); setEditing(!editing); }}
              className="rounded border border-base-600 px-1.5 py-0.5 font-mono text-[10px] text-ink-dim transition hover:border-signal hover:text-signal">
              {editing ? 'Cancel' : 'Edit URL'}
            </button>
            <button onClick={() => onUpdate({ enabled: !s.enabled })}
              className={clsx('rounded px-2 py-0.5 font-mono text-[10px] uppercase tracking-wide transition',
                s.enabled ? 'bg-good/15 text-good hover:bg-good/25' : 'bg-base-700 text-ink-faint hover:bg-base-600')}>
              {s.enabled ? 'On' : 'Off'}
            </button>
          </>
        )}
        {canRun && isDiscovery && (
          <button onClick={onPromote}
            className="rounded border border-signal/50 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wide text-signal transition hover:bg-signal/15">
            Promote
          </button>
        )}
      </div>
      {editing && canRun && (
        <form onSubmit={(e) => { e.preventDefault(); onUpdate({ url: url.trim() }); setEditing(false); }}
          className="mt-2 flex items-center gap-2">
          <input value={url} onChange={(e) => setUrl(e.target.value)}
            className="input min-w-0 flex-1 py-1 font-mono text-[11px]" />
          <button type="submit"
            className="rounded bg-signal px-2 py-1 font-mono text-[10px] font-semibold text-base-900">
            Save
          </button>
        </form>
      )}
    </li>
  );
}
