import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  FileText,
  FolderOpen,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import type { AnalysisDigest, KnownNetworks, ThreatAssessment } from './lib/analyzer';

interface ScenarioItem {
  filename: string;
  title: string;
  subtitle: string;
  focusRule: string;
  rowCount: number;
  rawText: string;
}

interface RepoFileItem {
  name: string;
  content: string;
}

type ActiveTab = 'triage' | 'logs' | 'playbook' | 'portfolio';

function buildTicketMarkdown(assessment: ThreatAssessment, digest: AnalysisDigest, sourceName: string): string {
  const rulesMd =
    assessment.playbook_rules_triggered.length > 0
      ? assessment.playbook_rules_triggered
          .map((r) => `- **${r.rule_id} (${r.rule_name})**: ${r.reason}`)
          .join('\n')
      : '- None triggered';

  const evidenceMd =
    assessment.grounded_evidence.length > 0
      ? assessment.grounded_evidence
          .map((e) => `- \`${e.timestamp_utc}\` | \`${e.source_ip}\` — ${e.observation}`)
          .join('\n')
      : '- None cited';

  const blindSpotsMd =
    assessment.investigation_blind_spots.length > 0
      ? assessment.investigation_blind_spots.map((b) => `- ${b}`).join('\n')
      : '- None detected';

  const nextStepsMd =
    assessment.next_steps.length > 0
      ? assessment.next_steps.map((s) => `- [ ] ${s}`).join('\n')
      : '- [ ] No follow-up required';

  return `## SOC Identity Triage Brief (${sourceName})
- **Recommended Action:** ${assessment.recommended_action}
- **Severity:** ${assessment.severity}
- **Confidence:** ${assessment.confidence}
- **Events Processed:** ${digest.total_raw_rows} raw (${digest.interactive_count} preserved interactive/anomaly, ${digest.token_refresh_collapsed_count} collapsed token refreshes)

### Summary
${assessment.summary}

### Investigation Blind Spots
${blindSpotsMd}

### Playbook Rules Triggered
${rulesMd}

### Grounded Evidence
${evidenceMd}

### Next Steps
${nextStepsMd}

### User Verification Draft
> ${assessment.user_verification_message || 'N/A'}`;
}

function getActionTone(action: ThreatAssessment['recommended_action']) {
  switch (action) {
    case 'Escalate to Incident':
      return {
        surface: 'bg-red-50 border-red-200',
        text: 'text-red-800',
        label: 'Incident Escalation Required',
      };
    case 'Verify with User':
      return {
        surface: 'bg-amber-50 border-amber-200',
        text: 'text-amber-900',
        label: 'Out-of-Band Verification',
      };
    case 'Needs Manual Review':
      return {
        surface: 'bg-amber-50 border-amber-200',
        text: 'text-amber-900',
        label: 'Analyst Review Required',
      };
    case 'Likely Benign':
      return {
        surface: 'bg-emerald-50 border-emerald-200',
        text: 'text-emerald-800',
        label: 'Nominal Activity',
      };
  }
}

export default function App() {
  const [scenarios, setScenarios] = useState<ScenarioItem[]>([]);
  const [playbook, setPlaybook] = useState<string>('');
  const [knownNetworks, setKnownNetworks] = useState<KnownNetworks | null>(null);
  const [repoFiles, setRepoFiles] = useState<RepoFileItem[]>([]);

  const [selectedSource, setSelectedSource] = useState<string>('');
  const [rawText, setRawText] = useState<string>('');
  const [isCustomUpload, setIsCustomUpload] = useState<boolean>(false);

  const [digest, setDigest] = useState<AnalysisDigest | null>(null);
  const [assessment, setAssessment] = useState<ThreatAssessment | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('triage');
  const [selectedRepoFile, setSelectedRepoFile] = useState<string>('analyzer.py');

  const [loadingBootstrap, setLoadingBootstrap] = useState<boolean>(true);
  const [loadingAssess, setLoadingAssess] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [logSearch, setLogSearch] = useState<string>('');
  const [copiedTicket, setCopiedTicket] = useState<boolean>(false);
  const [copiedCode, setCopiedCode] = useState<boolean>(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const runDeterministicPreview = useCallback(async (text: string, filename: string) => {
    setErrorMsg(null);
    try {
      const res = await fetch('/api/analyze-deterministic', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawText: text, filename }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to parse logs.');
      }
      setDigest(data.digest);
    } catch (err) {
      setDigest(null);
      setErrorMsg(err instanceof Error ? err.message : 'Deterministic analysis failed.');
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch('/api/bootstrap');
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to load workspace data.');
        if (!active) return;

        setScenarios(data.scenarios || []);
        setPlaybook(data.playbook || '');
        setKnownNetworks(data.knownNetworks || null);
        setRepoFiles(data.repoFiles || []);

        if (data.scenarios?.length > 0) {
          const first = data.scenarios[0];
          setSelectedSource(first.filename);
          setRawText(first.rawText);
          await runDeterministicPreview(first.rawText, first.filename);
        }
      } catch (err) {
        if (active) {
          setErrorMsg(err instanceof Error ? err.message : 'Initialization failed.');
        }
      } finally {
        if (active) setLoadingBootstrap(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [runDeterministicPreview]);

  const handleSelectScenario = async (item: ScenarioItem) => {
    setIsCustomUpload(false);
    setSelectedSource(item.filename);
    setRawText(item.rawText);
    setAssessment(null);
    setActiveTab('triage');
    await runDeterministicPreview(item.rawText, item.filename);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setIsCustomUpload(true);
    setSelectedSource(file.name);
    setRawText(text);
    setAssessment(null);
    setActiveTab('triage');
    await runDeterministicPreview(text, file.name);
    e.target.value = '';
  };

  const handleRunAssessment = async () => {
    if (!rawText || !selectedSource) return;
    setLoadingAssess(true);
    setErrorMsg(null);
    setActiveTab('triage');
    try {
      const res = await fetch('/api/assess', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawText, filename: selectedSource }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Threat assessment request failed.');
      }
      setDigest(data.digest);
      setAssessment(data.assessment);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Threat assessment failed.');
    } finally {
      setLoadingAssess(false);
    }
  };

  const filteredEvents = useMemo(() => {
    if (!digest) return [];
    const q = logSearch.trim().toLowerCase();
    if (!q) return digest.preserved_events;
    return digest.preserved_events.filter(
      (ev) =>
        ev.user.toLowerCase().includes(q) ||
        (ev.source_ip || '').toLowerCase().includes(q) ||
        (ev.protocol_or_app || '').toLowerCase().includes(q) ||
        (ev.country || '').toLowerCase().includes(q) ||
        ev.network_class.toLowerCase().includes(q)
    );
  }, [digest, logSearch]);

  const handleCopyTicket = async () => {
    if (!assessment || !digest) return;
    const md = buildTicketMarkdown(assessment, digest, selectedSource);
    await navigator.clipboard.writeText(md);
    setCopiedTicket(true);
    setTimeout(() => setCopiedTicket(false), 2000);
  };

  const activeRepoContent = useMemo(() => {
    return repoFiles.find((f) => f.name === selectedRepoFile)?.content || '';
  }, [repoFiles, selectedRepoFile]);

  const handleCopyRepoFile = async () => {
    if (!activeRepoContent) return;
    await navigator.clipboard.writeText(activeRepoContent);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 2000);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Top Bar Contract: 3 zones (Wordmark — 4 concise single-line links — 1 primary CTA) */}
      <header className="bg-white border-b border-slate-200 px-6 py-3.5 flex items-center justify-between gap-8 sticky top-0 z-20">
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('triage');
          }}
          className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
        >
          AuthGuard Triage
        </a>

        <nav className="flex items-center gap-6 text-sm font-medium text-slate-600 overflow-x-auto">
          <button
            type="button"
            onClick={() => setActiveTab('triage')}
            className={`whitespace-nowrap shrink-0 pb-0.5 transition-colors border-b-2 ${
              activeTab === 'triage'
                ? 'text-slate-900 border-slate-900'
                : 'border-transparent hover:text-slate-900'
            }`}
          >
            Triage Brief
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('logs')}
            className={`whitespace-nowrap shrink-0 pb-0.5 transition-colors border-b-2 ${
              activeTab === 'logs'
                ? 'text-slate-900 border-slate-900'
                : 'border-transparent hover:text-slate-900'
            }`}
          >
            Grounded Logs
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('playbook')}
            className={`whitespace-nowrap shrink-0 pb-0.5 transition-colors border-b-2 ${
              activeTab === 'playbook'
                ? 'text-slate-900 border-slate-900'
                : 'border-transparent hover:text-slate-900'
            }`}
          >
            Playbook & Networks
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('portfolio')}
            className={`whitespace-nowrap shrink-0 pb-0.5 transition-colors border-b-2 ${
              activeTab === 'portfolio'
                ? 'text-slate-900 border-slate-900'
                : 'border-transparent hover:text-slate-900'
            }`}
          >
            Python Repo
          </button>
        </nav>

        <div className="shrink-0">
          <button
            type="button"
            onClick={handleRunAssessment}
            disabled={loadingAssess || !digest}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <Play className="w-3.5 h-3.5" />
            {loadingAssess ? 'Assessing...' : 'Run Assessment'}
          </button>
        </div>
      </header>

      {/* Main Workspace */}
      <div className="flex-1 flex flex-col lg:flex-row max-w-[1440px] w-full mx-auto">
        {/* Left Sidebar: Demo Scenarios & Upload */}
        <aside className="w-full lg:w-[290px] shrink-0 bg-white border-b lg:border-b-0 lg:border-r border-slate-200 p-5 flex flex-col gap-6">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 mb-1">Log Source</h2>
            <p className="text-xs text-slate-500 leading-relaxed">
              Select a synthetic validation scenario or upload exported CSV/JSON authentication logs.
            </p>
          </div>

          <div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.csv"
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-slate-700 bg-slate-50 border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap"
            >
              <Upload className="w-3.5 h-3.5" />
              Upload CSV / JSON Log
            </button>
            {isCustomUpload && (
              <div className="mt-2 px-3 py-2 bg-slate-100 rounded-md text-xs text-slate-700 font-mono truncate">
                Active file: {selectedSource}
              </div>
            )}
          </div>

          <div className="border-t border-slate-200 pt-5">
            <h3 className="text-xs font-semibold text-slate-700 mb-3">Built-In Scenarios</h3>
            {loadingBootstrap ? (
              <div className="space-y-2.5">
                {[1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className="h-16 bg-slate-100 rounded-lg animate-pulse" />
                ))}
              </div>
            ) : (
              <div className="space-y-2">
                {scenarios.map((item) => {
                  const isActive = !isCustomUpload && selectedSource === item.filename;
                  return (
                    <button
                      key={item.filename}
                      type="button"
                      onClick={() => handleSelectScenario(item)}
                      className={`w-full text-left p-3 rounded-lg border transition-colors ${
                        isActive
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-800 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      <div className="text-xs font-semibold leading-snug mb-1">{item.title}</div>
                      <div
                        className={`text-[11px] flex items-center gap-1.5 ${
                          isActive ? 'text-slate-300' : 'text-slate-500'
                        }`}
                      >
                        <span>{item.focusRule}</span>
                        <span aria-hidden="true">·</span>
                        <span className="tabular-nums">{item.rowCount} rows</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="border-t border-slate-200 pt-4 text-xs text-slate-500 space-y-1.5">
            <div className="font-semibold text-slate-700">Non-Negotiable Guardrails</div>
            <p className="leading-relaxed">
              GeoIP-only jumps never auto-escalate. Null security fields trigger explicit Blind Spots and block benign clearance.
            </p>
          </div>
        </aside>

        {/* Primary Viewport */}
        <main className="flex-1 p-6 lg:p-8 min-w-0 space-y-6">
          {errorMsg && (
            <div className="p-4 bg-red-50 border border-red-200 rounded-lg flex items-start gap-3 text-sm text-red-800">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold">Processing Error</div>
                <div className="text-xs mt-0.5">{errorMsg}</div>
              </div>
            </div>
          )}

          {/* Deterministic Pre-Processor Strip */}
          {digest && (
            <section aria-label="Deterministic pre-processing metrics">
              <div className="flex flex-wrap items-baseline justify-between gap-4 mb-3">
                <div>
                  <h1 className="text-xl font-bold text-slate-900 tracking-tight">
                    {isCustomUpload
                      ? `Uploaded Log: ${selectedSource}`
                      : scenarios.find((s) => s.filename === selectedSource)?.title || 'Log Analysis'}
                  </h1>
                  <p className="text-xs text-slate-500 mt-0.5">
                    {selectedSource} · UTC normalized · {digest.counts.failed_logins} failed logins ·{' '}
                    {digest.counts.mfa_denied_or_timeout} denied MFA ·{' '}
                    {digest.counts.legacy_auth_events} legacy auth
                  </p>
                </div>
                {assessment && (
                  <button
                    type="button"
                    onClick={handleCopyTicket}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap"
                  >
                    {copiedTicket ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedTicket ? 'Copied Ticket Markdown' : 'Copy Markdown for Ticket'}
                  </button>
                )}
              </div>

              <div className="grid grid-cols-2 md:grid-cols-4 bg-white border border-slate-200 rounded-lg divide-y md:divide-y-0 md:divide-x divide-slate-200">
                <div className="p-4">
                  <div className="text-xs text-slate-500">Raw Log Rows</div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 mt-1">
                    {digest.total_raw_rows}
                  </div>
                </div>
                <div className="p-4">
                  <div className="text-xs text-slate-500">Preserved Interactive / Anomaly</div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 mt-1">
                    {digest.interactive_count}
                  </div>
                </div>
                <div className="p-4">
                  <div className="text-xs text-slate-500">Collapsed Token Refreshes</div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 mt-1">
                    {digest.token_refresh_collapsed_count}
                  </div>
                </div>
                <div className="p-4">
                  <div className="text-xs text-slate-500">Rejected Ambiguous TZ</div>
                  <div
                    className={`text-2xl font-bold font-mono tabular-nums mt-1 ${
                      digest.rejected_timestamp_rows > 0 ? 'text-amber-700' : 'text-slate-900'
                    }`}
                  >
                    {digest.rejected_timestamp_rows}
                  </div>
                </div>
              </div>
            </section>
          )}

          {/* TAB 1: TRIAGE BRIEF */}
          {activeTab === 'triage' && digest && (
            <div className="space-y-6">
              {/* Investigation Blind Spots Callout (Rule 2) */}
              {digest.blind_spots.length > 0 && (
                <section className="p-5 bg-amber-50 border border-amber-300 rounded-lg space-y-2.5">
                  <div className="flex items-center gap-2 text-amber-900 font-semibold text-sm">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>Investigation Blind Spots Detected — Confidence Capped & Benign Clearance Blocked</span>
                  </div>
                  <ul className="space-y-1.5 text-xs text-amber-900 list-disc pl-5">
                    {digest.blind_spots.map((b, idx) => (
                      <li key={idx}>
                        <span className="font-mono font-medium">{b.field}</span>: {b.detail}
                        {b.examples && b.examples.length > 0 && (
                          <span className="text-amber-800"> (Examples: {b.examples.join(', ')})</span>
                        )}
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {/* Deterministic Indicators Overview */}
              <section className="bg-white border border-slate-200 rounded-lg p-5">
                <h2 className="text-sm font-semibold text-slate-900 mb-3">
                  Deterministic Pre-Processor Signals
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                  <div className="space-y-1">
                    <div className="text-slate-500">GeoIP Jump & Secondary Risk</div>
                    <div className="font-medium text-slate-900">
                      {digest.flags.geo_jump_detected
                        ? digest.flags.secondary_risk_present
                          ? 'Geo jump + secondary risk present'
                          : 'Geo jump only (no secondary risk)'
                        : 'No GeoIP jump detected'}
                    </div>
                  </div>
                  <div className="space-y-1">
                    <div className="text-slate-500">Push Bombing / Brute Force</div>
                    <div className="font-medium text-slate-900">
                      {digest.flags.mfa_fatigue_detected
                        ? 'MFA fatigue pattern matched'
                        : digest.flags.brute_force_or_spray_detected
                        ? 'Brute force / spray matched'
                        : 'None detected'}
                    </div>
                  </div>
                  <div className="space-y-1">
                    <div className="text-slate-500">Protocol & Device Hygiene</div>
                    <div className="font-medium text-slate-900">
                      {digest.flags.legacy_protocol_used ? 'Legacy auth protocol used' : 'Modern SSO protocols'} ·{' '}
                      {digest.flags.unrecognized_device_present ? 'Unrecognized device' : 'Known devices only'}
                    </div>
                  </div>
                </div>
              </section>

              {/* Assessment Decision Brief */}
              {loadingAssess ? (
                <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
                  <div className="h-6 w-64 bg-slate-100 rounded animate-pulse" />
                  <div className="h-4 w-full bg-slate-100 rounded animate-pulse" />
                  <div className="h-4 w-5/6 bg-slate-100 rounded animate-pulse" />
                  <div className="grid grid-cols-2 gap-4 pt-2">
                    <div className="h-32 bg-slate-100 rounded animate-pulse" />
                    <div className="h-32 bg-slate-100 rounded animate-pulse" />
                  </div>
                </section>
              ) : assessment ? (
                <div className="space-y-6">
                  {/* Decision Banner */}
                  {(() => {
                    const tone = getActionTone(assessment.recommended_action);
                    return (
                      <section className={`p-6 border rounded-lg ${tone.surface}`}>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pb-5 border-b border-black/10">
                          <div>
                            <div className="text-xs text-slate-600">Recommended Action</div>
                            <div className={`text-xl font-bold mt-1 ${tone.text}`}>
                              {assessment.recommended_action}
                            </div>
                            <div className="text-xs text-slate-600 mt-0.5">{tone.label}</div>
                          </div>
                          <div>
                            <div className="text-xs text-slate-600">Severity</div>
                            <div className="text-xl font-bold text-slate-900 mt-1">{assessment.severity}</div>
                          </div>
                          <div>
                            <div className="text-xs text-slate-600">Confidence Level</div>
                            <div className="text-xl font-bold text-slate-900 mt-1">{assessment.confidence}</div>
                          </div>
                        </div>
                        <p className="text-sm text-slate-800 leading-relaxed pt-4">{assessment.summary}</p>
                      </section>
                    );
                  })()}

                  {/* Post-LLM Guardrail Overrides Notice (if triggered) */}
                  {assessment.guardrail_overrides && assessment.guardrail_overrides.length > 0 && (
                    <section className="p-4 bg-slate-100 border border-slate-300 rounded-lg text-xs text-slate-800 space-y-1">
                      <div className="font-semibold flex items-center gap-1.5">
                        <ShieldCheck className="w-4 h-4 text-slate-700" />
                        Deterministic Post-LLM Guardrail Enforced
                      </div>
                      <ul className="list-disc pl-5 space-y-0.5">
                        {assessment.guardrail_overrides.map((g, i) => (
                          <li key={i}>{g}</li>
                        ))}
                      </ul>
                    </section>
                  )}

                  {/* Rules & Grounded Evidence */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
                      <h2 className="text-sm font-semibold text-slate-900">Playbook Rules Triggered</h2>
                      {assessment.playbook_rules_triggered.length === 0 ? (
                        <p className="text-xs text-slate-500">No escalation rules triggered.</p>
                      ) : (
                        <div className="divide-y divide-slate-100">
                          {assessment.playbook_rules_triggered.map((rule, idx) => (
                            <div key={idx} className="py-3 first:pt-0 last:pb-0">
                              <div className="text-xs font-semibold text-slate-900">
                                <span className="font-mono text-slate-600">{rule.rule_id}</span> · {rule.rule_name}
                              </div>
                              <p className="text-xs text-slate-600 mt-1 leading-relaxed">{rule.reason}</p>
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="border-t border-slate-200 pt-4">
                        <h3 className="text-sm font-semibold text-slate-900 mb-2.5">Analyst Next Steps</h3>
                        <ul className="space-y-2 text-xs text-slate-700 list-disc pl-4">
                          {assessment.next_steps.map((step, idx) => (
                            <li key={idx} className="leading-relaxed">
                              {step}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </section>

                    <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
                      <h2 className="text-sm font-semibold text-slate-900">Grounded Evidence</h2>
                      {assessment.grounded_evidence.length === 0 ? (
                        <p className="text-xs text-slate-500">No evidence citations returned.</p>
                      ) : (
                        <div className="divide-y divide-slate-100">
                          {assessment.grounded_evidence.map((ev, idx) => (
                            <div key={idx} className="py-3 first:pt-0 last:pb-0">
                              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                                <span className="font-mono text-slate-800 font-medium">
                                  {ev.timestamp_utc} · {ev.source_ip}
                                </span>
                                <span
                                  className={`text-[11px] font-medium ${
                                    ev.verified_in_input ? 'text-emerald-700' : 'text-amber-700'
                                  }`}
                                >
                                  {ev.verified_in_input ? 'Verified in input' : 'Unverified citation'}
                                </span>
                              </div>
                              <p className="text-xs text-slate-600 mt-1 leading-relaxed">{ev.observation}</p>
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="border-t border-slate-200 pt-4">
                        <h3 className="text-sm font-semibold text-slate-900 mb-2">
                          Suggested Out-of-Band User Verification
                        </h3>
                        <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md text-xs text-slate-700 leading-relaxed font-mono">
                          {assessment.user_verification_message || 'N/A'}
                        </div>
                      </div>
                    </section>
                  </div>
                </div>
              ) : (
                <section className="bg-white border border-slate-200 rounded-lg p-8 text-center space-y-3">
                  <ShieldAlert className="w-7 h-7 text-slate-400 mx-auto" />
                  <h2 className="text-base font-semibold text-slate-900">
                    Deterministic Pre-Processing Complete
                  </h2>
                  <p className="text-xs text-slate-600 max-w-lg mx-auto leading-relaxed">
                    {digest.total_raw_rows} log rows normalized to UTC, {digest.token_refresh_collapsed_count} repetitive
                    token refreshes collapsed, and {digest.interactive_count} interactive/anomaly events preserved.
                    Click Run Assessment to evaluate against playbook.md.
                  </p>
                  <div className="pt-1">
                    <button
                      type="button"
                      onClick={handleRunAssessment}
                      className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors"
                    >
                      <Play className="w-3.5 h-3.5" />
                      Run Assessment
                    </button>
                  </div>
                </section>
              )}
            </div>
          )}

          {/* TAB 2: GROUNDED LOGS */}
          {activeTab === 'logs' && digest && (
            <div className="space-y-6">
              <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900">
                      Preserved Interactive & Anomaly Events ({filteredEvents.length})
                    </h2>
                    <p className="text-xs text-slate-500 mt-0.5">
                      100% of interactive logins, failures, new devices, and risky IPs preserved in UTC chronological order.
                    </p>
                  </div>
                  <div className="relative w-full sm:w-64">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={logSearch}
                      onChange={(e) => setLogSearch(e.target.value)}
                      placeholder="Filter user, IP, country..."
                      className="w-full pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md focus:outline-none focus:border-slate-900"
                    />
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                        <th className="py-2.5 px-3 whitespace-nowrap">Timestamp (UTC)</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">User</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">Source IP / Country</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">Network Class</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">Auth / MFA</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">Protocol</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">Known Device</th>
                        <th className="py-2.5 px-3">Device / User-Agent (Sanitized)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {filteredEvents.map((ev) => (
                        <tr key={`${ev.row_index}-${ev.timestamp_utc}`} className="hover:bg-slate-50">
                          <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap text-slate-800">
                            {ev.timestamp_utc}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap text-slate-800">{ev.user}</td>
                          <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap text-slate-800">
                            {ev.source_ip || 'null'} · {ev.country || '??'}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span
                              className={`font-medium ${
                                ev.network_risk === 'risky'
                                  ? 'text-red-700'
                                  : ev.network_risk === 'trusted'
                                  ? 'text-emerald-700'
                                  : 'text-slate-700'
                              }`}
                            >
                              {ev.network_class}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                            <span className={ev.auth_result === 'failure' ? 'text-red-700 font-semibold' : ''}>
                              {ev.auth_result ?? 'null'}
                            </span>
                            {' / '}
                            <span
                              className={
                                ev.mfa_status === 'denied' || ev.mfa_status === null
                                  ? 'text-amber-700 font-semibold'
                                  : ''
                              }
                            >
                              {ev.mfa_status ?? 'null'}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span className={ev.is_legacy_protocol ? 'text-amber-700 font-semibold' : 'text-slate-700'}>
                              {ev.protocol_or_app ?? 'null'}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap font-mono">
                            {ev.is_known_device === null ? 'null' : ev.is_known_device ? 'true' : 'false'}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 max-w-xs truncate">
                            {ev.device_or_user_agent || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              {digest.collapsed_token_refreshes.length > 0 && (
                <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                  <div className="p-4 border-b border-slate-200">
                    <h2 className="text-sm font-semibold text-slate-900">
                      Collapsed Token Refreshes ({digest.token_refresh_collapsed_count} events grouped into{' '}
                      {digest.collapsed_token_refreshes.length} summaries)
                    </h2>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                          <th className="py-2.5 px-3">User</th>
                          <th className="py-2.5 px-3">Source IP</th>
                          <th className="py-2.5 px-3">Network</th>
                          <th className="py-2.5 px-3 text-right">Count</th>
                          <th className="py-2.5 px-3">First UTC</th>
                          <th className="py-2.5 px-3">Last UTC</th>
                          <th className="py-2.5 px-3">Protocols</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {digest.collapsed_token_refreshes.map((grp, idx) => (
                          <tr key={idx} className="hover:bg-slate-50">
                            <td className="py-2.5 px-3 text-slate-800">{grp.user}</td>
                            <td className="py-2.5 px-3 font-mono tabular-nums">{grp.source_ip}</td>
                            <td className="py-2.5 px-3 text-slate-600">{grp.network_class}</td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-right font-semibold">
                              {grp.count}
                            </td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600">{grp.first_utc}</td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600">{grp.last_utc}</td>
                            <td className="py-2.5 px-3 text-slate-600">{grp.protocols.join(', ')}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}

              {digest.rejected_rows.length > 0 && (
                <section className="bg-amber-50 border border-amber-300 rounded-lg p-4 space-y-2">
                  <h2 className="text-sm font-semibold text-amber-900">
                    Rejected Rows — Ambiguous or Unparseable Timezones ({digest.rejected_rows.length})
                  </h2>
                  <div className="space-y-1 text-xs font-mono text-amber-900">
                    {digest.rejected_rows.map((r) => (
                      <div key={r.row_index}>
                        Row {r.row_index}: raw_timestamp="{r.raw_timestamp}" · reason={r.reason} · ip={r.source_ip}
                      </div>
                    ))}
                  </div>
                </section>
              )}
            </div>
          )}

          {/* TAB 3: PLAYBOOK & NETWORKS */}
          {activeTab === 'playbook' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <FileText className="w-4 h-4 text-slate-500" />
                  <span>playbook.md</span>
                </div>
                <pre className="text-xs font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-4 overflow-x-auto whitespace-pre-wrap leading-relaxed max-h-[680px]">
                  {playbook}
                </pre>
              </section>

              <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <FolderOpen className="w-4 h-4 text-slate-500" />
                  <span>known_networks.json (Offline IP/ASN Lookup)</span>
                </div>
                <pre className="text-xs font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-4 overflow-x-auto leading-relaxed max-h-[680px]">
                  {knownNetworks ? JSON.stringify(knownNetworks, null, 2) : ''}
                </pre>
              </section>
            </div>
          )}

          {/* TAB 4: PYTHON PORTFOLIO REPO */}
          {activeTab === 'portfolio' && (
            <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-2">
                  <FileCode2 className="w-4 h-4 text-slate-600" />
                  <h2 className="text-sm font-semibold text-slate-900">
                    Python + Streamlit Portfolio Repository Files
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={handleCopyRepoFile}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-50 border border-slate-300 rounded-md hover:bg-slate-100 transition-colors"
                >
                  {copiedCode ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCode ? 'Copied File' : `Copy ${selectedRepoFile}`}
                </button>
              </div>

              <div className="flex flex-wrap gap-1.5 p-3 bg-slate-50 border-b border-slate-200">
                {repoFiles.map((f) => (
                  <button
                    key={f.name}
                    type="button"
                    onClick={() => setSelectedRepoFile(f.name)}
                    className={`px-3 py-1.5 text-xs font-mono rounded-md transition-colors ${
                      selectedRepoFile === f.name
                        ? 'bg-slate-900 text-white font-medium'
                        : 'bg-white text-slate-700 border border-slate-200 hover:bg-slate-100'
                    }`}
                  >
                    {f.name}
                  </button>
                ))}
              </div>

              <pre className="p-5 text-xs font-mono text-slate-800 overflow-x-auto leading-relaxed max-h-[640px]">
                {activeRepoContent}
              </pre>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
