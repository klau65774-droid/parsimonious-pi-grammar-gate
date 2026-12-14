import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  createGrammar,
  getLatestBenchmarks,
  getTelemetry,
  listGrammars,
  parseCompare,
  redactScan,
  streamProbe,
} from './api';
import { useAnimatedNumber } from './hooks/useAnimatedNumber';
import type {
  BenchmarkReport,
  GrammarRecord,
  ParseCompareResponse,
  RedactScanResponse,
  StreamProbeResponse,
  TabKey,
  TelemetryResponse,
  ThemeMode,
} from './types';

interface LabPreset {
  id: string;
  label: string;
  grammarName: string;
  payload: string;
  strictRfc8259: boolean;
  maxDepth: number;
  simulatedTempC: number | null;
}

function buildDemoCredentialPreset(): string {
  const synthKey = ['gh', 'p_', 'Demo'.repeat(9)].join('');
  return `{"tool": "deploy_edge", "token": "${synthKey}"}`;
}

const LAB_PRESETS: LabPreset[] = [
  {
    id: 'valid_tool',
    label: 'Valid Tool Call',
    grammarName: 'json_tool_call',
    payload: '{"tool": "read_gpio", "args": {"pin": 17, "pull": "up"}}',
    strictRfc8259: true,
    maxDepth: 128,
    simulatedTempC: null,
  },
  {
    id: 'deep_nest',
    label: 'Depth-360 Nesting',
    grammarName: 'json_tool_call',
    payload: `${'['.repeat(360)}1${']'.repeat(360)}`,
    strictRfc8259: false,
    maxDepth: 512,
    simulatedTempC: null,
  },
  {
    id: 'rfc_nan',
    label: 'RFC-8259 NaN/Dup',
    grammarName: 'json_tool_call',
    payload: '{"sensor": NaN, "pin": 1, "pin": 2}',
    strictRfc8259: true,
    maxDepth: 128,
    simulatedTempC: null,
  },
  {
    id: 'secret_leak',
    label: 'OOD Secret Guard',
    grammarName: 'json_tool_call',
    payload: buildDemoCredentialPreset(),
    strictRfc8259: true,
    maxDepth: 128,
    simulatedTempC: null,
  },
  {
    id: 'thermal_80',
    label: 'Thermal 81C Shed',
    grammarName: 'json_tool_call',
    payload: '{"tool": "infer_slm", "args": {"tokens": 64}}',
    strictRfc8259: true,
    maxDepth: 128,
    simulatedTempC: 81.0,
  },
];

const STREAM_PRESETS: Array<{ id: string; label: string; chunks: string[] }> = [
  {
    id: 'valid_stream',
    label: 'Valid SLM Stream',
    chunks: ['{"tool":', ' "read_gpi', 'o", "args":', ' {"pin": 17}', '}'],
  },
  {
    id: 'broken_stream',
    label: 'Syntax Break Stream',
    chunks: ['{"tool":', ' "read_gpio",', ' "pin": ', 'bad_bareword}'],
  },
];

const TABS: Array<{ key: TabKey; label: string }> = [
  { key: 'lab', label: 'Gate' },
  { key: 'stream', label: 'Stream' },
  { key: 'security', label: 'Guard' },
  { key: 'benchmarks', label: 'Bench' },
];

function statusTone(statusText: string): string {
  if (statusText === 'PENDING') return 'status-neutral';
  if (statusText === 'PASSED' || statusText === 'COMPLETE' || statusText === 'NORMAL' || statusText === 'ok') {
    return 'status-ok';
  }
  if (statusText === 'PARTIAL_VALID' || statusText === 'THROTTLED' || statusText === 'SKIPPED') {
    return 'status-warn';
  }
  return 'status-err';
}

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const attr = document.documentElement.dataset.theme;
    return attr === 'dark' ? 'dark' : 'light';
  });
  const [activeTab, setActiveTab] = useState<TabKey>('lab');

  const trackRef = useRef<HTMLDivElement | null>(null);
  const tabRefs = useRef<Record<TabKey, HTMLButtonElement | null>>({
    lab: null,
    stream: null,
    security: null,
    benchmarks: null,
  });
  const [glider, setGlider] = useState<{ x: number; w: number }>({ x: 3, w: 68 });

  const [telemetry, setTelemetry] = useState<TelemetryResponse | null>(null);
  const [grammars, setGrammars] = useState<GrammarRecord[]>([]);
  const [benchmarkError, setBenchmarkError] = useState(false);
  const [benchmarks, setBenchmarks] = useState<BenchmarkReport | null>(null);

  // Lab state
  const [selectedPresetId, setSelectedPresetId] = useState<string>('valid_tool');
  const [grammarName, setGrammarName] = useState<string>('json_tool_call');
  const [payload, setPayload] = useState<string>(LAB_PRESETS[0].payload);
  const [runBaseline, setRunBaseline] = useState<boolean>(true);
  const [strictRfc8259, setStrictRfc8259] = useState<boolean>(true);
  const [redactSecretsFlag, setRedactSecretsFlag] = useState<boolean>(true);
  const [maxDepth, setMaxDepth] = useState<number>(128);
  const [simTempC, setSimTempC] = useState<number | null>(null);
  const [showAdvancedRules, setShowAdvancedRules] = useState<boolean>(false);
  const [customRules, setCustomRules] = useState<string>('');
  const [compareResult, setCompareResult] = useState<ParseCompareResponse | null>(null);
  const [labLoading, setLabLoading] = useState<boolean>(false);
  const [labError, setLabError] = useState<string | null>(null);

  // Stream Probe state
  const [streamChunks, setStreamChunks] = useState<string[]>(STREAM_PRESETS[0].chunks);
  const [streamResult, setStreamResult] = useState<StreamProbeResponse | null>(null);
  const [streamStepCursor, setStreamStepCursor] = useState<number>(0);
  const [streamPlaying, setStreamPlaying] = useState<boolean>(false);
  const [streamError, setStreamError] = useState<string | null>(null);

  // Guard / Registry state
  const [scanText, setScanText] = useState<string>(buildDemoCredentialPreset());
  const [scanResult, setScanResult] = useState<RedactScanResponse | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [newGrammarName, setNewGrammarName] = useState<string>('gpio_cmd');
  const [newGrammarTitle, setNewGrammarTitle] = useState<string>('GPIO Pin Command');
  const [newGrammarDesc, setNewGrammarDesc] = useState<string>('Edge pin command DSL');
  const [newGrammarRules, setNewGrammarRules] = useState<string>(
    'cmd = action " " pin\naction = "READ" / "WRITE"\npin = ~r"GPIO\\d{1,2}"',
  );
  const [grammarMsg, setGrammarMsg] = useState<string | null>(null);
  const [grammarErr, setGrammarErr] = useState<string | null>(null);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      document.documentElement.style.colorScheme = next;
      try {
        localStorage.setItem('pi-gate-theme', next);
      } catch {
        // Ignore storage restrictions
      }
      return next;
    });
  }, []);

  const syncGlider = useCallback(() => {
    const track = trackRef.current;
    const btn = tabRefs.current[activeTab];
    if (!track || !btn) return;
    setGlider({ x: btn.offsetLeft, w: btn.offsetWidth });
  }, [activeTab]);

  useLayoutEffect(() => {
    syncGlider();
  }, [syncGlider]);

  useEffect(() => {
    const track = trackRef.current;
    if (!track || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => syncGlider());
    ro.observe(track);
    window.addEventListener('resize', syncGlider);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', syncGlider);
    };
  }, [syncGlider]);

  // Initial system bootstrap
  useEffect(() => {
    let active = true;
    Promise.allSettled([listGrammars(), getLatestBenchmarks()]).then(
      ([gramRes, benchRes]) => {
        if (!active) return;
        if (gramRes.status === 'fulfilled') setGrammars(gramRes.value);
        if (benchRes.status === 'fulfilled') setBenchmarks(benchRes.value);
        else setBenchmarkError(true);
      },
    );
    return () => {
      active = false;
    };
  }, []);

  // Auto-run debounced parse compare
  useEffect(() => {
    const controller = new AbortController();
    setCompareResult(null);
    setLabLoading(true);
    setLabError(null);
    const timer = window.setTimeout(async () => {
      try {
        const res = await parseCompare(
          {
            grammar_name: grammarName,
            custom_rules: showAdvancedRules && customRules.trim() ? customRules : null,
            payload,
            run_baseline: runBaseline,
            strict_rfc8259: strictRfc8259,
            redact_secrets: redactSecretsFlag,
            max_depth: maxDepth,
            simulated_temp_c: simTempC,
          },
          controller.signal,
        );
        if (!controller.signal.aborted) setCompareResult(res);
      } catch (err) {
        if (!controller.signal.aborted) setLabError((err as Error).message);
      } finally {
        if (!controller.signal.aborted) {
          setLabLoading(false);
          getTelemetry({ simulated_temp_c: simTempC })
            .then((tel) => { if (!controller.signal.aborted) setTelemetry(tel); })
            .catch(() => { if (!controller.signal.aborted) setTelemetry(null); });
        }
      }
    }, 180);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [
    grammarName,
    payload,
    runBaseline,
    strictRfc8259,
    redactSecretsFlag,
    maxDepth,
    simTempC,
    showAdvancedRules,
    customRules,
  ]);

  // Auto-run stream probe when chunks change
  useEffect(() => {
    const controller = new AbortController();
    setStreamResult(null);
    setStreamError(null);
    streamProbe(
      {
        grammar_name: 'json_tool_call',
        chunks: streamChunks,
        redact_secrets: true,
      },
      controller.signal,
    )
      .then((res) => {
        if (controller.signal.aborted) return;
        setStreamResult(res);
        setStreamStepCursor(Math.max(0, res.steps.length - 1));
        setStreamError(null);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setStreamError((err as Error).message);
        }
      });
    return () => controller.abort();
  }, [streamChunks]);

  // Stop stream playback when leaving Stream tab
  useEffect(() => {
    if (activeTab !== 'stream' && streamPlaying) {
      setStreamPlaying(false);
    }
  }, [activeTab, streamPlaying]);

  // Playback timer on Stream tab
  useEffect(() => {
    if (!streamPlaying || !streamResult || streamResult.steps.length === 0) return;
    if (streamStepCursor >= streamResult.steps.length - 1) {
      setStreamPlaying(false);
      return;
    }
    const id = window.setTimeout(() => setStreamStepCursor(streamStepCursor + 1), 450);
    return () => window.clearTimeout(id);
  }, [streamPlaying, streamResult, streamStepCursor]);

  // Auto-run redaction scan when Guard text changes
  useEffect(() => {
    const controller = new AbortController();
    setScanResult(null);
    setScanError(null);
    const id = window.setTimeout(() => {
      redactScan({ text: scanText, check_rfc8259: false }, controller.signal)
        .then((res) => {
          if (controller.signal.aborted) return;
          setScanResult(res);
          setScanError(null);
        })
        .catch((err) => {
          if (!controller.signal.aborted) setScanError((err as Error).message);
        });
    }, 150);
    return () => {
      controller.abort();
      window.clearTimeout(id);
    };
  }, [scanText]);

  const applyLabPreset = (preset: LabPreset) => {
    setShowAdvancedRules(false);
    setSelectedPresetId(preset.id);
    setGrammarName(preset.grammarName);
    setPayload(preset.payload);
    setStrictRfc8259(preset.strictRfc8259);
    setMaxDepth(preset.maxDepth);
    if (simTempC !== preset.simulatedTempC) setTelemetry(null);
    setSimTempC(preset.simulatedTempC);
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const idx = TABS.findIndex((t) => t.key === activeTab);
    let nextIdx = idx;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = TABS.length - 1;
    else return;
    e.preventDefault();
    const nextKey = TABS[nextIdx].key;
    setActiveTab(nextKey);
    tabRefs.current[nextKey]?.focus();
  };

  const handleRegisterGrammar = async (e: React.FormEvent) => {
    e.preventDefault();
    setGrammarErr(null);
    setGrammarMsg(null);
    try {
      const created = await createGrammar({
        name: newGrammarName.trim(),
        title: newGrammarTitle.trim(),
        description: newGrammarDesc.trim(),
        rules_text: newGrammarRules,
      });
      setGrammarMsg(`Saved grammar "${created.name}" (${created.rule_count} rules) to SQLite WAL.`);
      const updated = await listGrammars();
      setGrammars(updated);
    } catch (err) {
      setGrammarErr((err as Error).message);
    }
  };

  const animTemp = useAnimatedNumber(telemetry?.temperature_c ?? 0);
  const animRss = useAnimatedNumber(telemetry?.current_rss_mb ?? 0);
  const animLatency = useAnimatedNumber(compareResult?.hardened.duration_ms ?? 0);
  const unavailable = labError ? 'UNAVAILABLE' : 'PENDING';
  const activeHardenedStatus = compareResult?.hardened.status ?? unavailable;
  const activeBaselineStatus = compareResult?.baseline.status ?? unavailable;
  const activeThermalState = compareResult?.hardened.thermal_state ?? telemetry?.thermal_state;
  const admissionBlocked = compareResult && (
    !compareResult.admission.anti_pickle_passed ||
    compareResult.admission.rfc8259_passed === false ||
    compareResult.admission.reasons.length > 0 ||
    activeHardenedStatus === 'BLOCKED'
  );
  const masked = compareResult?.redaction.redacted_count ?? 0;
  const admissionTone = !compareResult
    ? statusTone(unavailable)
    : admissionBlocked ? 'status-err' : 'status-ok';
  const redactionTone = !compareResult
    ? statusTone(unavailable)
    : !redactSecretsFlag || masked ? 'status-warn' : 'status-ok';
  const scanPassed = scanResult?.anti_pickle_passed && !scanResult.admission_reasons.length;
  const wal = telemetry?.sqlite_wal_status;
  const gatesPassed = benchmarks && benchmarks.overall_pass &&
    benchmarks.gates_total === 10 && benchmarks.gates_passed === benchmarks.gates_total &&
    benchmarks.ci_gates.length === benchmarks.gates_total && benchmarks.ci_gates.every(g => g.passed);

  return (
    <div className="app-shell">
      <header className="top-bar">
        <div className="top-bar-inner">
          <div className="brand-group">
            <div className="brand-mark" aria-hidden="true">
              π
            </div>
            <h1 className="brand-title">Parsimonious Pi Grammar Gate</h1>
          </div>

          <div
            ref={trackRef}
            className="segmented-track"
            role="tablist"
            aria-label="Console views"
            onKeyDown={handleTabKeyDown}
          >
            <div
              className="tab-glider"
              aria-hidden="true"
              style={{
                width: `${glider.w}px`,
                transform: `translate3d(${glider.x}px, 0, 0)`,
              }}
            />
            {TABS.map((tab) => {
              const selected = activeTab === tab.key;
              return (
                <button
                  key={tab.key}
                  ref={(el) => {
                    tabRefs.current[tab.key] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  className="tab-btn"
                  onClick={() => setActiveTab(tab.key)}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div className="header-actions">
            <button
              type="button"
              className="icon-btn"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Theme: ${theme}`}
            >
              <span className="icon-slot" aria-hidden="true">
                <svg
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  style={{ opacity: theme === 'dark' ? 1 : 0 }}
                >
                  <circle cx="12" cy="12" r="4" />
                  <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
                </svg>
                <svg
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  style={{ opacity: theme === 'light' ? 1 : 0 }}
                >
                  <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                </svg>
              </span>
            </button>
          </div>
        </div>
      </header>

      <main className="main-content">
        <section className="kpi-grid" aria-label="System telemetry summary">
          <div className="kpi-card">
            <span className="kpi-label">Hardened PEG Latency</span>
            <span className="kpi-value">{compareResult ? `${animLatency.toFixed(2)} ms` : '—'}</span>
            <span className="kpi-sub">
              Baseline: {compareResult?.baseline.executed
                ? `${compareResult.baseline.duration_ms.toFixed(2)} ms`
                : compareResult?.baseline.status ?? '—'}
            </span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Pi 4B Thermal Guard</span>
            <span className="kpi-value">
              {telemetry ? `${animTemp.toFixed(1)}°C (${activeThermalState})` : activeThermalState ?? '—'}
            </span>
            <span className="kpi-sub">Throttle 75°C / Shed 80°C</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Process RSS / 4 GB Cap</span>
            <span className="kpi-value">
              {telemetry ? `${animRss.toFixed(1)} / ${telemetry.ram_cap_mb} MB` : '—'}
            </span>
            <span className="kpi-sub">
              {telemetry ? `Cache cap: ${telemetry.packrat_cache_cap} entries` : 'Cache cap: —'}
            </span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Sealed CI Gates</span>
            <span className="kpi-value">
              {benchmarks
                ? `${benchmarks.gates_passed}/${benchmarks.gates_total} ${gatesPassed ? 'Passing' : 'Failed'}`
                : benchmarkError ? 'Unavailable' : 'Pending'}
            </span>
            <span className="kpi-sub">
              {wal ? `Journal: ${wal.journal_mode.toUpperCase()} (sync=${wal.synchronous})` : 'WAL: —'}
            </span>
          </div>
        </section>

        <section className="pipeline-strip" aria-label="Execution pipeline stages">
          <div className="pipe-stage">
            <span className="pipe-name">1. Admission</span>
            <span className={`status-pill ${admissionTone}`}>
              {!compareResult ? unavailable : admissionBlocked ? 'BLOCKED' : 'PASS'}
            </span>
          </div>
          <div className="pipe-stage">
            <span className="pipe-name">2. Redaction</span>
            <span className={`status-pill ${redactionTone}`}>
              {!compareResult ? unavailable : redactSecretsFlag ? `${masked} Masked` : 'OFF'}
            </span>
          </div>
          <div className="pipe-stage">
            <span className="pipe-name">3. PEG VM</span>
            <span className={`status-pill ${statusTone(activeHardenedStatus)}`}>
              {activeHardenedStatus}
            </span>
          </div>
          <div className="pipe-stage">
            <span className="pipe-name">4. WAL Audit</span>
            <span
              className={`status-pill ${
                wal ? statusTone(wal.integrity) : 'status-neutral'
              }`}
            >
              {wal?.integrity.toUpperCase() ?? '—'}
            </span>
          </div>
        </section>

        {activeTab === 'lab' && (
          <div key="panel-lab" className="tab-panel surface-card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Differential PEG Gate Lab</h2>
                <p className="card-subtitle">
                  Compare unmodified upstream Parsimonious against the bounded iterative PEG engine.
                </p>
              </div>
              <span className="status-pill status-neutral">
                {labLoading ? 'Evaluating...' : `Grammar: ${compareResult?.grammar_name ?? grammarName}`}
              </span>
            </div>

            <div className="preset-row" role="group" aria-label="Verification presets">
              {LAB_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`chip-btn ${selectedPresetId === p.id ? 'active' : ''}`}
                  onClick={() => applyLabPreset(p)}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="controls-inline">
              <label className="toggle-label">
                <span>Grammar</span>
                <select
                  className="select-input"
                  value={grammarName}
                  onChange={(e) => setGrammarName(e.target.value)}
                >
                  {(grammars.length > 0
                    ? grammars
                    : [
                        {
                          name: 'json_tool_call',
                          title: 'JSON Tool-Call AST',
                          category: 'builtin' as const,
                          description: '',
                          rules_text: '',
                          default_rule: 'value',
                          rule_count: 9,
                          sha256: '',
                        },
                      ]
                  ).map((g) => (
                    <option key={`opt-${g.name}`} value={g.name}>
                      {g.title}
                    </option>
                  ))}
                </select>
              </label>

              <label className="toggle-label">
                <input
                  type="checkbox"
                  checked={runBaseline}
                  onChange={(e) => setRunBaseline(e.target.checked)}
                />
                <span>Run upstream baseline</span>
              </label>

              <label className="toggle-label">
                <input
                  type="checkbox"
                  checked={strictRfc8259}
                  onChange={(e) => setStrictRfc8259(e.target.checked)}
                />
                <span>Strict RFC-8259</span>
              </label>

              <label className="toggle-label">
                <input
                  type="checkbox"
                  checked={redactSecretsFlag}
                  onChange={(e) => setRedactSecretsFlag(e.target.checked)}
                />
                <span>15-Class OOD Redaction</span>
              </label>

              <button
                type="button"
                className="chip-btn"
                aria-expanded={showAdvancedRules}
                onClick={() => setShowAdvancedRules((v) => !v)}
              >
                {showAdvancedRules ? 'Hide Custom Rules' : 'Custom PEG Rules'}
              </button>
            </div>

            <div
              className={`disclosure-body ${showAdvancedRules ? 'open' : ''}`}
              inert={!showAdvancedRules ? true : undefined}
            >
              <div className="disclosure-inner">
                <label className="field-label" htmlFor="custom-rules-input">
                  Optional inline PEG rules override
                </label>
                <textarea
                  id="custom-rules-input"
                  className="code-textarea"
                  value={customRules}
                  placeholder={'rule = "hello " name\nname = ~r"[a-z]+"'}
                  onChange={(e) => setCustomRules(e.target.value)}
                />
              </div>
            </div>

            <div>
              <label className="field-label" htmlFor="payload-input">
                Payload input ({payload.length} chars)
              </label>
              <textarea
                id="payload-input"
                className="code-textarea"
                value={payload}
                onChange={(e) => setPayload(e.target.value)}
              />
            </div>

            {labError && <div role="alert" className="inline-error">{labError}</div>}

            {compareResult && (
              <div className="split-grid">
                <div className="surface-card">
                  <div className="card-header">
                    <h3 className="card-title">Unmodified Upstream Baseline</h3>
                    <span className={`status-pill ${statusTone(activeBaselineStatus)}`}>
                      {activeBaselineStatus}
                    </span>
                  </div>
                  <div className="scroll-region" tabIndex={0} role="region" aria-label="Baseline result">
                    <table className="compact-table">
                      <tbody>
                        <tr>
                          <th>Status</th>
                          <td>{compareResult.baseline.status}</td>
                        </tr>
                        <tr>
                          <th>Latency</th>
                          <td>{compareResult.baseline.duration_ms.toFixed(3)} ms</td>
                        </tr>
                        <tr>
                          <th>Parse Nodes</th>
                          <td>{compareResult.baseline.node_count ?? 'N/A'}</td>
                        </tr>
                        <tr>
                          <th>Error</th>
                          <td className="mono-text">
                            {compareResult.baseline.error_type
                              ? `${compareResult.baseline.error_type}: ${compareResult.baseline.error_message ?? ''}`
                              : 'None'}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="surface-card">
                  <div className="card-header">
                    <h3 className="card-title">Hardened Pi PEG Engine</h3>
                    <span className={`status-pill ${statusTone(activeHardenedStatus)}`}>
                      {activeHardenedStatus}
                    </span>
                  </div>
                  <div className="scroll-region" tabIndex={0} role="region" aria-label="Hardened result">
                    <table className="compact-table">
                      <tbody>
                        <tr>
                          <th>Status</th>
                          <td>{compareResult.hardened.status}</td>
                        </tr>
                        <tr>
                          <th>Steps / Depth</th>
                          <td>
                            {compareResult.hardened.steps_used} steps (depth{' '}
                            {compareResult.hardened.max_depth_reached})
                          </td>
                        </tr>
                        <tr>
                          <th>Packrat LRU</th>
                          <td>
                            {compareResult.hardened.cache_hits} hits /{' '}
                            {compareResult.hardened.cache_misses} misses
                          </td>
                        </tr>
                        <tr>
                          <th>{redactSecretsFlag ? 'Redacted Preview' : 'Raw Preview'}</th>
                          <td className="mono-text">
                            {compareResult.redaction.redacted_preview || '(empty)'}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'stream' && (
          <div key="panel-stream" className="tab-panel surface-card">
            <div className="card-header">
              <div>
                <h2 className="card-title">SLM Token-by-Token Stream Probe</h2>
                <p className="card-subtitle">
                  Distinguishes valid extendable prefixes from syntax breaks during local decoding.
                </p>
              </div>
              <div className="controls-inline">
                <button
                  type="button"
                  className="action-btn"
                  disabled={!streamResult?.steps.length}
                  onClick={() => {
                    if (!streamPlaying && streamResult && streamStepCursor >= streamResult.steps.length - 1) {
                      setStreamStepCursor(0);
                    }
                    setStreamPlaying((p) => !p);
                  }}
                >
                  <span className="icon-slot" aria-hidden="true">
                    <svg
                      viewBox="0 0 24 24"
                      fill="currentColor"
                      style={{ opacity: streamPlaying ? 0 : 1 }}
                    >
                      <path d="M8 5v14l11-7z" />
                    </svg>
                    <svg
                      viewBox="0 0 24 24"
                      fill="currentColor"
                      style={{ opacity: streamPlaying ? 1 : 0 }}
                    >
                      <path d="M6 5h4v14H6zm8 0h4v14h-4z" />
                    </svg>
                  </span>
                  <span>{streamPlaying ? 'Pause' : 'Play'}</span>
                </button>
              </div>
            </div>

            <div className="preset-row">
              {STREAM_PRESETS.map((sp) => (
                <button
                  key={sp.id}
                  type="button"
                  className="chip-btn"
                  onClick={() => {
                    setStreamPlaying(false);
                    setStreamChunks(sp.chunks);
                  }}
                >
                  {sp.label}
                </button>
              ))}
            </div>

            {streamError && <div role="alert" className="inline-error">{streamError}</div>}

            {streamResult && (
              <>
                <div className="controls-inline">
                  <span className={`status-pill ${statusTone(streamResult.final_state)}`}>
                    Final: {streamResult.final_state}
                  </span>
                  <span className="card-subtitle">
                    Viewing step {streamStepCursor + 1} of {streamResult.steps.length}
                  </span>
                </div>
                <div className="scroll-region" tabIndex={0} role="region" aria-label="Stream probe steps">
                  <table className="compact-table">
                    <thead>
                      <tr>
                        <th style={{ width: '58px' }}>Step</th>
                        <th>Chunk</th>
                        <th style={{ width: '182px' }}>State</th>
                        <th style={{ width: '92px' }}>Offset</th>
                        <th style={{ width: '88px' }}>Latency</th>
                      </tr>
                    </thead>
                    <tbody>
                      {streamResult.steps.slice(0, streamStepCursor + 1).map((st) => (
                        <tr key={`step-${st.step_index}-${st.cumulative_chars}`}>
                          <td>#{st.step_index + 1}</td>
                          <td className="mono-text">{st.chunk}</td>
                          <td>
                            <span className={`status-pill ${statusTone(st.state)}`}>{st.state}</span>
                          </td>
                          <td>
                            {st.furthest_pos} / {st.cumulative_chars}
                          </td>
                          <td>{st.duration_ms.toFixed(2)} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === 'security' && (
          <div key="panel-security" className="tab-panel split-grid">
            <div className="surface-card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">15-Class OOD Redaction & Firewall</h2>
                  <p className="card-subtitle">
                    Full-span credential masking plus anti-pickle admission checks.
                  </p>
                </div>
              </div>
              <label className="field-label" htmlFor="scan-input">
                Inspect text for OOD credentials or pickle payloads
              </label>
              <textarea
                id="scan-input"
                className="code-textarea"
                value={scanText}
                onChange={(e) => setScanText(e.target.value)}
              />
              {scanError && <div role="alert" className="inline-error">{scanError}</div>}
              {scanResult && (
                <div className="scroll-region" tabIndex={0} role="region" aria-label="Redaction output">
                  <table className="compact-table">
                    <tbody>
                      <tr>
                        <th>Redacted Hits</th>
                        <td>{scanResult.redacted_count}</td>
                      </tr>
                      <tr>
                        <th>Matched Classes</th>
                        <td className="mono-text">
                          {scanResult.matched_classes.join(', ') || 'None'}
                        </td>
                      </tr>
                      <tr>
                        <th>Admission</th>
                        <td>
                          <span
                            className={`status-pill ${
                              scanPassed ? 'status-ok' : 'status-err'
                            }`}
                          >
                            {scanPassed ? 'PASSED' : 'BLOCKED'}
                          </span>
                        </td>
                      </tr>
                      <tr>
                        <th>Sanitized Output</th>
                        <td className="mono-text">{scanResult.redacted_text}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="surface-card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">SQLite WAL Grammar Registry</h2>
                  <p className="card-subtitle">
                    Register validated PEG grammars persisted with synchronous=FULL durability.
                  </p>
                </div>
              </div>
              <form onSubmit={handleRegisterGrammar} className="surface-card" style={{ padding: '12px' }}>
                <div className="split-grid">
                  <div>
                    <label className="field-label" htmlFor="g-name">
                      Slug
                    </label>
                    <input
                      id="g-name"
                      className="text-input"
                      value={newGrammarName}
                      onChange={(e) => setNewGrammarName(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="field-label" htmlFor="g-title">
                      Title
                    </label>
                    <input
                      id="g-title"
                      className="text-input"
                      value={newGrammarTitle}
                      onChange={(e) => setNewGrammarTitle(e.target.value)}
                    />
                  </div>
                </div>
                <div>
                  <label className="field-label" htmlFor="g-desc">
                    Description
                  </label>
                  <input
                    id="g-desc"
                    className="text-input"
                    value={newGrammarDesc}
                    onChange={(e) => setNewGrammarDesc(e.target.value)}
                  />
                </div>
                <div>
                  <label className="field-label" htmlFor="g-rules">
                    PEG Rules
                  </label>
                  <textarea
                    id="g-rules"
                    className="code-textarea"
                    value={newGrammarRules}
                    onChange={(e) => setNewGrammarRules(e.target.value)}
                  />
                </div>
                {grammarErr && <div role="alert" className="inline-error">{grammarErr}</div>}
                {grammarMsg && <div className="status-pill status-ok">{grammarMsg}</div>}
                <div>
                  <button type="submit" className="action-btn">
                    Save to SQLite WAL
                  </button>
                </div>
              </form>

              <div className="scroll-region" tabIndex={0} role="region" aria-label="Registered grammars">
                <table className="compact-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th style={{ width: '80px' }}>Kind</th>
                      <th style={{ width: '70px' }}>Rules</th>
                    </tr>
                  </thead>
                  <tbody>
                    {grammars.map((g) => (
                      <tr key={`gram-${g.name}-${g.sha256.slice(0, 8)}`}>
                        <td className="mono-text">{g.name}</td>
                        <td>{g.category}</td>
                        <td>{g.rule_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'benchmarks' && (
          <div key="panel-benchmarks" className="tab-panel surface-card">
            <div className="card-header">
              <div>
                <h2 className="card-title">3-Tier Sealed External Benchmarks & CI Gates</h2>
                <p className="card-subtitle">
                  Evaluated strictly outside the repository on CPU with verified upstream immutability.
                </p>
              </div>
              {benchmarks && (
                <span className={`status-pill ${gatesPassed ? 'status-ok' : 'status-err'}`}>
                  {benchmarks.gates_passed}/{benchmarks.gates_total} Gates{' '}
                  {gatesPassed ? 'PASS' : 'FAILED'}
                </span>
              )}
            </div>

            {!benchmarks ? (
              <p className="card-subtitle">{benchmarkError ? 'Benchmark report unavailable.' : 'Loading benchmark report…'}</p>
            ) : (
              <>
                <div className="scroll-region" tabIndex={0} role="region" aria-label="Benchmark tier summary">
                  <table className="compact-table">
                    <thead>
                      <tr>
                        <th>Benchmark Suite</th>
                        <th>Baseline</th>
                        <th>Hardened Pi Gate</th>
                        <th>Latency</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td>JSONTestSuite Valid (n={benchmarks.tier1_external_benchmarks.json_test_suite.valid_total})</td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.json_test_suite.baseline_valid_passed}/
                          {benchmarks.tier1_external_benchmarks.json_test_suite.valid_total}
                        </td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.json_test_suite.hardened_valid_passed}/
                          {benchmarks.tier1_external_benchmarks.json_test_suite.valid_total} ({benchmarks.tier1_external_benchmarks.json_test_suite.hardened_crashes} crashes)
                        </td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.json_test_suite.hardened_p95_ms} ms P95
                        </td>
                      </tr>
                      <tr>
                        <td>JSONTestSuite Invalid (n={benchmarks.tier1_external_benchmarks.json_test_suite.invalid_total})</td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.json_test_suite.baseline_invalid_rejected}/
                          {benchmarks.tier1_external_benchmarks.json_test_suite.invalid_total} (
                          {benchmarks.tier1_external_benchmarks.json_test_suite.baseline_crashes} crashes)
                        </td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.json_test_suite.hardened_invalid_rejected}/
                          {benchmarks.tier1_external_benchmarks.json_test_suite.invalid_total} ({benchmarks.tier1_external_benchmarks.json_test_suite.hardened_crashes} crashes)
                        </td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.json_test_suite.hardened_p99_ms} ms P99
                        </td>
                      </tr>
                      <tr>
                        <td>BFCL v4 Tool Calls (n={benchmarks.tier1_external_benchmarks.bfcl_tool_calls.samples_evaluated})</td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.bfcl_tool_calls.baseline_passed}/
                          {benchmarks.tier1_external_benchmarks.bfcl_tool_calls.samples_evaluated}
                        </td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.bfcl_tool_calls.hardened_passed}/
                          {benchmarks.tier1_external_benchmarks.bfcl_tool_calls.samples_evaluated}
                        </td>
                        <td>
                          {benchmarks.tier1_external_benchmarks.bfcl_tool_calls.hardened_p95_ms} ms P95
                        </td>
                      </tr>
                      <tr>
                        <td>15-Class OOD Redaction</td>
                        <td>Unredacted</td>
                        <td>
                          {benchmarks.tier3_ood_redaction.exact_full_span_recalls}/
                          {benchmarks.tier3_ood_redaction.synthetic_secrets_tested} recall,{' '}
                          {benchmarks.tier3_ood_redaction.benign_false_positives}/
                          {benchmarks.tier3_ood_redaction.benign_decoys_tested} FPR
                        </td>
                        <td>{benchmarks.tier3_ood_redaction.large_scan_ms} ms / {benchmarks.tier3_ood_redaction.large_scan_chars} chars</td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <div className="scroll-region" tabIndex={0} role="region" aria-label="CI gate verdicts">
                  <table className="compact-table">
                    <thead>
                      <tr>
                        <th className="gate-id-col">Gate</th>
                        <th className="gate-status-col">Status</th>
                        <th>Observed Detail</th>
                      </tr>
                    </thead>
                    <tbody>
                      {benchmarks.ci_gates.map((g, idx) => (
                        <tr key={`gate-${idx}-${g.id}`}>
                          <td className="mono-text">{g.id}</td>
                          <td>
                            <span className={`status-pill ${g.passed ? 'status-ok' : 'status-err'}`}>
                              {g.passed ? 'PASSED' : 'FAILED'}
                            </span>
                          </td>
                          <td className="mono-text">{g.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
