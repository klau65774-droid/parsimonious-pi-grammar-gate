import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

function mockApiFetch(overrides?: {
  invalidStream?: boolean;
  baselineStatus?: 'PASSED' | 'FAILED' | 'CRASHED';
  hardenedStatus?: 'PASSED' | 'FAILED' | 'BLOCKED' | 'BUDGET_EXCEEDED' | 'THERMAL_SHED';
}) {
  const baseStatus = overrides?.baselineStatus ?? 'CRASHED';
  const hardStatus = overrides?.hardenedStatus ?? 'PASSED';

  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/system/telemetry')) {
      return new Response(
        JSON.stringify({
          hardware_target: 'Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)',
          ram_cap_mb: 4096,
          rss_budget_mb: 512,
          current_rss_mb: 54.2,
          temperature_c: 52.4,
          thermal_state: 'NORMAL',
          packrat_cache_cap: 16384,
          sqlite_wal_status: {
            journal_mode: 'wal',
            synchronous: 2,
            integrity: 'ok',
            grammars_count: 4,
            audit_events_count: 1,
          },
          upstream_baseline_verified: true,
          upstream_commit_sha: 'eb79639859a9',
        }),
      );
    }
    if (url.includes('/api/v1/grammars')) {
      return new Response(
        JSON.stringify({
          grammars: [
            {
              name: 'json_tool_call',
              title: 'JSON Tool-Call AST',
              category: 'builtin',
              description: 'Strict JSON tool-call grammar',
              rules_text: 'value = "1"',
              default_rule: 'value',
              rule_count: 9,
              sha256: 'abc1234567',
            },
          ],
        }),
      );
    }
    if (url.includes('/api/v1/parse/compare')) {
      return new Response(
        JSON.stringify({
          request_id: 'req-001',
          grammar_name: 'json_tool_call',
          admission: { anti_pickle_passed: true, rfc8259_passed: true, reasons: [] },
          redaction: { redacted_count: 0, matched_classes: [], redacted_preview: '{"ok": true}' },
          baseline: {
            executed: true,
            status: baseStatus,
            error_type: baseStatus === 'CRASHED' ? 'RecursionError' : null,
            error_message: baseStatus === 'CRASHED' ? 'Stack overflow' : null,
            duration_ms: 1.2,
            node_count: baseStatus === 'PASSED' ? 5 : null,
          },
          hardened: {
            status: hardStatus,
            error_type: null,
            error_message: null,
            duration_ms: 0.4,
            steps_used: 18,
            max_depth_reached: 4,
            node_count: 5,
            cache_hits: 2,
            cache_misses: 10,
            thermal_state: 'NORMAL',
          },
        }),
      );
    }
    if (url.includes('/api/v1/parse/stream-probe')) {
      return new Response(
        JSON.stringify({
          grammar_name: 'json_tool_call',
          final_state: overrides?.invalidStream ? 'INVALID_SYNTAX' : 'COMPLETE',
          redacted_count: 0,
          steps: [
            {
              step_index: 0,
              chunk: '{"tool":',
              cumulative_chars: 8,
              state: 'PARTIAL_VALID',
              furthest_pos: 8,
              expected_rules: ['value'],
              duration_ms: 0.15,
            },
            {
              step_index: 1,
              chunk: '"ok"}',
              cumulative_chars: 13,
              state: overrides?.invalidStream ? 'INVALID_SYNTAX' : 'COMPLETE',
              furthest_pos: 13,
              expected_rules: [],
              duration_ms: 0.18,
            },
          ],
        }),
      );
    }
    if (url.includes('/api/v1/redact/scan')) {
      return new Response(
        JSON.stringify({
          redacted_text: '[REDACTED:github_pat]',
          redacted_count: 1,
          matched_classes: ['github_pat'],
          spans: [{ rule: 'github_pat', start: 0, end: 40 }],
          anti_pickle_passed: true,
          rfc8259_passed: null,
          admission_reasons: [],
          scan_duration_ms: 0.25,
        }),
      );
    }
    return new Response(
      JSON.stringify({
        schema_version: '1.0.0',
        generated_at_utc: '2026-12-14T04:18:34Z',
        hardware_profile: 'CPU-local Pi 4B',
        overall_pass: true,
        gates_passed: 10,
        gates_total: 10,
        provenance: {
          upstream_commit_sha: 'eb79639859a9',
          upstream_version: '0.11.0',
          sealed_manifest_sha256: '64a1ae',
          sealed_file_count: 1387,
          evaluated_source_hashes: {},
        },
        tier1_external_benchmarks: {
          json_test_suite: {
            valid_total: 95,
            baseline_valid_passed: 95,
            hardened_valid_passed: 95,
            hardened_valid_recall: 1.0,
            invalid_total: 188,
            baseline_invalid_rejected: 186,
            hardened_invalid_rejected: 188,
            hardened_invalid_reject_rate: 1.0,
            baseline_crashes: 3,
            hardened_crashes: 0,
            baseline_p95_ms: 0.13,
            hardened_p95_ms: 0.33,
            hardened_p99_ms: 0.59,
          },
          toml_test: {
            valid_checked: 120,
            valid_parsed: 30,
            invalid_checked: 120,
            invalid_rejected: 104,
            crashes: 0,
          },
          bfcl_tool_calls: {
            samples_evaluated: 300,
            baseline_passed: 300,
            hardened_passed: 300,
            hardened_pass_rate: 1.0,
            hardened_p95_ms: 29.78,
            hardened_p99_ms: 44.2,
          },
        },
        tier2_adversarial_and_streaming: {
          deep_nesting_depth_400: {
            baseline_crashed_recursion: true,
            hardened_passed: true,
            hardened_steps: 6010,
          },
          streaming_slm_prefix: {
            partial_steps_total: 194,
            partial_steps_correct: 193,
            partial_accuracy: 0.9948,
            complete_streams_passed: 3,
            invalid_streams_caught: 3,
          },
          admission_firewall: {
            pickle_cases_blocked: 3,
            pickle_cases_total: 3,
            rfc8259_invalid_blocked: 4,
            rfc8259_invalid_total: 4,
          },
          pi_hardware_and_wal: {
            thermal_4gb_guard_passed: true,
            sqlite_wal_crash_recovery_passed: true,
          },
        },
        tier3_ood_redaction: {
          classes_supported: 15,
          synthetic_secrets_tested: 15,
          exact_full_span_recalls: 15,
          recall_rate: 1.0,
          benign_decoys_tested: 18,
          benign_false_positives: 0,
          benign_fpr: 0.0,
          large_scan_chars: 82949,
          large_scan_ms: 3.73,
        },
        ci_gates: Array.from({ length: 10 }, (_, i) => ({
          id: i ? `G${i + 1}` : 'G1_UPSTREAM_IMMUTABILITY', passed: true, detail: 'verified',
        })),
      }),
    );
  });
}

describe('Apple HIG Console UI & Accessibility', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', mockApiFetch({ baselineStatus: 'CRASHED', hardenedStatus: 'BLOCKED' }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders 4 segmented tabs without aria-controls and prevents false-green outcomes', async () => {
    render(<App />);
    const tabs = screen.getAllByRole('tab');
    expect(tabs).toHaveLength(4);
    for (const t of tabs) {
      expect(t).not.toHaveAttribute('aria-controls');
    }

    await waitFor(() => {
      expect(screen.getAllByText('CRASHED').length).toBeGreaterThan(0);
    });
    const blockedBadges = screen.getAllByText('BLOCKED');
    expect(blockedBadges.length).toBeGreaterThan(0);
    expect(blockedBadges[0].className).toContain('status-err');
    expect(blockedBadges[0].className).not.toContain('status-ok');

    fireEvent.click(screen.getByRole('tab', { name: 'Stream' }));
    await waitFor(() => {
      expect(screen.getByText('SLM Token-by-Token Stream Probe')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('tab', { name: 'Bench' }));
    await waitFor(() => {
      expect(screen.getByText('G1_UPSTREAM_IMMUTABILITY')).toBeInTheDocument();
    });
  });

  it.each(['FAILED', 'BUDGET_EXCEEDED', 'THERMAL_SHED'] as const)(
    'marks %s and upstream failure as errors', async (status) => {
      vi.stubGlobal('fetch', mockApiFetch({ baselineStatus: 'FAILED', hardenedStatus: status }));
      render(<App />);
      await screen.findByRole('region', { name: 'Hardened result' });
      const errors = [...document.querySelectorAll('.status-pill.status-err')];
      expect(errors.some(badge => badge.textContent === status)).toBe(true);
      expect(errors.some(badge => badge.textContent === 'FAILED')).toBe(true);
      expect(document.querySelector('.status-ok')?.textContent).not.toBe(status);
    },
  );

  it('never reports a successful parse or passing gates without data', async () => {
    vi.stubGlobal('fetch', async () => new Response(null, { status: 503 }));
    render(<App />);
    expect(screen.queryByText('10/10 Passing')).toBeNull();
    expect(screen.queryByText('PASSED')).toBeNull();
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503');
    expect(document.querySelector('.status-ok')).toBeNull();
    expect(screen.getByText('Unavailable')).toBeInTheDocument();
  });

  it('clears an old success when input becomes invalid and shows sanitized 422 details', async () => {
    vi.stubGlobal('fetch', mockApiFetch({ baselineStatus: 'PASSED', hardenedStatus: 'PASSED' }));
    render(<App />);
    await screen.findByRole('region', { name: 'Hardened result' });
    vi.stubGlobal('fetch', async () => new Response(
      JSON.stringify({ detail: [{ msg: 'Invalid grammar' }] }), { status: 422 },
    ));
    fireEvent.change(screen.getByLabelText(/Payload input/), { target: { value: 'bad' } });
    expect(screen.queryByText('PASSED')).toBeNull();
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid grammar');
    expect(screen.queryByText('PASSED')).toBeNull();
  });

  it('keeps collapsed controls inert and tables keyboard accessible on all tabs', async () => {
    vi.stubGlobal('fetch', mockApiFetch({ invalidStream: true }));
    render(<App />);
    const disclosure = document.querySelector('.disclosure-body');
    expect(disclosure).toHaveAttribute('inert');
    fireEvent.click(screen.getByText('Custom PEG Rules'));
    expect(disclosure).not.toHaveAttribute('inert');
    fireEvent.click(screen.getByText('Hide Custom Rules'));
    expect(disclosure).toHaveAttribute('inert');
    expect(document.querySelectorAll('.tab-glider')).toHaveLength(1);
    await screen.findByRole('region', { name: 'Hardened result' });
    for (const tab of screen.getAllByRole('tab')) {
      fireEvent.click(tab);
      for (const table of screen.getAllByRole('table')) {
        expect(table.parentElement).toHaveAttribute('role', 'region');
        expect(table.parentElement).toHaveAttribute('tabindex', '0');
        expect(table.parentElement).toHaveAccessibleName();
      }
      if (tab.textContent === 'Stream') {
        expect(screen.getByText('Final: INVALID_SYNTAX')).toHaveClass('status-err');
        expect(screen.getByText('INVALID_SYNTAX')).toHaveClass('status-err');
      }
    }
    fireEvent.keyDown(screen.getByRole('tab', { name: 'Bench' }), { key: 'Home' });
    expect(screen.getByRole('tab', { name: 'Gate' })).toHaveFocus();
  });
});
