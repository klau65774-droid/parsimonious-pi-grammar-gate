import fs from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

interface OpenApiDoc {
  openapi: string;
  paths: Record<string, Record<string, unknown>>;
}

describe('OpenAPI Contract Parity', () => {
  it('matches all 8 expected backend routes in backend/docs/openapi.json', () => {
    const schemaPath = resolve(process.cwd(), '../backend/docs/openapi.json');
    expect(fs.existsSync(schemaPath)).toBe(true);

    const raw = fs.readFileSync(schemaPath, 'utf-8');
    const spec = JSON.parse(raw) as OpenApiDoc;
    const routes = Object.keys(spec.paths);
    const totalOperations = routes.reduce(
      (acc, pathKey) => acc + Object.keys(spec.paths[pathKey] ?? {}).length,
      0,
    );

    expect(routes).toHaveLength(7);
    expect(totalOperations).toBe(8);
    expect(routes).toContain('/health');
    expect(routes).toContain('/api/v1/system/telemetry');
    expect(routes).toContain('/api/v1/grammars');
    expect(routes).toContain('/api/v1/parse/compare');
    expect(routes).toContain('/api/v1/parse/stream-probe');
    expect(routes).toContain('/api/v1/redact/scan');
    expect(routes).toContain('/api/v1/benchmarks/latest');

    // Verify GET & POST on /api/v1/grammars
    expect(Object.keys(spec.paths['/api/v1/grammars'])).toEqual(
      expect.arrayContaining(['get', 'post']),
    );
  });
});
