'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseDotnetTrace,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/dotnettrace');
const { DotnetTraceViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_DIR = path.join(__dirname, '..', 'samples');

test('parses BenchmarkDotNet JSON with Gen2 GC, high alloc, debug mode, secret and local path', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'order-api.bdn.json'));
  const parsed = parseDotnetTrace(buf, 'order-api.bdn.json');
  assert.equal(parsed.meta.format, 'BenchmarkDotNet JSON');
  assert.equal(parsed.meta.benchmarkCount, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'GEN2_GC_PRESSURE' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'HIGH_ALLOCATION_PER_OP' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'HIGH_LATENCY_VARIANCE' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'DEBUG_BUILD_BENCHMARK' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'SECRET_IN_TRACE_META' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
});

test('parses dotnet-trace Speedscope JSON with hot frame and local path', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'worker.speedscope.json'));
  const parsed = parseDotnetTrace(buf, 'worker.speedscope.json');
  assert.equal(parsed.meta.format, 'dotnet-trace Speedscope');
  assert.ok(parsed.hotspots.some((h) => h.name.includes('JsonSerializer.Deserialize')));
  assert.ok(parsed.findings.some((f) => f.rule === 'HOT_DOTNET_FRAME' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
});

test('view model filters by text, kind and findings and returns detail', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'order-api.bdn.json'));
  const parsed = parseDotnetTrace(buf, 'order-api.bdn.json');
  const vm = new DotnetTraceViewModel(parsed, 'order-api.bdn.json', buf.length);
  assert.equal(vm.count(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 2);
  assert.ok(vm.setFilter({ text: 'SerializeBatch' }) >= 1);
  const d = vm.detail(parsed.rows[0].index);
  assert.ok(d && d.attrs && d.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const a = parseDotnetTrace(fs.readFileSync(path.join(SAMPLE_DIR, 'order-api.bdn.json')), 'order-api.bdn.json');
  const b = parseDotnetTrace(fs.readFileSync(path.join(SAMPLE_DIR, 'worker.speedscope.json')), 'worker.speedscope.json');
  const audit = buildAuditMarkdown([{ fileName: 'order-api.bdn.json', parsed: a }]);
  const diff = buildDiffMarkdown('order-api.bdn.json', a, 'worker.speedscope.json', b);
  const invMd = buildInventoryMarkdown(a, 'order-api.bdn.json');
  const invCsv = buildInventoryCsv(a);
  assert.ok(audit.includes('# .NET Trace & Benchmark Audit'));
  assert.ok(diff.includes('# .NET Trace & Benchmark Diff'));
  assert.ok(invMd.includes('SerializeBatch'));
  assert.ok(invCsv.startsWith('index,line,name,scope,kind,badge,value,risk,security'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'order-api.bdn.json', nonce: 'abc123' });
  assert.ok(html.includes(csp('vscode-webview://x', 'abc123')));
  assert.ok(html.includes('nonce="abc123"'));
});
