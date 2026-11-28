'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseGovulncheck,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/govulncheck');
const { GovulncheckViewModel } = require('../src/view');

const sample1 = path.join(__dirname, '..', 'samples', 'service_vuln.govulncheck.json');
const sample2 = path.join(__dirname, '..', 'samples', 'service_vuln_v2.govulncheck.json');

test('parses real govulncheck JSON stream sample', () => {
  const parsed = parseGovulncheck(fs.readFileSync(sample1), path.basename(sample1));
  assert.equal(parsed.meta.format, 'Go govulncheck JSON');
  assert.equal(parsed.meta.goVersion, 'go1.22.5');
  assert.equal(parsed.rows.length, 4);
  assert.equal(parsed.meta.calledCount, 3);
  assert.equal(parsed.meta.importedCount, 1);
  assert.equal(parsed.categories.length, 4);
});

test('detects reachable symbols, stdlib vulnerabilities, and unpatched modules', () => {
  const parsed = parseGovulncheck(fs.readFileSync(sample1), path.basename(sample1));
  const codes = new Set(parsed.findings.map((f) => f.code));
  assert.ok(codes.has('GV_REACHABLE_SYMBOL'), 'expected GV_REACHABLE_SYMBOL');
  assert.ok(codes.has('GV_STDLIB_VULN'), 'expected GV_STDLIB_VULN');
  assert.ok(codes.has('GV_NO_FIX_AVAILABLE'), 'expected GV_NO_FIX_AVAILABLE');
  assert.ok(codes.has('GV_CVE_EXPOSED'), 'expected GV_CVE_EXPOSED');
  assert.equal(parsed.hotspots.length, 3);
});

test('rejects empty or non-govulncheck JSON cleanly', () => {
  assert.throws(() => parseGovulncheck('', 'empty.json'), /empty/i);
  assert.throws(() => parseGovulncheck('{"hello":"world"}', 'bad.json'), /No govulncheck/i);
});

test('GovulncheckViewModel filters rows and returns detail', () => {
  const buf = fs.readFileSync(sample1);
  const parsed = parseGovulncheck(buf, path.basename(sample1));
  const vm = new GovulncheckViewModel(parsed, 'service_vuln.govulncheck.json', buf.length);
  assert.equal(vm.totalCount(), 4);
  const calledCount = vm.setFilter({ kind: 'called' });
  assert.equal(calledCount, 3);
  const detail = vm.detail(vm.rows(0, 10)[0].index);
  assert.ok(detail && detail.attrs && detail.raw);
  assert.match(detail.raw, /Call Stack/);
});

test('filters by text search across OSV ID, CVE, and symbol names', () => {
  const buf = fs.readFileSync(sample1);
  const parsed = parseGovulncheck(buf, path.basename(sample1));
  const vm = new GovulncheckViewModel(parsed, 'service_vuln.govulncheck.json', buf.length);
  const hits = vm.setFilter({ text: 'ParseWithClaims' });
  assert.equal(hits, 1);
  assert.equal(vm.rows(0, 10)[0].name, 'GO-2024-3105');
});

test('builds Markdown audit report', () => {
  const parsed = parseGovulncheck(fs.readFileSync(sample1), 'service_vuln.govulncheck.json');
  const md = buildAuditMarkdown([{ fileName: 'service_vuln.govulncheck.json', parsed }]);
  assert.match(md, /Go govulncheck Vulnerability Risk Audit/);
  assert.match(md, /GV_REACHABLE_SYMBOL/);
  assert.match(md, /GO-2024-2687/);
});

test('builds Markdown diff between v1 and v2 govulncheck reports', () => {
  const p1 = parseGovulncheck(fs.readFileSync(sample1), 'v1.govulncheck.json');
  const p2 = parseGovulncheck(fs.readFileSync(sample2), 'v2.govulncheck.json');
  const md = buildDiffMarkdown('v1.govulncheck.json', p1, 'v2.govulncheck.json', p2);
  assert.match(md, /Go govulncheck Report Comparison/);
  assert.match(md, /New vulnerabilities: 1/);
  assert.match(md, /Resolved vulnerabilities: 2/);
  assert.match(md, /GO-2025-3411/);
});

test('builds Markdown and CSV inventory exports', () => {
  const parsed = parseGovulncheck(fs.readFileSync(sample1), 'service_vuln.govulncheck.json');
  const md = buildInventoryMarkdown(parsed, 'service_vuln.govulncheck.json');
  const csv = buildInventoryCsv(parsed);
  assert.match(md, /Go govulncheck Vulnerability Inventory/);
  assert.match(csv, /^badge,osv_id,aliases,module,version,package,reachability,fixed_version,summary/m);
  assert.equal(csv.trim().split('\n').length, 5);
});
