'use strict';
// Go govulncheck Report Viewer parser and Markdown/CSV exporters. Pure JS, 100% offline.

function splitJsonStream(text) {
  const s = String(text || '').trim();
  if (!s) throw new Error('File is empty.');
  try {
    const whole = JSON.parse(s);
    if (Array.isArray(whole)) return whole;
    if (whole && typeof whole === 'object') return [whole];
  } catch (_) {
    // Fall through to multi-object JSON stream parser (govulncheck -json outputs concatenated objects).
  }
  const objs = [];
  let i = 0;
  const n = s.length;
  while (i < n) {
    while (i < n && /\s/.test(s[i])) i += 1;
    if (i >= n) break;
    if (s[i] !== '{' && s[i] !== '[') {
      throw new Error(`Unexpected token "${s[i]}" at offset ${i} in govulncheck JSON stream.`);
    }
    const start = i;
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (; i < n; i += 1) {
      const ch = s[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
      } else {
        if (ch === '"') inStr = true;
        else if (ch === '{' || ch === '[') depth += 1;
        else if (ch === '}' || ch === ']') {
          depth -= 1;
          if (depth === 0) {
            i += 1;
            break;
          }
        }
      }
    }
    if (depth !== 0) throw new Error('Unterminated JSON object in govulncheck report.');
    objs.push(JSON.parse(s.slice(start, i)));
  }
  return objs;
}

function classifyTrace(trace) {
  const frames = Array.isArray(trace) ? trace : [];
  const hasSymbol = frames.some((f) => f && f.function);
  const hasPkg = frames.some((f) => f && f.package);
  if (hasSymbol) return 'CALLED';
  if (hasPkg) return 'IMPORTED';
  return 'MODULE';
}

function reachRank(level) {
  if (level === 'CALLED') return 0;
  if (level === 'IMPORTED') return 1;
  return 2;
}

function badgeFor(level, fixedVersion) {
  if (level === 'CALLED' && !fixedVersion) return 'CRIT';
  if (level === 'CALLED') return 'HIGH';
  if (level === 'IMPORTED') return 'WARN';
  return 'INFO';
}

function parseGovulncheck(buf, fileName = 'govulncheck.json') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  if (!text.trim()) throw new Error(`${fileName} is empty.`);
  const records = splitJsonStream(text);
  const totalLines = text.split(/\r?\n/).length;

  const config = {};
  const osvMap = new Map();
  const rawFindings = [];

  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue;
    if (rec.config && typeof rec.config === 'object') {
      Object.assign(config, rec.config);
    }
    if (rec.osv && typeof rec.osv === 'object' && rec.osv.id) {
      osvMap.set(rec.osv.id, rec.osv);
    }
    if (rec.finding && typeof rec.finding === 'object' && rec.finding.osv) {
      rawFindings.push(rec.finding);
    }
    if (Array.isArray(rec.osvs)) {
      for (const o of rec.osvs) if (o && o.id) osvMap.set(o.id, o);
    }
    if (Array.isArray(rec.findings)) {
      for (const f of rec.findings) if (f && f.osv) rawFindings.push(f);
    }
  }

  if (!osvMap.size && !rawFindings.length) {
    throw new Error(`No govulncheck OSV advisories or findings found in ${fileName}.`);
  }

  // Group findings by OSV + primary module + reachability so each row is clean and informative.
  const rows = [];
  const moduleAgg = new Map();
  const riskFindings = [];
  let calledCount = 0;
  let importedCount = 0;
  let moduleOnlyCount = 0;
  let stdlibCount = 0;
  let noFixCount = 0;

  const listToProcess = rawFindings.length
    ? rawFindings
    : Array.from(osvMap.keys()).map((id) => ({ osv: id, fixed_version: '', trace: [] }));

  listToProcess.forEach((f, idx) => {
    const osv = osvMap.get(f.osv) || { id: f.osv, summary: 'Advisory metadata not embedded', aliases: [] };
    const trace = Array.isArray(f.trace) ? f.trace : [];
    const level = classifyTrace(trace);
    const fixed = f.fixed_version || '';
    const badge = badgeFor(level, fixed);

    const firstModFrame = trace.find((t) => t && t.module) || {};
    const firstPkgFrame = trace.find((t) => t && t.package) || {};
    const entryFrame = trace.length ? trace[trace.length - 1] : {};
    const vulnFrame = trace.length ? trace[0] : {};

    const modPath = firstModFrame.module || (osv.affected && osv.affected[0] && osv.affected[0].package && osv.affected[0].package.name) || 'unknown';
    const modVer = firstModFrame.version || '';
    const pkgPath = firstPkgFrame.package || modPath;
    const vulnSym = vulnFrame.function || '';
    const entryPos = entryFrame.position
      ? `${entryFrame.position.filename || ''}:${entryFrame.position.line || 0}`
      : '';
    const entryLine = (entryFrame.position && Number(entryFrame.position.line)) || (idx + 1);
    const aliases = Array.isArray(osv.aliases) ? osv.aliases : [];
    const isStdlib = modPath === 'stdlib' || modPath === 'toolchain';

    if (level === 'CALLED') calledCount += 1;
    else if (level === 'IMPORTED') importedCount += 1;
    else moduleOnlyCount += 1;
    if (isStdlib) stdlibCount += 1;
    if (!fixed) noFixCount += 1;

    const rowFindings = [];
    if (level === 'CALLED') {
      rowFindings.push({
        line: entryLine,
        severity: 'error',
        code: 'GV_REACHABLE_SYMBOL',
        scope: `${f.osv} (${modPath})`,
        message: `Reachable vulnerable symbol ${vulnSym || pkgPath} called from ${entryPos || entryFrame.function || 'application code'}.`,
        snippet: fixed ? `Upgrade ${modPath} to ${fixed}` : `No upstream fixed version reported for ${modPath}`,
      });
    }
    if (isStdlib && level === 'CALLED') {
      rowFindings.push({
        line: entryLine,
        severity: 'error',
        code: 'GV_STDLIB_VULN',
        scope: `${f.osv} (stdlib)`,
        message: `Go standard library vulnerability reachable in ${pkgPath}. Upgrade Go toolchain to ${fixed || 'latest patch release'}.`,
        snippet: `${modPath}@${modVer || config.go_version || 'unknown'} -> ${fixed || 'n/a'}`,
      });
    }
    if (!fixed) {
      rowFindings.push({
        line: entryLine,
        severity: level === 'CALLED' ? 'error' : 'warning',
        code: 'GV_NO_FIX_AVAILABLE',
        scope: `${f.osv} (${modPath})`,
        message: `No fixed version listed for ${modPath}. Evaluate replacement module or mitigation.`,
        snippet: aliases.join(', ') || f.osv,
      });
    }
    if (aliases.some((a) => /^CVE-/i.test(a)) && level !== 'MODULE') {
      rowFindings.push({
        line: entryLine,
        severity: level === 'CALLED' ? 'error' : 'warning',
        code: 'GV_CVE_EXPOSED',
        scope: `${f.osv} (${aliases.filter((a) => /^CVE-/i.test(a)).join(', ')})`,
        message: `Published CVE affects ${level.toLowerCase()} package ${pkgPath}.`,
        snippet: osv.summary || '',
      });
    }
    for (const rf of rowFindings) riskFindings.push(rf);

    const traceLines = trace.map((t, ti) => {
      const loc = t.position ? ` (${t.position.filename}:${t.position.line}:${t.position.column || 0})` : '';
      const sym = t.function ? `${t.package || t.module}.${t.function}` : (t.package || t.module || '');
      const ver = t.version ? ` @ ${t.version}` : '';
      return `  #${ti + 1} ${sym}${ver}${loc}`;
    });

    const rawText = [
      `Advisory: ${f.osv}${aliases.length ? ` (${aliases.join(', ')})` : ''}`,
      `Summary: ${osv.summary || 'No summary'}`,
      `Reachability: ${level}`,
      `Module: ${modPath}${modVer ? `@${modVer}` : ''}`,
      `Package: ${pkgPath}`,
      `Fixed Version: ${fixed || 'None reported'}`,
      '',
      'Call Stack / Trace:',
      ...(traceLines.length ? traceLines : ['  (no call stack frames)']),
      ...(osv.details ? ['', 'Details:', String(osv.details).trim()] : []),
    ].join('\n');

    const row = {
      index: idx + 1,
      line: entryLine,
      osvId: f.osv,
      aliases,
      summary: osv.summary || '',
      name: f.osv,
      fullName: `${f.osv} ${aliases.join(' ')} ${modPath} ${pkgPath} ${vulnSym}`,
      scope: `${modPath}${modVer ? `@${modVer}` : ''}`,
      pkgPath,
      modPath,
      modVer,
      fixedVersion: fixed,
      level,
      kind: level === 'CALLED' || !fixed ? 'hotspot' : 'standard',
      value: `${level}${vulnSym ? ` · ${vulnSym}` : ''}`,
      security: fixed ? `Fix: ${fixed}` : 'No fix listed',
      badge,
      risk: level === 'CALLED' ? 100 : (level === 'IMPORTED' ? 60 : 20),
      errorCount: rowFindings.filter((x) => x.severity === 'error').length,
      warningCount: rowFindings.filter((x) => x.severity === 'warning').length,
      findings: rowFindings,
      names: [pkgPath, vulnSym, ...aliases].filter(Boolean),
      attrs: {
        'OSV ID': f.osv,
        Aliases: aliases.join(', ') || 'None',
        Reachability: level,
        Module: `${modPath}${modVer ? `@${modVer}` : ''}`,
        Package: pkgPath,
        'Vulnerable Symbol': vulnSym || 'N/A',
        'Fixed Version': fixed || 'None reported',
        'Call Site': entryPos || 'N/A',
      },
      raw: rawText,
    };
    rows.push(row);

    if (!moduleAgg.has(modPath)) {
      moduleAgg.set(modPath, {
        modPath,
        modVer,
        called: 0,
        imported: 0,
        moduleOnly: 0,
        osvs: new Set(),
        fixes: new Set(),
      });
    }
    const ma = moduleAgg.get(modPath);
    if (level === 'CALLED') ma.called += 1;
    else if (level === 'IMPORTED') ma.imported += 1;
    else ma.moduleOnly += 1;
    ma.osvs.add(f.osv);
    if (fixed) ma.fixes.add(fixed);
  });

  rows.sort((a, b) => reachRank(a.level) - reachRank(b.level) || a.osvId.localeCompare(b.osvId));

  const categories = Array.from(moduleAgg.values())
    .sort((a, b) => b.called - a.called || b.osvs.size - a.osvs.size || a.modPath.localeCompare(b.modPath))
    .map((m, i) => {
      const badge = m.called > 0 ? 'HIGH' : (m.imported > 0 ? 'WARN' : 'INFO');
      const fixes = Array.from(m.fixes).sort();
      return {
        index: 100000 + i,
        line: i + 1,
        name: m.modPath,
        scope: m.modVer || 'go.mod',
        kind: m.called > 0 ? 'hotspot' : 'module',
        value: `${m.osvs.size} OSV (${m.called} called, ${m.imported} imported)`,
        security: fixes.length ? `Fix: ${fixes[fixes.length - 1]}` : 'No fix listed',
        badge,
        risk: m.called * 50 + m.imported * 20,
        errorCount: m.called,
        warningCount: m.imported,
        findings: [],
        attrs: {
          Module: m.modPath,
          'Current Version': m.modVer || 'N/A',
          'OSV Advisories': Array.from(m.osvs).join(', '),
          'Called Findings': String(m.called),
          'Imported Findings': String(m.imported),
          'Module-Only Findings': String(m.moduleOnly),
          'Recommended Fix': fixes.length ? fixes.join(', ') : 'None reported',
        },
        raw: `Module: ${m.modPath}\nVersion: ${m.modVer || 'N/A'}\nAdvisories: ${Array.from(m.osvs).join(', ')}\nFixes: ${fixes.join(', ') || 'None reported'}`,
      };
    });

  const hotspots = rows.filter((r) => r.kind === 'hotspot');
  const findingErrors = riskFindings.filter((f) => f.severity === 'error').length;
  const findingWarnings = riskFindings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: 'Go govulncheck JSON',
      version: config.scanner_version || config.protocol_version || 'v1',
      goVersion: config.go_version || 'unknown',
      scanLevel: config.scan_level || 'symbol',
      osvCount: osvMap.size,
      calledCount,
      importedCount,
      moduleOnlyCount,
      stdlibCount,
      noFixCount,
      calledText: `${calledCount} called`,
      importedText: `${importedCount} imported`,
      moduleText: `${categories.length} modules`,
    },
    totalLines,
    rows,
    hotspots,
    categories,
    findings: riskFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      categoryCount: categories.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Go govulncheck Vulnerability Risk Audit', ''];
  let totalCalled = 0;
  let totalFindings = 0;
  for (const { fileName, parsed } of entries) {
    totalCalled += parsed.meta.calledCount;
    totalFindings += parsed.rows.length;
    lines.push(`## ${fileName}`);
    lines.push('');
    lines.push(`- Go version: ${parsed.meta.goVersion}`);
    lines.push(`- Scan level: ${parsed.meta.scanLevel}`);
    lines.push(`- Total findings: ${parsed.rows.length} (${parsed.meta.calledCount} reachable symbol calls, ${parsed.meta.importedCount} imported, ${parsed.meta.moduleOnlyCount} module-only)`);
    lines.push(`- Risk findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`);
    lines.push('');
    if (parsed.hotspots.length) {
      lines.push('### Reachable and unpatched hotspots');
      lines.push('');
      lines.push('| OSV ID | Badge | Module | Reachability | Fixed Version | Summary |');
      lines.push('| --- | --- | --- | --- | --- | --- |');
      for (const h of parsed.hotspots) {
        lines.push(`| ${h.osvId} | ${h.badge} | ${h.scope} | ${h.value} | ${h.fixedVersion || 'None'} | ${h.summary.replace(/\|/g, '/')} |`);
      }
      lines.push('');
    }
    if (parsed.findings.length) {
      lines.push('### Audit findings');
      lines.push('');
      for (const f of parsed.findings) {
        lines.push(`- [${f.severity.toUpperCase()}] ${f.code} (${f.scope}): ${f.message}`);
      }
      lines.push('');
    }
  }
  lines.push(`Summary across ${entries.length} report(s): ${totalFindings} total findings, ${totalCalled} reachable symbol calls.`);
  return lines.join('\n') + '\n';
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const keyOf = (r) => `${r.osvId}::${r.modPath}::${r.level}`;
  const leftMap = new Map(leftParsed.rows.map((r) => [keyOf(r), r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [keyOf(r), r]));

  const added = [];
  const resolved = [];
  const persisted = [];

  for (const [k, r] of rightMap.entries()) {
    if (!leftMap.has(k)) added.push(r);
    else persisted.push(r);
  }
  for (const [k, r] of leftMap.entries()) {
    if (!rightMap.has(k)) resolved.push(r);
  }

  const lines = [
    '# Go govulncheck Report Comparison',
    '',
    `- Baseline: ${leftName} (${leftParsed.rows.length} findings, ${leftParsed.meta.calledCount} called)`,
    `- Candidate: ${rightName} (${rightParsed.rows.length} findings, ${rightParsed.meta.calledCount} called)`,
    `- New vulnerabilities: ${added.length}`,
    `- Resolved vulnerabilities: ${resolved.length}`,
    `- Persisting vulnerabilities: ${persisted.length}`,
    '',
  ];

  if (added.length) {
    lines.push('## New vulnerabilities');
    lines.push('');
    for (const r of added) {
      lines.push(`- ${r.osvId} [${r.badge}] ${r.scope} (${r.value}) -> Fix: ${r.fixedVersion || 'None'}`);
    }
    lines.push('');
  }
  if (resolved.length) {
    lines.push('## Resolved vulnerabilities');
    lines.push('');
    for (const r of resolved) {
      lines.push(`- ${r.osvId} [${r.badge}] ${r.scope} (${r.value})`);
    }
    lines.push('');
  }
  if (persisted.length) {
    lines.push('## Persisting vulnerabilities');
    lines.push('');
    for (const r of persisted) {
      lines.push(`- ${r.osvId} [${r.badge}] ${r.scope} (${r.value}) -> Fix: ${r.fixedVersion || 'None'}`);
    }
    lines.push('');
  }
  return lines.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Go govulncheck Vulnerability Inventory (${fileName})`,
    '',
    '| Badge | OSV ID | Aliases | Module | Reachability | Fixed Version | Summary |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.badge} | ${r.osvId} | ${r.aliases.join(', ') || '-'} | ${r.scope} | ${r.value} | ${r.fixedVersion || 'None'} | ${r.summary.replace(/\|/g, '/')} |`);
  }
  return lines.join('\n') + '\n';
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'badge,osv_id,aliases,module,version,package,reachability,fixed_version,summary';
  const rows = parsed.rows.map((r) => [
    r.badge,
    r.osvId,
    r.aliases.join(';'),
    r.modPath,
    r.modVer,
    r.pkgPath,
    r.level,
    r.fixedVersion,
    r.summary,
  ].map(csvCell).join(','));
  return [header, ...rows].join('\n') + '\n';
}

module.exports = {
  splitJsonStream,
  parseGovulncheck,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
