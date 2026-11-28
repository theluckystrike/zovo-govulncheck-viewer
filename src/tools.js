'use strict';
// Pro tools for Go govulncheck Report Viewer.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseGovulncheck,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('./govulncheck');

const MATCH_RE = /(?:^govulncheck(?:-report)?\.json$|\.govulncheck\.json$)/i;

function uniquePath(p) {
  if (!fs.existsSync(p)) return p;
  const ext = path.extname(p);
  const stem = p.slice(0, p.length - ext.length);
  for (let i = 1; i < 10000; i += 1) {
    const cand = `${stem}-${i}${ext}`;
    if (!fs.existsSync(cand)) return cand;
  }
  return `${stem}-${Date.now()}${ext}`;
}

async function resolveTargetUri(uri, provider, openLabel = 'Select govulncheck JSON file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document.uri) {
    return vscode.window.activeTextEditor.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: { 'Go govulncheck JSON': ['json'] },
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listGovulncheckFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && MATCH_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach: initialReach }) {
  let reach = initialReach;

  async function auditGovulncheck(uri, opts = {}) {
    if (!(await pro.allowed('auditGovulncheck', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listGovulncheckFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No govulncheck JSON files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      const label = isDir ? path.relative(targetPath, f) : path.basename(f);
      entries.push({ fileName: label, parsed: parseGovulncheck(buf, path.basename(f)) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditGovulncheck');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffGovulncheck(uri, opts = {}) {
    if (!(await pro.allowed('diffGovulncheck', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline govulncheck JSON file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { 'Go govulncheck JSON': ['json'] },
        openLabel: 'Select second govulncheck JSON file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildDiffMarkdown(
      leftName,
      parseGovulncheck(leftBuf, leftName),
      rightName,
      parseGovulncheck(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffGovulncheck');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportGovulncheckInventory(uri, opts = {}) {
    if (!(await pro.allowed('exportGovulncheckInventory', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const buf = Buffer.from(await vscode.workspace.fs.readFile(target));
    const name = path.basename(target.fsPath || target.path);
    const parsed = parseGovulncheck(buf, name);
    const baseDir = opts.outDir || path.dirname(target.fsPath || process.cwd());
    const stem = name.replace(/^\./, '').replace(/[^a-zA-Z0-9_-]+/g, '-');
    const mdPath = uniquePath(path.join(baseDir, `${stem}-govulncheck-inventory.md`));
    const csvPath = uniquePath(path.join(baseDir, `${stem}-govulncheck-inventory.csv`));
    fs.writeFileSync(mdPath, buildInventoryMarkdown(parsed, name), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed), 'utf8');
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportGovulncheckInventory');
    if (reach) reach.refresh();
    return { mdPath, csvPath };
  }

  return {
    setReach: (r) => { reach = r; },
    auditGovulncheck,
    diffGovulncheck,
    exportGovulncheckInventory,
  };
}

module.exports = { createTools, uniquePath, listGovulncheckFilesInDir };
