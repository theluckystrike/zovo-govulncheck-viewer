/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} (${esc(m.goVersion)}) · ${m.osvCount || 0} OSV · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Reachable:</b> ${esc(m.calledText)}</span>
          <span class="chip"><b>Imported:</b> ${esc(m.importedText)}</span>
          <span class="chip"><b>Modules:</b> ${esc(m.moduleText)}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by OSV ID, CVE, module, package, or symbol..." />
          <select id="kindFilter">
            <option value="">All findings</option>
            <option value="hotspot">Reachable &amp; Unpatched</option>
            <option value="called">Called (Symbol)</option>
            <option value="imported">Imported (Package)</option>
            <option value="module">Module Only</option>
            <option value="findings">With Audit Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">Advisories (${s.rowCount})</button>
          <button class="tab" data-tab="hotspots" type="button">Reachable Calls (${s.hotspotCount})</button>
          <button class="tab" data-tab="categories" type="button">Modules (${s.categoryCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="split">
        <div class="left">
          <div id="leftPane"></div>
          <div class="pager">
            <button id="prev" type="button">Previous</button>
            <span id="pageInfo" class="muted"></span>
            <button id="next" type="button">Next</button>
          </div>
        </div>
        <div id="detail" class="right"><p class="muted pad">Select an advisory to inspect the call stack, CVE aliases, and fixed version.</p></div>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function badgeClass(b) {
    const u = String(b || '').toUpperCase();
    if (u === 'CRIT' || u === 'HIGH') return 'badge bad';
    if (u === 'WARN') return 'badge warn';
    return 'badge ok';
  }

  function renderTable(list) {
    const left = document.getElementById('leftPane');
    if (!list.length) {
      left.innerHTML = '<p class="muted pad">No matching vulnerability records.</p>';
      return;
    }
    const rowsHtml = list.map((r) => `
      <tr data-idx="${r.index}" class="${state.selected === r.index ? 'sel' : ''}">
        <td class="num">${r.line}</td>
        <td><span class="${badgeClass(r.badge)}">${esc(r.badge)}</span></td>
        <td class="mono">${esc(r.name)}</td>
        <td class="mono">${esc(r.scope)}</td>
        <td class="mono">${esc(r.value)}</td>
        <td>${esc(r.security)}</td>
      </tr>
    `).join('');
    left.innerHTML = `
      <table>
        <thead>
          <tr><th>Line</th><th>Badge</th><th>OSV / Module</th><th>Module Version</th><th>Reachability</th><th>Fix</th></tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    `;
    left.querySelectorAll('tbody tr').forEach((tr) => {
      tr.addEventListener('click', () => {
        state.selected = Number(tr.dataset.idx);
        left.querySelectorAll('tbody tr').forEach((x) => x.classList.remove('sel'));
        tr.classList.add('sel');
        post({ type: 'detail', index: state.selected });
      });
    });
  }

  function renderFindings() {
    const left = document.getElementById('leftPane');
    const list = (state.summary && state.summary.findings) || [];
    if (!list.length) {
      left.innerHTML = '<p class="muted pad">No vulnerability audit findings detected in this report.</p>';
      return;
    }
    const html = list.map((f) => `
      <tr>
        <td class="num">${f.line}</td>
        <td><span class="badge ${f.severity === 'error' ? 'bad' : 'warn'}">${esc(f.severity.toUpperCase())}</span></td>
        <td class="mono">${esc(f.code)}</td>
        <td class="mono">${esc(f.scope)}</td>
        <td>${esc(f.message)}<div class="muted mono small">${esc(f.snippet || '')}</div></td>
      </tr>
    `).join('');
    left.innerHTML = `
      <table>
        <thead><tr><th>Line</th><th>Severity</th><th>Code</th><th>Scope</th><th>Message</th></tr></thead>
        <tbody>${html}</tbody>
      </table>
    `;
  }

  function renderPane() {
    const s = state.summary;
    if (!s) return;
    if (state.tab === 'items') renderTable(state.rows);
    else if (state.tab === 'hotspots') renderTable(s.hotspots || []);
    else if (state.tab === 'categories') renderTable(s.categories || []);
    else if (state.tab === 'findings') renderFindings();
    updatePager();
  }

  function updatePager() {
    const info = document.getElementById('pageInfo');
    const prev = document.getElementById('prev');
    const next = document.getElementById('next');
    if (!info) return;
    if (state.tab !== 'items') {
      info.textContent = '';
      prev.disabled = true;
      next.disabled = true;
      return;
    }
    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    info.textContent = `Page ${state.page + 1} of ${pages} (${state.total} rows)`;
    prev.disabled = state.page <= 0;
    next.disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!el || !d) return;
    const attrs = Object.entries(d.attrs || {}).map(([k, v]) => `<tr><th>${esc(k)}</th><td class="mono">${esc(v)}</td></tr>`).join('');
    const finds = (d.findings || []).length
      ? `<h4>Audit Findings</h4><ul>${d.findings.map((f) => `<li><b>[${esc(f.severity)}] ${esc(f.code)}</b>: ${esc(f.message)}</li>`).join('')}</ul>`
      : '';
    el.innerHTML = `
      <h3>${esc(d.name)}</h3>
      <p class="muted mono">${esc(d.scope)}</p>
      <table class="kv">${attrs}</table>
      ${finds}
      <h4>Call Stack and Advisory Details</h4>
      <pre class="raw">${esc(d.raw || '')}</pre>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="err"><h3>Could not open ${esc(m.name)}</h3><p>${esc(m.error)}</p></div>`;
        return;
      }
      state.name = m.name;
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
      renderPane();
      if (state.rows.length) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.selected });
      }
    } else if (m.type === 'page') {
      state.rows = m.rows || [];
      state.total = m.total || 0;
      renderPane();
    } else if (m.type === 'detail') {
      renderDetail(m.detail);
    } else if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  post({ type: 'ready' });
}());
