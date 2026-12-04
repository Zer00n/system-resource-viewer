// @ts-check
/* global echarts */
'use strict';

/**
 * 自身占用: this program's memory, the collector's caches and the data folder, with limits and
 * cleanup; plus the settings dialog shared with alerts.
 *
 * @typedef {{privateBytes:number, workingSetBytes:number, gcHeapBytes:number, threads:number, handles:number,
 *   cpuPercent:number|null, uptimeSeconds:number, version:string}} Self
 * @typedef {{day:string, bytes:number}} DayFile
 * @typedef {{path:string, totalBytes:number, days:DayFile[], inventoryBytes:number, programsBytes:number, otherBytes:number,
 *   driveFreeBytes:number|null, driveTotalBytes:number|null}} DataDir
 * @typedef {{autoCleanup:boolean, maxMemoryMb:number, maxFileNames:number, maxDataDirMb:number, minRetainDays:number}} HealthSettings
 * @typedef {{timeUtc:string, manual:boolean, reasons:string[], actions:string[]}} Cleanup
 * @typedef {{self:Self, caches:{collecting:boolean, fileNames:number|null, processesKnown:number|null}, data:DataDir,
 *   settings:HealthSettings, over:string[], history:Cleanup[]}} Health
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const facts = el('health-facts');
  const over = el('health-over');
  const memChart = echarts.init(el('health-chart'));
  const namesChart = echarts.init(el('health-names'));
  window.addEventListener('resize', () => { memChart.resize(); namesChart.resize(); });
  // @ts-ignore set by ui.js
  const T = window.srvTheme;
  /** @type {{points:any[], range:{from:Date, to:Date}}|null} */
  let last = null;
  const dialog = /** @type {HTMLDialogElement} */ (el('settings'));
  const form = /** @type {HTMLFormElement} */ (el('settings-form'));
  const field = (/** @type {string} */ name) => /** @type {HTMLInputElement} */ (form.elements.namedItem(name));
  const status = el('settings-status');

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];
  /** @param {number} n */
  function bytes(n) {
    let i = 0;
    while (Math.abs(n) >= 1024 && i < UNITS.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + UNITS[i];
  }
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  /** @param {number} s */
  function uptime(s) {
    const m = Math.floor(s / 60);
    return m >= 60 ? `${Math.floor(m / 60)} 小时 ${m % 60} 分钟` : `${m} 分钟`;
  }
  /** @param {number} value @param {number} limit */
  const level = (value, limit) => (value > limit ? 'bad' : value > limit * 0.8 ? 'warn' : '');

  /** @param {Health} h */
  function draw(h) {
    const s = h.self;
    const lim = h.settings;
    const mb = 1048576;
    const names = h.caches.fileNames;
    const rows = [
      ['内存', `<span class="${level(s.privateBytes, lim.maxMemoryMb * mb)}">${bytes(s.privateBytes)}</span> / 上限 ${lim.maxMemoryMb} MB（工作集 ${bytes(s.workingSetBytes)}，托管堆 ${bytes(s.gcHeapBytes)}）`],
      ['CPU', s.cpuPercent == null ? '—' : `${s.cpuPercent.toFixed(2)}%（线程 ${s.threads}，句柄 ${s.handles}）`],
      ['文件名缓存', names == null
        ? (h.caches.collecting ? '—' : '没有在采集')
        : `<span class="${level(names, lim.maxFileNames)}">${names.toLocaleString()}</span> / 上限 ${lim.maxFileNames.toLocaleString()} 条（进程表 ${h.caches.processesKnown ?? '—'}）`],
      ['数据目录', `<span class="${level(h.data.totalBytes, lim.maxDataDirMb * mb)}">${bytes(h.data.totalBytes)}</span> / 上限 ${bytes(lim.maxDataDirMb * mb)}，${h.data.days.length} 天`
        + (h.data.driveFreeBytes != null ? `；所在磁盘剩余 ${bytes(h.data.driveFreeBytes)}` : '')
        + `<div class="path">${esc(h.data.path)}</div>`],
      ['运行', `${uptime(s.uptimeSeconds)} · 版本 ${esc(s.version)} · ${lim.autoCleanup ? '超限自动清理' : '自动清理已关闭'}`],
    ];
    facts.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('');
    over.hidden = h.over.length === 0;
    over.textContent = h.over.length ? `超过上限：${h.over.join('；')}。${lim.autoCleanup ? '下一次检查（每分钟）会自动清理。' : '可以点“立即清理”。'}` : '';
    el('version').textContent = `· 版本 ${s.version}`;

    const days = /** @type {HTMLElement} */ (el('health-days').querySelector('tbody'));
    days.innerHTML = h.data.days.slice().reverse().map((d) => `<tr><td>${esc(d.day)}</td><td class="num">${bytes(d.bytes)}</td></tr>`).join('')
      + `<tr><td>inventory.db（系统变化）</td><td class="num">${bytes(h.data.inventoryBytes)}</td></tr>`
      + `<tr><td>programs.db（程序画像和提醒）</td><td class="num">${bytes(h.data.programsBytes)}</td></tr>`
      + `<tr><td>其他</td><td class="num">${bytes(h.data.otherBytes)}</td></tr>`;
    const hist = /** @type {HTMLElement} */ (el('health-history').querySelector('ol'));
    hist.innerHTML = h.history.length === 0
      ? '<li class="hint">还没有清理过。</li>'
      : h.history.map((c) => `<li><b>${time(c.timeUtc)}</b> ${c.manual ? '手动' : '自动'}：${esc(c.actions.join('；'))}${c.reasons.length ? `<div class="hint">${esc(c.reasons.join('；'))}</div>` : ''}</li>`).join('');
  }

  async function load() {
    try {
      const r = await fetch('api/health', { credentials: 'same-origin' });
      if (r.ok) draw(await r.json());
    } catch { /* next poll */ }
  }

  /** Memory and file-name table over the selected range (from resources.js). @param {any[]} points @param {{from:Date, to:Date}} range */
  function series(points, range) {
    last = { points, range };
    const mem = points.filter((p) => p.selfPrivateMax != null).map((p) => [Date.parse(p.startUtc), +(p.selfPrivateMax / 1048576).toFixed(1)]);
    const names = points.filter((p) => p.fileNamesMax != null).map((p) => [Date.parse(p.startUtc), p.fileNamesMax]);
    // Two small charts instead of one with two y axes.
    const small = (/** @type {string} */ name, /** @type {any[]} */ data, /** @type {string} */ token, /** @type {(v:number) => string} */ fmt, /** @type {(v:number) => string} */ tip) => ({
      ...T.base(),
      grid: { left: 8, right: 8, top: 8, bottom: 4, containLabel: true },
      tooltip: T.tooltip({ valueFormatter: (/** @type {number} */ v) => (v == null ? '-' : tip(v)) }),
      xAxis: { ...T.timeAxis(range), axisLabel: { show: false } },
      yAxis: T.valueAxis({ splitNumber: 3, axisLabel: { color: T.color('--muted'), fontSize: 11, formatter: (/** @type {number} */ v) => fmt(v) } }),
      series: [T.line(name, data, token, { areaStyle: { color: T.color(token), opacity: 0.12 } })],
    });
    memChart.setOption(small('本程序内存', mem, '--c-mem', (v) => `${Math.round(v)}`, (v) => `${v} MB`), { replaceMerge: ['series'] });
    namesChart.setOption(small('文件名缓存', names, '--c-gpu', (v) => (v >= 10000 ? `${Math.round(v / 1000)}k` : `${v}`), (v) => `${v.toLocaleString()} 条`), { replaceMerge: ['series'] });
  }
  document.addEventListener('srv:theme', () => { if (last) series(last.points, last.range); });

  el('health-clean').addEventListener('click', async (e) => {
    const b = /** @type {HTMLButtonElement} */ (e.currentTarget);
    b.disabled = true;
    b.textContent = '清理中…';
    try {
      const r = await fetch('api/health/cleanup', { method: 'POST', credentials: 'same-origin' });
      if (r.ok) draw((await r.json()).health);
      /** @type {HTMLDetailsElement} */ (el('health-history')).open = true;
    } finally {
      b.disabled = false;
      b.textContent = '立即清理';
    }
  });

  // ---------- settings dialog ----------

  /** @param {{health:HealthSettings, alerts:any, mcp?:{redact:boolean, hideUserName:boolean}}} s */
  function fill(s) {
    field('mcpRedact').checked = s.mcp ? s.mcp.redact !== false : true;
    field('mcpHideUserName').checked = Boolean(s.mcp && s.mcp.hideUserName);
    field('autoCleanup').checked = s.health.autoCleanup;
    for (const k of ['maxMemoryMb', 'maxFileNames', 'maxDataDirMb', 'minRetainDays']) field(k).value = String(/** @type {any} */ (s.health)[k]);
    for (const k of ['enabled', 'newPrograms', 'newProgramsUnsignedOnly', 'systemChanges']) field(k).checked = Boolean(s.alerts[k]);
    for (const k of ['awayMinutes', 'awayWriteMb', 'awayNetMb', 'maxPerHour', 'learningHours']) field(k).value = String(s.alerts[k]);
  }

  async function open() {
    status.textContent = '';
    try {
      const r = await fetch('api/health/settings', { credentials: 'same-origin' });
      fill(await r.json());
    } catch (err) {
      status.textContent = String(err);
    }
    dialog.showModal();
  }

  const num = (/** @type {string} */ k) => Number(field(k).value);

  el('settings-save').addEventListener('click', async () => {
    if (!form.reportValidity()) return;
    const body = {
      health: { autoCleanup: field('autoCleanup').checked, maxMemoryMb: num('maxMemoryMb'), maxFileNames: num('maxFileNames'), maxDataDirMb: num('maxDataDirMb'), minRetainDays: num('minRetainDays') },
      alerts: {
        enabled: field('enabled').checked,
        awayMinutes: num('awayMinutes'),
        awayWriteMb: num('awayWriteMb'),
        awayNetMb: num('awayNetMb'),
        newPrograms: field('newPrograms').checked,
        newProgramsUnsignedOnly: field('newProgramsUnsignedOnly').checked,
        learningHours: num('learningHours'),
        systemChanges: field('systemChanges').checked,
        maxPerHour: num('maxPerHour'),
      },
      mcp: { redact: field('mcpRedact').checked, hideUserName: field('mcpHideUserName').checked },
    };
    const r = await fetch('api/health/settings', { method: 'PUT', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    status.textContent = r.ok ? '已保存。' : d.error || `HTTP ${r.status}`;
    if (r.ok) load();
  });
  el('settings-close').addEventListener('click', () => dialog.close());
  el('settings-open').addEventListener('click', open);
  el('health-settings').addEventListener('click', open);

  // @ts-ignore used by alerts.js
  window.srvOpenSettings = open;
  // @ts-ignore used by resources.js
  window.srvHealthSeries = series;
  load();
  window.setInterval(() => { if (!document.hidden) load(); }, 15000);
})();
