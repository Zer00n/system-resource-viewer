// @ts-check
/* global echarts */
'use strict';

/**
 * @typedef {{startUtc:string, seconds:number, diskReadBytes:number, diskWriteBytes:number,
 *   fileReadBytes:number, fileWriteBytes:number, maxIdleSeconds:number|null, windows:number, coveredSeconds:number}} SeriesPoint
 * @typedef {{directory:string, bytes:number}} Dir
 * @typedef {{processName:string, processPath:string|null, label:string|null, readBytes:number,
 *   writeBytes:number, viaKernelBytes:number, topDirectories:Dir[], totalBytes:number}} Program
 * @typedef {{timeUtc:string, processName:string, processPath:string, commandLine:string|null, parentPath:string|null}} Start
 * @typedef {{readBytes:number, writeBytes:number, operations:number, totalBytes:number}} Totals
 * @typedef {{startUtc:string, endUtc:string, windows:number, warmupWindowsSkipped:number, disk:Totals,
 *   diskUnnamedBytes:number, file:Totals, diskPrograms:Program[], filePrograms:Program[],
 *   processStarts:Start[], sysmonCounts:Record<string, number>}} Report
 */

const state = {
  hours: 24,
  /** @type {'disk'|'file'} */
  layer: 'disk',
  awayMinutes: 5,
  /** @type {{from:Date, to:Date}|null} user-selected range on the chart */
  zoom: null,
  /** @type {{from:Date, to:Date}} range of the loaded data */
  range: { from: new Date(), to: new Date() },
  /** @type {Report|null} */
  summary: null,
};

const $ = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
const css = (/** @type {string} */ name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

const seriesChart = echarts.init($('series'));
const topChart = echarts.init($('top'));
window.addEventListener('resize', () => { seriesChart.resize(); topChart.resize(); });

// ---------- formatting ----------

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];
/** @param {number} n */
function bytes(n) {
  let i = 0;
  while (Math.abs(n) >= 1024 && i < UNITS.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + UNITS[i];
}

/** @param {Date} d */
const hm = (d) => d.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false });
/** @param {Date} d */
const dayHm = (d) => d.toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

/** @param {Date} from @param {Date} to */
function rangeText(from, to) {
  const sameDay = from.toDateString() === to.toDateString();
  return `${dayHm(from)} – ${sameDay ? hm(to) : dayHm(to)}`;
}

/** @param {number} ms */
function duration(ms) {
  const min = Math.max(1, Math.round(ms / 60000));
  return min >= 60 ? `${Math.floor(min / 60)} 小时 ${min % 60} 分钟` : `${min} 分钟`;
}

/** @param {string} path */
const fileName = (path) => path.split(/[\\/]/).pop() || path;

/** @param {string} s */
const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);

// ---------- data ----------

/** @param {string} path @param {Record<string, string|number>} params */
async function api(path, params) {
  const q = new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)]));
  const r = await fetch(`api/${path}?${q}`, { credentials: 'same-origin' });
  if (!r.ok) {
    throw new Error(r.status === 401 ? '令牌无效：请用采集器打印的地址重新打开' : `${path}: HTTP ${r.status}`);
  }
  return r.json();
}

let loadSeq = 0;

async function loadAll() {
  // A slower answer to an earlier click must not overwrite a newer one.
  const seq = ++loadSeq;
  const to = new Date();
  const from = new Date(to.getTime() - state.hours * 3600e3);
  const iso = { from: from.toISOString(), to: to.toISOString() };
  try {
    const [series, away] = await Promise.all([
      api('series', iso),
      api('away', { ...iso, minutes: state.awayMinutes }),
    ]);
    if (seq !== loadSeq) return;
    state.range = { from, to };
    drawSeries(series, away.map((/** @type {{report:Report}} */ a) => a.report));
    drawAway(away);
    await loadSummary(state.zoom ?? state.range);
    status(`已更新 ${hm(new Date())}`);
  } catch (e) {
    status(String(e instanceof Error ? e.message : e), true);
  }
}

let summarySeq = 0;

/** @param {{from:Date, to:Date}} r */
async function loadSummary(r) {
  const seq = ++summarySeq;
  try {
    const summary = await api('summary', { from: r.from.toISOString(), to: r.to.toISOString(), top: 10 });
    if (seq !== summarySeq) return;
    state.summary = summary;
    $('range-text').textContent = `${rangeText(r.from, r.to)}（${duration(r.to.getTime() - r.from.getTime())}）`;
    drawTop();
    drawStarts();
    // @ts-ignore set by network.js
    if (window.srvNetwork) window.srvNetwork(r);
    // @ts-ignore set by inventory.js
    if (window.srvInventory) window.srvInventory(r);
    // @ts-ignore set by resources.js
    if (window.srvResources) window.srvResources(r);
    // @ts-ignore set by programs.js
    if (window.srvPrograms) window.srvPrograms(r);
  } catch (e) {
    status(String(e instanceof Error ? e.message : e), true);
  }
}

/** @param {string} text @param {boolean} [bad] */
function status(text, bad) {
  const s = $('status');
  s.textContent = text;
  s.style.color = bad ? '#d14343' : '';
}

// ---------- charts ----------

/** @param {SeriesPoint[]} points @param {Report[]} away */
function drawSeries(points, away) {
  const mbps = (/** @type {number} */ b, /** @type {number} */ s) => +(b / s / 1048576).toFixed(3);
  const read = [];
  const write = [];
  let prevEnd = 0;
  for (const p of points) {
    const t = Date.parse(p.startUtc);
    if (prevEnd && t - prevEnd > p.seconds * 1000 * 3) {
      // Collector was not running: break the line instead of drawing across the gap.
      read.push([prevEnd, null]);
      write.push([prevEnd, null]);
    }
    const covered = p.coveredSeconds || p.seconds;
    read.push([t, mbps(p.diskReadBytes, covered)]);
    write.push([t, mbps(p.diskWriteBytes, covered)]);
    prevEnd = t + p.seconds * 1000;
  }

  const text = css('--text');
  const muted = css('--muted');
  const line = css('--line');
  seriesChart.setOption({
    animation: false,
    grid: { left: 52, right: 16, top: 28, bottom: 64 },
    legend: { top: 0, right: 0, textStyle: { color: muted } },
    tooltip: {
      trigger: 'axis',
      valueFormatter: (/** @type {number} */ v) => (v == null ? '-' : `${v.toFixed(2)} MB/s`),
    },
    xAxis: {
      type: 'time',
      min: state.range.from.getTime(),
      max: state.range.to.getTime(),
      axisLabel: { color: muted, hideOverlap: true },
      axisLine: { lineStyle: { color: line } },
    },
    yAxis: {
      type: 'value',
      name: 'MB/s',
      nameTextStyle: { color: muted },
      axisLabel: { color: muted },
      splitLine: { lineStyle: { color: line } },
    },
    dataZoom: [
      { type: 'inside', filterMode: 'none' },
      { type: 'slider', height: 22, bottom: 8, filterMode: 'none', textStyle: { color: muted }, borderColor: line },
    ],
    series: [
      {
        name: '写入', type: 'line', data: write, showSymbol: false, connectNulls: false, sampling: 'lttb',
        lineStyle: { width: 1.2, color: '#e07b39' }, itemStyle: { color: '#e07b39' }, areaStyle: { opacity: 0.25 },
        markArea: {
          silent: true,
          itemStyle: { color: css('--away') },
          label: { color: muted, fontSize: 11 },
          data: away.map((a) => [{ name: '离开', xAxis: Date.parse(a.startUtc) }, { xAxis: Date.parse(a.endUtc) }]),
        },
      },
      {
        name: '读取', type: 'line', data: read, showSymbol: false, connectNulls: false, sampling: 'lttb',
        lineStyle: { width: 1.2, color: '#3b82c4' }, itemStyle: { color: '#3b82c4' }, areaStyle: { opacity: 0.2 },
      },
    ],
    textStyle: { color: text },
  }, { replaceMerge: ['series'] });

  if (state.zoom) {
    seriesChart.dispatchAction({ type: 'dataZoom', startValue: state.zoom.from.getTime(), endValue: state.zoom.to.getTime() });
  }
}

let zoomTimer = 0;
seriesChart.on('datazoom', () => {
  window.clearTimeout(zoomTimer);
  zoomTimer = window.setTimeout(() => {
    const opt = /** @type {any} */ (seriesChart.getOption());
    const dz = opt.dataZoom[0];
    const span = state.range.to.getTime() - state.range.from.getTime();
    const from = new Date(dz.startValue ?? state.range.from.getTime() + span * dz.start / 100);
    const to = new Date(dz.endValue ?? state.range.from.getTime() + span * dz.end / 100);
    const whole = dz.start <= 0.01 && dz.end >= 99.99;
    state.zoom = whole ? null : { from, to };
    document.querySelectorAll('#away li').forEach((li) => li.classList.remove('on'));
    loadSummary(state.zoom ?? state.range);
  }, 250);
});

function drawTop() {
  const r = state.summary;
  if (!r) return;
  const programs = (state.layer === 'disk' ? r.diskPrograms : r.filePrograms).slice().reverse();
  const layerTotal = state.layer === 'disk' ? r.disk.totalBytes : r.file.totalBytes;
  $('top-title').textContent = state.layer === 'disk' ? '谁在读写硬盘' : '谁在读写文件（含缓存命中）';
  const muted = css('--muted');
  const line = css('--line');
  // @ts-ignore set by programs.js
  const suspicious = (/** @type {Program} */ p) => window.srvProfile?.(p.processPath)?.mark === 'suspicious';
  const names = programs.map((p) => (suspicious(p) ? '[可疑] ' : '') + p.processName + (p.label ? ` [${p.label}]` : ''));
  topChart.setOption({
    animation: false,
    grid: { left: 8, right: 24, top: 24, bottom: 8, containLabel: true },
    legend: { top: 0, right: 0, textStyle: { color: muted } },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      formatter: (/** @type {any[]} */ items) => {
        const p = programs[items[0].dataIndex];
        const share = layerTotal > 0 ? ` · ${(100 * p.totalBytes / layerTotal).toFixed(0)}%` : '';
        return `<b>${esc(p.processName)}</b>${share}<br>读 ${bytes(p.readBytes)}，写 ${bytes(p.writeBytes)}`;
      },
    },
    xAxis: {
      type: 'value',
      splitNumber: 4,
      axisLabel: { color: muted, hideOverlap: true, formatter: (/** @type {number} */ v) => bytes(v) },
      splitLine: { lineStyle: { color: line } },
    },
    yAxis: {
      type: 'category',
      data: names,
      axisLabel: { color: css('--text'), width: 170, overflow: 'truncate' },
      axisLine: { lineStyle: { color: line } },
    },
    series: [
      { name: '写入', type: 'bar', stack: 'io', data: programs.map((p) => p.writeBytes), itemStyle: { color: '#e07b39' }, barMaxWidth: 18 },
      { name: '读取', type: 'bar', stack: 'io', data: programs.map((p) => p.readBytes), itemStyle: { color: '#3b82c4' }, barMaxWidth: 18 },
    ],
  }, { replaceMerge: ['series', 'yAxis'] });

  const top = programs[programs.length - 1];
  showDetail(top, layerTotal);
  if (!top) {
    $('top-detail').textContent = '这段时间没有记录到读写。';
  }
}

topChart.on('click', (/** @type {any} */ e) => {
  const r = state.summary;
  if (!r) return;
  const programs = (state.layer === 'disk' ? r.diskPrograms : r.filePrograms).slice().reverse();
  showDetail(programs[e.dataIndex], state.layer === 'disk' ? r.disk.totalBytes : r.file.totalBytes);
});

/** @type {{p:Program, total:number}|null} */
let detailShown = null;

/** @param {Program|undefined} p @param {number} layerTotal */
function showDetail(p, layerTotal) {
  if (!p) return;
  detailShown = { p, total: layerTotal };
  // @ts-ignore set by programs.js
  const profile = window.srvProgramFacts?.(p.processPath) || '';
  // @ts-ignore set by programs.js
  const marks = window.srvMarkButtons?.(p.processPath) || '';
  const share = layerTotal > 0 ? `，占 ${(100 * p.totalBytes / layerTotal).toFixed(0)}%` : '';
  const via = p.viaKernelBytes > 0 ? `，其中 ${bytes(p.viaKernelBytes)} 由系统延迟写入` : '';
  const dirs = p.topDirectories.map((d) => `└ ${esc(d.directory)}　${bytes(d.bytes)}`).join('<br>');
  $('top-detail').innerHTML =
    `<b>${esc(p.processName)}</b>${p.label ? ` [${esc(p.label)}]` : ''}：读 ${bytes(p.readBytes)}，写 ${bytes(p.writeBytes)}${share}${via}<br>`
    + (p.processPath ? `${esc(p.processPath)}<br>` : '')
    + (profile ? `${profile} ${marks}<br>` : '')
    + dirs;
}

/** @param {{report:Report, summary:string}[]} away */
function drawAway(away) {
  const ol = $('away');
  if (away.length === 0) {
    ol.innerHTML = `<li class="empty">这段时间没有超过 ${state.awayMinutes} 分钟的离开。</li>`;
    return;
  }
  ol.innerHTML = away.slice().reverse().map((a, i) => {
    const from = new Date(a.report.startUtc);
    const to = new Date(a.report.endUtc);
    return `<li data-i="${away.length - 1 - i}"><div class="when">${rangeText(from, to)} <a href="#" class="export-link" data-i="${away.length - 1 - i}">导出</a></div><div class="sum">${esc(a.summary)}</div></li>`;
  }).join('');
  ol.querySelectorAll('a.export-link').forEach((link) => link.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    const a = away[Number(link.getAttribute('data-i'))].report;
    const from = new Date(a.startUtc);
    const to = new Date(a.endUtc);
    // @ts-ignore set by export.js
    window.srvExport?.({ from, to, title: `离开期间 ${rangeText(from, to)}` });
  }));
  ol.querySelectorAll('li').forEach((li) => li.addEventListener('click', () => {
    const a = away[Number(li.getAttribute('data-i'))].report;
    ol.querySelectorAll('li').forEach((x) => x.classList.toggle('on', x === li));
    seriesChart.dispatchAction({ type: 'dataZoom', startValue: Date.parse(a.startUtc), endValue: Date.parse(a.endUtc) });
  }));
}

function drawStarts() {
  const r = state.summary;
  if (!r) return;
  /** @type {Map<string, {first:Start, count:number}>} */
  const groups = new Map();
  for (const s of r.processStarts) {
    const key = `${s.processPath.toUpperCase()}|${(s.parentPath || '').toUpperCase()}`;
    const g = groups.get(key);
    if (g) g.count++; else groups.set(key, { first: s, count: 1 });
  }
  // Programs started once first: a browser's hundred child processes should not hide the one scheduled task.
  const rows = [...groups.values()].sort((a, b) =>
    (a.count > 1 ? 1 : 0) - (b.count > 1 ? 1 : 0) || Date.parse(a.first.timeUtc) - Date.parse(b.first.timeUtc));
  // @ts-ignore set by programs.js
  const profile = (/** @type {string} */ path) => window.srvProfile?.(path);
  // @ts-ignore set by programs.js
  const tags = (/** @type {string} */ path) => window.srvTags?.(path) || '';
  const known = rows.filter((g) => profile(g.first.processPath)?.mark === 'known');
  const rest = rows.filter((g) => profile(g.first.processPath)?.mark !== 'known');
  const line = (/** @type {{first:Start, count:number}} */ { first: s, count }, /** @type {string} */ cls) => `<tr class="${cls}${profile(s.processPath)?.mark === 'suspicious' ? ' suspicious' : ''}">
        <td>${hm(new Date(s.timeUtc))}</td>
        <td title="${esc(s.commandLine || '')}">${esc(s.processName)}${tags(s.processPath)}</td>
        <td class="num">${count}</td>
        <td>${s.parentPath ? esc(fileName(s.parentPath)) : ''}</td>
        <td class="path">${esc(s.processPath)}</td></tr>`;
  const tbody = /** @type {HTMLElement} */ ($('starts').querySelector('tbody'));
  tbody.innerHTML = rows.length === 0
    ? '<tr><td colspan="5" class="path">没有记录到进程启动（需要 Sysmon）。</td></tr>'
    : rest.slice(0, 200).map((g) => line(g, '')).join('')
      + (known.length === 0 ? '' : `<tr class="known-toggle"><td colspan="5"><a href="#">已知程序 ${known.length} 种，已折叠（点此展开）</a></td></tr>`
        + known.slice(0, 200).map((g) => line(g, 'known-row')).join(''));
  const toggle = tbody.querySelector('.known-toggle a');
  toggle?.addEventListener('click', (e) => {
    e.preventDefault();
    tbody.classList.toggle('show-known');
  });

  const net = r.sysmonCounts['3'] || 0;
  const dns = r.sysmonCounts['22'] || 0;
  $('net').textContent = `启动 ${r.processStarts.length} 次 · 网络连接 ${net} 次 · DNS 查询 ${dns} 次`;
}

// ---------- controls ----------

document.querySelectorAll('#ranges button').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('#ranges button').forEach((x) => x.classList.toggle('on', x === b));
  state.hours = Number(b.getAttribute('data-hours'));
  state.zoom = null;
  fetch('api/info', { credentials: 'same-origin' }).then((r) => r.json()).then((i) => { $('version').textContent = `· 版本 ${i.version}`; }).catch(() => {});

loadAll();
}));

document.querySelectorAll('#layer button').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('#layer button').forEach((x) => x.classList.toggle('on', x === b));
  state.layer = /** @type {'disk'|'file'} */ (b.getAttribute('data-layer'));
  drawTop();
}));

$('away-minutes').addEventListener('change', (e) => {
  const v = Number(/** @type {HTMLInputElement} */ (e.target).value);
  if (v >= 1) { state.awayMinutes = v; fetch('api/info', { credentials: 'same-origin' }).then((r) => r.json()).then((i) => { $('version').textContent = `· 版本 ${i.version}`; }).catch(() => {});

loadAll(); }
});

window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => loadAll());

// Refresh while looking at the whole range (every 10 s while collecting, else every 30 s);
// a zoomed view stays put so it does not jump.
let tick = 0;
window.setInterval(() => {
  tick++;
  // @ts-ignore set by collector.js
  const live = Boolean(window.srvCollecting);
  if ((live || tick % 3 === 0) && /** @type {HTMLInputElement} */ ($('auto')).checked && !state.zoom && !document.hidden) fetch('api/info', { credentials: 'same-origin' }).then((r) => r.json()).then((i) => { $('version').textContent = `· 版本 ${i.version}`; }).catch(() => {});

loadAll();
}, 10000);

// Marks changed: redraw what shows them.
document.addEventListener('srv:programs', () => {
  drawStarts();
  if (detailShown) showDetail(detailShown.p, detailShown.total);
});

/** Reload now (collector.js calls this when collection starts or stops). */
// @ts-ignore
window.srvReload = () => { if (!state.zoom) fetch('api/info', { credentials: 'same-origin' }).then((r) => r.json()).then((i) => { $('version').textContent = `· 版本 ${i.version}`; }).catch(() => {});

loadAll(); };

/** The range the page is showing: the chart selection, else the whole loaded range. */
window.srvSelectedRange = () => state.zoom ?? state.range;

fetch('api/info', { credentials: 'same-origin' }).then((r) => r.json()).then((i) => { $('version').textContent = `· 版本 ${i.version}`; }).catch(() => {});

loadAll();
