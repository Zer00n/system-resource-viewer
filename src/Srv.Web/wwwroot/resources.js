// @ts-check
/* global echarts */
'use strict';

/**
 * CPU、内存、GPU 和网络: whole-machine curves and the programs using the most, for the selected range.
 * app.js calls window.srvResources(range) when the range changes.
 *
 * @typedef {{startUtc:string, seconds:number, cpuAvg:number|null, cpuMax:number|null, memoryUsedAvg:number, memoryTotal:number,
 *   gpuAvg:number|null, gpuMax:number|null, netSentBytes:number, netRecvBytes:number, selfPrivateMax:number|null,
 *   fileNamesMax:number|null, coveredSeconds:number}} ResPoint
 * @typedef {{processName:string, processPath:string|null, avgCpuPercent:number, peakCpuPercent:number, cpuSeconds:number,
 *   avgWorkingSetBytes:number, peakWorkingSetBytes:number, avgGpuPercent:number|null, peakGpuPercent:number|null,
 *   peakGpuMemoryBytes:number|null, netSentBytes:number, netRecvBytes:number, maxProcesses:number, windows:number}} ResProgram
 * @typedef {{recorded:boolean, windows:number, avgCpuPercent:number|null, peakCpuPercent:number|null, avgMemoryUsedBytes:number,
 *   memoryTotalBytes:number, avgGpuPercent:number|null, peakGpuPercent:number|null, netSentBytes:number, netRecvBytes:number,
 *   programs:ResProgram[]}} ResSummary
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const meta = el('res-meta');
  const body = /** @type {HTMLElement} */ (el('res-table').querySelector('tbody'));
  // Percentages and MB/s get a chart each (no second y axis); they share the time axis and tooltip.
  const chart = echarts.init(el('res-series'));
  const netChart = echarts.init(el('res-net'));
  echarts.connect([chart, netChart]);
  window.addEventListener('resize', () => { chart.resize(); netChart.resize(); });
  // @ts-ignore set by ui.js
  const T = window.srvTheme;
  /** @type {ResPoint[]|null} */
  let lastPoints = null;
  let sort = 'cpu';
  /** @type {{from:Date, to:Date}|null} */
  let range = null;
  /** @type {ResSummary|null} */
  let summary = null;
  let seq = 0;

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];
  /** @param {number} n */
  function bytes(n) {
    let i = 0;
    while (Math.abs(n) >= 1024 && i < UNITS.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + UNITS[i];
  }
  /** @param {number|null|undefined} v @param {number} [d] */
  const pct = (v, d = 1) => (v == null ? '—' : `${v.toFixed(d)}%`);

  /** @param {Date} d */
  const when = (d) => d.toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

  /** @param {ResPoint[]} points */
  function drawChart(points) {
    lastPoints = points;
    /** @type {any[][]} */ const cpu = [];
    /** @type {any[][]} */ const mem = [];
    /** @type {any[][]} */ const gpu = [];
    /** @type {any[][]} */ const net = [];
    let prevEnd = 0;
    for (const p of points) {
      const t = Date.parse(p.startUtc);
      if (prevEnd && t - prevEnd > p.seconds * 1000 * 3) {
        for (const s of [cpu, mem, gpu, net]) s.push([prevEnd, null]);
      }
      cpu.push([t, p.cpuAvg]);
      mem.push([t, p.memoryTotal > 0 ? +(100 * p.memoryUsedAvg / p.memoryTotal).toFixed(1) : null]);
      gpu.push([t, p.gpuAvg]);
      net.push([t, +((p.netSentBytes + p.netRecvBytes) / Math.max(1, p.coveredSeconds || p.seconds) / 1048576).toFixed(3)]);
      prevEnd = t + p.seconds * 1000;
    }
    const hasGpu = gpu.some((g) => g[1] != null);
    const series = [
      T.line('CPU', cpu, '--c-cpu', { areaStyle: { color: T.color('--c-cpu'), opacity: 0.1 } }),
      T.line('内存', mem, '--c-mem'),
      ...(hasGpu ? [T.line('GPU', gpu, '--c-gpu')] : []),
    ];
    const tip = (/** @type {(v:number) => string} */ fmt) => T.tooltip({
      formatter: (/** @type {any[]} */ items) => when(new Date(items[0].value[0])) + '<br>'
        + items.map((i) => `${i.marker}${i.seriesName} ${i.value[1] == null ? '-' : fmt(i.value[1])}`).join('<br>'),
    });
    chart.setOption({
      ...T.base(),
      grid: { left: 40, right: 12, top: 30, bottom: 6, containLabel: false },
      legend: T.legend({ data: series.map((x) => x.name) }),
      tooltip: tip((v) => `${v.toFixed(1)}%`),
      xAxis: { ...T.timeAxis(range), axisLabel: { show: false } },
      yAxis: T.valueAxis({ min: 0, max: 100, interval: 25 }),
      series,
    }, { replaceMerge: ['series'] });
    netChart.setOption({
      ...T.base(),
      grid: { left: 40, right: 12, top: 8, bottom: 22 },
      tooltip: tip((v) => `${v.toFixed(2)} MB/s`),
      xAxis: T.timeAxis(range),
      yAxis: T.valueAxis({ splitNumber: 2 }),
      series: [T.line('网络', net, '--c-net', { areaStyle: { color: T.color('--c-net'), opacity: 0.12 } })],
    }, { replaceMerge: ['series'] });
  }

  /** @param {ResProgram} p */
  function row(p) {
    // @ts-ignore set by programs.js
    const prof = window.srvProfile?.(p.processPath);
    const cls = prof?.mark === 'suspicious' ? ' class="suspicious"' : '';
    // @ts-ignore set by programs.js
    const tags = window.srvTags?.(p.processPath) || '';
    const gpu = p.avgGpuPercent == null ? '—' : `${p.avgGpuPercent.toFixed(1)}%${p.peakGpuMemoryBytes ? `<div class="path">显存 ${bytes(p.peakGpuMemoryBytes)}</div>` : ''}`;
    const net = p.netSentBytes + p.netRecvBytes;
    return `<tr${cls}>
      <td title="${esc(p.processPath || '')}"><b>${esc(p.processName)}</b>${tags}<div class="path">${esc(p.processPath || '系统进程或路径未知')}</div></td>
      <td class="num">${pct(p.avgCpuPercent, 2)}</td>
      <td class="num">${pct(p.peakCpuPercent)}</td>
      <td class="num">${bytes(p.peakWorkingSetBytes)}</td>
      <td class="num">${gpu}</td>
      <td class="num" title="发送 ${bytes(p.netSentBytes)}，接收 ${bytes(p.netRecvBytes)}">${net ? bytes(net) : '—'}</td>
      <td class="num">${p.maxProcesses || ''}</td></tr>`;
  }

  function drawTable() {
    const s = summary;
    if (!s) return;
    // @ts-ignore set by app.js
    const kpi = window.srvKpi || (() => {});
    if (!s.recorded) {
      meta.textContent = '这段时间没有 CPU/内存记录：数据是旧版本采集的，或者当时没有在采集。';
      body.innerHTML = '';
      for (const id of ['kpi-cpu', 'kpi-mem', 'kpi-net']) kpi(id, '—', '没有记录');
      return;
    }
    const big = (/** @type {string} */ text) => text.replace(/ (\S+)$/, '<small>$1</small>');
    kpi('kpi-cpu', s.avgCpuPercent == null ? '—' : `${s.avgCpuPercent.toFixed(1)}<small>%</small>`, s.peakCpuPercent == null ? '' : `峰值 ${pct(s.peakCpuPercent)}`);
    kpi('kpi-mem', big(bytes(s.avgMemoryUsedBytes)), s.memoryTotalBytes ? `共 ${bytes(s.memoryTotalBytes)}，占 ${(100 * s.avgMemoryUsedBytes / s.memoryTotalBytes).toFixed(0)}%` : '');
    kpi('kpi-net', big(bytes(s.netSentBytes + s.netRecvBytes)), `发送 ${bytes(s.netSentBytes)} · 接收 ${bytes(s.netRecvBytes)}`);
    const gpu = s.avgGpuPercent == null ? '没有读到 GPU 计数器' : `GPU 平均 ${pct(s.avgGpuPercent)}，峰值 ${pct(s.peakGpuPercent)}`;
    meta.textContent = `CPU 平均 ${pct(s.avgCpuPercent)}，峰值 ${pct(s.peakCpuPercent)}；内存平均已用 ${bytes(s.avgMemoryUsedBytes)} / ${bytes(s.memoryTotalBytes)}；${gpu}；网络发送 ${bytes(s.netSentBytes)}，接收 ${bytes(s.netRecvBytes)}。CPU 是占整机的比例，内存是私有工作集（任务管理器“内存”一列）。`;
    body.innerHTML = s.programs.length === 0
      ? '<tr><td colspan="7" class="path">没有记录。</td></tr>'
      : s.programs.map(row).join('');
  }

  /** @param {{from:Date, to:Date}} r */
  async function load(r) {
    range = r;
    const mine = ++seq;
    const iso = { from: r.from.toISOString(), to: r.to.toISOString() };
    try {
      const [series, top] = await Promise.all([
        fetch(`api/resources/series?${new URLSearchParams(iso)}`, { credentials: 'same-origin' }).then((x) => x.json()),
        fetch(`api/resources?${new URLSearchParams({ ...iso, sort, top: '15' })}`, { credentials: 'same-origin' }).then((x) => x.json()),
      ]);
      if (mine !== seq) return;
      summary = top;
      drawChart(series);
      drawTable();
      // @ts-ignore set by health.js
      window.srvHealthSeries?.(series, r);
    } catch (err) {
      if (mine === seq) meta.textContent = `读取 CPU/内存数据失败：${err instanceof Error ? err.message : err}`;
    }
  }

  document.querySelectorAll('#res-sort button').forEach((b) => b.addEventListener('click', () => {
    document.querySelectorAll('#res-sort button').forEach((x) => x.classList.toggle('on', x === b));
    sort = b.getAttribute('data-sort') || 'cpu';
    if (range) load(range);
  }));
  document.addEventListener('srv:programs', drawTable);
  document.addEventListener('srv:theme', () => { if (lastPoints) drawChart(lastPoints); });

  // @ts-ignore read by app.js
  window.srvResources = load;
})();
