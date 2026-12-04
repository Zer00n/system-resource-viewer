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
  const chart = echarts.init(el('res-series'));
  window.addEventListener('resize', () => chart.resize());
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
  const css = (/** @type {string} */ name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  /** @param {number|null|undefined} v @param {number} [d] */
  const pct = (v, d = 1) => (v == null ? '—' : `${v.toFixed(d)}%`);

  /** @param {ResPoint[]} points */
  function drawChart(points) {
    const muted = css('--muted');
    const line = css('--line');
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
      { name: 'CPU', type: 'line', data: cpu, showSymbol: false, sampling: 'lttb', lineStyle: { width: 1.2, color: '#2e9d5b' }, itemStyle: { color: '#2e9d5b' }, areaStyle: { opacity: 0.15 } },
      { name: '内存', type: 'line', data: mem, showSymbol: false, sampling: 'lttb', lineStyle: { width: 1.2, color: '#8a63d2' }, itemStyle: { color: '#8a63d2' } },
      ...(hasGpu ? [{ name: 'GPU', type: 'line', data: gpu, showSymbol: false, sampling: 'lttb', lineStyle: { width: 1.2, color: '#c24a3a' }, itemStyle: { color: '#c24a3a' } }] : []),
      { name: '网络', type: 'line', yAxisIndex: 1, data: net, showSymbol: false, sampling: 'lttb', lineStyle: { width: 1, color: '#3b82c4', type: 'dashed' }, itemStyle: { color: '#3b82c4' } },
    ];
    chart.setOption({
      animation: false,
      grid: { left: 44, right: 52, top: 44, bottom: 28 },
      legend: { top: 0, left: 'center', textStyle: { color: muted } },
      tooltip: {
        trigger: 'axis',
        valueFormatter: (/** @type {number} */ v) => (v == null ? '-' : String(v)),
        formatter: (/** @type {any[]} */ items) => {
          const t = new Date(items[0].value[0]).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
          return t + '<br>' + items.map((i) => `${i.marker}${i.seriesName} ${i.value[1] == null ? '-' : i.seriesName === '网络' ? `${i.value[1].toFixed(2)} MB/s` : `${i.value[1].toFixed(1)}%`}`).join('<br>');
        },
      },
      xAxis: {
        type: 'time',
        min: range ? range.from.getTime() : undefined,
        max: range ? range.to.getTime() : undefined,
        axisLabel: { color: muted, hideOverlap: true },
        axisLine: { lineStyle: { color: line } },
      },
      yAxis: [
        { type: 'value', name: '%', min: 0, max: 100, nameTextStyle: { color: muted }, axisLabel: { color: muted }, splitLine: { lineStyle: { color: line } } },
        { type: 'value', name: 'MB/s', nameTextStyle: { color: muted }, axisLabel: { color: muted }, splitLine: { show: false } },
      ],
      series,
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
    if (!s.recorded) {
      meta.textContent = '这段时间没有 CPU/内存记录：数据是旧版本采集的，或者当时没有在采集。';
      body.innerHTML = '';
      return;
    }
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

  // @ts-ignore read by app.js
  window.srvResources = load;
})();
