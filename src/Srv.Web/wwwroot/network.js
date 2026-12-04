// @ts-check
'use strict';

/**
 * 谁在联网: programs and the hosts they connected to or looked up (Sysmon events 3 and 22).
 * app.js calls window.srvNetwork(range) whenever the selected range changes.
 *
 * @typedef {{name:string, addresses:string[], ports:number[], connections:number, lookups:number,
 *   inbound:boolean, unresolved:boolean, firstUtc:string, lastUtc:string, programs:string[]}} Dest
 * @typedef {{processName:string, processPath:string, connections:number, lookups:number,
 *   destinationCount:number, destinations:Dest[]}} NetProgram
 * @typedef {{recorded:boolean, connections:number, lookups:number, programCount:number,
 *   destinationCount:number, programs:NetProgram[], destinations:Dest[]}} NetReport
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const table = el('net-table');
  const head = /** @type {HTMLElement} */ (table.querySelector('thead'));
  const body = /** @type {HTMLElement} */ (table.querySelector('tbody'));
  const meta = el('net-meta');
  /** @type {'program'|'dest'} */
  let view = 'program';
  /** @type {NetReport|null} */
  let report = null;
  let seq = 0;

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

  /** @param {Dest} d */
  function count(d) {
    const parts = [];
    if (d.connections) parts.push(`连接 ${d.connections}`);
    if (d.lookups) parts.push(`查询 ${d.lookups}`);
    return parts.join(' · ');
  }

  /** @param {Dest} d */
  function tags(d) {
    return (d.inbound ? ' <span class="tag">入站</span>' : '')
      + (d.unresolved ? ' <span class="tag">没解析到</span>' : '');
  }

  /** @param {Dest} d */
  const ports = (d) => d.ports.length ? ':' + d.ports.join(', :') : '';

  /** @param {Dest} d */
  function destLine(d) {
    const title = [d.addresses.join(' '), `${time(d.firstUtc)} – ${time(d.lastUtc)}`].filter(Boolean).join('\n');
    return `<li title="${esc(title)}"><b>${esc(d.name)}</b><span class="port">${esc(ports(d))}</span>${tags(d)} <span class="hint">${count(d)}</span></li>`;
  }

  function draw() {
    const r = report;
    if (!r) return;
    if (!r.recorded) {
      meta.textContent = '这段时间的数据是旧版本采集的，没有网络明细。重新采集后这里会显示每个程序连了哪些地址。';
      head.innerHTML = '';
      body.innerHTML = '';
      return;
    }

    meta.textContent = r.connections + r.lookups === 0
      ? '没有记录到网络活动。需要 Sysmon 已启用，并且在采集。'
      : `${r.programCount} 个程序，${r.destinationCount} 个目的地，网络连接 ${r.connections} 次，DNS 查询 ${r.lookups} 次。名字来自程序自己的 DNS 查询，没有查询过的只显示 IP。`;

    if (view === 'program') {
      // @ts-ignore set by programs.js
      const profile = (/** @type {string} */ path) => window.srvProfile?.(path);
      // @ts-ignore set by programs.js
      const tags = (/** @type {string} */ path) => window.srvTags?.(path) || '';
      const line = (/** @type {NetProgram} */ p, /** @type {string} */ cls) => `<tr class="${cls}${profile(p.processPath)?.mark === 'suspicious' ? ' suspicious' : ''}">
          <td title="${esc(p.processPath)}"><b>${esc(p.processName)}</b>${tags(p.processPath)}<div class="path">${esc(p.processPath)}</div></td>
          <td class="num">${p.connections}</td>
          <td class="num">${p.lookups}</td>
          <td><ul class="dests">${p.destinations.map(destLine).join('')}</ul>${p.destinationCount > p.destinations.length ? `<span class="hint">另有 ${p.destinationCount - p.destinations.length} 个</span>` : ''}</td>
        </tr>`;
      const known = r.programs.filter((p) => profile(p.processPath)?.mark === 'known');
      head.innerHTML = '<tr><th>程序</th><th class="num">连接</th><th class="num">DNS</th><th>主要目的地</th></tr>';
      body.innerHTML = r.programs.filter((p) => !known.includes(p)).map((p) => line(p, '')).join('')
        + (known.length === 0 ? '' : `<tr class="known-toggle"><td colspan="4"><a href="#">已知程序 ${known.length} 个，已折叠（点此展开）</a></td></tr>`
          + known.map((p) => line(p, 'known-row')).join(''));
      body.querySelector('.known-toggle a')?.addEventListener('click', (e) => {
        e.preventDefault();
        body.classList.toggle('show-known');
      });
    } else {
      head.innerHTML = '<tr><th>目的地</th><th>端口</th><th class="num">连接</th><th class="num">DNS</th><th>程序</th><th>最近</th></tr>';
      body.innerHTML = r.destinations.map((d) => `<tr>
          <td title="${esc(d.addresses.join(' '))}"><b>${esc(d.name)}</b>${tags(d)}<div class="path">${esc(d.addresses.filter((a) => a !== d.name).join(' '))}</div></td>
          <td>${esc(d.ports.join(', '))}</td>
          <td class="num">${d.connections}</td>
          <td class="num">${d.lookups}</td>
          <td>${esc(d.programs.join('、'))}</td>
          <td>${time(d.lastUtc)}</td>
        </tr>`).join('');
    }
  }

  /** @param {{from:Date, to:Date}} range */
  async function load(range) {
    const mine = ++seq;
    const q = new URLSearchParams({ from: range.from.toISOString(), to: range.to.toISOString(), top: '30', dest: view === 'dest' ? '50' : '8' });
    try {
      const r = await fetch(`api/network?${q}`, { credentials: 'same-origin' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const data = await r.json();
      if (mine !== seq) return;
      report = data;
      draw();
    } catch (err) {
      if (mine === seq) meta.textContent = `读取网络数据失败：${err instanceof Error ? err.message : err}`;
    }
  }

  document.querySelectorAll('#net-view button').forEach((b) => b.addEventListener('click', () => {
    document.querySelectorAll('#net-view button').forEach((x) => x.classList.toggle('on', x === b));
    view = /** @type {'program'|'dest'} */ (b.getAttribute('data-view'));
    // @ts-ignore set by app.js
    load(window.srvSelectedRange());
  }));

  document.addEventListener('srv:programs', draw);

  // @ts-ignore read by app.js
  window.srvNetwork = load;
})();
