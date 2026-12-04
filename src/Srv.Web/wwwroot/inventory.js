// @ts-check
'use strict';

/**
 * 系统新增了什么: software, services, drivers, scheduled tasks and startup items added, removed or
 * changed in the selected range. app.js calls window.srvInventory(range) when the range changes.
 *
 * @typedef {{kind:string, key:string, name:string, path:string|null, detail:string|null, publisher:string|null, dateUtc:string|null}} Item
 * @typedef {{timeUtc:string, change:'added'|'removed'|'changed', item:Item, oldDetail:string|null, oldPath:string|null}} Change
 * @typedef {{kind:string, count:number, firstScanUtc:string, lastScanUtc:string}} KindState
 * @typedef {{available:boolean, scanning:boolean, lastScanUtc:string|null, lastChanges:number|null, lastError:string|null}} Status
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const meta = el('inv-meta');
  const body = /** @type {HTMLElement} */ (el('inv-changes').querySelector('tbody'));
  const dated = el('inv-dated');
  const scan = /** @type {HTMLButtonElement} */ (el('inv-scan'));
  const KIND = /** @type {Record<string, string>} */ ({ software: '软件', service: '服务', driver: '驱动', task: '计划任务', startup: '启动项', winlogon: '登录外壳', ifeo: '映像劫持', defender_exclusion: 'Defender 排除项', wmi: 'WMI 订阅', appx_startup: '应用启动任务', shell_ext: '右键菜单扩展', com: 'COM 组件', url_protocol: 'URL 协议', firewall: '防火墙规则', path: 'PATH 目录', system_hook: '系统挂接点' });
  const CHANGE = { added: '新增', removed: '移除', changed: '变更' };
  /** @type {{from:Date, to:Date}|null} */
  let range = null;
  let seq = 0;

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  /** @param {string} iso */
  const day = (iso) => new Date(iso).toLocaleDateString('zh-CN', { month: 'numeric', day: 'numeric' });

  /** @param {Item} i */
  function facts(i) {
    return [i.publisher, i.detail].filter(Boolean).map((x) => esc(String(x))).join(' · ');
  }

  /** @param {Change} c */
  function row(c) {
    const i = c.item;
    let detail = facts(i);
    if (c.change === 'changed') {
      const parts = [];
      if (c.oldDetail !== i.detail) parts.push(`${esc(c.oldDetail || '（无）')} → ${esc(i.detail || '（无）')}`);
      if (c.oldPath !== i.path) parts.push(`路径 ${esc(c.oldPath || '（无）')} → ${esc(i.path || '（无）')}`);
      detail = parts.join('<br>');
    }
    return `<tr class="inv-${c.change}">
      <td>${time(c.timeUtc)}</td>
      <td><span class="tag tag-${c.change}">${CHANGE[c.change]}</span> ${KIND[i.kind] || esc(i.kind)}</td>
      <td title="${esc(i.key)}"><b>${esc(i.name)}</b>${c.change === 'changed' || !i.path ? '' : `<div class="path">${esc(i.path)}</div>`}</td>
      <td>${detail}</td></tr>`;
  }

  /** @param {{status:Status, kinds:KindState[], changes:Change[], dated:Item[]}} d */
  function draw(d) {
    const s = d.status;
    scan.disabled = !s.available || s.scanning;
    scan.textContent = s.scanning ? '检查中…' : '立即检查';
    if (d.kinds.length === 0) {
      meta.textContent = s.available
        ? '还没有检查过。第一次检查会记下当前装了什么作为起点，之后每 30 分钟对比一次，打开程序时也会检查。'
        : '还没有检查记录。';
    } else {
      const first = d.kinds.reduce((a, k) => (k.firstScanUtc < a ? k.firstScanUtc : a), d.kinds[0].firstScanUtc);
      const last = d.kinds.reduce((a, k) => (k.lastScanUtc > a ? k.lastScanUtc : a), d.kinds[0].lastScanUtc);
      const counts = d.kinds.map((k) => `${KIND[k.kind] || k.kind} ${k.count}`).join(' · ');
      const noTasks = d.kinds.some((k) => k.kind === 'task') ? '' : '计划任务需要以管理员身份运行才能检查。';
      meta.textContent = `正在对比：${counts}。从 ${time(first)} 开始记录，上次检查 ${time(last)}。${noTasks}`
        + (s.lastError ? ` ${s.lastError}` : '');
    }

    body.innerHTML = d.changes.length === 0
      ? `<tr><td colspan="4" class="path">所选时段没有发现新增、移除或变更。${d.kinds.length ? '' : '（需要先检查一次）'}</td></tr>`
      : d.changes.slice().reverse().slice(0, 300).map(row).join('');

    dated.innerHTML = d.dated.length === 0 ? '' : `<p class="hint">按 Windows 自己记录的安装或注册日期，所选时段内还有这些（包括第一次检查之前装的）：</p>
      <table><tbody>${d.dated.slice().reverse().map((i) => `<tr>
        <td>${day(/** @type {string} */ (i.dateUtc))}</td>
        <td>${KIND[i.kind] || esc(i.kind)}</td>
        <td title="${esc(i.key)}"><b>${esc(i.name)}</b>${i.path ? `<div class="path">${esc(i.path)}</div>` : ''}</td>
        <td>${facts(i)}</td></tr>`).join('')}</tbody></table>`;
  }

  /** @param {{from:Date, to:Date}} r */
  async function load(r) {
    range = r;
    const mine = ++seq;
    try {
      const res = await fetch(`api/inventory?${new URLSearchParams({ from: r.from.toISOString(), to: r.to.toISOString() })}`, { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const d = await res.json();
      if (mine === seq) draw(d);
    } catch (err) {
      if (mine === seq) meta.textContent = `读取系统变化失败：${err instanceof Error ? err.message : err}`;
    }
  }

  scan.addEventListener('click', async () => {
    scan.disabled = true;
    scan.textContent = '检查中…';
    try {
      const res = await fetch('api/inventory/scan', { method: 'POST', credentials: 'same-origin' });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) meta.textContent = d.error || `HTTP ${res.status}`;
    } finally {
      // Show this scan even when the selected range ended a while ago.
      if (range) load({ from: range.from, to: new Date(Math.max(range.to.getTime(), Date.now() + 1000)) });
    }
  });

  // @ts-ignore read by app.js
  window.srvInventory = load;
})();
