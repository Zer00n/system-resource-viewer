// @ts-check
'use strict';

/**
 * 提醒: the alert log, a test notification, and a shortcut to the settings.
 *
 * @typedef {{id:number, timeUtc:string, kind:string, key:string, title:string, body:string, notified:boolean}} Alert
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const list = el('alert-list');
  const meta = el('alert-meta');
  const KIND = /** @type {Record<string, string>} */ ({ 'away-write': '离开期间写盘', 'away-net': '离开期间联网', 'new-program': '新程序', 'system-change': '系统变化', test: '测试' });
  let lastId = 0;

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

  async function load() {
    try {
      const r = await fetch('api/alerts?limit=50', { credentials: 'same-origin' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      /** @type {{canNotify:boolean, alerts:Alert[]}} */
      const d = await r.json();
      meta.textContent = (d.canNotify
        ? '提醒会以 Windows 通知弹出，点击通知可以打开这个页面。'
        : '这个窗口没有托盘图标，提醒只记在这里。')
        + ' 规则：离开期间写盘或联网超过阈值、有程序第一次运行、系统新增启动项/服务/驱动/计划任务/软件。';
      list.innerHTML = d.alerts.length === 0
        ? '<li class="empty">还没有提醒。</li>'
        : d.alerts.map((a) => `<li class="alert-${esc(a.kind)}${a.id > lastId && lastId ? ' fresh' : ''}">
            <div class="when">${time(a.timeUtc)} <span class="tag">${esc(KIND[a.kind] || a.kind)}</span> ${a.notified ? '' : '<span class="tag" title="超过每小时上限、没有托盘图标或属于补记">仅记录</span>'}</div>
            <div><b>${esc(a.title)}</b></div>
            <div class="sum">${esc(a.body).replace(/\n/g, '<br>')}</div></li>`).join('');
      lastId = Math.max(lastId, ...d.alerts.map((a) => a.id), 0);
    } catch (err) {
      meta.textContent = `读取提醒失败：${err instanceof Error ? err.message : err}`;
    }
  }

  el('alert-test').addEventListener('click', async (e) => {
    const b = /** @type {HTMLButtonElement} */ (e.currentTarget);
    b.disabled = true;
    try {
      await fetch('api/alerts/test', { method: 'POST', credentials: 'same-origin' });
      await load();
    } finally {
      b.disabled = false;
    }
  });
  // @ts-ignore set by health.js
  el('alert-settings').addEventListener('click', () => window.srvOpenSettings?.());

  load();
  window.setInterval(() => { if (!document.hidden) load(); }, 30000);
})();
