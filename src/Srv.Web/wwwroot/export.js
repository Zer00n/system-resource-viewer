// @ts-check
'use strict';

/**
 * 导出报告: the selected range, a whole day or one away period as an HTML or Markdown file.
 * app.js calls window.srvExport({from, to, title}) from an away period's "导出" link.
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const dialog = /** @type {HTMLDialogElement} */ (el('export'));
  const form = /** @type {HTMLFormElement} */ (el('export-form'));
  const status = el('export-status');
  const field = (/** @type {string} */ name) => /** @type {HTMLInputElement} */ (form.elements.namedItem(name));
  /** @type {{from:Date, to:Date, title:string}|null} */
  let away = null;

  /** @param {Date} d */
  const dayHm = (d) => d.toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  /** @param {Date} d */
  const ymd = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;

  function selected() {
    // @ts-ignore set by app.js
    return /** @type {{from:Date, to:Date}} */ (window.srvSelectedRange());
  }

  /** @param {{from:Date, to:Date, title:string}|null} period */
  function open(period) {
    away = period;
    const r = selected();
    el('export-selected').textContent = `${dayHm(r.from)} – ${dayHm(r.to)}`;
    el('export-away-row').hidden = !period;
    if (period) {
      el('export-away').textContent = period.title;
      /** @type {HTMLInputElement} */ (form.querySelector('input[name=range][value=away]')).checked = true;
    } else {
      /** @type {HTMLInputElement} */ (form.querySelector('input[name=range][value=selected]')).checked = true;
    }
    if (!field('day').value) field('day').value = ymd(new Date());
    status.textContent = '';
    dialog.showModal();
  }

  function chosen() {
    const which = /** @type {HTMLInputElement} */ (form.querySelector('input[name=range]:checked')).value;
    if (which === 'away' && away) return { from: away.from, to: away.to, title: away.title };
    if (which === 'day') {
      const [y, m, d] = field('day').value.split('-').map(Number);
      const from = new Date(y, m - 1, d);
      const to = new Date(y, m - 1, d + 1);
      return { from, to: to > new Date() ? new Date() : to, title: `${field('day').value} 全天` };
    }
    const r = selected();
    return { from: r.from, to: r.to, title: '' };
  }

  el('export-go').addEventListener('click', async (e) => {
    const b = /** @type {HTMLButtonElement} */ (e.currentTarget);
    const r = chosen();
    if (!(r.to > r.from)) {
      status.textContent = '这个时段还没有开始。';
      return;
    }
    const ai = field('ai').checked;
    const q = new URLSearchParams({
      from: r.from.toISOString(),
      to: r.to.toISOString(),
      format: /** @type {HTMLSelectElement} */ (/** @type {unknown} */ (form.elements.namedItem('format'))).value,
      ai: ai ? '1' : '0',
      mask: field('mask').checked ? '1' : '0',
    });
    if (r.title) q.set('title', r.title);
    b.disabled = true;
    status.textContent = ai ? '正在生成，等待大模型解读可能需要几十秒…' : '正在生成…';
    try {
      const res = await fetch(`api/export?${q}`, { credentials: 'same-origin' });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.error || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const disposition = res.headers.get('Content-Disposition') || '';
      const m = disposition.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
      const name = m ? decodeURIComponent(m[1]) : 'srv-report.html';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 10000);
      const aiError = res.headers.get('X-Srv-Ai-Error');
      status.textContent = `已导出 ${name}。` + (aiError ? `AI 解读没有生成：${decodeURIComponent(aiError)}` : '');
    } catch (err) {
      status.textContent = `导出失败：${err instanceof Error ? err.message : err}`;
    } finally {
      b.disabled = false;
    }
  });

  el('export-close').addEventListener('click', () => dialog.close());
  el('export-open').addEventListener('click', () => open(null));

  // @ts-ignore read by app.js
  window.srvExport = open;
})();
