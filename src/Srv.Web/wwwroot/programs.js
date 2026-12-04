// @ts-check
'use strict';

/**
 * 程序画像: every program seen, with signature, publisher, first/last seen and the user's mark.
 * Also shared with the other cards: window.srvProfile(path), window.srvTags(path),
 * window.srvMarkButtons(path); a 'srv:programs' event fires when profiles change.
 *
 * @typedef {{path:string, name:string, firstSeenUtc:string, lastSeenUtc:string, baseline:boolean,
 *   inspectedUtc:string|null, signature:string|null, signer:string|null, company:string|null, product:string|null,
 *   description:string|null, version:string|null, mark:'known'|'suspicious'|null, note:string|null}} Profile
 * @typedef {{canInspect:boolean, lastRunUtc:string|null, programs:number, createdUtc:string, learningUntilUtc:string, lastError:string|null}} ProfilerStatus
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const body = /** @type {HTMLElement} */ (el('prog-table').querySelector('tbody'));
  const meta = el('prog-meta');
  const search = /** @type {HTMLInputElement} */ (el('prog-search'));
  /** @type {Map<string, Profile>} */
  const byPath = new Map();
  /** @type {Profile[]} */
  let shown = [];
  let filter = 'range';
  /** @type {{from:Date, to:Date}|null} */
  let range = null;
  let seq = 0;

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

  /** @param {string|null|undefined} path */
  const profile = (path) => (path ? byPath.get(path.toLowerCase()) : undefined);

  /** @param {Profile} p */
  function signature(p) {
    switch (p.signature) {
      case 'valid': return `<span class="sig ok">已签名</span>${p.signer ? ` ${esc(p.signer)}` : ''}`;
      case 'unsigned': return '<span class="sig bad">未签名</span>';
      case 'invalid': return '<span class="sig bad">签名无效</span>';
      case 'untrusted': return `<span class="sig bad">签名不受信任</span>${p.signer ? ` ${esc(p.signer)}` : ''}`;
      case 'revoked': return `<span class="sig bad">证书已吊销</span>${p.signer ? ` ${esc(p.signer)}` : ''}`;
      case 'expired': return `<span class="sig bad">证书已过期</span>${p.signer ? ` ${esc(p.signer)}` : ''}`;
      case 'unknown': return '<span class="sig">无法检查</span>';
      default: return '<span class="sig">检查中</span>';
    }
  }

  /** @param {Profile} p */
  const isNew = (p) => !p.baseline;

  /** @param {Profile} p */
  const badSig = (p) => ['unsigned', 'invalid', 'untrusted', 'revoked', 'expired'].includes(p.signature || '');

  /** Small tags for other tables. @param {string|null|undefined} path */
  function tags(path) {
    const p = profile(path);
    if (!p) return '';
    let t = '';
    if (p.mark === 'suspicious') t += ' <span class="tag tag-suspicious">可疑</span>';
    if (p.mark === 'known') t += ' <span class="tag">已知</span>';
    if (badSig(p)) t += ` <span class="tag tag-unsigned">${p.signature === 'unsigned' ? '未签名' : '签名异常'}</span>`;
    if (isNew(p) && range && Date.parse(p.firstSeenUtc) >= range.from.getTime()) t += ' <span class="tag tag-new">新</span>';
    return t;
  }

  /** Mark buttons; clicks are handled below for the whole page. @param {string|null|undefined} path */
  function markButtons(path) {
    const p = profile(path);
    if (!p) return '';
    const b = (/** @type {string} */ mark, /** @type {string} */ text) =>
      `<button class="mini${p.mark === mark ? ' on' : ''}" data-mark="${mark}" data-path="${esc(p.path)}">${text}</button>`;
    return `<span class="marks">${b('known', '已知')}${b('suspicious', '可疑')}</span>`;
  }

  /** One line about the program for detail panes. @param {string|null|undefined} path */
  function facts(path) {
    const p = profile(path);
    if (!p) return '';
    const parts = [signature(p)];
    if (p.company) parts.push(esc(p.company));
    if (p.description && p.description !== p.name) parts.push(esc(p.description));
    if (p.version) parts.push(esc(p.version));
    parts.push(`首次出现 ${time(p.firstSeenUtc)}`);
    return parts.join(' · ');
  }

  /** @param {Profile} p */
  function row(p) {
    const cls = p.mark === 'suspicious' ? ' class="suspicious"' : '';
    return `<tr${cls}>
      <td title="${esc(p.path)}"><b>${esc(p.name)}</b>${tags(p.path)}<div class="path">${esc(p.path)}</div></td>
      <td>${signature(p)}${p.company ? `<div class="path">${esc(p.company)}${p.version ? ' · ' + esc(p.version) : ''}</div>` : ''}</td>
      <td>${time(p.firstSeenUtc)}${p.baseline ? '' : ' <span class="tag tag-new">新</span>'}</td>
      <td>${time(p.lastSeenUtc)}</td>
      <td>${markButtons(p.path)}</td></tr>`;
  }

  function draw() {
    const q = search.value.trim().toLowerCase();
    let list = shown;
    if (filter === 'new') list = list.filter(isNew);
    else if (filter === 'unsigned') list = list.filter(badSig);
    else if (filter === 'suspicious') list = list.filter((p) => p.mark === 'suspicious');
    else if (filter === 'known') list = list.filter((p) => p.mark === 'known');
    if (q) list = list.filter((p) => `${p.name} ${p.path} ${p.company || ''} ${p.signer || ''}`.toLowerCase().includes(q));
    body.innerHTML = list.length === 0
      ? '<tr><td colspan="5" class="path">没有符合条件的程序。</td></tr>'
      : list.slice(0, 300).map(row).join('') + (list.length > 300 ? `<tr><td colspan="5" class="path">另有 ${list.length - 300} 个，可以用上面的框筛选。</td></tr>` : '');
  }

  /** @param {ProfilerStatus} s @param {number} count */
  function describe(s, count) {
    const learning = Date.parse(s.learningUntilUtc) > Date.now()
      ? `学习期到 ${time(s.learningUntilUtc)}，这之前出现的程序都当作原有的。`
      : '';
    const inspect = s.canInspect ? '' : '这个窗口不能检查签名。';
    meta.textContent = `共记录 ${s.programs} 个程序，这里显示 ${count} 个。${learning}${inspect}`
      + (s.lastRunUtc ? `上次整理 ${time(s.lastRunUtc)}。` : '正在第一次整理，稍后刷新。')
      + (s.lastError ? ` ${s.lastError}` : '');
  }

  /** @param {{from:Date, to:Date}} r */
  async function load(r) {
    range = r;
    const mine = ++seq;
    const q = filter === 'range' || filter === 'new'
      ? new URLSearchParams({ from: r.from.toISOString(), to: r.to.toISOString() })
      : new URLSearchParams();
    try {
      const res = await fetch(`api/programs?${q}`, { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const d = await res.json();
      if (mine !== seq) return;
      shown = d.programs;
      for (const p of shown) byPath.set(p.path.toLowerCase(), p);
      describe(d.status, shown.length);
      draw();
      document.dispatchEvent(new CustomEvent('srv:programs'));
    } catch (err) {
      if (mine === seq) meta.textContent = `读取程序画像失败：${err instanceof Error ? err.message : err}`;
    }
  }

  /** @param {string} path @param {'known'|'suspicious'|null} mark */
  async function setMark(path, mark) {
    const res = await fetch('api/programs/mark', {
      method: 'PUT',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path, mark }),
    });
    if (!res.ok) return;
    const p = await res.json();
    byPath.set(p.path.toLowerCase(), p);
    shown = shown.map((x) => (x.path.toLowerCase() === p.path.toLowerCase() ? p : x));
    draw();
    document.dispatchEvent(new CustomEvent('srv:programs'));
  }

  // Mark buttons anywhere on the page; clicking the active mark clears it.
  document.addEventListener('click', (e) => {
    const b = /** @type {HTMLElement} */ (e.target).closest?.('button[data-mark]');
    if (!b) return;
    e.stopPropagation();
    const path = b.getAttribute('data-path') || '';
    const mark = /** @type {'known'|'suspicious'} */ (b.getAttribute('data-mark'));
    setMark(path, profile(path)?.mark === mark ? null : mark);
  });

  document.querySelectorAll('#prog-filter button').forEach((b) => b.addEventListener('click', () => {
    document.querySelectorAll('#prog-filter button').forEach((x) => x.classList.toggle('on', x === b));
    filter = b.getAttribute('data-filter') || 'range';
    if (range) load(range);
  }));
  search.addEventListener('input', draw);

  // @ts-ignore read by other cards
  window.srvProfile = profile;
  // @ts-ignore read by other cards
  window.srvTags = tags;
  // @ts-ignore read by other cards
  window.srvMarkButtons = markButtons;
  // @ts-ignore read by other cards
  window.srvProgramFacts = facts;
  // @ts-ignore read by other cards
  window.srvPrograms = load;
})();
