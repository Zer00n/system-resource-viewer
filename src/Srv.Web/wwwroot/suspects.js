// @ts-check
'use strict';

/**
 * 可疑项: scored programs, persistence points and process runs, with the rules that matched, their
 * evidence and the points taken off for context (task book §6.4). Whitelist by thumbprint or hash only.
 *
 * @typedef {{field:string, value:string}} Evidence
 * @typedef {{rule:string, weight:number, reducible:boolean, evidence:Evidence[]}} Hit
 * @typedef {{reason:string, points:number, text:string}} Reduction
 * @typedef {{kind:string, key:string, name:string}} Ref
 * @typedef {{id:string, subject:string, name:string, path:string|null, score:number, level:string, hits:Hit[], reductions:Reduction[],
 *   persistence:Ref[], app:string|null, signer:string|null, signature:string|null, whitelisted:string|null, timeUtc:string|null,
 *   thumbprint:string|null, sha256:string|null}} Suspect
 * @typedef {{id:string, weight:number, title:string, explain:string}} Rule
 * @typedef {{running:boolean, lastRunUtc:string|null, files:number, seconds:number, error:string|null}} Status
 * @typedef {{kind:string, value:string, note:string|null, addedUtc:string}} Entry
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const body = /** @type {HTMLElement} */ (el('suspects-table').querySelector('tbody'));
  const meta = el('suspects-meta');
  const search = /** @type {HTMLInputElement} */ (el('suspects-search'));
  const refresh = /** @type {HTMLButtonElement} */ (el('suspects-refresh'));
  const LEVEL = /** @type {Record<string, [string, string]>} */ ({
    high: ['高危', 'tag-suspicious'], suspect: ['疑似', 'tag-unsigned'], hint: ['提示', ''], none: ['低', ''],
  });
  const KIND = /** @type {Record<string, string>} */ ({ service: '服务', driver: '驱动', task: '计划任务', startup: '启动项', winlogon: '登录外壳', ifeo: '映像劫持', defender_exclusion: 'Defender 排除项', wmi: 'WMI 订阅', appx_startup: '应用启动任务', shell_ext: '右键菜单扩展', com: 'COM 组件', url_protocol: 'URL 协议', firewall: '防火墙规则', path: 'PATH 目录', system_hook: '系统挂接点' });
  const SUBJECT = /** @type {Record<string, string>} */ ({ file: '程序文件', persistence: '持久化项', process: '一次运行' });
  const SIG = /** @type {Record<string, string>} */ ({ valid: '已签名', unsigned: '未签名', invalid: '签名无效', untrusted: '签名不受信任', revoked: '证书已吊销', expired: '证书已过期', unknown: '无法检查签名' });
  /** @type {{suspects:Suspect[], rules:Rule[], status:Status|null, counts:Record<string, number>}} */
  let data = { suspects: [], rules: [], status: null, counts: {} };
  /** @type {Entry[]} */
  let whitelist = [];
  /** @type {Record<string, Rule>} */
  let rules = {};
  let filter = 'hint';
  /** @type {number|undefined} */
  let poll;

  /** @param {string} s */
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { year: 'numeric', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  // Make the right-to-left override and other invisible marks visible instead of letting them flip the text.
  /** @param {string|null|undefined} s */
  const show = (s) => esc((s || '').replace(/[‪-‮⁦-⁩‎‏]/g, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase()}]`));

  /** @param {Hit} h */
  function hit(h) {
    const r = rules[h.rule];
    const ev = h.evidence.map((e) => `<div class="path"><span>${esc(e.field)}</span>: ${show(e.value)}</div>`).join('');
    return `<details class="why"><summary><b>${esc(r ? r.title : h.rule)}</b> <span class="tag">${h.weight > 0 ? `+${h.weight}` : '标记'}</span>
      <span class="path">${esc(h.rule)}</span></summary>
      ${r ? `<p class="sub">${esc(r.explain)}</p>` : ''}${ev}</details>`;
  }

  /** @param {Suspect} s */
  function row(s) {
    const [label, cls] = LEVEL[s.level] || [s.level, ''];
    const refs = s.persistence.slice(0, 5).map((r) => `<div>${KIND[r.kind] || esc(r.kind)} <b title="${esc(r.key)}">${show(r.name)}</b></div>`).join('')
      + (s.persistence.length > 5 ? `<div class="path">还有 ${s.persistence.length - 5} 项</div>` : '');
    const red = s.reductions.map((r) => `<div class="path">−${r.points} ${esc(r.text)}</div>`).join('');
    const sig = s.signature ? `<div class="path">${SIG[s.signature] || esc(s.signature)}${s.signer ? `（${esc(s.signer)}）` : ''}</div>` : '';
    const wl = s.whitelisted
      ? `<span class="tag">已按${s.whitelisted === 'thumbprint' ? '证书指纹' : '文件哈希'}放行</span>`
      : (s.thumbprint ? `<button class="mini" data-wl="thumbprint" data-value="${esc(s.thumbprint)}" title="信任这个签名证书签的所有程序">信任此签名</button>` : '')
        + (s.sha256 ? ` <button class="mini" data-wl="sha256" data-value="${esc(s.sha256)}" title="只信任这一个文件，文件变了会重新打分">信任此文件</button>` : '');
    return `<tr>
      <td><span class="tag ${cls}">${label}</span><div><b>${s.score}</b> 分</div></td>
      <td><div class="path">${SUBJECT[s.subject] || esc(s.subject)}${s.timeUtc ? ` · ${time(s.timeUtc)}` : ''}</div><b>${show(s.name)}</b>
        ${s.path && s.path !== s.name ? `<div class="path">${show(s.path)}</div>` : ''}${sig}${s.app ? `<div class="path">属于 ${esc(s.app)}</div>` : ''}${refs}</td>
      <td>${s.hits.map(hit).join('')}${red}</td>
      <td>${wl}</td></tr>`;
  }

  /** @param {Entry} w */
  function entryRow(w) {
    return `<tr><td><span class="tag">${w.kind === 'thumbprint' ? '证书指纹' : '文件哈希'}</span></td>
      <td class="path">${esc(w.value)}</td><td>${esc(w.note || '')}<div class="path">${time(w.addedUtc)} 加入</div></td>
      <td><button class="mini" data-unwl="${esc(w.kind)}" data-value="${esc(w.value)}">移除</button></td></tr>`;
  }

  function draw() {
    const q = search.value.trim().toLowerCase();
    if (filter === 'whitelist') {
      body.innerHTML = whitelist.length === 0
        ? '<tr><td colspan="4" class="path">白名单是空的。白名单只认签名证书指纹和文件哈希，不认文件名，所以改名冒充的程序不会被放过。</td></tr>'
        : whitelist.map(entryRow).join('');
      return;
    }

    const min = { high: 70, suspect: 40, hint: 20, all: -1 }[filter] ?? 20;
    const list = data.suspects
      .filter((s) => filter === 'all' || (s.score >= min && !s.whitelisted))
      .filter((s) => !q || [s.name, s.path, s.signer, s.app, ...s.hits.map((h) => h.rule + ' ' + (rules[h.rule]?.title || '')), ...s.persistence.map((r) => r.name)]
        .some((x) => x && x.toLowerCase().includes(q)));
    if (list.length === 0) {
      body.innerHTML = `<tr><td colspan="4" class="path">${data.status?.running && data.suspects.length === 0 ? '正在检查……' : '没有符合条件的项。'}</td></tr>`;
      return;
    }

    body.innerHTML = list.slice(0, 300).map(row).join('');
  }

  function describe() {
    const st = data.status;
    const c = data.counts;
    const counts = `高危 ${c.high || 0} 项、疑似 ${c.suspect || 0} 项、提示 ${c.hint || 0} 项`;
    if (!st) {
      meta.textContent = '';
    } else if (st.error) {
      meta.textContent = st.error;
    } else if (st.running) {
      meta.textContent = st.lastRunUtc ? `${counts}（${time(st.lastRunUtc)}）。正在重新检查……` : '正在检查签名和规则，第一次要一两分钟……';
    } else {
      meta.textContent = st.lastRunUtc ? `${counts}。${time(st.lastRunUtc)} 检查了 ${st.files} 个文件，用时 ${st.seconds.toFixed(0)} 秒。` : '';
    }

    refresh.disabled = !!st?.running;
  }

  async function load() {
    try {
      const [res, wl] = await Promise.all([
        fetch('api/suspects?all=true', { credentials: 'same-origin' }),
        fetch('api/suspects/whitelist', { credentials: 'same-origin' }),
      ]);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      data = await res.json();
      whitelist = wl.ok ? await wl.json() : [];
      rules = Object.fromEntries(data.rules.map((r) => [r.id, r]));
      describe();
      draw();
      window.clearTimeout(poll);
      if (data.status?.running) poll = window.setTimeout(load, 3000);
    } catch (err) {
      meta.textContent = `读取可疑项失败：${err instanceof Error ? err.message : err}`;
    }
  }

  el('suspects-filter').addEventListener('click', (e) => {
    const b = /** @type {HTMLElement} */ (e.target).closest('button');
    if (!b) return;
    filter = b.dataset.filter || 'hint';
    for (const x of el('suspects-filter').querySelectorAll('button')) x.classList.toggle('on', x === b);
    draw();
  });
  search.addEventListener('input', draw);
  refresh.addEventListener('click', async () => {
    refresh.disabled = true;
    await fetch('api/suspects/refresh', { method: 'POST', credentials: 'same-origin' });
    load();
  });
  body.addEventListener('click', async (e) => {
    const b = /** @type {HTMLElement} */ (e.target).closest('button');
    if (!b) return;
    if (b.dataset.wl) {
      await fetch('api/suspects/whitelist', {
        method: 'PUT', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: b.dataset.wl, value: b.dataset.value, note: null }),
      });
    } else if (b.dataset.unwl) {
      await fetch(`api/suspects/whitelist?kind=${encodeURIComponent(b.dataset.unwl)}&value=${encodeURIComponent(b.dataset.value || '')}`, { method: 'DELETE', credentials: 'same-origin' });
    } else {
      return;
    }

    load();
  });

  // @ts-ignore read by app.js
  window.srvSuspects = load;
  load();
})();
