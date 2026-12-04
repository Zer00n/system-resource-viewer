// @ts-check
'use strict';

/**
 * 程序清单: installed apps, portable programs and unknown ones, each with the services, startup items and
 * tasks that start them, plus persistence points that belong to no application (orphans).
 *
 * @typedef {{kind:string, key:string, name:string, enabled:boolean|null}} Ref
 * @typedef {{id:string, name:string, origin:string, root:string|null, userWritable:boolean, appKey:string|null, publisher:string|null,
 *   version:string|null, installedUtc:string|null, installTimeSource:string|null, installTimeConfidence:string|null,
 *   programs:string[], persistence:Ref[], runs:number, lastRunUtc:string|null}} App
 * @typedef {{kind:string, key:string, name:string, path:string|null, target:string|null, enabled:boolean|null, reason:string}} Orphan
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const body = /** @type {HTMLElement} */ (el('apps-table').querySelector('tbody'));
  const head = /** @type {HTMLElement} */ (el('apps-table').querySelector('thead'));
  const meta = el('apps-meta');
  const search = /** @type {HTMLInputElement} */ (el('apps-search'));
  const KIND = /** @type {Record<string, string>} */ ({ service: '服务', driver: '驱动', task: '计划任务', startup: '启动项', winlogon: '登录外壳', ifeo: '映像劫持', defender_exclusion: 'Defender 排除项', wmi: 'WMI 订阅', appx_startup: '应用启动任务', shell_ext: '右键菜单扩展', com: 'COM 组件', url_protocol: 'URL 协议', firewall: '防火墙规则', path: 'PATH 目录', system_hook: '系统挂接点' });
  const ORIGIN = /** @type {Record<string, string>} */ ({ installed: '安装的', portable: '绿色软件', unknown: '来路不明', system: 'Windows' });
  const SOURCE = /** @type {Record<string, string>} */ ({ first_seen: '本程序发现', msi_event: '安装日志', key_write_time: '注册表写入', install_date: '安装程序记录', dir_created: '目录创建' });
  const CONF = /** @type {Record<string, string>} */ ({ high: '可信', medium: '较可信', low: '仅供参考' });
  const REASON = /** @type {Record<string, string>} */ ({ unresolved: '解析不出程序', missing: '程序文件已不在', loose: '程序在临时或下载目录' });
  /** @type {{apps:App[], orphans:Orphan[]}} */
  let data = { apps: [], orphans: [] };
  let filter = 'all';

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);
  /** @param {string} iso */
  const time = (iso) => new Date(iso).toLocaleString('zh-CN', { year: 'numeric', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

  /** @param {Ref[]} refs */
  function refs(refs) {
    if (refs.length === 0) return '<span class="path">无</span>';
    return refs.slice(0, 8).map((r) => `<div>${KIND[r.kind] || esc(r.kind)} <b title="${esc(r.key)}">${esc(r.name)}</b>${r.enabled === false ? ' <span class="tag">已禁用</span>' : ''}</div>`).join('')
      + (refs.length > 8 ? `<div class="path">还有 ${refs.length - 8} 项</div>` : '');
  }

  /** @param {App} a */
  function row(a) {
    const installed = a.installedUtc
      ? `<div>${time(a.installedUtc)}</div><div class="path">${SOURCE[a.installTimeSource || ''] || esc(a.installTimeSource || '')} · ${CONF[a.installTimeConfidence || ''] || ''}</div>`
      : '';
    const progs = a.programs.slice(0, 3).map((p) => `<div class="path">${esc(p)}</div>`).join('') + (a.programs.length > 3 ? `<div class="path">共 ${a.programs.length} 个程序</div>` : '');
    return `<tr>
      <td><b>${esc(a.name)}</b>${a.version ? ` ${esc(a.version)}` : ''}${a.publisher ? `<div class="path">${esc(a.publisher)}</div>` : ''}
        ${a.root ? `<div class="path">${esc(a.root)}</div>` : ''}${progs}</td>
      <td><span class="tag${a.origin === 'unknown' ? ' tag-suspicious' : ''}">${ORIGIN[a.origin] || esc(a.origin)}</span>${a.userWritable ? ' <span class="tag tag-unsigned">用户可写</span>' : ''}${installed}</td>
      <td>${refs(a.persistence)}</td>
      <td>${a.runs > 0 ? `${a.runs} 次` : ''}${a.lastRunUtc ? `<div class="path">最近 ${time(a.lastRunUtc)}</div>` : ''}</td></tr>`;
  }

  /** @param {Orphan} o */
  function orphanRow(o) {
    return `<tr>
      <td>${KIND[o.kind] || esc(o.kind)} <b title="${esc(o.key)}">${esc(o.name)}</b>${o.enabled === false ? ' <span class="tag">已禁用</span>' : ''}</td>
      <td><span class="tag tag-suspicious">${REASON[o.reason] || esc(o.reason)}</span></td>
      <td><div class="path">${esc(o.path || '')}</div></td>
      <td><div class="path">${esc(o.target || '')}</div></td></tr>`;
  }

  function draw() {
    const q = search.value.trim().toLowerCase();
    if (filter === 'orphans') {
      head.innerHTML = '<tr><th>持久化项</th><th>原因</th><th>命令</th><th>解析出的文件</th></tr>';
      const list = data.orphans.filter((o) => !q || [o.name, o.key, o.path, o.target].some((x) => x && x.toLowerCase().includes(q)));
      body.innerHTML = list.length === 0 ? '<tr><td colspan="4" class="path">没有孤儿项。</td></tr>' : list.map(orphanRow).join('');
      return;
    }

    head.innerHTML = '<tr><th>应用</th><th>来源 / 安装时间</th><th>自启动、服务、计划任务</th><th>运行</th></tr>';
    const list = data.apps
      .filter((a) => filter === 'all' ? a.origin !== 'system' : filter === 'writable' ? a.userWritable : a.origin === filter)
      .filter((a) => !q || [a.name, a.root, a.publisher, ...a.programs].some((x) => x && x.toLowerCase().includes(q)));
    body.innerHTML = list.length === 0 ? '<tr><td colspan="4" class="path">没有符合条件的应用。</td></tr>' : list.slice(0, 400).map(row).join('');
  }

  async function load() {
    try {
      const res = await fetch('api/inventory/clusters', { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      data = await res.json();
      const count = (/** @type {string} */ o) => data.apps.filter((a) => a.origin === o).length;
      meta.textContent = `安装的 ${count('installed')} 个、绿色软件 ${count('portable')} 个、来路不明 ${count('unknown')} 个，孤儿项 ${data.orphans.length} 个。`
        + '来源包括安装记录、自启动和服务指向的程序、运行过的程序。';
      draw();
    } catch (err) {
      meta.textContent = `读取程序清单失败：${err instanceof Error ? err.message : err}`;
    }
  }

  el('apps-filter').addEventListener('click', (e) => {
    const b = /** @type {HTMLElement} */ (e.target).closest('button');
    if (!b) return;
    filter = b.dataset.filter || 'all';
    for (const x of el('apps-filter').querySelectorAll('button')) x.classList.toggle('on', x === b);
    draw();
  });
  search.addEventListener('input', draw);

  // @ts-ignore read by app.js
  window.srvApps = load;
  load();
})();
