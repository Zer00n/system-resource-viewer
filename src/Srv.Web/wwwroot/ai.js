// @ts-check
'use strict';

/**
 * AI 解读: settings dialog, preview of what is sent, and the model's answer.
 * Uses window.srvSelectedRange() from app.js for the range.
 *
 * @typedef {{baseUrl:string, model:string, temperature:number|null, topP:number|null,
 *   maxTokens:number, timeoutSeconds:number, systemPrompt:string|null}} LlmSettings
 * @typedef {{settings:LlmSettings, hasKey:boolean, keyHint:string|null, keyProtection:string,
 *   defaultSystemPrompt:string}} LlmView
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const out = el('ai-out');
  const meta = el('ai-meta');
  const dialog = /** @type {HTMLDialogElement} */ (el('ai-settings'));
  const form = /** @type {HTMLFormElement} */ (el('ai-form'));
  const formStatus = el('ai-form-status');
  const field = (/** @type {string} */ name) => /** @type {HTMLInputElement} */ (form.elements.namedItem(name));
  /** @type {LlmView|null} */
  let view = null;

  /** @param {string} s */
  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] || c);

  /** @param {string} method @param {string} path @param {unknown} [body] */
  async function call(method, path, body) {
    const r = await fetch(`api/llm/${path}`, {
      method,
      credentials: 'same-origin',
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
    return data;
  }

  function range() {
    // @ts-ignore set by app.js
    const r = /** @type {{from:Date, to:Date}} */ (window.srvSelectedRange());
    return { from: r.from.toISOString(), to: r.to.toISOString() };
  }

  /** Small Markdown subset: headings, lists, bold, inline code, paragraphs. @param {string} md */
  function render(md) {
    const inline = (/** @type {string} */ s) => esc(s)
      .replace(/\*\*(.+?)\*\*/g, '<b>$1</b>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');
    let html = '';
    /** @type {'ul'|'ol'|null} */
    let list = null;
    const close = () => { if (list) { html += `</${list}>`; list = null; } };
    for (const raw of md.split(/\r?\n/)) {
      const line = raw.trimEnd();
      let m;
      if ((m = line.match(/^#{1,6}\s+(.*)$/))) { close(); html += `<h4>${inline(m[1])}</h4>`; }
      else if ((m = line.match(/^\s*[-*•]\s+(.*)$/))) { if (list !== 'ul') { close(); html += '<ul>'; list = 'ul'; } html += `<li>${inline(m[1])}</li>`; }
      else if ((m = line.match(/^\s*\d+[.)、]\s*(.*)$/))) { if (list !== 'ol') { close(); html += '<ol>'; list = 'ol'; } html += `<li>${inline(m[1])}</li>`; }
      else if (line.trim() === '') { close(); }
      else { close(); html += `<p>${inline(line)}</p>`; }
    }
    close();
    return html;
  }

  /** @param {HTMLButtonElement} button @param {() => Promise<void>} work */
  async function busy(button, work) {
    const text = button.textContent;
    button.disabled = true;
    button.textContent = '请稍候…';
    try { await work(); } finally { button.disabled = false; button.textContent = text; }
  }

  el('ai-explain').addEventListener('click', (e) => busy(/** @type {HTMLButtonElement} */ (e.currentTarget), async () => {
    out.innerHTML = '<p class="hint">正在请模型解读，可能需要几十秒…</p>';
    try {
      const a = await call('POST', 'explain', range());
      const tokens = a.promptTokens != null ? `，输入 ${a.promptTokens} / 输出 ${a.completionTokens} tokens` : '';
      meta.textContent = `${a.model} 用时 ${(a.elapsedMs / 1000).toFixed(1)} 秒${tokens}。模型的判断仅供参考，请结合实际核实。`;
      out.innerHTML = render(a.text);
    } catch (err) {
      out.innerHTML = `<p class="error">${esc(String(err instanceof Error ? err.message : err))}</p>`;
      if (view && !view.settings.model) openSettings();
    }
  }));

  el('ai-preview').addEventListener('click', (e) => busy(/** @type {HTMLButtonElement} */ (e.currentTarget), async () => {
    try {
      const p = await call('POST', 'preview', range());
      out.innerHTML = `<p class="hint">下面是点“解读所选时段”时会发出的全部内容：</p>`
        + `<p><b>系统提示词</b></p><pre>${esc(p.system)}</pre><p><b>数据</b></p><pre>${esc(p.user)}</pre>`;
    } catch (err) {
      out.innerHTML = `<p class="error">${esc(String(err instanceof Error ? err.message : err))}</p>`;
    }
  }));

  /** @param {LlmView} v */
  function fill(v) {
    view = v;
    const s = v.settings;
    field('baseUrl').value = s.baseUrl;
    field('model').value = s.model;
    field('apiKey').value = '';
    field('apiKey').placeholder = v.hasKey ? `已保存（${v.keyHint}），不修改请留空` : '本机模型可不填';
    field('clearKey').checked = false;
    field('temperature').value = s.temperature == null ? '' : String(s.temperature);
    field('topP').value = s.topP == null ? '' : String(s.topP);
    field('maxTokens').value = String(s.maxTokens);
    field('timeoutSeconds').value = String(s.timeoutSeconds);
    const prompt = /** @type {HTMLTextAreaElement} */ (form.elements.namedItem('systemPrompt'));
    prompt.value = s.systemPrompt || '';
    prompt.placeholder = v.defaultSystemPrompt;
    el('ai-key-note').textContent = v.keyProtection === 'DPAPI'
      ? 'Key 用 Windows DPAPI 加密后保存在数据目录的 llm.json 里，只有当前 Windows 账户能解密。'
      : 'Key 保存在数据目录的 llm.json 里（当前系统不支持 DPAPI，只做了编码，没有加密）。';
  }

  async function openSettings() {
    formStatus.textContent = '';
    try { fill(await call('GET', 'config')); } catch (err) { formStatus.textContent = String(err); }
    dialog.showModal();
  }

  const num = (/** @type {string} */ name) => (field(name).value.trim() === '' ? null : Number(field(name).value));

  async function save() {
    if (!form.reportValidity()) throw new Error('请检查标红的项');
    const v = await call('PUT', 'config', {
      settings: {
        baseUrl: field('baseUrl').value.trim(),
        model: field('model').value.trim(),
        temperature: num('temperature'),
        topP: num('topP'),
        maxTokens: num('maxTokens'),
        timeoutSeconds: num('timeoutSeconds'),
        systemPrompt: /** @type {HTMLTextAreaElement} */ (form.elements.namedItem('systemPrompt')).value,
      },
      apiKey: field('apiKey').value,
      clearKey: field('clearKey').checked,
    });
    fill(v);
  }

  el('ai-settings-open').addEventListener('click', openSettings);
  el('ai-close').addEventListener('click', () => dialog.close());

  el('ai-save').addEventListener('click', (e) => busy(/** @type {HTMLButtonElement} */ (e.currentTarget), async () => {
    try { await save(); formStatus.textContent = '已保存。'; meta.textContent = meta.textContent.replace(' 还没有配置模型，请先点“大模型设置”。', ''); } catch (err) { formStatus.textContent = String(err instanceof Error ? err.message : err); }
  }));

  el('ai-test').addEventListener('click', (e) => busy(/** @type {HTMLButtonElement} */ (e.currentTarget), async () => {
    try {
      await save();
      formStatus.textContent = '已保存，正在测试…';
      const a = await call('POST', 'test');
      formStatus.textContent = `连接正常：${a.model} 回复“${a.text.slice(0, 40)}”，用时 ${(a.elapsedMs / 1000).toFixed(1)} 秒。`;
    } catch (err) {
      formStatus.textContent = String(err instanceof Error ? err.message : err);
    }
  }));

  call('GET', 'config').then((v) => {
    view = v;
    if (!v.settings.model) meta.textContent += ' 还没有配置模型，请先点“大模型设置”。';
  }).catch(() => {});
})();
