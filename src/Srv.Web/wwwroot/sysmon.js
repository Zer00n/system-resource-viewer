// @ts-check
'use strict';

/**
 * Sysmon card: is it on, and a one-click setup of the built-in Sysmon with the recommended config.
 * An existing setup (built-in with its own config, or the standalone download) is only shown.
 *
 * @typedef {{stage:string, summary:string, canApply:boolean, steps:string[],
 *   facts:{isAdmin:boolean, configDump:string|null}}} Plan
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const stage = el('sysmon-stage');
  const summary = el('sysmon-summary');
  const apply = el('sysmon-apply');
  const steps = el('sysmon-steps');
  const result = el('sysmon-result');
  const dump = /** @type {HTMLDetailsElement} */ (el('sysmon-dump'));
  const go = /** @type {HTMLButtonElement} */ (el('sysmon-go'));
  const confirm = /** @type {HTMLButtonElement} */ (el('sysmon-confirm'));
  const cancel = /** @type {HTMLButtonElement} */ (el('sysmon-cancel'));

  /** @type {Record<string, [string, string]>} */
  const STAGES = {
    Ready: ['已启用', 'ok'],
    Standalone: ['独立版', 'ok'],
    LogProblem: ['日志读不到', 'warn'],
    NotInstalled: ['未安装', 'warn'],
    FeatureOff: ['未开启', 'warn'],
    Unsupported: ['不支持', ''],
    NeedsAdmin: ['需要管理员', ''],
  };

  /** @param {any} data */
  function show(data) {
    if (!data.available) {
      stage.textContent = '只读';
      summary.textContent = '这个窗口不能检测或修改 Sysmon。';
      apply.hidden = true;
      return;
    }
    /** @type {Plan} */
    const p = data.plan;
    const [label, cls] = STAGES[p.stage] || [p.stage, ''];
    stage.textContent = label;
    stage.className = `pill ${cls}`;
    summary.textContent = p.summary;
    apply.hidden = !p.canApply;
    steps.innerHTML = p.steps.map((s) => `<li>${s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c] || c)}</li>`).join('');
    reset();
    const pre = /** @type {HTMLElement} */ (dump.querySelector('pre'));
    pre.textContent = p.facts.configDump || '';
    dump.hidden = !p.facts.configDump;
  }

  function reset() {
    go.hidden = false;
    confirm.hidden = true;
    cancel.hidden = true;
  }

  /** @param {string} method @param {string} path */
  async function call(method, path) {
    const r = await fetch(`api/sysmon${path}`, { method, credentials: 'same-origin' });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, data };
  }

  async function load() {
    const { ok, data } = await call('GET', '');
    if (ok) show(data); else summary.textContent = data.error || '检测失败';
  }

  go.addEventListener('click', () => {
    go.hidden = true;
    confirm.hidden = false;
    cancel.hidden = false;
    result.textContent = '会修改系统设置，需要一点时间（开启 Windows 功能可能要一两分钟）。确认后请不要关闭程序。';
  });
  cancel.addEventListener('click', () => { reset(); result.textContent = ''; });

  confirm.addEventListener('click', async () => {
    confirm.disabled = true;
    cancel.hidden = true;
    result.textContent = '正在启用 Sysmon…';
    try {
      const { ok, data } = await call('POST', '/apply');
      if (data.plan) show(data.available === undefined ? { available: true, plan: data.plan } : data);
      result.textContent = ok
        ? 'Sysmon 已启用。如果正在采集，请停止后重新开始采集，进程启动和网络记录就会出现。'
        : (data.error || '启用失败');
    } finally {
      confirm.disabled = false;
    }
  });

  load();
})();
