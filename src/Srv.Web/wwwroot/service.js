// @ts-check
'use strict';

/**
 * "运行方式" in 设置: install the Windows service (collect from boot on) or remove it again.
 *
 * @typedef {{supported:boolean, installed:boolean, running:boolean, programPath:string|null, dataDir:string|null, isAdmin:boolean}} ServiceState
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const state = el('svc-state');
  const install = /** @type {HTMLButtonElement} */ (el('svc-install'));
  const uninstall = /** @type {HTMLButtonElement} */ (el('svc-uninstall'));

  /** @param {string} method @param {string} path @returns {Promise<ServiceState>} */
  async function call(method, path) {
    const r = await fetch(`api/service${path}`, { method, credentials: 'same-origin' });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
    return data;
  }

  /** @param {ServiceState} s */
  function show(s) {
    if (!s.supported) {
      state.textContent = '这里不能安装服务（只支持 Windows 上直接运行的程序）。';
      install.hidden = uninstall.hidden = true;
      return;
    }
    if (s.installed) {
      state.textContent = (s.running ? '当前：服务模式，服务正在运行。' : '当前：服务已安装，但没有在运行。')
        + (s.dataDir ? ` 数据目录：${s.dataDir}` : '');
    } else {
      state.textContent = '当前：绿色模式（没有安装服务）。';
    }
    install.hidden = s.installed;
    uninstall.hidden = !s.installed;
    const elevate = s.isAdmin ? '' : '（Windows 会请求管理员同意）';
    install.title = uninstall.title = elevate;
  }

  async function refresh() {
    try {
      show(await call('GET', ''));
    } catch (err) {
      state.textContent = String(err instanceof Error ? err.message : err);
    }
  }

  /** @param {HTMLButtonElement} button @param {string} path @param {string} busy */
  function bind(button, path, busy) {
    button.addEventListener('click', async () => {
      button.disabled = true;
      state.textContent = busy;
      try {
        show(await call('POST', path));
      } catch (err) {
        state.textContent = String(err instanceof Error ? err.message : err);
      } finally {
        button.disabled = false;
      }
    });
  }

  bind(install, '/install', '正在安装服务…如果 Windows 请求管理员同意，请点“是”。');
  bind(uninstall, '/uninstall', '正在卸载服务…');
  el('settings-open').addEventListener('click', refresh);
  el('health-settings').addEventListener('click', refresh);
})();
