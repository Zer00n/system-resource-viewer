// @ts-check
'use strict';

/**
 * The "采集" switch in the header. The page opens in browse mode; collecting needs administrator
 * rights, and the program can restart itself elevated (Windows asks for consent).
 *
 * In service mode the Windows service collects all the time and the switch is hidden.
 *
 * @typedef {{running:boolean, isAdmin:boolean, canControl:boolean, startedUtc:string|null, windows:number,
 *   lastWindowEndUtc:string|null, sysmon:string|null, etwEventsLost:number, lastError:string|null, mode?:string}} Status
 */
(() => {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const pill = el('col-state');
  const toggle = /** @type {HTMLButtonElement} */ (el('col-toggle'));
  const banner = el('col-banner');
  const bannerText = el('col-banner-text');
  const elevate = /** @type {HTMLButtonElement} */ (el('col-elevate'));
  const freeze = /** @type {HTMLButtonElement} */ (el('col-freeze'));
  /** @type {Status|null} */
  let last = null;
  let restarting = false;
  /** @type {string|null} */
  let shownError = null;

  /** @param {string} method @param {string} path */
  async function call(method, path) {
    const r = await fetch(`api/collector${path}`, { method, credentials: 'same-origin' });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const e = /** @type {Error & {needAdmin?: boolean}} */ (new Error(data.error || `HTTP ${r.status}`));
      e.needAdmin = Boolean(data.needAdmin);
      throw e;
    }
    return data;
  }

  /** @param {string} text @param {boolean} [offerElevate] */
  function notice(text, offerElevate) {
    bannerText.textContent = text;
    elevate.hidden = !offerElevate;
    banner.hidden = false;
  }

  /** @param {Status} s */
  function show(s) {
    const was = last?.running;
    last = s;
    // @ts-ignore read by app.js
    window.srvCollecting = s.running;
    toggle.hidden = !s.canControl;
    freeze.hidden = !s.running;
    toggle.disabled = false;
    if (s.running) {
      const since = s.startedUtc ? new Date(s.startedUtc).toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false }) : '';
      const lost = s.etwEventsLost > 0 ? ` · 丢事件 ${s.etwEventsLost.toLocaleString('zh-CN')}` : '';
      pill.textContent = `${s.mode === 'service' ? '服务采集中' : '采集中'} · ${since} 起 · ${s.windows} 个窗口${lost}`;
      pill.className = s.etwEventsLost > 0 ? 'pill live warn' : 'pill live';
      pill.title = (s.sysmon === 'reading' ? 'Sysmon 已接入' : `Sysmon 未接入：${s.sysmon || ''}`)
        + `\n内核丢弃的事件：${s.etwEventsLost}（缓冲区满时丢，非 0 表示读写量偏低）`;
      toggle.textContent = '停止采集';
      toggle.classList.remove('on');
    } else {
      pill.textContent = s.mode === 'service' ? '服务未在采集' : s.canControl ? (s.isAdmin ? '浏览模式' : '浏览模式（非管理员）') : '只读';
      pill.className = 'pill';
      pill.title = '';
      toggle.textContent = '开始采集';
      toggle.classList.add('on');
    }
    if (s.lastError && s.lastError !== shownError) notice(s.lastError);
    shownError = s.lastError;
    if (was !== undefined && was !== s.running) {
      // @ts-ignore set by app.js
      window.srvReload?.();
    }
  }

  async function poll() {
    try {
      const s = await call('GET', '');
      if (restarting && s.isAdmin) {
        restarting = false;
        notice(s.running ? '已经以管理员身份重新打开，正在采集。' : '已经以管理员身份重新打开，可以开始采集了。');
      }
      show(s);
    } catch {
      if (restarting) {
        pill.textContent = '正在重新启动…';
        pill.className = 'pill';
      }
    }
  }

  toggle.addEventListener('click', async () => {
    if (!last) return;
    toggle.disabled = true;
    try {
      if (last.running) {
        show(await call('POST', '/stop'));
      } else {
        pill.textContent = '正在启动采集…';
        show(await call('POST', '/start'));
        banner.hidden = true;
      }
    } catch (err) {
      const e = /** @type {Error & {needAdmin?: boolean}} */ (err);
      notice(e.needAdmin
        ? '采集需要管理员权限（读取内核的磁盘事件）。可以让程序以管理员身份重新打开，这个页面会自动接上。'
        : e.message, e.needAdmin);
      toggle.disabled = false;
      poll();
    }
  });

  freeze.addEventListener('click', async () => {
    freeze.disabled = true;
    try {
      const r = await fetch('api/metrics/freeze?reason=' + encodeURIComponent('页面冻结'), { method: 'POST', credentials: 'same-origin' });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
      const at = new Date(data.takenUtc).toLocaleTimeString('zh-CN', { hour12: false });
      notice(`已冻结：${at} 前 ${Math.round(data.frames * 2 / 60)} 分钟的 ${data.frames} 帧（每 2 秒一帧、全部进程）存进了当天的事件库。`);
    } catch (err) {
      notice('冻结失败：' + String(err instanceof Error ? err.message : err));
    } finally {
      freeze.disabled = false;
    }
  });

  elevate.addEventListener('click', async () => {
    elevate.disabled = true;
    try {
      await call('POST', '/elevate');
      restarting = true;
      notice('请在 Windows 弹出的窗口里点“是”。程序会以管理员身份重新打开，并自动开始采集。');
      elevate.hidden = true;
    } catch (err) {
      notice(String(err instanceof Error ? err.message : err), true);
    } finally {
      elevate.disabled = false;
    }
  });

  el('col-banner-close').addEventListener('click', () => { banner.hidden = true; });

  poll();
  window.setInterval(poll, 3000);
})();
