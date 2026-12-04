// @ts-check
'use strict';

/**
 * Page chrome shared by the cards:
 * - theme: follow Windows, or force light/dark; the choice is remembered in this browser.
 *   A change fires 'srv:theme' on document so the charts redraw with the new colors.
 * - window.srvTheme: chart styling read from the CSS tokens, so ECharts follows the theme.
 * - side navigation: highlights the card in view.
 */
(() => {
  const KEY = 'srv-theme';
  const root = document.documentElement;
  const media = window.matchMedia('(prefers-color-scheme: dark)');

  /** @returns {'system'|'light'|'dark'} */
  function stored() {
    try {
      const v = localStorage.getItem(KEY);
      return v === 'light' || v === 'dark' ? v : 'system';
    } catch {
      return 'system';
    }
  }

  let pref = stored();
  const resolved = () => (pref === 'dark' || (pref === 'system' && media.matches) ? 'dark' : 'light');

  function apply() {
    const theme = resolved();
    const changed = root.getAttribute('data-theme') !== theme;
    root.setAttribute('data-theme', theme);
    document.querySelectorAll('#theme button').forEach((b) => {
      const on = b.getAttribute('data-theme-pref') === pref;
      b.classList.toggle('on', on);
      b.setAttribute('aria-checked', String(on));
    });
    if (changed) document.dispatchEvent(new CustomEvent('srv:theme', { detail: theme }));
  }

  document.querySelectorAll('#theme button').forEach((b) => b.addEventListener('click', () => {
    pref = /** @type {'system'|'light'|'dark'} */ (b.getAttribute('data-theme-pref') || 'system');
    try {
      if (pref === 'system') localStorage.removeItem(KEY); else localStorage.setItem(KEY, pref);
    } catch { /* storage blocked: the choice lasts until the page closes */ }
    apply();
  }));
  media.addEventListener('change', apply);
  apply();

  // ---------- chart styling ----------

  const css = (/** @type {string} */ name) => getComputedStyle(root).getPropertyValue(name).trim();
  const FONT = '"Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", "PingFang SC", system-ui, sans-serif';

  const srvTheme = {
    /** A CSS token, e.g. color('--c-read'). */
    color: css,

    /** Options every chart starts from. */
    base() {
      return { animation: false, textStyle: { fontFamily: FONT, color: css('--text') } };
    },

    /** @param {Record<string, any>} [extra] */
    tooltip(extra) {
      return {
        trigger: 'axis',
        backgroundColor: css('--surface'),
        borderColor: css('--border-strong'),
        borderWidth: 1,
        padding: [8, 12],
        textStyle: { color: css('--text'), fontSize: 12, fontFamily: FONT },
        extraCssText: 'border-radius:8px;box-shadow:none;',
        axisPointer: {
          lineStyle: { color: css('--axis'), width: 1 },
          shadowStyle: { color: css('--hover') },
          label: { backgroundColor: css('--surface-3'), color: css('--text') },
        },
        ...extra,
      };
    },

    /** @param {Record<string, any>} [extra] */
    legend(extra) {
      return {
        top: 0,
        right: 0,
        icon: 'roundRect',
        itemWidth: 10,
        itemHeight: 10,
        itemGap: 16,
        textStyle: { color: css('--muted'), fontSize: 12, fontFamily: FONT },
        inactiveColor: css('--faint'),
        ...extra,
      };
    },

    /** @param {{from:Date, to:Date}|null} range */
    timeAxis(range) {
      return {
        type: 'time',
        min: range ? range.from.getTime() : undefined,
        max: range ? range.to.getTime() : undefined,
        axisLabel: {
          color: css('--muted'),
          fontSize: 11,
          hideOverlap: true,
          formatter: { year: '{yyyy}', month: '{M}月', day: '{M}/{d}', hour: '{HH}:{mm}', minute: '{HH}:{mm}', second: '{HH}:{mm}:{ss}' },
        },
        axisLine: { lineStyle: { color: css('--axis') } },
        axisTick: { show: false },
        splitLine: { show: false },
      };
    },

    /** @param {Record<string, any>} [extra] */
    valueAxis(extra) {
      return {
        type: 'value',
        axisLabel: { color: css('--muted'), fontSize: 11 },
        axisLine: { show: false },
        axisTick: { show: false },
        splitLine: { lineStyle: { color: css('--grid') } },
        nameTextStyle: { color: css('--muted'), fontSize: 11 },
        ...extra,
      };
    },

    /** A time-series line. @param {string} name @param {any[]} data @param {string} token @param {Record<string, any>} [extra] */
    line(name, data, token, extra) {
      const c = css(token);
      return {
        name,
        type: 'line',
        data,
        showSymbol: false,
        connectNulls: false,
        sampling: 'lttb',
        lineStyle: { width: 1.5, color: c },
        itemStyle: { color: c },
        emphasis: { focus: 'none', lineStyle: { width: 1.5 } },
        ...extra,
      };
    },

    /** Range slider under a time chart. */
    zoomSlider() {
      const accent = css('--accent');
      return {
        type: 'slider',
        height: 22,
        bottom: 8,
        filterMode: 'none',
        backgroundColor: 'transparent',
        borderColor: css('--border'),
        fillerColor: css('--accent-soft'),
        textStyle: { color: css('--muted'), fontSize: 11 },
        dataBackground: { lineStyle: { color: css('--axis'), width: 1 }, areaStyle: { color: css('--surface-3'), opacity: 1 } },
        selectedDataBackground: { lineStyle: { color: accent, width: 1 }, areaStyle: { color: accent, opacity: 0.15 } },
        handleStyle: { color: css('--surface'), borderColor: accent, borderWidth: 1.5 },
        moveHandleStyle: { color: css('--surface-3'), opacity: 1 },
        emphasis: { handleStyle: { borderColor: accent }, moveHandleStyle: { color: accent } },
        brushStyle: { color: css('--accent-soft') },
      };
    },
  };
  // @ts-ignore read by the chart cards
  window.srvTheme = srvTheme;

  // ---------- side navigation ----------

  const links = /** @type {HTMLAnchorElement[]} */ ([...document.querySelectorAll('.sidenav a')]);
  const sections = links
    .map((a) => document.getElementById((a.getAttribute('href') || '').slice(1)))
    .filter((s) => s !== null);
  if ('IntersectionObserver' in window && sections.length) {
    /** @type {Set<string>} */
    const visible = new Set();
    const mark = () => {
      const first = sections.find((s) => s && visible.has(s.id));
      if (!first) return;
      links.forEach((a) => a.classList.toggle('on', a.getAttribute('href') === `#${first.id}`));
    };
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (e.isIntersecting) visible.add(e.target.id); else visible.delete(e.target.id);
      }
      mark();
    }, { rootMargin: '-76px 0px -45% 0px' });
    sections.forEach((s) => s && io.observe(s));
  }
})();
