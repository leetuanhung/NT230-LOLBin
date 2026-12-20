// main.js — app shell: hash router, state, sidebar, lesson head, stage, timeline, guide, goals, search.
import { SITE, MODULES, METRICS } from './course.js';
import { T } from './strings.js';
import { Stage } from './stage.js';
import { icon } from './icons.js';

const t = (k, v = {}) => String(T[SITE.lang]?.[k] ?? T.en[k] ?? k).replace(/\{(\w+)\}/g, (_, n) => v[n] ?? '');
const $ = (s, r = document) => r.querySelector(s);
const CHAPTER_TONE = { setup: 'sand', problem: 'red', solution: 'green', technique: 'blue', tradeoff: 'amber', insight: 'violet', recap: 'ink' };
const CALLOUT = { warn: ['alert', 'warn'], tip: ['bulb', 'tip'], insight: ['sparkles', 'insightTitle'], next: ['arrowRight', 'nextTitle'] };
const strip = (h) => String(h).replace(/<[^>]+>/g, '');

// ---------- course index ----------
const ALL = MODULES.flatMap((m) => m.lessons.map((l, i) => ({ ...l, module: m, index: i + 1, of: m.lessons.length })));
const LIVE = ALL.filter((l) => l.lesson && !l.soon);
const find = (id) => LIVE.find((l) => l.id === id);
const nextOf = (id) => LIVE[LIVE.findIndex((l) => l.id === id) + 1] || null;

// ---------- persistence ----------
const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem(`${SITE.storage}:${k}`)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(`${SITE.storage}:${k}`, JSON.stringify(v)); } catch {} },
};
const S = { lessonId: null, step: 0, done: new Set(store.get('done', [])), open: new Set(store.get('open', [])), prevMetrics: {} };

// ---------- router: #/<lesson-id>/<step, 1-based> ----------
function route() {
  const m = /^#\/([\w-]+)\/(\d+)$/.exec(location.hash);
  if (m && find(m[1])) {
    const n = find(m[1]).lesson.steps.length;
    return { lessonId: m[1], step: Math.max(0, Math.min(n - 1, +m[2] - 1)) };
  }
  const last = store.get('last', null);
  if (last && find(last.lessonId)) return last;
  return { lessonId: LIVE[0]?.id ?? null, step: 0 };
}
const go = (id, step) => { location.hash = `#/${id}/${step + 1}`; };

// ---------- layout ----------
const layoutOf = () => (innerWidth >= 1200 && innerHeight >= 560 ? 'desktop' : innerWidth >= 960 && innerHeight >= 600 ? 'tablet' : 'stack');
const applyLayout = () => { document.documentElement.dataset.layout = layoutOf(); };

// ---------- shell ----------
function shell() {
  document.documentElement.lang = SITE.lang;
  const [b1, b2] = SITE.brand;
  $('#app').innerHTML = `
  <div class="window">
    <header class="topbar">
      <button class="menu-btn" id="menu" aria-label="${t('menu')}">${icon('menu', 18)}</button>
      <a class="brand" href="#/"><span class="logo">${icon(SITE.logo || 'lock', 20)}</span><span>${b1} <em>${b2}</em></span></a>
      <nav class="nav">${SITE.nav.map((n, i) => typeof n === 'string'
    ? `<button class="nav__item ${i ? '' : 'btn-pop is-active'}" data-nav="${n}">${icon(['book', 'sparkles', 'cpu', 'scroll'][i] || 'sparkles', 14)}<span>${n}</span></button>`
    : `<a class="nav__item" data-module="${n.module || ''}" href="${n.href}">${icon(n.icon || 'book', 14)}<span>${n.label}</span></a>`).join('')}</nav>
      <button class="search-btn" id="search-btn">${icon('search', 15)}<span>${t('search')}</span><kbd>${/Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K'}</kbd></button>
      <button class="theme-btn" id="theme" aria-label="${t('dark')}">${icon('moon', 17)}</button>
      ${SITE.credit ? `<a class="credit" href="${SITE.credit.href}" target="_blank" rel="noopener"><small>${SITE.credit.label}</small><b>${SITE.credit.name}</b></a>` : ''}
    </header>
    <div class="body">
      <aside class="sidebar" id="sidebar"><div class="tree" id="tree"></div><div class="progress card" id="progress"></div></aside>
      <main class="sheet">
        <div class="lesson-head" id="head"></div>
        <section class="stage card" id="stage">
          <div class="chips" id="chips"></div>
          <div class="tools"><button class="tool" id="replay">${icon('refresh', 13)}<span>${t('replay')}</span></button><button class="tool" id="pause">${icon('pause', 13)}<span>${t('pause')}</span></button></div>
          <div class="legend" id="legend"></div>
        </section>
        <section class="timeline card" id="timeline"></section>
      </main>
      <aside class="rail">
        <section class="guide card" id="guide"></section>
        <section class="goals card" id="goals"></section>
      </aside>
    </div>
    <div class="toast" id="toast"></div>
    <div class="drawer-backdrop" id="backdrop"></div>
    <div class="sx" id="sx" hidden><div class="sx__dialog card"><div class="sx__bar">${icon('search', 16)}<input id="sx-input" placeholder="${t('search')}" autocomplete="off"><kbd>esc</kbd></div><div class="sx__list" id="sx-list"></div></div></div>
  </div>`;
}

// ---------- render ----------
let stage;
function render() {
  const r = route();
  if (!r.lessonId) return;
  const entry = find(r.lessonId), L = entry.lesson, n = L.steps.length, step = L.steps[r.step];
  const lessonChanged = S.lessonId !== r.lessonId;
  const dir = lessonChanged ? 0 : Math.sign(r.step - S.step);
  S.lessonId = r.lessonId; S.step = r.step;
  store.set('last', r);
  store.set('recent', [r, ...store.get('recent', []).filter((x) => x.lessonId !== r.lessonId)].slice(0, 8));
  if (r.step === n - 1) { S.done.add(r.lessonId); store.set('done', [...S.done]); }
  S.open.add(entry.module.id);
  document.title = `${L.title} · ${SITE.title}`;

  // lesson head
  if (lessonChanged) {
    $('#head').innerHTML = `
      <div class="crumb">${entry.module.num}. ${entry.module.title} <span>/</span> ${t('lessonOf', { i: entry.index, n: entry.of })}</div>
      <div class="head-row"><h1 class="title">${L.title}</h1>
        <div class="tags"><span class="tag tone-amber">${icon('clock', 13)}${t('min', { n: L.minutes })}</span><span class="tag tone-green">${icon('level', 13)}${t(L.level)}</span><span class="tag tone-violet">${icon('steps', 13)}${t('steps', { n })}</span></div></div>
      <p class="subtitle">${L.summary}</p>`;
    $('#legend').innerHTML = (L.legend || []).map(([k, label]) => `<span><i class="lg lg--${k}"></i>${label}</span>`).join('');
    S.prevMetrics = {};
  }

  // nav entries written as { label, icon, href, module } are real links; the current module's one is lit
  document.querySelectorAll('.nav__item[data-module]').forEach((a) => { const on = a.dataset.module === entry.module.id; a.classList.toggle('btn-pop', on); a.classList.toggle('is-active', on); });

  // metric chips: values accumulate across steps
  const vals = {};
  for (let i = 0; i <= r.step; i++) Object.assign(vals, L.steps[i].metrics || {});
  $('#chips').innerHTML = (L.metrics || []).map((k) => {
    const d = METRICS[k] || { label: k, icon: 'sparkles' };
    const v = vals[k] ?? '—';
    const lvl = d.level ? d.level(v) : 'none';
    const changed = !lessonChanged && S.prevMetrics[k] !== undefined && S.prevMetrics[k] !== v;
    return `<div class="chip lvl-${lvl} ${changed ? 'is-changed' : ''}"><small>${icon(d.icon, 11)}${d.label}</small><b>${v}</b></div>`;
  }).join('');
  S.prevMetrics = vals;

  stage.show(step.scene || { entities: {} });
  if (lessonChanged) stage.togglePause(false), syncPause();

  // timeline
  $('#timeline').innerHTML = `<div class="tl-head"><span class="eyebrow">${t('inLesson')}</span><span class="muted">${t('stepOf', { i: r.step + 1, n })}</span></div>
    <ol class="tl">${L.steps.map((s, i) => `<li class="${i < r.step ? 'is-done' : ''} ${i === r.step ? 'is-current' : ''}"><button data-step="${i}" title="${strip(s.title)}"><b>${i + 1}</b><span>${s.short}</span></button></li>`).join('')}</ol>`;

  // guide
  const nx = r.step < n - 1 ? L.steps[r.step + 1] : null;
  const nl = nextOf(r.lessonId);
  const nextLabel = nx ? t('next', { s: nx.short }) : nl ? t('nextLesson', { s: nl.title }) : t('courseEnd');
  const callout = step.callout ? (() => { const [ic, title] = CALLOUT[step.callout.kind] || CALLOUT.tip; return `<div class="callout callout--${step.callout.kind}"><div class="callout__title">${icon(ic, 13)}${t(title)}</div><p>${step.callout.text}</p></div>`; })() : '';
  const changes = step.changes?.length ? `<div class="changes"><div class="eyebrow small">${t('whatChanged')}</div>${step.changes.map((c) => { const m = /^([+~−-])\s*(.*)$/.exec(c) || [0, '~', c]; const k = m[1] === '+' ? 'add' : m[1] === '~' ? 'mod' : 'del'; return `<div class="chg chg--${k}"><i>${m[1] === '-' ? '−' : m[1]}</i>${m[2]}</div>`; }).join('')}</div>` : '';
  $('#guide').innerHTML = `
    <div class="guide__meta"><span class="eyebrow">${t('stepOf', { i: r.step + 1, n })}</span><span class="chapter tone-${CHAPTER_TONE[step.chapter] || 'sand'}">${t(step.chapter)}</span></div>
    <div class="guide__content" style="--slide:${dir * 28}px">
      <h2>${step.title}</h2>
      ${step.body.map((p) => `<p>${p}</p>`).join('')}
      ${callout}${changes}
    </div>
    <div class="guide__nav">
      <button class="btn-ghost" id="prev" ${r.step === 0 ? 'disabled' : ''}>${icon('arrowLeft', 14)}${t('back')}</button>
      <button class="btn-pop btn-next" id="next" ${!nx && !nl ? 'disabled' : ''}><span>${nextLabel}</span>${icon('arrowRight', 15)}</button>
    </div>
    <div class="keys"><kbd>←</kbd><kbd>→</kbd> ${t('keys').split(' · ')[0]} · <kbd>R</kbd> ${t('keys').split(' · ')[1]} · <kbd>Space</kbd> ${t('keys').split(' · ')[2]}</div>`;
  $('#guide .guide__content').classList.add('is-in');

  // goals
  $('#goals').innerHTML = `<div class="eyebrow">${t('youllLearn')}</div><ul>${(L.goals || []).map((g) => `<li class="${r.step >= g.step ? 'is-hit' : ''}"><button data-step="${g.step}"><i class="check">${icon('check', 11)}</i>${g.text}</button></li>`).join('')}</ul>`;

  renderTree();
  if (document.documentElement.dataset.layout === 'stack') closeDrawer();
}

function renderTree() {
  const total = LIVE.length, done = LIVE.filter((l) => S.done.has(l.id)).length;
  $('#tree').innerHTML = `<div class="tree-root"><span>${icon('folder', 15)}${t('course')}</span><small>${t('lessons', { n: ALL.length })}</small></div>` +
    MODULES.map((m) => {
      const open = S.open.has(m.id);
      const live = m.lessons.filter((l) => l.lesson && !l.soon);
      return `<div class="mod ${open ? 'is-open' : ''}"><button class="folder" data-mod="${m.id}"><i class="chev">${icon('chevron', 12)}</i><i class="fold tone-${m.color}">${icon('folder', 14)}</i><span>${m.num}. ${m.title}</span><small>${live.filter((l) => S.done.has(l.id)).length}/${m.lessons.length}</small></button>
        <div class="lessons">${m.lessons.map((l) => {
          const soon = !l.lesson || l.soon;
          return soon ? `<span class="lesson is-soon">${icon('clock', 12)}<span>${l.title}</span><em>${t('soon')}</em></span>`
            : `<a class="lesson ${l.id === S.lessonId ? 'is-current' : ''} ${S.done.has(l.id) ? 'is-done' : ''}" href="#/${l.id}/1">${icon(S.done.has(l.id) ? 'check' : 'book', 12)}<span>${l.title}</span></a>`;
        }).join('')}</div></div>`;
    }).join('');
  $('#progress').innerHTML = `<span class="eyebrow small">${t('progress')}</span><b>${done} / ${total}</b><div class="bar"><i style="width:${total ? (done / total) * 100 : 0}%"></i></div>`;
}

// ---------- search (Ctrl/⌘ K) ----------
let INDEX = null;
function buildIndex() {
  const items = [];
  const concepts = new Map();
  for (const e of ALL) {
    items.push({ group: 'gLessons', title: e.title, text: e.blurb || e.module.summary, href: e.lesson && !e.soon ? `#/${e.id}/1` : null, chip: e.module.num, tone: e.module.color, soon: !e.lesson || e.soon });
    if (!e.lesson || e.soon) continue;
    e.lesson.steps.forEach((s, i) => {
      const body = s.body.map(strip).join(' ');
      items.push({ group: 'gSteps', title: s.title, meta: `${e.title} · ${i + 1}/${e.lesson.steps.length}`, text: body, href: `#/${e.id}/${i + 1}`, chip: t(s.chapter), tone: CHAPTER_TONE[s.chapter] });
      for (const p of s.body) for (const m of p.matchAll(/<span class="term">([\s\S]*?)<\/span>/g)) {
        const term = strip(m[1]);
        if (!concepts.has(term.toLowerCase())) concepts.set(term.toLowerCase(), { group: 'gConcepts', title: term, meta: e.title, text: strip(p), href: `#/${e.id}/${i + 1}`, chip: '∗', tone: 'violet' });
      }
    });
  }
  return [...items, ...concepts.values()];
}
const norm = (s) => String(s).toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/đ/g, 'd');
let sel = 0, hits = [];
function runSearch() {
  INDEX ||= buildIndex();
  const q = norm($('#sx-input').value.trim());
  const words = q.split(/\s+/).filter(Boolean);
  const LIMIT = { gLessons: 6, gConcepts: 5, gSteps: 25 };
  hits = !words.length ? [] : INDEX.map((it) => {
    const T = norm(it.title), X = norm(it.text || '');
    let score = 0;
    for (const w of words) { if (T.includes(w)) score += T.startsWith(w) ? 8 : 5; else if (X.includes(w)) score += 1; else return null; }
    return { it, score };
  }).filter(Boolean).sort((a, b) => b.score - a.score);
  const groups = ['gLessons', 'gConcepts', 'gSteps'].map((g) => [g, hits.filter((h) => h.it.group === g).slice(0, LIMIT[g])]).filter(([, a]) => a.length);
  hits = groups.flatMap(([, a]) => a);
  sel = Math.min(sel, Math.max(0, hits.length - 1));
  const snip = (txt) => { const s = String(txt || ''); const i = norm(s).indexOf(words[0] || ''); const a = Math.max(0, i - 50); return (a ? '…' : '') + s.slice(a, a + 160) + (s.length > a + 160 ? '…' : ''); };
  let k = 0;
  $('#sx-list').innerHTML = !words.length ? '' : !hits.length ? `<div class="sx__empty">${t('noResults')}</div>` :
    groups.map(([g, a]) => `<div class="sx__group">${t(g)}</div>` + a.map(({ it }) => { const i = k++; return `<a class="sx__item ${i === sel ? 'is-sel' : ''} ${it.soon ? 'is-soon' : ''}" data-i="${i}" ${it.href ? `href="${it.href}"` : ''}><span class="sx__main"><b>${it.title}</b>${it.meta ? `<small>${it.meta}</small>` : ''}<span>${snip(it.text)}</span></span><span class="chapter tone-${it.tone || 'sand'}">${it.soon ? t('soon') : it.chip}</span></a>`; }).join('')).join('') + `<div class="sx__foot">${t('results', { n: hits.length })}</div>`;
}
const openSearch = () => { $('#sx').hidden = false; $('#sx-input').value = ''; runSearch(); $('#sx-input').focus(); };
const closeSearch = () => { $('#sx').hidden = true; };

// ---------- misc UI ----------
function toast(msg) { const el = $('#toast'); el.textContent = msg; el.classList.add('is-on'); clearTimeout(toast.t); toast.t = setTimeout(() => el.classList.remove('is-on'), 2200); }
const openDrawer = () => document.documentElement.classList.add('is-drawer');
const closeDrawer = () => document.documentElement.classList.remove('is-drawer');
function syncTheme() {
  const dark = document.documentElement.dataset.theme === 'dark';
  $('#theme').innerHTML = icon(dark ? 'sun' : 'moon', 17);
  $('#theme').setAttribute('aria-label', t(dark ? 'light' : 'dark'));
}
function syncPause() {
  const p = stage.paused;
  $('#pause').innerHTML = `${icon(p ? 'play' : 'pause', 13)}<span>${t(p ? 'resume' : 'pause')}</span>`;
}

function wire() {
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-step]');
    if (b) return go(S.lessonId, +b.dataset.step);
    const f = e.target.closest('[data-mod]');
    if (f) { const id = f.dataset.mod; S.open.has(id) ? S.open.delete(id) : S.open.add(id); store.set('open', [...S.open]); return renderTree(); }
    const nv = e.target.closest('[data-nav]');
    if (nv && !nv.classList.contains('is-active')) return toast(t('soonToast', { s: nv.dataset.nav }));
    if (e.target.closest('#prev')) return go(S.lessonId, S.step - 1);
    if (e.target.closest('#next')) {
      const L = find(S.lessonId).lesson;
      if (S.step < L.steps.length - 1) return go(S.lessonId, S.step + 1);
      const nl = nextOf(S.lessonId);
      if (nl) return go(nl.id, 0);
    }
    if (e.target.closest('#replay')) return stage.replay();
    if (e.target.closest('#pause')) return stage.togglePause(), syncPause();
    if (e.target.closest('#theme')) {
      const dark = document.documentElement.dataset.theme !== 'dark';
      if (dark) document.documentElement.dataset.theme = 'dark'; else delete document.documentElement.dataset.theme;
      store.set('scheme', dark ? 'dark' : 'light');
      return syncTheme();
    }
    if (e.target.closest('#search-btn')) return openSearch();
    if (e.target.closest('#menu')) return document.documentElement.classList.contains('is-drawer') ? closeDrawer() : openDrawer();
    if (e.target.closest('#backdrop')) return closeDrawer();
    if (e.target.closest('.sx__item')) return closeSearch();
    if (e.target.id === 'sx') return closeSearch();
  });
  $('#sx-input').addEventListener('input', () => { sel = 0; runSearch(); });
  $('#sx-input').addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { sel = Math.min(hits.length - 1, sel + 1); runSearch(); }
    else if (e.key === 'ArrowUp') { sel = Math.max(0, sel - 1); runSearch(); }
    else if (e.key === 'Enter') { const a = $(`.sx__item[data-i="${sel}"]`); if (a?.href) location.hash = a.getAttribute('href'); closeSearch(); }
    else if (e.key === 'Escape') closeSearch();
    else return;
    e.preventDefault();
    $('.sx__item.is-sel')?.scrollIntoView({ block: 'nearest' });
  });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); return $('#sx').hidden ? openSearch() : closeSearch(); }
    if (!$('#sx').hidden || /INPUT|TEXTAREA/.test(document.activeElement?.tagName)) return;
    if (e.key === 'ArrowRight') $('#next')?.click();
    else if (e.key === 'ArrowLeft' && S.step > 0) go(S.lessonId, S.step - 1);
    else if (e.key === 'r' || e.key === 'R') stage.replay();
    else if (e.key === ' ') { e.preventDefault(); stage.togglePause(); syncPause(); }
    else if (e.key === 'Escape') closeDrawer();
  });
  addEventListener('hashchange', render);
  addEventListener('resize', () => { applyLayout(); stage.fit(); });
}

// ---------- boot ----------
applyLayout();
shell();
stage = new Stage($('#stage'));
wire();
syncTheme();
render();
