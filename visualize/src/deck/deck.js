// deck.js — presents slides.js on the isometric stage. Route: #/<slide, 1-based>/<frame, 1-based>.
import { SLIDES } from './slides.js';
import { Stage, panelHTML } from '../stage.js';
import { icon } from '../icons.js';

const $ = (s) => document.querySelector(s);
const root = document.documentElement;
const info = JSON.parse($('#info').textContent);
const framesOf = (s) => s.frames || [s];
const MAIN = SLIDES.filter((s) => !s.backup).length;
let at = { s: 0, f: 0 }, stage, speaker = null, started = null, shown = [];

if (/[?&]still\b/.test(location.search)) root.classList.add('is-still'); // for taking screenshots
$('#app').innerHTML = `
  <main class="deck" id="deck">
    <header class="deck__head" id="head"></header>
    <div class="deck__text" id="text"></div>
    <section class="stage card" id="stage"></section>
    <footer class="deck__foot" id="foot"></footer>
  </main>
  <nav class="ctl">
    <button id="b-prev" aria-label="Lùi">${icon('arrowLeft', 16)}</button><button id="b-next" aria-label="Tiếp">${icon('arrowRight', 16)}</button>
    <button id="b-toc" aria-label="Danh sách slide">${icon('list', 16)}</button><button id="b-notes" aria-label="Cửa sổ người nói">${icon('scroll', 16)}</button>
  </nav>
  <div class="toc" id="toc" hidden></div>`;
stage = new Stage($('#stage'));

function fit() {
  const k = Math.min(innerWidth / 960, innerHeight / 540);
  $('#deck').style.transform = `scale(${k}) translate(-50%, -50%)`;
}
function parse() {
  const m = /^#\/(\d+)(?:\/(\d+))?$/.exec(location.hash) || [0, 1, 1];
  const s = Math.max(0, Math.min(SLIDES.length - 1, m[1] - 1));
  return { s, f: Math.max(0, Math.min(framesOf(SLIDES[s]).length - 1, (m[2] || 1) - 1)) };
}
const go = (s, f = 0) => { location.hash = `#/${s + 1}/${f + 1}`; };
function next() {
  if (at.f < framesOf(SLIDES[at.s]).length - 1) go(at.s, at.f + 1);
  else if (at.s < SLIDES.length - 1) go(at.s + 1);
}
function prev() {
  if (at.f > 0) go(at.s, at.f - 1);
  else if (at.s > 0) go(at.s - 1, framesOf(SLIDES[at.s - 1]).length - 1);
}

const pointHTML = (p) => {
  const m = /^([!+~?])\s(.*)$/s.exec(p), tone = m ? { '!': 't-red', '+': 't-green', '~': 't-amber', '?': 't-blue' }[m[1]] : '';
  return `<p class="pt ${tone} ${shown.includes(p) ? '' : 'is-new'}">${m ? m[2] : p}</p>`;
};
function render() {
  at = parse();
  const S = SLIDES[at.s], F = { ...S, ...framesOf(S)[at.f] };
  started ??= at.s || at.f ? Date.now() : null;
  const deck = $('#deck');
  deck.dataset.layout = S.layout || 'split';
  deck.classList.toggle('nofoot', !!S.backup || S.layout === 'cover');
  $('#head').innerHTML = `<div class="deck__kicker">${S.section || ''}</div><h1 class="deck__title">${F.title}</h1>`;
  $('#text').innerHTML = S.layout === 'cover'
    ? `<div class="cover"><p class="cover__mon">${info.mon}</p><h1>${F.title}</h1>${S.id === 'bia' ? `<p>Thực hiện: <b>${info.nhom}</b></p><p>Hướng dẫn: <b>${info.gvhd}</b></p><p>${info.ngay}</p>` : F.points.map((p) => `<p>${p}</p>`).join('')}</div>`
    : (F.chart ? `<div class="chartbox">${panelHTML({ icon: 'chart', ...F.chart })}</div>` : '') + (F.points || []).map(pointHTML).join('');
  shown = F.points || [];
  $('#foot').innerHTML = `<span class="dots">${SLIDES.slice(0, MAIN).map((_, i) => `<i class="${i === at.s ? 'is-on' : i < at.s ? 'is-done' : ''}"></i>`).join('')}</span><span>${S.source ? `${S.source} · ` : ''}${S.backup ? `Dự phòng ${at.s - MAIN + 1}` : `${at.s + 1}/${MAIN}`}</span>`;
  stage.show(F.scene || { entities: {} });
  stage.fit();
  document.title = `${at.s + 1}. ${F.title.replace(/<[^>]+>/g, '')}`;
  notes();
}

// Speaker window: notes, what comes next, and elapsed time. Written from here, so it also works from file://.
function notes() {
  if (!speaker || speaker.closed) return;
  const S = SLIDES[at.s], F = { ...S, ...framesOf(S)[at.f] }, N = SLIDES[at.s + 1], left = framesOf(S).length - 1 - at.f;
  speaker.document.getElementById('b').innerHTML = `<small>Slide ${at.s + 1} / ${MAIN} · nhịp ${at.f + 1}/${framesOf(S).length} · khoảng ${S.time || 30} giây cho cả slide</small><h1>${F.title}</h1><p>${(F.note || '').replace(/\n/g, '</p><p>')}</p><h2>Tiếp: ${left ? 'còn ' + left + ' nhịp trong slide này' : N ? N.title || N.frames[0].title : 'hết'}</h2>`;
}
function openNotes() {
  speaker = window.open('', 'lolbin-notes', 'width=760,height=620');
  if (!speaker) return;
  speaker.document.body.innerHTML = '<style>body{font:22px/1.55 system-ui,sans-serif;margin:28px;background:#1d1b18;color:#f4ebe0}small,h2{color:#b9ae9f;font-size:16px;font-weight:500}h1{font-size:26px;margin:8px 0}em{font-style:normal}#t{position:fixed;right:24px;top:20px;font-size:30px;font-weight:700}</style><div id="t"></div><div id="b"></div>';
  speaker.document.title = 'Ghi chú người nói';
  speaker.addEventListener('keydown', keys);
  notes();
}
setInterval(() => {
  if (!speaker || speaker.closed) return;
  const s = started ? Math.floor((Date.now() - started) / 1000) : 0;
  speaker.document.getElementById('t').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}, 500);

function toc(open = $('#toc').hidden) {
  $('#toc').hidden = !open;
  if (!open) return;
  $('#toc').innerHTML = `<ol>${SLIDES.map((s, i) => `<li><a href="#/${i + 1}/1" class="${i === at.s ? 'is-on' : ''}"><span>${i + 1}</span>${(s.title || s.frames[0].title).replace(/<[^>]+>/g, '')}</a></li>`).join('')}</ol>`;
  $('#toc a.is-on').focus();
}
function keys(e) {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const k = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  if (!$('#toc').hidden && k === 'Enter') return;
  const run = { ArrowRight: next, PageDown: next, ' ': next, Enter: next, ArrowLeft: prev, PageUp: prev, Home: () => go(0), End: () => go(MAIN - 1),
    f: () => (document.fullscreenElement ? document.exitFullscreen() : root.requestFullscreen()), s: openNotes, o: () => toc(), r: () => stage.replay(), Escape: () => toc(false) }[k];
  if (run) { e.preventDefault(); run(); }
}
addEventListener('keydown', keys);
addEventListener('hashchange', () => { toc(false); render(); });
addEventListener('resize', fit);
new ResizeObserver(fit).observe(root);
$('#b-next').onclick = next; $('#b-prev').onclick = prev; $('#b-toc').onclick = () => toc(); $('#b-notes').onclick = openNotes;
$('#toc').onclick = (e) => { if (e.target.id === 'toc' || e.target.closest('a')) toc(false); };
let idle;
addEventListener('mousemove', () => { root.classList.add('is-mouse'); root.classList.remove('is-idle'); clearTimeout(idle); idle = setTimeout(() => { root.classList.remove('is-mouse'); root.classList.add('is-idle'); }, 1800); });
fit();
render();
document.fonts?.ready.then(() => stage.fit());
