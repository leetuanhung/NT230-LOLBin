// stage.js — isometric SVG "diorama" that animates one lesson step at a time.
// World units: x grows toward the lower right of the screen, y toward the upper right.
// Screen projection is 2:1 dimetric: 1 unit = 14px across, 7px down/up.
import { icon } from './icons.js';
import { iso, svg, roundPoly, roundLine, exitPoint, iconAt } from './iso.js';
import { ICONS } from './icons.js';
import { DRAW } from './props.js';

const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const SPEED = 75; // world px per second for packets
const groundOf = (e) => (e.type === 'zone' ? [(e.x0 + e.x1) / 2, (e.y0 + e.y1) / 2] : [e.x, e.y]);
const isFloor = (e) => e.type === 'zone' || e.type === 'rings';
const depth = (e) => (isFloor(e) ? -1e4 : e.x - e.y);
const boxOf = (h) => [Math.min(...h.map((p) => p[0])), Math.min(...h.map((p) => p[1])), Math.max(...h.map((p) => p[0])), Math.max(...h.map((p) => p[1]))];

// ---------- panel (HUD card, HTML) ----------
const lineHTML = (l) => {
  const m = /^([=#!~+])\s?(.*)$/.exec(l);
  const cls = m ? { '=': 'is-result', '#': 'is-note', '!': 'is-warn', '~': 'is-changed', '+': 'is-added' }[m[1]] : '';
  return `<div class="ln ${cls}">${m ? m[2] : l}</div>`;
};
function chartHTML(c) {
  if (!c) return '';
  if (c.type === 'bars')
    return `<div class="bars">${c.bars.map((b) => `<div class="bar"><span class="bar__label">${b.label}</span><span class="bar__track"><i class="tone-${b.tone || 'ink'}" style="width:${Math.round((b.value ?? 0) * 100)}%"></i></span><span class="bar__note">${b.note ?? ''}</span></div>`).join('')}</div>`;
  if (c.type === 'big') return `<div class="big"><b>${c.value}</b><span>${c.note ?? ''}</span></div>`;
  if (c.type === 'score') {
    const V = { holds: ['shieldCheck', 'good'], bends: ['alert', 'warn'], breaks: ['skull', 'bad'] };
    return `<div class="score">${c.rows.map((r) => { const [ic, t] = V[r.verdict] || V.bends; return `<div class="score__row">${icon(r.icon || 'sparkles', 12)}<span>${r.label}</span><em class="verdict verdict--${t}">${icon(ic, 11)}${r.verdictLabel || r.verdict}</em></div>`; }).join('')}</div>`;
  }
  // One character/byte per cell, with brackets underneath naming ranges.
  if (c.type === 'cells')
    return `<div class="cells" style="--n:${c.cells.length}">${c.cells.map((x) => `<i class="cell tone-${x.tone || 'paper'}">${esc(x.t ?? x)}</i>`).join('')}${(c.groups || []).map((g) => `<span class="cells__grp tone-${g.tone || 'paper'}" style="grid-column:${g.from + 1}/${g.to + 2}">${g.label}</span>`).join('')}</div>`;
  // A command line or message split into meaningful parts, each explained on its own row.
  if (c.type === 'tokens')
    return `<div class="tokens"><code>${c.tokens.map((x) => `<mark class="tone-${x.tone || 'paper'}">${esc(x.t)}</mark>`).join(' ')}</code>${c.tokens.filter((x) => x.note).map((x) => `<div><i class="tone-${x.tone || 'paper'}"></i>${x.note}</div>`).join('')}</div>`;
  // Process tree / file tree. depth starts at 0.
  if (c.type === 'tree')
    return `<div class="ptree">${c.rows.map((r) => `<div class="ptree__row" style="--d:${r.depth || 0}"><span class="tone-${r.tone || 'paper'}">${r.icon ? icon(r.icon, 11) : ''}${esc(r.text)}</span>${r.note ? `<small>${r.note}</small>` : ''}</div>`).join('')}</div>`;
  // Confusion matrix.
  if (c.type === 'matrix')
    return `<div class="cm"><span></span><b>${c.cols[0]}</b><b>${c.cols[1]}</b>${c.rows.map((r) => `<b>${r.label}</b>${r.cells.map((x) => `<i class="tone-${x.tone}"><strong>${x.v}</strong><small>${x.t}</small></i>`).join('')}`).join('')}</div>`;
  // Estimate with its confidence interval, 0..1. target draws a reference line.
  if (c.type === 'range')
    return `<div class="ranges">${c.rows.map((r) => `<div class="range"><span>${r.label}</span><b>${r.note}</b><div class="range__track tone-${r.tone || 'blue'}"><i style="left:${r.lo * 100}%;width:${(r.hi - r.lo) * 100}%"></i><em style="left:${r.value * 100}%"></em>${c.target != null ? `<u style="left:${c.target * 100}%"></u>` : ''}</div></div>`).join('')}<div class="range__axis"><span>0%</span><span>50%</span><span>100%</span></div></div>`;
  if (c.type === 'compare')
    return `<table class="compare"><thead><tr>${c.head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${c.rows.map((r) => `<tr>${r.map((d) => `<td>${d}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  return '';
}
export const panelHTML = (p) =>
  `<div class="panel__title">${icon(p.icon || 'scroll', 13)}<span>${p.title}</span></div><div class="panel__body">${(p.lines || []).map(lineHTML).join('')}${chartHTML(p.chart)}</div>`;

function measure(P) {
  const seg = [];
  let len = 0;
  for (let i = 1; i < P.length; i++) { const d = Math.hypot(P[i][0] - P[i - 1][0], P[i][1] - P[i - 1][1]); seg.push(d); len += d; }
  return { pts: P, seg, len };
}

// ---------- the stage ----------
export class Stage {
  constructor(host) {
    this.host = host;
    host.classList.add('stage-host');
    this.svg = svg('svg', { class: 'stage-svg', role: 'img' });
    this.svg.innerHTML = `<defs>
      <pattern id="iso-grid" width="28" height="14" patternUnits="userSpaceOnUse"><path d="M0 7 L14 0 L28 7 L14 14 Z" fill="none" class="grid-line"/></pattern>
      <radialGradient id="grid-fade"><stop offset="0" stop-color="#fff"/><stop offset=".55" stop-color="#fff" stop-opacity=".7"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>
      <mask id="grid-mask" maskUnits="userSpaceOnUse" x="-560" y="-320" width="1120" height="640"><ellipse cx="0" cy="0" rx="560" ry="320" fill="url(#grid-fade)"/></mask>
${['ink', 'red', 'green', 'blue'].map((t) => `<marker id="arrow-${t}" viewBox="0 0 10 10" refX="8.5" refY="5" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" orient="auto-start-reverse"><path d="M0 .6 L10 5 L0 9.4 z" class="arrowhead tone-${t}"/></marker>`).join('')}
    </defs>`;
    this.world = svg('g', { class: 'world' }, this.svg);
    this.grid = svg('g', {}, this.world);
    svg('rect', { class: 'grid', x: -560, y: -320, width: 1120, height: 640, fill: 'url(#iso-grid)', mask: 'url(#grid-mask)' }, this.grid);
    this.L = {};
    for (const k of ['floor', 'links', 'ents', 'packets']) this.L[k] = svg('g', { class: `layer-${k}` }, this.world);
    host.appendChild(this.svg);
    this.overlay = document.createElement('div');
    this.overlay.className = 'overlay';
    host.appendChild(this.overlay);
    this.panel = document.createElement('div');
    this.panel.className = 'panel card';
    this.panel.hidden = true;
    host.appendChild(this.panel);

    this.ents = new Map(); // id -> {g, data, geo, labelEl, tagsEl}
    this.links = new Map(); // id -> {path, labelEl, a, b}
    this.flows = [];
    this.packets = [];
    this.paused = false;
    this.view = { k: 1, ox: 0, oy: 0 };
    this.last = performance.now();
    new ResizeObserver(() => this.fit()).observe(host);
    const tick = (t) => { this.tick(t); requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
  }

  // Show a scene. Entities with the same id tween to their new place; new ones pop in.
  show(scene) {
    const ents = scene.entities || {};
    const seen = new Set();
    const ordered = Object.entries(ents).filter(([, e]) => e.type !== 'panel').sort((a, b) => depth(a[1]) - depth(b[1]));
    for (const [id, e] of ordered) {
      seen.add(id);
      let rec = this.ents.get(id);
      const isNew = !rec;
      if (isNew) {
        const g = svg('g', { 'data-id': id });
        const labelEl = document.createElement('div');
        const tagsEl = document.createElement('div');
        labelEl.className = 'ent-label';
        tagsEl.className = 'ent-tags';
        this.overlay.append(labelEl, tagsEl);
        rec = { g, labelEl, tagsEl };
        this.ents.set(id, rec);
      }
      const changed = !isNew && JSON.stringify(rec.data) !== JSON.stringify(e);
      rec.data = e;
      rec.g.replaceChildren();
      const inner = svg('g', { class: 'ent__in' }, rec.g);
      const geo = (rec.geo = DRAW[e.type](inner, e));
      geo.box = boxOf(geo.hull);
      rec.g.setAttribute('class', `ent ${geo.cls}${e.dim ? ' is-dim' : ''}`);
      if (e.halo) { // coloured footprint: state of this thing (green = trusted, red = compromised)
        const q = Math.max(geo.box[2] - geo.box[0], 60) / 56 + 0.45;
        inner.insertBefore(svg('path', { class: `halo tone-${e.halo}`, d: roundPoly([iso(-q, -q), iso(q, -q), iso(q, q), iso(-q, q)], 14) }), inner.firstChild);
      }
      if (e.badge) { // small round status badge on the top right corner
        const bg = svg('g', { class: `badge tone-${e.badge.tone || 'red'}`, transform: `translate(${geo.box[2] - 9} ${geo.box[1] + 9})` }, inner);
        svg('circle', { r: 9.5 }, bg); iconAt(bg, ICONS, e.badge.icon || 'alert', 0, 0, 11);
      }
      (isFloor(e) ? this.L.floor : this.L.ents).appendChild(rec.g); // re-append keeps painter order
      const [px, py] = iso(...groundOf(e));
      rec.pos = [px, py];
      rec.g.style.transform = `translate(${px}px, ${py}px)`;
      const labelled = e.label && !geo.inLabel;
      rec.labelEl.innerHTML = labelled ? `${e.icon ? icon(e.icon, 11) : ''}<span>${esc(e.label)}</span>` : '';
      rec.labelEl.hidden = !labelled;
      rec.labelEl.classList.toggle('is-zone', e.type === 'zone');
      rec.tagsEl.innerHTML = (e.tags || []).map((t) => `<span class="tag-pill tone-${t.tone || 'paper'}">${t.icon ? icon(t.icon, 11) : ''}<span>${t.text}</span></span>`).join('');
      if (isNew) this.flash(rec, 'is-fresh');
      else if (changed) this.flash(rec, 'is-changed');
    }
    for (const [id, rec] of this.ents) if (!seen.has(id)) this.dropEntity(id, rec);

    // links
    const L = scene.links || {};
    for (const [id, rec] of this.links) if (!L[id]) { rec.path.remove(); rec.labelEl.remove(); this.links.delete(id); }
    for (const [id, l] of Object.entries(L)) {
      const A = this.ents.get(l.from), B = this.ents.get(l.to);
      if (!A || !B) { console.warn(`link ${id}: unknown entity`, l); continue; }
      let rec = this.links.get(id);
      if (!rec) {
        rec = { path: svg('path', {}, this.L.links), labelEl: document.createElement('div') };
        rec.labelEl.className = 'link-label';
        this.overlay.appendChild(rec.labelEl);
        this.links.set(id, rec);
        rec.path.classList.add('is-fresh');
      }
      // Straight by default; via: [[x,y],…] adds rounded bends; shift: px moves a parallel twin sideways.
      const a0 = [A.pos[0] + A.geo.anchor[0], A.pos[1] + A.geo.anchor[1]];
      const b0 = [B.pos[0] + B.geo.anchor[0], B.pos[1] + B.geo.anchor[1]];
      if (l.shift) { const d = Math.hypot(b0[0] - a0[0], b0[1] - a0[1]) || 1, n = [-(b0[1] - a0[1]) / d * l.shift, (b0[0] - a0[0]) / d * l.shift]; for (const p of [a0, b0]) { p[0] += n[0]; p[1] += n[1]; } }
      const via = (l.via || []).map(([x, y]) => iso(x, y));
      const abs = (R) => R.geo.hull.map((p) => [p[0] + R.pos[0], p[1] + R.pos[1]]);
      const first = exitPoint(abs(A), a0, via[0] || b0), last = exitPoint(abs(B), b0, via[via.length - 1] || a0);
      rec.pts = [first, ...via, last];
      rec.path.setAttribute('d', roundLine(rec.pts));
      const tone = l.tone || (l.style === 'infected' || l.style === 'cut' ? 'red' : 'ink');
      rec.path.setAttribute('class', `link link--${l.style || 'solid'} tone-${tone}${rec.path.classList.contains('is-fresh') ? ' is-fresh' : ''}`);
      const heads = l.heads || 'end', mk = `url(#arrow-${['red', 'green', 'blue'].includes(tone) ? tone : 'ink'})`;
      rec.path.removeAttribute('marker-start'); rec.path.removeAttribute('marker-end');
      if (heads === 'end' || heads === 'both') rec.path.setAttribute('marker-end', mk);
      if (heads === 'both') rec.path.setAttribute('marker-start', mk);
      const mark = l.mark || (l.style === 'cut' ? 'x' : null); // round icon sitting on the line
      rec.labelEl.innerHTML = (mark ? `<b class="link-mark tone-${mark === 'x' || mark === 'skull' ? 'red' : l.markTone || 'green'}">${icon(mark, 10)}</b>` : '') + (l.label ? `<span class="tone-${l.labelTone || 'paper'}">${esc(l.label)}</span>` : '');
      rec.labelEl.classList.toggle('is-mark', !!mark && !l.label);
      rec.labelEl.hidden = !l.label && !mark;
      rec.at = l.at ?? 0.5; // wanted label position along the link, 0..1; fit() may slide it to avoid overlaps
    }

    // flows: restart only if they changed
    const nf = JSON.stringify(scene.flows || []);
    if (nf !== this.flowKey) {
      this.flowKey = nf;
      this.clearPackets();
      this.flows = (scene.flows || []).map((f, i) => ({ ...f, path: this.routePath(f.route, f.reverse), next: i * 0.35 }));
    }

    // panel
    const panel = Object.values(ents).find((e) => e.type === 'panel');
    const html = panel ? panelHTML(panel) : '';
    if (html !== this.panelKey) {
      this.panelKey = html;
      this.panel.hidden = !panel;
      if (panel) {
        this.panel.innerHTML = html;
        this.panel.dataset.dock = panel.dock || 'tl';
        this.panel.style.setProperty('--pw', panel.w ? `${panel.w}px` : '');
        this.panel.classList.remove('is-fresh'); void this.panel.offsetWidth; this.panel.classList.add('is-fresh');
      }
    }
    this.fit();
  }

  dropEntity(id, rec) {
    rec.g.classList.add('is-leaving');
    rec.labelEl.remove(); rec.tagsEl.remove();
    this.ents.delete(id);
    setTimeout(() => rec.g.remove(), 250);
  }

  flash(rec, cls) {
    for (const el of [rec.g, rec.labelEl, rec.tagsEl]) { el.classList.remove(cls); void el.getBoundingClientRect(); el.classList.add(cls); }
  }

  // A route is a list of link ids walked in order; '-id' walks that link backwards; reverse=true flips the whole route.
  routePath(route = [], reverse = false) {
    const out = [];
    for (const raw of route) {
      const back = raw[0] === '-', l = this.links.get(back ? raw.slice(1) : raw);
      if (!l) { console.warn(`flow: unknown link ${raw}`); continue; }
      out.push(...(back ? [...l.pts].reverse() : l.pts));
    }
    if (reverse) out.reverse();
    return measure(out);
  }

  pointAt(path, t) {
    let d = t;
    for (let i = 0; i < path.seg.length; i++) {
      if (d <= path.seg[i]) { const f = d / path.seg[i]; const a = path.pts[i], b = path.pts[i + 1]; return [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f]; }
      d -= path.seg[i];
    }
    return path.pts[path.pts.length - 1];
  }

  spawn(f) {
    const g = svg('g', { class: `pkt pkt--${f.kind || 'msg'}` }, this.L.packets);
    if (f.glyph) { // a numbered/lettered record instead of an envelope: glyph '1' or an icon name
      const t = ICONS[f.glyph] ? '' : String(f.glyph), w = Math.max(15, t.length * 6.5 + 8);
      svg('rect', { x: -w / 2, y: -8, width: w, height: 16, rx: 4 }, g);
      if (t) { const e = svg('text', { x: 0, y: 3.8, 'text-anchor': 'middle', class: 'pkt__glyph' }, g); e.textContent = t; } else iconAt(g, ICONS, f.glyph, 0, 0, 11, 'ink');
    } else {
      svg('rect', { x: -9, y: -6.5, width: 18, height: 13, rx: 2.5 }, g);
      if (f.kind === 'attack') iconAt(g, ICONS, 'skull', 0, 0, 10, 'pkt__skull');
      else svg('path', { d: 'M-8.5,-5 L0,1.5 L8.5,-5', class: 'pkt__flap' }, g);
    }
    if (f.caption) {
      const w = String(f.caption).length * 6.1 + 12;
      const c = svg('g', { class: 'pkt__cap', transform: 'translate(0,-17)' }, g);
      svg('rect', { x: -w / 2, y: -8, width: w, height: 15, rx: 4 }, c);
      const t = svg('text', { x: 0, y: 3, 'text-anchor': 'middle' }, c);
      t.textContent = f.caption;
    }
    this.packets.push({ f, g, t: 0, dir: 1 });
  }

  clearPackets() { for (const p of this.packets) p.g.remove(); this.packets = []; }

  tick(now) {
    const dt = Math.min(0.05, (now - this.last) / 1000);
    this.last = now;
    if (this.paused) return;
    for (const f of this.flows) {
      if (!f.path.len) continue;
      f.next -= dt;
      if (f.next <= 0) { this.spawn(f); f.next += f.every ?? 2.2; }
    }
    for (const p of [...this.packets]) {
      p.t += dt * SPEED * p.dir;
      const len = p.f.path.len;
      if (p.t >= len && p.f.back && p.dir === 1) p.dir = -1;
      const done = p.dir === 1 ? p.t >= len : p.t <= 0;
      if (done) { p.g.remove(); this.packets.splice(this.packets.indexOf(p), 1); continue; }
      const [x, y] = this.pointAt(p.f.path, Math.max(0, Math.min(len, p.t)));
      p.g.setAttribute('transform', `translate(${x.toFixed(1)},${y.toFixed(1)})`);
    }
  }

  togglePause(v = !this.paused) { this.paused = v; this.host.classList.toggle('is-paused', v); return v; }
  replay() {
    this.clearPackets();
    this.flows.forEach((f, i) => (f.next = i * 0.35));
    for (const rec of this.ents.values()) this.flash(rec, 'is-fresh');
  }

  // Fit the scene into the host, leaving room for the metric chips (top), legend (bottom) and a docked panel.
  fit() {
    const W = this.host.clientWidth, H = this.host.clientHeight;
    if (!W || !H) return;
    const pad = { t: 70, b: 40, l: 24, r: 24 };
    // Narrow stage (phone / stacked layout): the panel cannot sit beside the diagram, so it docks
    // full-width above the legend and the diagram is fitted into the space above it.
    const narrow = W < 560; // below this a 290px side panel would leave too little room
    this.host.classList.toggle('is-narrow', narrow);
    // Chips may wrap to several rows on a narrow stage: keep the diagram below them.
    const chips = this.host.querySelector('.chips');
    if (chips && chips.offsetHeight) pad.t = Math.max(pad.t, chips.offsetTop + chips.offsetHeight + 12);
    const legend = this.host.querySelector('.legend');
    const legendH = legend ? legend.offsetHeight : 0;
    if (legendH) pad.b = Math.max(pad.b, legendH + 22);
    this.panel.style.bottom = narrow ? `${legendH + 18}px` : '';
    // Labels and tags are HTML with a fixed pixel size, so their world-space extent depends on the zoom.
    const labels = [];
    for (const r of this.ents.values()) {
      if (!r.labelEl.hidden) labels.push([r.pos[0] + r.geo.label[0], r.pos[1] + r.geo.label[1], r.labelEl.offsetWidth / 2, 0, r.labelEl.offsetHeight]);
      if (r.tagsEl.childElementCount) labels.push([r.pos[0] + r.geo.tags[0], r.pos[1] + r.geo.tags[1], r.tagsEl.offsetWidth / 2, r.tagsEl.offsetHeight, 0]);
    }
    const solve = (pad) => {
      let k = 1, b;
      for (let pass = 0; pass < 4; pass++) { // fit → labels at that zoom → refit
        b = [Infinity, Infinity, -Infinity, -Infinity];
        const grow = (x0, y0, x1, y1) => { b = [Math.min(b[0], x0), Math.min(b[1], y0), Math.max(b[2], x1), Math.max(b[3], y1)]; };
        for (const r of this.ents.values()) { const [px, py] = r.pos, bx = r.geo.box; grow(px + bx[0], py + bx[1], px + bx[2], py + bx[3] + 4); }
        for (const l of this.links.values()) for (const [x, y] of l.pts) grow(x, y, x, y);
        for (const [x, y, hw, up, down] of labels) grow(x - hw / k, y - up / k, x + hw / k, y + down / k);
        if (b[0] === Infinity) b = [-100, -60, 100, 60];
        k = Math.max(narrow ? 0.32 : 0.45, Math.min(1.6, (W - pad.l - pad.r) / (b[2] - b[0]), (H - pad.t - pad.b) / (b[3] - b[1])));
      }
      return { k, ox: pad.l + (W - pad.l - pad.r - (b[2] - b[0]) * k) / 2 - b[0] * k, oy: pad.t + (H - pad.t - pad.b - (b[3] - b[1]) * k) / 2 - b[1] * k };
    };
    let best;
    if (this.panel.hidden) best = solve(pad);
    else if (narrow) best = solve({ ...pad, b: Math.max(pad.b, this.panel.offsetHeight + legendH + 30) });
    else {
      // Isometric scenes leave corners empty, so let the panel sit in one when it covers nothing.
      // Try giving up 0…100% of the panel's width or height and keep the largest zoom without overlap.
      const dock = this.panel.dataset.dock || 'tl', pw = this.panel.offsetWidth + 26, ph = this.panel.offsetHeight + 14;
      const px = this.panel.offsetLeft, py = this.panel.offsetTop, rect = [px - 8, py - 8, px + this.panel.offsetWidth + 8, py + this.panel.offsetHeight + 8];
      const side = dock.endsWith('l') ? 'l' : 'r', edge = dock.startsWith('t') ? 't' : 'b';
      const hits = (v) => {
        const over = (x0, y0, x1, y1) => x0 < rect[2] && x1 > rect[0] && y0 < rect[3] && y1 > rect[1];
        for (const r of this.ents.values()) { const bx = r.geo.box; if (over(v.ox + (r.pos[0] + bx[0]) * v.k, v.oy + (r.pos[1] + bx[1]) * v.k, v.ox + (r.pos[0] + bx[2]) * v.k, v.oy + (r.pos[1] + bx[3]) * v.k)) return true; }
        for (const [x, y, hw, up, down] of labels) { const X = v.ox + x * v.k, Y = v.oy + y * v.k; if (over(X - hw, Y - up, X + hw, Y + down)) return true; }
        for (const l of this.links.values()) { const m = measure(l.pts); for (let i = 0; i <= 12; i++) { const [x, y] = this.pointAt(m, (m.len * i) / 12); const X = v.ox + x * v.k, Y = v.oy + y * v.k; if (over(X, Y, X, Y)) return true; } }
        return false;
      };
      for (let i = 0; i <= 10; i++) for (const [key, size] of [[side, pw], [edge, ph]]) {
        const v = solve({ ...pad, [key]: pad[key] + (size * i) / 10 });
        if ((!best || v.k > best.k + 0.005) && !hits(v)) best = v;
      }
      best ||= solve({ ...pad, [side]: pad[side] + pw });
    }
    const { k, ox, oy } = best;
    this.view = { k, ox, oy };
    // keep the floor centred under the scene, snapped to the 28×14 pattern
    const gx = Math.round((W / 2 - ox) / k / 28) * 28, gy = Math.round((H / 2 - oy) / k / 14) * 14, gs = Math.max(1, Math.min(2.4, 1 / k));
    this.grid.setAttribute('transform', `translate(${gx} ${gy}) scale(${gs > 1.5 ? 2 : 1})`);
    this.world.style.transform = `translate(${ox}px, ${oy}px) scale(${k})`;
    // Place names first, then tags, then link labels; whatever comes later steps aside if it would cover
    // something already placed. Only a label with no free spot nearby stays where it was asked to be.
    const placed = [];
    const put = (el, hw, up, down, spots) => {
      const free = ([x, y]) => x - hw > 2 && x + hw < W - 2 && y - up > 2 && y + down < H - 2 && !placed.some((q) => x - hw < q[2] && x + hw > q[0] && y - up < q[3] && y + down > q[1]);
      const spot = spots.find(free), [x, y] = spot || spots[0];
      el.style.visibility = !spot && narrow && el.classList.contains('link-label') ? 'hidden' : ''; // phones: drop a caption rather than cover a name
      if (el.style.visibility) return;
      placed.push([x - hw, y - up, x + hw, y + down]);
      el.style.left = `${x}px`; el.style.top = `${y}px`;
    };
    const px = (x, y) => [ox + x * k, oy + y * k];
    const recs = [...this.ents.values()];
    if (!this.panel.hidden) placed.push([this.panel.offsetLeft, this.panel.offsetTop, this.panel.offsetLeft + this.panel.offsetWidth, this.panel.offsetTop + this.panel.offsetHeight]);
    if (chips && chips.offsetHeight) placed.push([0, 0, chips.offsetLeft + chips.offsetWidth, chips.offsetTop + chips.offsetHeight]);
    for (const r of recs) {
      if (r.labelEl.hidden) continue;
      const [x, y] = px(r.pos[0] + r.geo.label[0], r.pos[1] + r.geo.label[1]), w = r.labelEl.offsetWidth / 2, h = r.labelEl.offsetHeight;
      put(r.labelEl, w, 0, h, [[x, y], [x, y + 8], [x - w * 0.5, y], [x + w * 0.5, y], [x, y + 16], [x - w, y + 4], [x + w, y + 4], [x, y + 26], [x - w * 1.4, y + 8], [x + w * 1.4, y + 8]]);
    }
    for (const r of recs) {
      if (!r.tagsEl.childElementCount) continue;
      const [x, y] = px(r.pos[0] + r.geo.tags[0], r.pos[1] + r.geo.tags[1]), w = r.tagsEl.offsetWidth / 2, h = r.tagsEl.offsetHeight;
      put(r.tagsEl, w, h, 0, [[x, y], [x, y - 10], [x, y - 20], [x + w * 0.5, y], [x - w * 0.5, y], [x + w, y], [x - w, y], [x, y + 14], [x + w * 0.6, y + 16], [x - w * 0.6, y + 16], [x, y + 28]]);
    }
    for (const l of this.links.values()) {
      if (l.labelEl.hidden) continue;
      const m = measure(l.pts), w = l.labelEl.offsetWidth / 2, h = l.labelEl.offsetHeight / 2;
      put(l.labelEl, w, h, h, [l.at, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8].map((t) => px(...this.pointAt(m, t * m.len))));
    }
  }
}
