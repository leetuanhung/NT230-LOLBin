// props.js — every drawing on the stage. Each function draws at the ground point (0,0) and returns
//   { cls, hull, label:[x,y], tags:[x,y], anchor:[x,y] }
// hull = screen outline; the stage uses it to fit the view, clip links and place badges.
import { iso, svg, pts, roundPoly, hullOf, prism, faceR, shadow, text, iconAt } from './iso.js';
import { ICONS } from './icons.js';

const WHO_TONE = { alice: 'teal', bob: 'orange', eve: 'violet', mallory: 'red', carol: 'green', analyst: 'blue', admin: 'olive', neutral: 'slate', bot: 'cyan' };
const bounds = (h) => [Math.min(...h.map((p) => p[0])), Math.min(...h.map((p) => p[1])), Math.max(...h.map((p) => p[0])), Math.max(...h.map((p) => p[1]))];
const done = (cls, hull, extra = {}) => { const b = bounds(hull); return { cls, hull, anchor: [(b[0] + b[2]) / 2, (b[1] + b[3]) / 2], label: [0, b[3] + 7], tags: [(b[0] + b[2]) / 2, b[1] - 7], ...extra }; };

// ---------- figures ----------
export function figure(g, e) {
  const hood = e.who === 'mallory';
  svg('path', { class: 'puck-side', d: 'M-19,0 v6 a19,9.5 0 0 0 38,0 v-6 z' }, g);
  svg('ellipse', { class: 'puck-top', cx: 0, cy: 0, rx: 19, ry: 9.5 }, g);
  if (e.who === 'bot') {
    svg('path', { class: 'ol metal', d: 'M-9,-8 q-2,-16 9,-17 q11,1 9,17 q-9,6 -18,0z' }, g);
    svg('path', { class: 'ol-line', d: 'M0,-50 v-7' }, g); svg('circle', { class: 'ol fill-deep', cx: 0, cy: -59, r: 3 }, g);
    svg('rect', { class: 'ol metal', x: -13, y: -50, width: 26, height: 22, rx: 8 }, g);
    svg('rect', { class: 'screen-dark', x: -9, y: -45, width: 18, height: 11, rx: 4.5 }, g);
    svg('path', { class: 'glow-line', d: 'M-5,-41 v4 M5,-41 v4' }, g);
  } else {
    svg('path', { class: 'ol trousers', d: 'M-7.5,-15 h15 l-1,14 q-3,1.6 -5.5,0 l-1,-9 l-1,9 q-2.5,1.6 -5.5,0z' }, g);
    svg('path', { class: 'arm-o', d: 'M-9,-32 q-5,8 -3.5,15 M9,-32 q5,8 3.5,15' }, g);
    svg('path', { class: hood ? 'arm hoodie-s' : 'arm', d: 'M-9,-32 q-5,8 -3.5,15 M9,-32 q5,8 3.5,15' }, g);
    svg('path', { class: `ol ${hood ? 'hoodie' : 'fill-deep'}`, d: 'M-10.5,-12.5 L-9.5,-31 q.5,-6 7,-6 h5 q6.5,0 7,6 L10.5,-12.5 q-10.5,4 -21,0z' }, g);
    if (hood) {
      svg('path', { class: 'hood-line', d: 'M-6,-22 h12 l2,6 h-16z M-3,-35 v6 M3,-35 v6' }, g);
      svg('path', { class: 'ol hoodie', d: 'M0,-60 q13,1 12.5,15 q0,9 -5,12 h-15 q-5,-3 -5,-12 q-.5,-14 12.5,-15z' }, g);
      svg('path', { class: 'face-dark', d: 'M0,-54 q8,1 8,9.5 q0,8 -8,9 q-8,-1 -8,-9 q0,-8.500 8,-9.500z' }, g);
      svg('path', { class: 'eyes-bad', d: 'M-5.5,-45 l4,1.500 M5.5,-45 l-4,1.500' }, g);
    } else {
      const long = e.who === 'alice' || e.who === 'carol' || e.who === 'eve';
      if (long) svg('path', { class: 'ol hair', d: 'M2,-56 q14,0 12,14 q0,8 -5,9 q-3,-2 -2,-9z' }, g);
      svg('circle', { class: `ol ${['bob', 'admin'].includes(e.who) ? 'skin-2' : 'skin'}`, cx: 0, cy: -45, r: 10 }, g);
      svg('path', { class: 'ol hair', d: long ? 'M-10.3,-43 q-2,-14 10.500,-14 q12.500,0 10.300,14 q-2.500,-7 -9,-8 q-6,4.500 -11.800,8z' : 'M-10.4,-46 q-.6,-11 10.400,-11 q11,0 10.400,11 q-3,-4.500 -10.400,-4.500 q-7.400,0 -10.400,4.500z' }, g);
      svg('path', { class: 'eyes', d: 'M-3.8,-44.5 v1.800 M3.8,-44.5 v1.800' }, g);
      if (e.who === 'analyst') svg('path', { class: 'ol-thin', d: 'M-7,-44 a3.200,3.200 0 1 0 6.400,0 a3.200,3.200 0 1 0 -6.400,0 M.600,-44 a3.200,3.200 0 1 0 6.400,0 a3.200,3.200 0 1 0 -6.400,0' }, g);
      if (e.who === 'eve') svg('path', { class: 'headset', d: 'M-10.500,-47 a10.500,11 0 0 1 21,0 M-10.500,-47 v5 M10.500,-47 v5' }, g);
      if (e.who === 'neutral') svg('path', { class: 'badge-line', d: 'M3,-27 h4 v4 h-4z' }, g);
    }
  }
  const hull = [[-15, -60], [15, -60], [20, -4], [20, 8], [0, 16], [-20, 8], [-20, -4]];
  return done(`ent--figure tone-${e.tone || WHO_TONE[e.who] || 'slate'}`, hull, { anchor: [0, -6] });
}

// ---------- block: the chunky rounded hexagon with its name printed on the face ----------
const wrap = (s) => {
  if (s.includes('\n')) return s.split('\n');
  if (s.length <= 10 || !s.includes(' ')) return [s];
  const w = s.split(' '); let best = 1, diff = 1e9;
  for (let i = 1; i < w.length; i++) { const d = Math.abs(w.slice(0, i).join(' ').length - w.slice(i).join(' ').length); if (d < diff) { diff = d; best = i; } }
  return [w.slice(0, best).join(' '), w.slice(best).join(' ')];
};
export function block(g, e) {
  const lines = e.label ? wrap(String(e.label)) : [];
  const longest = Math.max(0, ...lines.map((l) => l.length));
  const a = e.s ? e.s / 2 : Math.max(1.75, (longest * 6.7 + 18) / 56), h = e.h ?? (lines.length > 1 ? 26 : 22);
  const H = hullOf(-a, a, -a, a, 0, h), d = roundPoly(H, 13);
  svg('ellipse', { class: 'shadow', cx: 0, cy: 8, rx: 27 * a, ry: 13.5 * a }, g);
  svg('path', { class: 'b-side', d }, g);
  const id = `bc${Math.round(a * 100)}-${h}`;
  const cp = svg('clipPath', { id }, svg('defs', {}, g)); svg('path', { d }, cp);
  const c = svg('g', { 'clip-path': `url(#${id})` }, g);
  svg('polygon', { class: 'b-right', points: pts([iso(a, -a, 0), iso(a, a, 0), iso(a, a, h), iso(a, -a, h)]) }, c);
  svg('polygon', { class: 'b-top', points: pts([iso(-a, -a, h), iso(a, -a, h), iso(a, a, h), iso(-a, a, h)]) }, c);
  svg('path', { class: 'b-edge', d: `M${iso(-a, -a, h)} L${iso(a, -a, h)} L${iso(a, a, h)} M${iso(a, -a, h)} L${iso(a, -a, 0)}` }, c);
  svg('path', { class: 'b-line', d }, g);
  const mid = -h / 2, ic = e.icon && ICONS[e.icon];
  const th = lines.length * 12.5, ih = ic ? 18 : 0, top = mid - (th + ih) / 2;
  if (ic) iconAt(g, ICONS, e.icon, 0, top + 8, 15, 'ink');
  lines.forEach((l, i) => text(g, 0, top + ih + 10 + i * 12.5, l, 'b-text', 'middle'));
  return done(`ent--block tone-${e.tone || 'stone'}`, H, { inLabel: true, label: [0, 14 * a + 8] });
}

// ---------- plain iso box (kept for older lessons) ----------
export function box(g, e) {
  const a = (e.s ?? 4) / 2, h = e.h ?? 26;
  shadow(g, 26 * a, 13 * a, 0, 5);
  prism(g, -a, a, -a, a, 0, h, 'fill-face');
  if (e.glyph) { const s = Math.min(18, h * 0.62, 11 * a); iconAt(faceR(g, a, 0, h / 2), ICONS, e.glyph, 0, 0, s, 'ink'); }
  return done(`ent--box tone-${e.tone || 'slate'}`, hullOf(-a, a, -a, a, 0, h));
}

export function zone(g, e) {
  const c = iso((e.x0 + e.x1) / 2, (e.y0 + e.y1) / 2);
  const P = [[e.x0, e.y0], [e.x1, e.y0], [e.x1, e.y1], [e.x0, e.y1]].map(([x, y]) => { const p = iso(x, y); return [p[0] - c[0], p[1] - c[1]]; });
  svg('path', { class: 'zone', d: roundPoly(P, 14) }, g);
  const at = { front: P[1], left: P[0], right: P[2], back: P[3] }[e.labelAt || 'front'];
  return done(`ent--zone tone-${e.tone || 'sand'}`, P, { label: [at[0], at[1] + (e.labelAt === 'back' ? -24 : 8)] });
}

export function rings(g, e) {
  const r = e.r ?? 5, rx = 28 * r * 0.72, ry = rx / 2;
  svg('ellipse', { class: 'ring-fill', cx: 0, cy: 0, rx, ry }, g);
  for (const k of [0.42, 0.7]) svg('ellipse', { class: 'ring-line', cx: 0, cy: 0, rx: rx * k, ry: ry * k }, g);
  svg('ellipse', { class: 'ring-line ring-wave', cx: 0, cy: 0, rx, ry }, g);
  return done(`ent--rings tone-${e.tone || 'teal'}`, [[-rx, 0], [0, -ry], [rx, 0], [0, ry]]);
}

// ---------- props: prop:'<kind>' ----------
const P = {
  // Desktop monitor. screen: { title, lines:[…], icon, tone: dark|blue|red|green|light }
  monitor(g, e) {
    const s = e.screen || {}, w = 6.2, z0 = 18, z1 = 76;
    shadow(g, 52, 24, -2, 2);
    prism(g, -1.3, 1.3, -1.4, 1.4, 0, 3, 'metal'); prism(g, -.3, .3, -.4, .4, 3, z0 + 2, 'metal');
    prism(g, -.35, .35, -w / 2, w / 2, z0, z1, 'case');
    const f = faceR(g, .35, -w / 2, z1), W = w * 14;
    svg('rect', { class: `scr scr--${s.tone || 'dark'}`, x: 3.5, y: 3.5, width: W - 7, height: z1 - z0 - 8, rx: 2 }, f);
    screenText(f, s, W, z1 - z0 - 1);
    return hullOf(-.35, .35, -w / 2, w / 2, 0, z1);
  },
  // App or browser window floating upright. bar = text in the address/title bar, barTone = red|green|amber
  window(g, e) {
    const w = e.w ?? 7, z0 = 6, z1 = e.zh ?? 80, W = w * 14;
    shadow(g, 8 * w, 4 * w, 0, 2);
    prism(g, -.3, .3, -w / 2, w / 2, z0, z1, 'paper');
    const f = faceR(g, .3, -w / 2, z1);
    svg('path', { class: 'ol-thin', d: `M0,12 H${W}` }, f);
    ['red', 'amber', 'green'].forEach((t, i) => svg('circle', { class: `dot tone-${t}`, cx: 7 + i * 6, cy: 6.500, r: 1.900 }, f));
    if (e.bar) { svg('rect', { class: `bar tone-${e.barTone || 'paper'}`, x: 6, y: 16, width: W - 12, height: 12, rx: 6 }, f); text(f, 12, 24.8, e.bar, 'p-text', 'start'); }
    (e.lines || []).slice(0, 4).forEach((l, i) => text(f, 8, (e.bar ? 39 : 25) + i * 10, l, 'p-text', 'start'));
    if (!e.lines) { for (let i = 0; i < 3; i++) svg('rect', { class: i === 2 ? 'ph ph--btn' : 'ph', x: i === 2 ? W - 34 : 8, y: 35 + i * 11, width: i === 2 ? 26 : W - 18 - i * 18, height: 6, rx: 2 }, f); }
    return hullOf(-.3, .3, -w / 2, w / 2, z0 - 4, z1);
  },
  // Sheet of paper with a folded corner and an extension badge. ext: '.hta'
  doc(g, e) {
    const w = 3, W = 42, H = 54;
    shadow(g, 26, 12, 0, 1);
    const f = faceR(g, 0, -w / 2, H + 3);
    svg('path', { class: 'ol paper-2', d: `M-3,3 V${H + 1} H${W - 3} V${H - 2}` }, f);
    svg('path', { class: 'ol paper-f', d: `M0,0 H${W - 12} L${W},12 V${H} H0z` }, f);
    svg('path', { class: 'ol paper-2', d: `M${W - 12},0 V12 H${W}z` }, f);
    [12, 19, 26].forEach((y, i) => svg('rect', { class: 'ph', x: 6, y, width: [18, 28, 22][i], height: 3, rx: 1.500 }, f));
    svg('rect', { class: 'ol fill-soft', x: 5, y: 34, width: W - 10, height: 13, rx: 3 }, f);
    text(f, W / 2, 43.500, e.ext || '', 'p-text b', 'middle');
    return hullOf(-.2, 0, -w / 2, w / 2, 0, H + 3);
  },
  // Server cabinets. n = how many stand side by side
  rack(g, e) {
    const n = e.n ?? 1, w = 2.3, z = e.zh ?? 58, y0 = (-n * w) / 2;
    shadow(g, 30 + n * 14, 15 + n * 6, 0, 4);
    for (let i = n - 1; i >= 0; i--) {
      prism(g, -1.3, 1.3, y0 + i * w, y0 + (i + 1) * w, 0, z, 'case');
      const f = faceR(g, 1.3, y0 + i * w, z);
      for (let y = 7; y < z - 5; y += 9) { svg('rect', { class: 'slot', x: 4, y, width: w * 14 - 8, height: 5.500, rx: 1 }, f); svg('circle', { class: `led ${(y + i) % 2 ? '' : 'led--slow'}`, cx: w * 14 - 8, cy: y + 2.800, r: 1.200 }, f); }
    }
    return hullOf(-1.3, 1.3, y0, -y0, 0, z);
  },
  // Office building
  tower(g, e) {
    const a = 1.8, z = e.zh ?? 78;
    shadow(g, 46, 22, 0, 4); prism(g, -a, a, -a, a, 0, z, 'metal');
    const L = iso(-a, -a, z), l = svg('g', { transform: `matrix(1 0.5 0 1 ${L})` }, g), f = faceR(g, a, -a, z);
    for (let r = 0; r * 12 + 18 < z; r++) for (let c = 0; c < 4; c++) for (const face of [l, f]) svg('rect', { class: (r * 3 + c * 5) % 7 < 5 ? 'win win--on' : 'win', x: 5 + c * 11, y: 8 + r * 12, width: 7, height: 6.500, rx: 1 }, face);
    return hullOf(-a, a, -a, a, 0, z);
  },
  // Database / store cylinder
  store(g, e) {
    const r = 27, ry = 13.500, z = e.zh ?? 46;
    shadow(g, 38, 18, 0, 4);
    svg('path', { class: 'ol fill-soft', d: `M${-r},${-z} V0 a${r},${ry} 0 0 0 ${2 * r},0 V${-z}z` }, g);
    svg('path', { class: 'shade', d: `M6,${-z + ry} V${ry} a${r},${ry} 0 0 0 ${r - 6},${-ry} V${-z}z` }, g);
    for (const k of [1 / 3, 2 / 3]) svg('path', { class: 'ol-thin', d: `M${-r},${-z * k} a${r},${ry} 0 0 0 ${2 * r},0` }, g);
    svg('ellipse', { class: 'ol fill-lid', cx: 0, cy: -z, rx: r, ry }, g);
    return [[-r, -z], [0, -z - ry], [r, -z], [r, 0], [0, ry], [-r, 0]];
  },
  // Filing cabinet: one drawer per entry. drawers: [{ label, tone, open }]
  cabinet(g, e) {
    const D = e.drawers || [{ label: '' }], dz = 19, z = D.length * dz + 4, w = 4, a = 1.500;
    shadow(g, 46, 22, 0, 4); prism(g, -a, a, -w / 2, w / 2, 0, z, 'metal');
    [...D].reverse().forEach((d, j) => {
      const i = D.length - 1 - j, zt = z - 2 - i * dz, out = d.open ? a + 1.300 : a + .18;
      prism(g, a, out, -w / 2 + .2, w / 2 - .2, zt - dz + 3, zt, `fill-face tone-${d.tone || 'stone'}`);
      const f = faceR(g, out, -w / 2 + .2, zt);
      svg('rect', { class: 'ol-thin paper-f', x: 6, y: 3, width: w * 14 - 18, height: 10, rx: 1.500 }, f);
      text(f, (w * 14 - 6) / 2, 10.700, d.label || '', 'p-text b', 'middle');
    });
    return hullOf(-a, a + .3, -w / 2, w / 2, 0, z);
  },
  // Walk-through scanner; traffic along y passes between the posts. state: idle|ok|alert
  gate(g, e) {
    const s = { ok: 'green', alert: 'red' }[e.state] || 'slate', a = 2.700, z = 72;
    shadow(g, 46, 22, 0, 2);
    prism(g, -a, -a + .9, -.7, .7, 0, z, `fill-face tone-${s}`);
    svg('polygon', { class: `beam tone-${s}`, points: pts([iso(-a + .9, 0, 4), iso(a - .9, 0, 4), iso(a - .9, 0, z - 12), iso(-a + .9, 0, z - 12)]) }, g);
    prism(g, a - .9, a, -.7, .7, 0, z, `fill-face tone-${s}`);
    prism(g, -a, a, -.7, .7, z - 12, z + 4, `fill-face tone-${s}`);
    const [px, py] = iso(-a, -.7, z + 4), f = svg('g', { transform: `matrix(1 0.5 0 1 ${px} ${py})` }, g);
    text(f, a * 14, 11.500, e.sign || 'SCAN', 'p-text b', 'middle');
    return hullOf(-a, a, -.7, .7, 0, z + 4);
  },
  // Security camera on a post. rec: true blinks
  camera(g, e) {
    shadow(g, 24, 12, 0, 2);
    prism(g, -.9, .9, -.9, .9, 0, 4, 'metal'); prism(g, -.22, .22, -.22, .22, 4, 50, 'metal');
    prism(g, -.8, .8, -1.700, 1.500, 48, 68, 'paper');
    const [cx, cy] = iso(.8, -.7, 58);
    svg('ellipse', { class: 'ol screen-dark', cx, cy, rx: 7, ry: 8 }, g); svg('ellipse', { class: 'lens', cx: cx + 1, cy: cy - 1, rx: 3.200, ry: 3.800 }, g);
    const [lx, ly] = iso(.8, .9, 61); svg('circle', { class: e.rec === false ? 'led led--off' : 'led led--rec', cx: lx, cy: ly, r: 2.200 }, g);
    return hullOf(-.9, .9, -1.700, 1.500, 0, 68);
  },
  // Toy brick = DLL / module / library. text on its side
  brick(g, e) {
    const a = 1.500, w = e.w ?? 4.600, z = 24;
    shadow(g, 46, 20, 0, 4); prism(g, -a, a, -w / 2, w / 2, 0, z, 'fill-face');
    for (const x of [-.75, .75]) for (let y = w / 2 - .9; y > -w / 2 + .3; y -= 1.400) { const [cx, cy] = iso(x, y, z); svg('path', { class: 'ol fill-soft', d: `M${cx - 8},${cy} v-5 a8,4 0 0 1 16,0 v5 a8,4 0 0 1 -16,0z` }, g); svg('ellipse', { class: 'ol fill-lid', cx, cy: cy - 5, rx: 8, ry: 4 }, g); }
    text(faceR(g, a, 0, z / 2), 0, 3, e.text || '', 'p-text b', 'middle');
    return hullOf(-a, a, -w / 2, w / 2, 0, z + 6);
  },
  // Warning light. on: true flashes and radiates
  siren(g, e) {
    if (e.on) for (const r of [26, 38]) svg('ellipse', { class: 'ring-line ring-wave', cx: 0, cy: 0, rx: r * 1.300, ry: r * .65 }, g);
    shadow(g, 30, 14, 0, 3); prism(g, -1.200, 1.200, -1.200, 1.200, 0, 14, 'case');
    svg('path', { class: `ol ${e.on ? 'dome-on' : 'dome'}`, d: 'M-13,-15 V-30 a13,13 0 0 1 26,0 V-15 a13,6.500 0 0 1 -26,0z' }, g);
    svg('path', { class: 'shine', d: 'M-7,-20 V-30 a7,7 0 0 1 4,-6.500' }, g);
    if (e.on) svg('path', { class: 'rays', d: 'M-20,-34 l-9,-4 M20,-34 l9,-4 M-12,-46 l-5,-8 M12,-46 l5,-8 M0,-50 v-9' }, g);
    return [[-17, -44], [17, -44], [18, 0], [0, 17], [-18, 0]];
  },
  // Vault: data set aside, secrets, frozen versions. sealed: true shows a lock
  safe(g, e) {
    const a = 2, z = 54;
    shadow(g, 46, 22, 0, 4); prism(g, -a, a, -a, a, 0, z, 'fill-face');
    const f = faceR(g, a, -a, z);
    svg('rect', { class: 'ol fill-lid', x: 6, y: 6, width: 44, height: 42, rx: 4 }, f);
    svg('circle', { class: 'ol metal', cx: 28, cy: 27, r: 11 }, f);
    if (e.sealed === false) svg('path', { class: 'ol-line', d: 'M28,19 v16 M20,27 h16' }, f); else iconAt(f, ICONS, 'lock', 28, 26, 12, 'ink');
    return hullOf(-a, a, -a, a, 0, z);
  },
};
function screenText(f, s, W, H) {
  const T = s.title ? 1 : 0, c = `s-text s-text--${s.tone || 'dark'}`;
  if (s.icon) iconAt(f, ICONS, s.icon, W / 2, 20, 18, c);
  if (T) text(f, s.icon ? W / 2 : 9, s.icon ? 39 : 15, s.title, `${c} b`, s.icon ? 'middle' : 'start');
  (s.lines || []).slice(0, 4).forEach((l, i) => text(f, s.icon ? W / 2 : 9, (s.icon ? 48 : T ? 26 : 16) + i * 9, l, c, s.icon ? 'middle' : 'start'));
}
export function prop(g, e) {
  const draw = P[e.prop];
  if (!draw) { console.warn(`unknown prop "${e.prop}"`); return box(g, e); }
  return done(`ent--prop prop--${e.prop} tone-${e.tone || 'stone'}`, draw(g, e));
}
export const PROPS = Object.keys(P);
export const DRAW = { figure, block, box, zone, rings, prop };
