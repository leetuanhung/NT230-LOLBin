// iso.js — projection and small SVG helpers shared by the stage and the drawings.
// World units: x grows toward the lower right of the screen, y toward the upper right.
// 1 unit = 14px across, 7px down/up; z is in pixels.
const NS = 'http://www.w3.org/2000/svg';
export const iso = (x, y, z = 0) => [14 * (x + y), 7 * (x - y) - z];
export const svg = (tag, attrs = {}, parent) => {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
};
const f2 = (n) => +n.toFixed(2);
export const pts = (arr) => arr.map((p) => p.map(f2).join(',')).join(' ');

// Closed polygon with rounded corners (quadratic), the look of every "chunky" shape on the stage.
export function roundPoly(P, r = 8) {
  const n = P.length;
  let d = '';
  for (let i = 0; i < n; i++) {
    const a = P[(i + n - 1) % n], b = P[i], c = P[(i + 1) % n];
    const p = toward(b, a, r), q = toward(b, c, r);
    d += `${i ? 'L' : 'M'}${p.map(f2)} Q${b.map(f2)} ${q.map(f2)} `;
  }
  return d + 'Z';
}
// Open polyline with rounded bends (links with waypoints).
export function roundLine(P, r = 12) {
  let d = `M${P[0].map(f2)}`;
  for (let i = 1; i < P.length - 1; i++) d += ` L${toward(P[i], P[i - 1], r).map(f2)} Q${P[i].map(f2)} ${toward(P[i], P[i + 1], r).map(f2)}`;
  return `${d} L${P[P.length - 1].map(f2)}`;
}
function toward(from, to, r) {
  const dx = to[0] - from[0], dy = to[1] - from[1], l = Math.hypot(dx, dy) || 1, k = Math.min(r, l / 2) / l;
  return [from[0] + dx * k, from[1] + dy * k];
}

// Screen silhouette (hexagon) of an axis-aligned prism.
export const hullOf = (x0, x1, y0, y1, z0, z1) => [iso(x0, y1, z1), iso(x1, y1, z1), iso(x1, y1, z0), iso(x1, y0, z0), iso(x0, y0, z0), iso(x0, y0, z1)];

// Three visible faces: top, left (y = y0) and right (x = x1). Faces take fill classes.
export function prism(g, x0, x1, y0, y1, z0, z1, cls = '') {
  const p = svg('g', { class: `prism ${cls}` }, g);
  svg('polygon', { class: 'f-left', points: pts([iso(x0, y0, z0), iso(x1, y0, z0), iso(x1, y0, z1), iso(x0, y0, z1)]) }, p);
  svg('polygon', { class: 'f-right', points: pts([iso(x1, y0, z0), iso(x1, y1, z0), iso(x1, y1, z1), iso(x1, y0, z1)]) }, p);
  svg('polygon', { class: 'f-top', points: pts([iso(x0, y0, z1), iso(x1, y0, z1), iso(x1, y1, z1), iso(x0, y1, z1)]) }, p);
  return p;
}
// Drawing plane on the right face: local px, x runs along +y, y runs down. Origin = (x, y, z).
export const faceR = (g, x, y, z) => { const [px, py] = iso(x, y, z); return svg('g', { transform: `matrix(1 -0.5 0 1 ${f2(px)} ${f2(py)})` }, g); };
export const shadow = (g, rx = 40, ry = 20, cx = 0, cy = 0) => svg('ellipse', { class: 'shadow', cx, cy, rx, ry }, g);
export const text = (g, x, y, s, cls = '', anchor = 'start') => { const t = svg('text', { x, y, class: cls, 'text-anchor': anchor }, g); t.textContent = s; return t; };
export function iconAt(g, ICONS, name, cx, cy, s, cls = '') {
  if (!ICONS[name]) return null;
  const i = svg('g', { class: `glyph ${cls}`, transform: `translate(${f2(cx - s / 2)} ${f2(cy - s / 2)}) scale(${f2(s / 24)})` }, g);
  i.innerHTML = ICONS[name];
  return i;
}

// Where a ray from inside the hull leaves it: links start and stop at the drawn edge, not at a guess.
export function exitPoint(hull, from, to, gap = 4) {
  const dx = to[0] - from[0], dy = to[1] - from[1], l = Math.hypot(dx, dy) || 1;
  let best = 0;
  for (let i = 0; i < hull.length; i++) {
    const a = hull[i], b = hull[(i + 1) % hull.length];
    const ex = b[0] - a[0], ey = b[1] - a[1], det = dx * ey - dy * ex;
    if (Math.abs(det) < 1e-6) continue;
    const t = ((a[0] - from[0]) * ey - (a[1] - from[1]) * ex) / det;
    const u = ((a[0] - from[0]) * dy - (a[1] - from[1]) * dx) / det;
    if (t > 0 && u >= -1e-6 && u <= 1 + 1e-6) best = Math.max(best, t);
  }
  const t = Math.min(0.49, best + gap / l);
  return [from[0] + dx * t, from[1] + dy * t];
}
