// Small helpers shared by the lessons of this project.
export const tag = (text, tone = 'paper', icon) => ({ text, tone, icon });
export const panel = (title, icon, lines = [], o = {}) => ({ type: 'panel', title, icon, lines, dock: 'br', ...o });
export const term = (s) => `<span class="term">${s}</span>`;
export const B = (x, y, label, icon, tone = 'stone', o = {}) => ({ type: 'block', x, y, label, icon, tone, ...o });
export const F = (x, y, who, label, icon = 'user', o = {}) => ({ type: 'figure', x, y, who, label, icon, ...o });
export const P = (prop, x, y, label, icon, o = {}) => ({ type: 'prop', prop, x, y, label, icon, ...o });
export const bad = { tone: 'red', icon: 'skull' };
export const ok = { tone: 'green', icon: 'check' };
