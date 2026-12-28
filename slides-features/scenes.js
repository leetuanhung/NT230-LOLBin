// Cảnh isometric riêng cho bộ slide "Ba lớp đặc trưng phát hiện LOLBins (bản r8)".
// Đơn vị w, h tính theo điểm trên slide 960x540 để nhãn giữ nguyên cỡ chữ thật.
// Mặt sàn: +x đi sang phải-xuống, +y đi sang phải-lên; (n, n) đi ngang từ trái sang phải.
import { tag, B, F, P, bad, ok } from './tool/engine/kit.js';

const inf = { style: 'infected' };
const watch = { style: 'dashed', tone: 'blue' };
const row = (i, s = 5.9) => [i * s, i * s];
const go = (route, kind = 'msg', at = .5, glyph) => ({ route, kind, at, glyph });
const ev = (route, glyph, at = .5) => ({ route, kind: 'event', glyph: String(glyph), at });
const EID4 = [
  { label: 'EID 3', tone: 'blue' },
  { label: 'EID 7', tone: 'gold' },
  { label: 'EID 11', tone: 'green' },
  { label: 'EID 22', tone: 'violet' },
];

export const SCENES = {
  // Slide 1: Bìa (470x400, không khung) — Sysmon → 3 lớp đặc trưng tách thoáng → Detector r8
  'bia-feat': {
    w: 470, h: 400,
    entities: {
      cam: P('camera', 0, 0, 'Sysmon', 'camera'),
      l1: B(0, 12, '1 · Tĩnh\nEID 1', 'filter', 'blue'),
      l2: B(6.5, 6.5, '2 · Đồ thị\nCha–Con', 'branch', 'violet'),
      l3: B(12, 0, '3 · Động\n60 giây', 'clock', 'green'),
      det: P('gate', 13, 13, 'Detector r8', 'shieldCheck', { sign: '27 RULES', state: 'ok' }),
    },
    links: {
      a1: { from: 'cam', to: 'l1', tone: 'blue' },
      a2: { from: 'cam', to: 'l2', tone: 'violet' },
      a3: { from: 'cam', to: 'l3', tone: 'green' },
      b1: { from: 'l1', to: 'det', tone: 'blue' },
      b2: { from: 'l2', to: 'det', tone: 'violet' },
      b3: { from: 'l3', to: 'det', tone: 'green' },
    },
    flows: [
      ev(['a1', 'b1'], 1, .22),
      ev(['a2', 'b2'], 1, .76),
      ev(['a3', 'b3'], 7, .24),
    ],
  },

  // Slide 2: Ba cảnh ngang (284x212 mỗi cảnh) — Tổng quan 3 lớp đặc trưng
  'lop-1-tinh': {
    w: 284, h: 212,
    entities: {
      cl: P('window', 0, 0, 'CommandLine', 'terminal', { bar: 'dll, #24', barTone: 'blue' }),
      pa: B(2.4, 9.6, 'Parser\ntĩnh', 'filter', 'blue', { tags: [tag('EID 1', 'blue')] }),
    },
    links: { a: { from: 'cl', to: 'pa', tone: 'blue' } },
    flows: [ev(['a'], 1, .48)],
  },
  'lop-2-dothi': {
    w: 284, h: 212,
    entities: {
      pa: B(0, 0, 'mshta /\nrundll32', 'windows', 'orange', { tags: [tag('GUID {G1}', 'violet')] }),
      ch: B(2.8, 10.6, 'cmd / ps', 'terminal', 'red', { badge: bad }),
    },
    links: { a: { from: 'pa', to: 'ch', ...inf, label: 'cha→con', at: .56 } },
    flows: [go(['a'], 'attack', .24)],
  },
  'lop-3-dong': {
    w: 284, h: 212,
    entities: {
      lb: B(0, 0, 'LOLBin', 'package', 'violet', { tags: [tag('cùng GUID', 'amber')] }),
      db: P('cabinet', 2.4, 9.6, 'Cửa sổ 60s', 'database', { drawers: EID4 }),
    },
    links: { a: { from: 'lb', to: 'db', ...watch } },
    flows: [ev(['a'], 7, .48)],
  },

  // Slide 3: Lớp 1 · Tĩnh — Chống đổi tên & lọc ngữ cảnh URL/đường dẫn (440x396)
  'tinh-phan-loai': {
    w: 440, h: 396,
    entities: {
      inp: P('doc', 0, 0, 'update.exe', 'fileCode', { ext: '.exe', tone: 'orange', tags: [tag('PE: MSHTA.EXE', 'red')] }),
      pa: B(5, 5, 'Parser\ntĩnh', 'filter', 'blue'),
      okNode: P('window', 5, 16, '127.0.0.1', 'globe', { bar: 'loopback', barTone: 'green', badge: ok, tags: [tag('0 cảnh báo', 'green')] }),
      badNode: P('siren', 15, 5, 'M1 / M6', 'bell', { on: true, tags: [tag('user_writable', 'red')] }),
    },
    links: {
      a: { from: 'inp', to: 'pa', tone: 'blue' },
      b: { from: 'pa', to: 'okNode', tone: 'green' },
      c: { from: 'pa', to: 'badNode', ...inf },
    },
    flows: [
      ev(['a'], 1, .48),
      go(['b'], 'sealed', .50),
      go(['c'], 'attack', .50),
    ],
  },

  // Slide 6: Lớp 2 · Đồ thị — Nối cây Cha–Con qua ProcessGuid (888x222)
  'dothi-cay': {
    w: 888, h: 222,
    entities: {
      pa: B(...row(0, 5.9), 'WINWORD\nWmiPrvSE', 'fileCode', 'stone', { tags: [tag('GUID {W1}', 'blue')] }),
      lb: B(...row(1, 5.9), 'mshta /\nrundll32', 'windows', 'orange', { tags: [tag('GUID {G1}', 'violet')] }),
      ch: B(...row(2, 5.9), 'cmd.exe\nwhoami', 'terminal', 'red', { badge: bad, tags: [tag('Parent {G1}', 'violet')] }),
      ram: P('cabinet', ...row(3, 5.9), 'Bảng GUID', 'database', {
        drawers: [
          { label: 'procs', tone: 'blue' },
          { label: 'children', tone: 'violet' },
        ],
      }),
      det: P('gate', ...row(4, 5.9), 'Xác thực cây', 'shieldCheck', { sign: 'VERIFIED', state: 'alert', tags: [tag('ipconfig → low', 'green')] }),
    },
    links: {
      a: { from: 'pa', to: 'lb' },
      b: { from: 'lb', to: 'ch', ...inf, label: 'cha→con', at: .5 },
      c: { from: 'ch', to: 'ram', ...watch },
      d: { from: 'ram', to: 'det', tone: 'red' },
    },
    flows: [
      go(['a', 'b'], 'attack', .2),
      ev(['c', 'd'], 1, .28),
    ],
  },

  // Slide 7: Lớp 3 · Động — So sánh EID 1 đơn lẻ vs Nối 60 giây theo GUID (435x262 mỗi cảnh)
  'dong-tach-roi': {
    w: 435, h: 262,
    entities: {
      lb: B(0, 0, 'rundll32\n(no args)', 'puzzle', 'violet', { tags: [tag('chỉ EID 1', 'amber')] }),
      cam: P('camera', 3.4, 9.2, 'Sysmon', 'camera'),
      det: P('gate', 6.8, 18.4, 'Thiếu ngữ cảnh', 'filter', { sign: 'EID 1', tags: [tag('thiếu mạng / DLL', 'amber')] }),
    },
    links: {
      a: { from: 'lb', to: 'cam', ...watch },
      b: { from: 'cam', to: 'det', style: 'dashed' },
    },
    flows: [ev(['a', 'b'], 1, .25)],
  },
  'dong-noi-guid': {
    w: 435, h: 262,
    entities: {
      lb: B(0, 0, 'rundll32\n{N1}', 'puzzle', 'violet', { halo: 'red' }),
      ram: P('cabinet', 3.4, 9.2, '5 dict · 60s', 'database', { drawers: EID4, tags: [tag('cùng GUID', 'green')] }),
      det: P('gate', 6.8, 18.4, 'R2 · R12 · M8', 'shieldCheck', { sign: 'MULTI-EID', state: 'alert', tags: [tag('bắt & hạ FP', 'green')] }),
    },
    links: {
      a: { from: 'lb', to: 'ram', ...inf },
      b: { from: 'ram', to: 'det', tone: 'green' },
    },
    flows: [
      ev(['a', 'b'], 3, .22),
      ev(['a', 'b'], 7, .82),
    ],
  },

  // Slide 9: Cơ chế phân bậc low / medium / high trên từng rule (888x222)
  'muc-canh-bao': {
    w: 888, h: 222,
    entities: {
      lo: P('cabinet', ...row(0, 6.8), 'low_signals', 'database', {
        drawers: [{ label: 'LOW · 0', tone: 'blue' }],
        tags: [tag('ngoại lệ sạch', 'blue')],
      }),
      mid: B(...row(1, 6.8), 'Khớp rule\n(medium)', 'filter', 'amber', {
        tags: [tag('mặc định', 'amber')],
      }),
      hi: B(...row(2, 6.8), 'Bằng chứng\nmạnh (high)', 'alert', 'red', {
        badge: bad,
        tags: [tag('ưu tiên cao', 'red')],
      }),
      out: P('siren', ...row(3, 6.8), 'alerts JSON', 'bell', {
        on: true,
        tags: [tag('med + high', 'red')],
      }),
    },
    links: {
      down: { from: 'mid', to: 'lo', style: 'dashed', tone: 'blue', label: 'hạ low', at: .45 },
      up: { from: 'mid', to: 'hi', ...inf, label: 'nâng high', at: .5 },
      emit: { from: 'hi', to: 'out', tone: 'red', label: 'xuất báo', at: .42 },
    },
    flows: [
      go(['down'], 'sealed', .84),
      go(['up', 'emit'], 'attack', .90),
    ],
  },
};
