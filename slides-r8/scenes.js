// Các cảnh isometric cho bộ slide báo cáo đồ án LOLBins (bản r8, 27 rule).
// Đơn vị w, h tính theo điểm trên slide 960x540 để cỡ chữ giữ nguyên.
// Mặt sàn: +x đi sang phải và xuống, +y đi sang phải và lên; (n, n) đi ngang từ trái sang phải.
import { tag, B, F, P, bad, ok } from './tool/engine/kit.js';

const inf = { style: 'infected' };
const watch = { style: 'dashed', tone: 'blue' };
const row = (i, s = 5.8) => [i * s, i * s];
const go = (route, kind = 'msg', at = .5, glyph) => ({ route, kind, at, glyph });
const ev = (route, glyph, at = .5) => ({ route, kind: 'event', glyph: String(glyph), at });
const mal = (x, y, o) => F(x, y, 'mallory', 'Kẻ tấn công', 'skull', o);
const gate = (x, y, o) => P('gate', x, y, 'Detector r8', 'filter', { sign: '27 RULES', ...o });
const snow = { tone: 'blue', icon: 'snowflake' };
const EID = [
  { label: 'EID 1', tone: 'violet' },
  { label: 'EID 3', tone: 'blue' },
  { label: 'EID 7', tone: 'gold' },
  { label: 'EID 11', tone: 'green' },
];

export const SCENES = {
  // Slide 1: Bìa (470x400, không khung)
  bia: {
    w: 470, h: 400,
    entities: {
      ms: B(-3, 2, 'mshta', 'windows', 'orange'),
      ru: B(4, -4, 'rundll32', 'puzzle', 'violet'),
      cam: P('camera', 4, 6, 'Sysmon', 'camera'),
      det: gate(5, 16, { state: 'ok' }),
    },
    links: {
      a: { from: 'ms', to: 'cam', ...watch },
      b: { from: 'ru', to: 'cam', ...watch },
      c: { from: 'cam', to: 'det' },
    },
    flows: [ev(['a', 'c'], 1, .22), ev(['b', 'c'], 7, .25)],
  },

  // Slide 2: Tóm tắt luồng tổng quan (888x222)
  quytrinh: {
    w: 888, h: 222,
    entities: {
      vm: P('monitor', ...row(0), 'Máy Windows', 'windows', { screen: { title: 'Win 10/11', lines: ['mshta', 'rundll32'] } }),
      cam: P('camera', ...row(1), 'Sysmon', 'camera'),
      det: gate(...row(2)),
      al: P('siren', ...row(3), 'Cảnh báo + lý do', 'bell', { on: true }),
      out: B(...row(4), 'chấm độc lập', 'scale', 'green'),
    },
    links: {
      a: { from: 'vm', to: 'cam' },
      b: { from: 'cam', to: 'det' },
      c: { from: 'det', to: 'al', tone: 'red' },
      d: { from: 'al', to: 'out' },
    },
    flows: [ev(['a', 'b'], 1, .2), ev(['a', 'b'], 7, .75), go(['c', 'd'], 'alert', .3, 'bell')],
  },

  // Slide 3: So sánh cách cũ vs LOLBin (435x262 mỗi cảnh)
  'file-la': {
    w: 435, h: 262,
    entities: {
      atk: mal(0, 0),
      pc: P('monitor', 4, 9, 'Máy Windows', 'windows', { screen: { title: 'Windows', lines: ['kiểm chữ ký'] }, tags: [tag('đã chặn', 'green')] }),
      bin: B(9, 15, 'file lạ', 'bug', 'red', { badge: bad }),
    },
    links: { a: { from: 'atk', to: 'pc' }, b: { from: 'pc', to: 'bin', style: 'cut' } },
    flows: [go(['a'], 'attack', .45)],
  },
  lolbin: {
    w: 435, h: 262,
    entities: {
      atk: mal(0, 0),
      pc: P('monitor', 4, 9, 'Máy Windows', 'windows', { screen: { title: 'Windows', lines: ['kiểm chữ ký'] }, tags: [tag('chữ ký hợp lệ', 'amber')] }),
      bin: B(9, 15, 'mshta\nrundll32', 'package', 'blue', { halo: 'red', badge: bad }),
    },
    links: { a: { from: 'atk', to: 'pc', ...inf }, b: { from: 'pc', to: 'bin', ...inf } },
    flows: [go(['a', 'b'], 'attack', .25)],
  },

  // Slide 4: Cơ chế mshta và rundll32 cạnh nhau (435x262 mỗi cảnh)
  'mshta-co-che': {
    w: 435, h: 262,
    entities: {
      hta: P('doc', 0, 0, 'File / URL', 'fileCode', { ext: '.hta', tone: 'orange' }),
      ms: B(3, 8, 'mshta\nscript/COM', 'windows', 'orange'),
      kid: B(6, 16, 'cmd / ps', 'terminal', 'red', { badge: bad }),
    },
    links: { a: { from: 'hta', to: 'ms' }, b: { from: 'ms', to: 'kid', ...inf } },
    flows: [go(['a', 'b'], 'attack', .72)],
  },
  'rundll-co-che': {
    w: 435, h: 262,
    entities: {
      cl: P('window', 0, 0, 'Dòng lệnh', 'terminal', { bar: 'x.dll, #1', barTone: 'amber' }),
      ru: B(3, 8, 'rundll32\nDllMain', 'puzzle', 'violet'),
      fn: B(6, 16, 'hàm thực thi', 'play', 'red', { badge: bad }),
    },
    links: { a: { from: 'cl', to: 'ru' }, b: { from: 'ru', to: 'fn', ...inf } },
    flows: [go(['a', 'b'], 'attack', .72)],
  },

  // Slide 5: Ba mức độ khó (284x212 mỗi cảnh)
  'muc-1-vi-tri': {
    w: 284, h: 212,
    entities: {
      ru: B(0, 0, 'rundll32', 'puzzle', 'violet', { halo: 'red' }),
      dll: P('brick', 2, 10, 'Temp\\x.dll', 'puzzle', { text: 'x.dll', tone: 'red', badge: bad }),
    },
    links: { a: { from: 'ru', to: 'dll', ...inf } },
    flows: [go(['a'], 'attack', .5)],
  },
  'muc-2-script': {
    w: 284, h: 212,
    entities: {
      ms: B(0, 0, 'mshta /\nrundll32', 'windows', 'orange', { halo: 'red' }),
      sc: P('window', 2, 10, 'Script trực tiếp', 'fileCode', { bar: 'javascript:…', barTone: 'red' }),
    },
    links: { a: { from: 'ms', to: 'sc', ...inf } },
    flows: [go(['a'], 'attack', .5)],
  },
  'muc-3-proxy': {
    w: 284, h: 212,
    entities: {
      ru: B(0, 0, 'rundll32', 'puzzle', 'violet', { halo: 'red' }),
      dll: P('brick', 1.7, 5.2, 'url.dll', 'puzzle', { text: 'url', tone: 'blue', badge: ok }),
      t: P('doc', 3.4, 10.4, 'File .vbs', 'fileCode', { ext: '.vbs', tone: 'red', badge: bad }),
    },
    links: { a: { from: 'ru', to: 'dll' }, b: { from: 'dll', to: 't', ...inf } },
    flows: [go(['a', 'b'], 'attack', .78)],
  },

  // Slide 6: Vòng lab PoC & 8 biến thể (440x396)
  'cay-poc': {
    w: 440, h: 396,
    entities: {
      snap: P('safe', 0, 0, 'Snapshot sạch', 'snowflake', { tone: 'blue' }),
      vm: P('monitor', 0, 12, 'Win11 VM', 'windows', { screen: { title: '26 PoC + 8 VAR', lines: ['marker: calc.exe'] } }),
      log: P('cabinet', 12, 12, 'Log Sysmon', 'database', { drawers: EID }),
      det: gate(12, 0, { state: 'alert', tags: [tag('8/8 biến thể', 'green')] }),
    },
    links: {
      a: { from: 'snap', to: 'vm' },
      b: { from: 'vm', to: 'log' },
      c: { from: 'log', to: 'det' },
      d: { from: 'det', to: 'snap' },
    },
    flows: [ev(['a', 'b'], 1, .72), go(['c', 'd'], 'sealed', .25)],
  },

  // Slide 7: Nối chuỗi sự kiện bằng ProcessGuid (888x222)
  'chuoi-guid': {
    w: 888, h: 222,
    entities: {
      pa: B(...row(0, 6.0), 'WMI /\nOffice', 'terminal', 'stone'),
      lol: B(...row(1, 6.0), 'mshta /\nrundll32', 'windows', 'orange', { tags: [tag('GUID {G1}', 'violet')] }),
      kid: B(...row(2, 6.0), 'cmd / ps', 'terminal', 'red', { tags: [tag('EID 1', 'violet')] }),
      cam: P('camera', ...row(3, 6.0), 'Sysmon', 'camera', { tags: [tag('EID 3·7·11·22', 'blue')] }),
      log: P('cabinet', ...row(4, 6.0), 'Nối cùng GUID', 'database', { drawers: EID }),
    },
    links: {
      a: { from: 'pa', to: 'lol', label: 'cha→con' },
      b: { from: 'lol', to: 'kid', ...inf, label: 'cha→con' },
      c: { from: 'kid', to: 'cam', ...watch },
      d: { from: 'cam', to: 'log' },
    },
    flows: [go(['a', 'b'], 'attack', .2), ev(['c', 'd'], 1, .25), ev(['c', 'd'], 7, .78)],
  },

  // Slide 9: Kỷ luật đánh giá chốt trước (888x222)
  'chot-truoc': {
    w: 888, h: 222,
    entities: {
      det: P('gate', ...row(0), 'Khóa bản r8', 'lock', { sign: 'SHA256', badge: snow }),
      data: P('rack', ...row(1), 'Tải log mới', 'server', { n: 2, tags: [tag('kiểm CRC-32', 'blue')] }),
      pat: B(...row(2), 'gom mẫu\npattern()', 'filter', 'violet'),
      lab: P('doc', ...row(3), 'Khóa nhãn', 'edit', { ext: 'json', tone: 'green', badge: snow }),
      run: B(...row(4), 'chấm\n1 lần', 'scale', 'green'),
    },
    links: {
      a: { from: 'det', to: 'data' },
      b: { from: 'data', to: 'pat' },
      c: { from: 'pat', to: 'lab' },
      d: { from: 'lab', to: 'run' },
    },
    flows: [go(['a', 'b', 'c', 'd'], 'sealed', .12)],
  },

  // Slide 10: Kiến trúc detector r8 (440x396)
  'luong-r8': {
    w: 440, h: 396,
    entities: {
      log: P('cabinet', 0, 0, 'Log Sysmon', 'database', { drawers: EID }),
      join: B(0, 12, 'Chuẩn hóa +\nNối GUID 60s', 'link', 'violet'),
      det: gate(12, 12, { state: 'ok' }),
      al: P('siren', 12, 0, 'Cảnh báo + lý do', 'bell', { on: true, tags: [tag('high/med/low', 'amber')] }),
    },
    links: {
      a: { from: 'log', to: 'join' },
      b: { from: 'join', to: 'det' },
      c: { from: 'det', to: 'al', tone: 'red' },
    },
    flows: [ev(['a', 'b'], 1, .16), go(['c'], 'alert', .48, 'bell')],
  },

  // Slide 11: Tầng low vs cảnh báo thật (435x252 mỗi cảnh)
  'muc-low': {
    w: 435, h: 252,
    entities: {
      who: F(0, 0, 'alice', 'Nhân viên', 'user'),
      ms: B(4, 4, 'mshta', 'windows', 'orange'),
      hta: P('window', 2.2, 10, null, null, { bar: 'http://10.x/app', barTone: 'amber' }),
      det: gate(10.5, 6.5, { tags: [tag('low · chỉ ghi', 'amber')] }),
    },
    links: {
      a: { from: 'who', to: 'ms' },
      b: { from: 'ms', to: 'hta' },
      w: { from: 'ms', to: 'det', ...watch },
    },
    flows: [go(['a', 'b'], 'msg', .25), ev(['w'], 1, .5)],
  },
  'muc-high': {
    w: 435, h: 252,
    entities: {
      who: F(0, 0, 'alice', 'Nhân viên', 'user'),
      ms: B(4, 4, 'mshta', 'windows', 'orange', { halo: 'red' }),
      hta: P('window', 2.2, 10, null, null, { bar: 'http://10.x/app', barTone: 'red' }),
      c: B(-1, 6, 'cmd.exe', 'terminal', 'red', { badge: bad }),
      det: gate(10.5, 6.5, { state: 'alert', tags: [tag('M1+M2 · báo', 'red')] }),
    },
    links: {
      a: { from: 'who', to: 'ms' },
      b: { from: 'ms', to: 'hta' },
      c: { from: 'ms', to: 'c', ...inf },
      w: { from: 'ms', to: 'det', ...watch },
    },
    flows: [go(['a', 'c'], 'attack', .75), ev(['w'], 1, .5)],
  },

  // Slide 16: Giới hạn gốc rễ — chỉ thấy vỏ hành vi, mù ruột tệp (440x396)
  'gioi-han': {
    w: 440, h: 396,
    entities: {
      hta: P('doc', 0, 0, 'Tệp .hta / .tmp', 'fileCode', { ext: '.hta', tone: 'amber', tags: [tag('ruột bị che', 'amber')] }),
      ms: B(0, 12, 'mshta /\nrundll32', 'windows', 'orange', { tags: [tag('không con/mạng', 'amber')] }),
      cam: P('camera', 12, 12, 'Sysmon', 'camera', { tags: [tag('chỉ thấy vỏ', 'blue')] }),
      det: gate(12, 0, { state: 'alert', tags: [tag('dễ sót / FP', 'red')] }),
    },
    links: {
      a: { from: 'hta', to: 'ms', style: 'dashed' },
      b: { from: 'ms', to: 'cam', ...watch },
      c: { from: 'cam', to: 'det', style: 'dashed' },
    },
    flows: [ev(['b', 'c'], 1, .22)],
  },

  // Slide 17: Kết luận (440x396)
  'ket-r8': {
    w: 440, h: 396,
    entities: {
      log: P('cabinet', 0, 0, 'Telemetry', 'database', { drawers: EID }),
      det: gate(2, 9, { state: 'ok' }),
      an: F(4, 18, 'analyst', 'Chuyên viên SOC', 'search', { tags: [tag('rõ lý do & giới hạn', 'green')] }),
    },
    links: {
      a: { from: 'log', to: 'det' },
      b: { from: 'det', to: 'an', tone: 'green' },
    },
    flows: [ev(['a'], 1, .45), go(['b'], 'alert', .55, 'bell')],
  },

  // Slide 10 (mới): Ba lớp đặc trưng — Tĩnh, Đồ thị, Động (284x212 mỗi cảnh)
  'feat-tinh': {
    w: 284, h: 212,
    entities: {
      cl: P('window', 0, 0, 'CommandLine', 'terminal', { bar: 'dll, export', barTone: 'blue' }),
      pa: B(2.2, 9.6, 'Parser\ntĩnh', 'filter', 'blue', { tags: [tag('EID 1', 'blue')] }),
    },
    links: { a: { from: 'cl', to: 'pa' } },
    flows: [ev(['a'], 1, .48)],
  },
  'feat-dothi': {
    w: 284, h: 212,
    entities: {
      pa: B(0, 0, 'mshta /\nrundll32', 'windows', 'orange', { tags: [tag('GUID {G1}', 'violet')] }),
      ch: B(2.2, 9.6, 'cmd / ps', 'terminal', 'red', { badge: bad }),
    },
    links: { a: { from: 'pa', to: 'ch', ...inf, label: 'cha→con', at: .5 } },
    flows: [go(['a'], 'attack', .24)],
  },
  'feat-dong': {
    w: 284, h: 212,
    entities: {
      lb: B(0, 0, 'LOLBin', 'package', 'violet', { tags: [tag('cùng GUID', 'amber')] }),
      db: P('cabinet', 2.2, 9.6, 'Cửa sổ 60s', 'database', {
        drawers: [
          { label: 'EID 3', tone: 'blue' },
          { label: 'EID 7', tone: 'gold' },
          { label: 'EID 11', tone: 'green' },
          { label: 'EID 22', tone: 'violet' },
        ],
      }),
    },
    links: { a: { from: 'lb', to: 'db', ...watch } },
    flows: [ev(['a'], 7, .5)],
  },

  // Slide 18: Cảm ơn (470x400, không khung)
  hoi: {
    w: 470, h: 400,
    entities: {
      al: F(0, 0, 'alice', 'Người dùng', 'user'),
      det: gate(6, 6, { state: 'ok' }),
      an: F(12, 12, 'analyst', 'Chuyên viên SOC', 'search'),
    },
    links: { a: { from: 'al', to: 'det' }, b: { from: 'det', to: 'an' } },
    flows: [go(['a', 'b'], 'sealed', .25)],
  },
};
