// Scenes of the PowerPoint deck, drawn by the same engine as the website.
// w and h are in slide points (the slide is 960×540), so labels keep their real size.
import { tag, B, F, P, bad, ok } from '../src/kit.js';

const inf = { style: 'infected' }, watch = { style: 'dashed', tone: 'blue' };
const one = (route, kind = 'msg', at = .5, glyph) => ({ route, kind, at, glyph });
const ev = (route, glyph, at = .5) => ({ route, kind: 'event', glyph: String(glyph), at });
const mal = (x, y, o) => F(x, y, 'mallory', 'Kẻ tấn công', 'skull', o);
const gate = (x, y, o) => P('gate', x, y, 'Detector', 'filter', { sign: 'RULES', ...o });
const row = (i, s = 5.8) => [i * s, i * s];
const EID = [{ label: 'EID 1', tone: 'violet' }, { label: 'EID 3', tone: 'blue' }, { label: 'EID 7', tone: 'gold' }, { label: 'EID 11', tone: 'green' }];
const snow = { tone: 'blue', icon: 'snowflake' };

export const SCENES = {
  bia: { w: 470, h: 400, entities: { ms: B(-4, 2, 'mshta', 'windows', 'orange'), ru: B(5, -5, 'rundll32', 'puzzle', 'violet'), cam: P('camera', 5, 7, 'Sysmon', 'camera'), det: gate(6, 18) },
    links: { a: { from: 'ms', to: 'cam', ...watch }, b: { from: 'ru', to: 'cam', ...watch }, c: { from: 'cam', to: 'det' } }, flows: [ev(['a', 'c'], 1, .22), ev(['b', 'c'], 7, .25)] },

  'file-la': { w: 435, h: 262, entities: { atk: mal(0, 0), pc: P('monitor', 6, 12, 'Máy Windows', 'windows', { screen: { title: 'Windows 11', lines: ['kiểm tra chữ ký'] }, tags: [tag('đã chặn', 'green')] }), bin: B(15, 21, 'file lạ', 'bug', 'red', { badge: bad }) },
    links: { a: { from: 'atk', to: 'pc' }, b: { from: 'pc', to: 'bin', style: 'cut' } }, flows: [one(['a'], 'attack')] },
  lolbin: { w: 435, h: 262, entities: { atk: mal(0, 0), pc: P('monitor', 6, 12, 'Máy Windows', 'windows', { screen: { title: 'Windows 11', lines: ['kiểm tra chữ ký'] }, tags: [tag('chữ ký hợp lệ', 'amber')] }), bin: B(15, 21, 'mshta\nrundll32', 'package', 'blue', { halo: 'red', badge: bad }) },
    links: { a: { from: 'atk', to: 'pc', ...inf }, b: { from: 'pc', to: 'bin', ...inf } }, flows: [one(['a', 'b'], 'attack', .25)] },

  nen: { w: 888, h: 236, entities: { ps: B(...row(0, 6.4), 'powershell', 'terminal', 'stone'), ms: B(...row(1, 6.4), 'mshta', 'windows', 'orange'), cmd: B(...row(2, 6.4), 'cmd', 'terminal', 'red'), cam: P('camera', ...row(3.1, 6.4), 'Sysmon ghi lại', 'camera'), log: P('cabinet', ...row(4.1, 6.4), 'Nhật ký sự kiện', 'database', { drawers: EID }) },
    links: { a: { from: 'ps', to: 'ms', label: 'cha → con' }, b: { from: 'ms', to: 'cmd', label: 'cha → con' }, c: { from: 'cmd', to: 'cam', ...watch }, d: { from: 'cam', to: 'log' } }, flows: [ev(['c', 'd'], 1, .25)] },

  quytrinh: { w: 888, h: 222, entities: { vm: P('monitor', ...row(0), 'Máy ảo cô lập', 'windows', { screen: { title: 'Win11 VM', lines: ['mshta', 'rundll32'] } }), cam: P('camera', ...row(1), 'Sysmon', 'camera'), det: gate(...row(2)), al: P('siren', ...row(3), 'Cảnh báo + lý do', 'bell', { on: true }), out: B(...row(4), 'đánh giá', 'scale', 'green') },
    links: { a: { from: 'vm', to: 'cam' }, b: { from: 'cam', to: 'det' }, c: { from: 'det', to: 'al', tone: 'red' }, d: { from: 'al', to: 'out' } }, flows: [ev(['a', 'b'], 1, .2), ev(['a', 'b'], 7, .75), { route: ['c', 'd'], kind: 'alert', glyph: 'bell', at: .3 }] },

  'mshta-trong': { w: 888, h: 222, entities: { hta: P('doc', ...row(0, 6), 'File hoặc URL', 'fileCode', { ext: '.hta', tone: 'orange' }), ms: B(...row(1, 6), 'mshta.exe', 'windows', 'orange'), eng: B(...row(2, 6), 'MSHTML +\nscript engine', 'cpu', 'blue'), com: B(...row(3, 6), 'đối tượng\nCOM', 'puzzle', 'violet'), kid: B(...row(4, 6), 'tiến trình\ncon', 'terminal', 'red') },
    links: { a: { from: 'hta', to: 'ms', label: '1' }, b: { from: 'ms', to: 'eng', label: '2' }, c: { from: 'eng', to: 'com', label: '3' }, d: { from: 'com', to: 'kid', label: '4' } }, flows: [one(['a', 'b', 'c', 'd'], 'attack', .06)] },

  'cay-mshta': { w: 530, h: 396, entities: { ps: B(0, 0, 'powershell', 'terminal', 'stone'), ms: B(0, 11, 'mshta', 'windows', 'orange', { halo: 'red', badge: bad }), cmd: B(0, 22, 'cmd.exe', 'terminal', 'red', { badge: bad }), calc: B(0, 33, 'calc.exe', 'flask', 'green'), det: gate(17, 14, { state: 'alert', tags: [tag('M2 · high', 'red')] }) },
    links: { a: { from: 'ps', to: 'ms' }, b: { from: 'ms', to: 'cmd', ...inf }, c: { from: 'cmd', to: 'calc', ...inf }, w: { from: 'cmd', to: 'det', ...watch } }, flows: [one(['a', 'b', 'c'], 'attack', .5), ev(['w'], 1)] },

  'rundll-trong': { w: 888, h: 222, entities: { cl: P('window', ...row(0, 6), 'Dòng lệnh', 'terminal', { bar: 'dll,hàm ts', barTone: 'amber' }), ru: B(...row(1, 6), 'rundll32', 'puzzle', 'violet'), dll: P('brick', ...row(2, 6), 'Nạp DLL', 'puzzle', { text: 'DllMain', tone: 'blue' }), tab: P('cabinet', ...row(3, 6), 'Bảng export', 'list', { drawers: [{ label: '#1 Start', tone: 'gold', open: true }, { label: '#2 Open', tone: 'stone' }] }), fn: B(...row(4, 6), 'hàm được\ngọi', 'play', 'red') },
    links: { a: { from: 'cl', to: 'ru', label: '1' }, b: { from: 'ru', to: 'dll', label: '2' }, c: { from: 'dll', to: 'tab', label: '3' }, d: { from: 'tab', to: 'fn', label: '4' } }, flows: [one(['a', 'b', 'c', 'd'], 'attack', .06)] },

  'ru-dll': { w: 284, h: 212, entities: { ru: B(0, 0, 'rundll32', 'puzzle', 'violet', { halo: 'red' }), dll: P('brick', 2, 12, 'Temp\\x.dll', 'puzzle', { text: 'x.dll', tone: 'red', badge: bad }) }, links: { a: { from: 'ru', to: 'dll', ...inf } }, flows: [one(['a'], 'attack')] },
  'ru-script': { w: 284, h: 212, entities: { ru: B(0, 0, 'rundll32', 'puzzle', 'violet', { halo: 'red' }), dll: P('window', 2, 12, 'mshtml.dll', 'fileCode', { bar: 'javascript:…', barTone: 'red' }) }, links: { a: { from: 'ru', to: 'dll', ...inf } }, flows: [one(['a'], 'attack')] },
  'ru-proxy': { w: 284, h: 212, entities: { ru: B(0, 0, 'rundll32', 'puzzle', 'violet', { halo: 'red' }), dll: P('brick', 3, 9, 'url.dll', 'puzzle', { text: 'url', tone: 'blue', badge: ok }), t: P('doc', 6, 18, 'script', 'fileCode', { ext: '.vbs', tone: 'red', badge: bad }) }, links: { a: { from: 'ru', to: 'dll' }, b: { from: 'dll', to: 't', ...inf } }, flows: [one(['a', 'b'], 'attack', .8)] },

  lab: { w: 440, h: 396, entities: { snap: P('safe', 0, 0, 'Snapshot sạch', 'snowflake', { tone: 'blue' }), vm: P('monitor', 0, 18, 'Chạy một PoC', 'windows', { screen: { title: 'Win11 VM', lines: ['PoC → calc.exe'] } }), log: P('cabinet', 18, 18, 'Log Sysmon', 'database', { drawers: EID }), jr: P('doc', 18, 0, 'Nhật ký, nhãn', 'book', { ext: 'json', tone: 'green' }) },
    links: { a: { from: 'snap', to: 'vm', label: 'khôi phục', at: .35 }, b: { from: 'vm', to: 'log', label: 'xuất log', at: .65 }, c: { from: 'log', to: 'jr', label: 'rà soát', at: .45 }, d: { from: 'jr', to: 'snap', label: 'đợt kế' } }, flows: [ev(['a', 'b'], 1, .9), one(['c', 'd'], 'sealed', .1)] },

  evasion: { w: 530, h: 396, entities: { atk: mal(0, 0), ms: B(0, 17, 'mshta', 'windows', 'orange', { halo: 'red' }), cmd: B(0, 33, 'cmd.exe', 'terminal', 'red', { badge: bad }), hta: P('doc', -15, 16, 'đổi tên, thư mục', 'edit', { ext: '.hta', tone: 'amber' }), det: gate(18, 24, { state: 'alert', tags: [tag('M2 vẫn khớp', 'red')] }) },
    links: { a: { from: 'atk', to: 'ms', label: 'đổi tiến trình cha', labelTone: 'amber', at: .62 }, h: { from: 'hta', to: 'ms', tone: 'ink' }, b: { from: 'ms', to: 'cmd', ...inf, label: 'không đổi được', labelTone: 'red' }, w: { from: 'cmd', to: 'det', ...watch } }, flows: [one(['a', 'b'], 'attack', .35), ev(['w'], 1)] },

  kientruc: { w: 888, h: 222, entities: { log: P('cabinet', ...row(0), 'Log Sysmon', 'database', { drawers: EID }), parse: B(...row(1), 'chuẩn hóa', 'terminal', 'blue'), join: B(...row(2), 'nối chuỗi', 'link', 'violet'), rules: P('gate', ...row(3), '26 rule', 'filter', { sign: 'RULES' }), lv: B(...row(4), 'xét mức', 'scale', 'amber'), al: P('siren', ...row(5), 'Cảnh báo', 'bell', { on: true }) },
    links: { a: { from: 'log', to: 'parse' }, b: { from: 'parse', to: 'join' }, c: { from: 'join', to: 'rules' }, d: { from: 'rules', to: 'lv' }, e: { from: 'lv', to: 'al', tone: 'red' } }, flows: [ev(['a', 'b', 'c'], 1, .15), ev(['a', 'b', 'c'], 7, .82), { route: ['d', 'e'], kind: 'alert', glyph: 'bell', at: .25 }] },

  'lop-static': { w: 284, h: 190, entities: { d: P('window', 0, 0, 'Dòng lệnh, đường dẫn', 'terminal', { bar: 'x.dll,Start', barTone: 'amber' }), s: B(3, 13, 'trích\nđặc trưng', 'search', 'blue') }, links: { a: { from: 'd', to: 's' } }, flows: [ev(['a'], 1)] },
  'lop-dynamic': { w: 284, h: 190, entities: { p: B(0, 0, 'tiến trình', 'cpu', 'orange'), n: B(-6, 9, 'mạng', 'globe', 'blue'), d: B(2, 11, 'DLL', 'puzzle', 'gold'), f: B(9, 9, 'file', 'fileCode', 'green') }, links: { a: { from: 'p', to: 'n' }, b: { from: 'p', to: 'd' }, c: { from: 'p', to: 'f' } }, flows: [ev(['a'], 3), ev(['b'], 7), ev(['c'], 11)] },
  'lop-graph': { w: 284, h: 190, entities: { a: B(0, 0, 'excel', 'fileCode', 'green'), b: B(2, 9, 'mshta', 'windows', 'orange'), c: B(4, 18, 'cmd', 'terminal', 'red') }, links: { x: { from: 'a', to: 'b', ...inf }, y: { from: 'b', to: 'c', ...inf } }, flows: [one(['x', 'y'], 'attack', .25)] },

  low: { w: 435, h: 252, entities: { who: F(0, 0, 'alice', 'Nhân viên', 'user'), ms: B(1, 11, 'mshta', 'windows', 'orange'), hta: P('window', 2, 23, null, null, { bar: 'http://10.x/app', barTone: 'amber' }), det: gate(18, 7, { tags: [tag('low · chỉ ghi lại', 'amber')] }) },
    links: { a: { from: 'who', to: 'ms' }, b: { from: 'ms', to: 'hta' }, w: { from: 'ms', to: 'det', ...watch } }, flows: [one(['a', 'b'], 'msg', .25), ev(['w'], 1)] },
  high: { w: 435, h: 252, entities: { who: F(0, 0, 'alice', 'Nhân viên', 'user'), ms: B(1, 11, 'mshta', 'windows', 'orange', { halo: 'red' }), hta: P('window', 2, 23, null, null, { bar: 'http://10.x/app', barTone: 'red' }), c: B(-10, 12, 'cmd.exe', 'terminal', 'red', { badge: bad }), det: gate(18, 7, { state: 'alert', tags: [tag('M1 + M2 · cảnh báo', 'red')] }) },
    links: { a: { from: 'who', to: 'ms' }, b: { from: 'ms', to: 'hta' }, c: { from: 'ms', to: 'c', ...inf }, w: { from: 'ms', to: 'det', ...watch } }, flows: [one(['a', 'c'], 'attack', .75), ev(['w'], 1)] },

  khoa: { w: 888, h: 222, entities: { det: P('gate', ...row(0), 'Khóa mã nguồn', 'lock', { sign: 'SHA256', badge: snow }), data: P('rack', ...row(1), 'Lấy log mới', 'server', { n: 2 }), lab: P('doc', ...row(2), 'Gán và khóa nhãn', 'edit', { ext: 'json', tone: 'green', badge: snow }), run: B(...row(3), 'chấm\nmột lần', 'play', 'amber'), out: B(...row(4), 'công bố\nkết quả', 'chart', 'green') },
    links: { a: { from: 'det', to: 'data' }, b: { from: 'data', to: 'lab' }, c: { from: 'lab', to: 'run' }, d: { from: 'run', to: 'out' } }, flows: [one(['a', 'b', 'c', 'd'], 'sealed', .12)] },

  colap: { w: 440, h: 396, entities: { z: { type: 'zone', x0: -6, x1: 24, y0: -8, y1: 19, tone: 'blue', label: 'mạng ảo cô lập 10.88.0.0/24', labelAt: 'front' }, vm: P('monitor', 1, 13, 'Máy ảo', 'windows', { screen: { title: 'Win11 VM', lines: ['Sysmon 15.22'] } }), host: P('rack', 17, 8, 'Máy phân tích', 'server', { n: 1 }), snap: P('safe', 4, -4, 'Snapshot', 'snowflake', { tone: 'blue' }), net: B(-2, 30, 'Internet', 'globe', 'stone', { dim: true }) },
    links: { a: { from: 'vm', to: 'host' }, c: { from: 'snap', to: 'vm' }, n: { from: 'vm', to: 'net', style: 'cut' } }, flows: [ev(['a'], 1), one(['c'], 'sealed')] },

  ket: { w: 500, h: 396, entities: { log: P('cabinet', 0, 0, 'Telemetry', 'database', { drawers: EID }), rules: P('gate', 0, 13, '26 rule', 'filter', { sign: 'RULES' }), an: F(0, 26, 'analyst', 'Người trực', 'search', { tags: [tag('có lý do rõ ràng', 'green')] }) }, links: { a: { from: 'log', to: 'rules' }, b: { from: 'rules', to: 'an', tone: 'green' } }, flows: [ev(['a'], 1), { route: ['b'], kind: 'alert', glyph: 'bell', at: .5 }] },
  hoi: { w: 470, h: 400, entities: { al: F(0, 0, 'alice', 'Người dùng', 'user'), an: F(13, 13, 'analyst', 'Người trực', 'search'), det: gate(6, 6, { state: 'ok' }) }, links: { a: { from: 'al', to: 'det' }, b: { from: 'det', to: 'an' } }, flows: [one(['a', 'b'], 'sealed', .25)] },

  // Hai cảnh của build_event_map.py: mỗi khối là một loại dấu vết, màu theo Event ID như tủ nhật ký. Event 22 đứng rời, không mũi tên: chỉ là bằng chứng kèm theo, không kích hoạt rule.
  'vet-mshta': { w: 888, h: 146, entities: { ms: B(...row(0, 6.2), 'mshta\nđược gọi', 'windows', 'violet', { tags: [tag('Event 1', 'violet')] }), net: B(...row(1, 6.2), 'kết nối\nmạng', 'globe', 'blue', { tags: [tag('Event 3', 'blue')] }), dll: B(...row(2, 6.2), 'nạp DLL', 'puzzle', 'gold', { tags: [tag('Event 7', 'amber')] }), file: B(...row(3, 6.2), 'ghi file', 'fileCode', 'green', { tags: [tag('Event 11', 'green')] }), kid: B(...row(4, 6.2), 'tiến trình\ncon', 'terminal', 'violet', { tags: [tag('Event 1', 'violet')] }), dns: B(...row(5, 6.2), 'truy vấn\nDNS', 'search', 'teal', { tags: [tag('Event 22')] }) },
    links: { a: { from: 'ms', to: 'net' }, b: { from: 'net', to: 'dll' }, c: { from: 'dll', to: 'file' }, d: { from: 'file', to: 'kid' } }, flows: [ev(['a'], 3), ev(['b'], 7), ev(['c'], 11), ev(['d'], 1)] },
  'vet-rundll32': { w: 888, h: 146, entities: { ru: B(...row(0, 7.6), 'rundll32\nđược gọi', 'puzzle', 'violet', { tags: [tag('Event 1', 'violet')] }), dll: B(...row(1, 7.6), 'nạp DLL', 'puzzle', 'gold', { tags: [tag('Event 7', 'amber')] }), file: B(...row(2, 7.6), 'ghi file', 'fileCode', 'green', { tags: [tag('Event 11', 'green')] }), net: B(...row(3, 7.6), 'kết nối\nmạng', 'globe', 'blue', { tags: [tag('Event 3', 'blue')] }), dns: B(...row(4, 7.6), 'truy vấn\nDNS', 'search', 'teal', { tags: [tag('Event 22')] }) },
    links: { a: { from: 'ru', to: 'dll' }, b: { from: 'dll', to: 'file' }, c: { from: 'file', to: 'net' } }, flows: [ev(['a'], 7), ev(['b'], 11), ev(['c'], 3)] },
};
