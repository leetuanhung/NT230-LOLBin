import { tag, panel, term, B, F, P, bad, ok } from '../kit.js';

// user → mshta → hta; det watches from the side
const cast = (o = {}) => ({
  who: F(0, -1, 'alice', 'Alice', 'user', o.who),
  ms: B(0, 10, 'mshta', 'windows', 'orange', o.ms),
  hta: P('window', 0, 23, 'cửa sổ HTA', 'fileCode', { bar: 'BaoCao.hta', barTone: 'green', ...o.hta }),
  det: P('gate', 13, 6, 'Detector', 'filter', { sign: 'RULES', ...o.det }),
  ...o.extra,
});
const L = (extra = {}, o = {}) => ({ a: { from: 'who', to: 'ms', ...o.a }, b: { from: 'ms', to: 'hta', ...o.b }, w: { from: 'ms', to: 'det', style: 'dashed', tone: 'blue', ...o.w }, ...extra });
const hit = (rule) => ({ state: 'alert', tags: [tag(rule, 'red', 'bell')] });
const seen = (...n) => n.map((x) => ({ route: ['w'], kind: 'event', glyph: String(x), every: 2.4 }));
const mal = { who: 'mallory', label: 'Kẻ tấn công', icon: 'skull' };
const cmd = (tokens, o = {}) => panel('Dòng lệnh', 'terminal', [], { w: 320, ...o, chart: { type: 'tokens', tokens } });

export default {
  id: 'mshta', title: 'mshta.exe từng bước',
  summary: 'Một trang web được phép chạy như chương trình, và mười rule canh chừng nó.',
  minutes: 11, level: 'intermediate',
  metrics: ['rule', 'level', 'needs'],
  legend: [['msg', 'lệnh, nội dung HTA'], ['attack', 'hành vi lạm dụng'], ['event', 'bản ghi Sysmon']],
  goals: [
    { text: 'HTA khác trang web thường ở đâu', step: 1 },
    { text: 'M1: HTA đến từ đâu', step: 2 },
    { text: 'M2: mshta sinh ra tiến trình nào', step: 4 },
    { text: 'M7, M8: nhìn DLL và file thay vì dòng lệnh', step: 6 },
    { text: 'Trường hợp vẫn lọt', step: 8 },
  ],
  steps: [
    { short: 'Dùng bình thường', chapter: 'setup', title: 'Alice mở một ứng dụng nội bộ',
      body: ['Alice bấm đúp vào <b>BaoCao.hta</b>. Windows giao file cho mshta.exe, và một cửa sổ nhỏ hiện ra.', 'Nhiều công ty vẫn còn dùng các công cụ kiểu này. Đây là cách dùng lành tính mà detector phải để yên.'],
      metrics: { rule: 'không', level: '—', needs: '1' },
      scene: { entities: cast({ det: { state: 'ok' } }), links: L(), flows: [{ route: ['a', 'b'], kind: 'msg', caption: 'mở HTA' }, ...seen(1)] } },
    { short: 'HTA là gì', chapter: 'technique', title: 'Trang web không có hàng rào',
      body: [`${term('HTA')} viết bằng HTML và script như trang web. Khác biệt là nó chạy <b>ngoài trình duyệt</b>, với đầy đủ quyền của Alice.`, 'Vì vậy script trong HTA có thể đọc file, tạo file và mở chương trình khác.'],
      changes: ['+ HTA chạm được vào file và chương trình'],
      scene: { entities: cast({ extra: { f: P('doc', -10, 20, 'file của Alice', 'fileCode', { ext: '.docx', tone: 'blue' }), p: panel('Trang web và HTA', 'scale', [], { w: 310, dock: 'br', chart: { type: 'compare', head: ['Quyền', 'Web', 'HTA'], rows: [['đọc, ghi file', 'không', '<b>có</b>'], ['mở chương trình', 'không', '<b>có</b>'], ['hàng rào trình duyệt', 'có', '<b>không</b>']] } }) } }), links: L({ x: { from: 'hta', to: 'f' } }), flows: [{ route: ['b', 'x'], kind: 'msg' }] } },
    { short: 'HTA từ mạng', chapter: 'problem', title: 'Đưa địa chỉ thay cho file',
      body: ['mshta nhận cả một <b>URL</b>. Kẻ tấn công chỉ cần khiến máy chạy mshta với địa chỉ của họ, nội dung sẽ được tải về và chạy ngay.', 'ATT&CK mô tả đây là cách lạm dụng điển hình của T1218.005.'],
      metrics: { rule: 'M1', level: 'medium' }, changes: ['+ máy chủ lạ', '~ HTA đến từ mạng'],
      scene: { entities: cast({ who: mal, ms: { halo: 'red', badge: bad }, hta: { bar: 'http://… .hta', barTone: 'red' }, det: hit('M1 · URL'), extra: { net: B(-9, 18, 'máy chủ\nlạ', 'globe', 'red'), p: cmd([{ t: 'mshta.exe', tone: 'orange', note: 'chương trình của Windows' }, { t: '<URL>', tone: 'red', note: 'nội dung từ xa → M1' }], { dock: 'br' }) } }), links: L({ n: { from: 'net', to: 'ms', style: 'infected' } }, { a: { style: 'infected' } }), flows: [{ route: ['n', 'b'], kind: 'attack', caption: 'HTA từ xa' }, ...seen(1)] } },
    { short: 'Ngữ cảnh URL', chapter: 'solution', title: 'Không phải URL nào cũng xấu',
      body: ['Bản đầu cảnh báo mọi URL, kể cả HTA nội bộ mở qua <b>127.0.0.1</b>. Ba ca lành tính bị báo nhầm vì vậy.', 'Giờ URL nội bộ cần thêm bằng chứng khác mới thành cảnh báo: tiến trình con đáng ngờ, hoặc kết nối ra Internet. Cái giá: một ca mô phỏng cũ dùng IP private chỉ còn được ghi lại ở mức <b>low</b>.'],
      metrics: { rule: 'M1 có ngữ cảnh' },
      scene: { entities: cast({ hta: { bar: '127.0.0.1/… .hta', barTone: 'amber' }, det: { state: 'ok' }, extra: { p: panel('URL trỏ về đâu?', 'globe', [], { w: 330, dock: 'br', chart: { type: 'score', rows: [{ label: 'Internet', icon: 'globe', verdict: 'breaks', verdictLabel: 'cảnh báo' }, { label: 'IP private', icon: 'network', verdict: 'bends', verdictLabel: 'ghi lại · low' }, { label: 'chính máy này', icon: 'laptop', verdict: 'holds', verdictLabel: 'cần thêm dấu hiệu' }] } }) } }), links: L(), flows: [{ route: ['a', 'b'], kind: 'msg' }, ...seen(1, 3)] } },
    { short: 'Sinh tiến trình', chapter: 'problem', title: 'HTA mở ra cmd',
      body: ['Script trong HTA có thể gọi chương trình khác, như cmd hay PowerShell, để làm bước tiếp theo.', `${term('M2')} bắt đúng khoảnh khắc này. Khi ProcessGuid xác nhận cha là mshta, mức cảnh báo nâng lên <b>high</b>.`],
      metrics: { rule: 'M2', level: 'high' }, changes: ['+ tiến trình con cmd.exe'],
      scene: { entities: cast({ who: mal, ms: { halo: 'red' }, det: hit('M2 · cha là mshta'), extra: { c: B(-9, 18, 'cmd.exe', 'terminal', 'red', { badge: bad }), p: panel('Cây tiến trình', 'branch', [], { w: 270, dock: 'br', chart: { type: 'tree', rows: [{ text: 'mshta.exe', icon: 'windows', tone: 'orange' }, { text: 'cmd.exe', depth: 1, icon: 'terminal', tone: 'red', note: 'M2 · high' }] } }) } }), links: L({ c: { from: 'ms', to: 'c', style: 'infected' } }), flows: [{ route: ['a', 'c'], kind: 'attack' }, ...seen(1)] } },
    { short: 'Không cần file', chapter: 'problem', title: 'Không cần file nào cả',
      body: ['mshta còn nhận script viết thẳng trên dòng lệnh, hoặc nhét trong địa chỉ <b>about:</b>. Không có file HTA nào để quét.', 'M1 bắt script viết thẳng, M3 bắt thẻ script trong about:. M4 xét file có đuôi hoặc vị trí lạ, M5 xét cách gọi ngầm qua COM.'],
      metrics: { rule: 'M1, M3–M5', level: 'medium' }, changes: ['- file HTA', '~ script nằm ngay trong lệnh'],
      scene: { entities: cast({ who: mal, ms: { halo: 'red', badge: bad }, hta: { bar: 'about:…', barTone: 'red', lines: ['script chạy từ', 'dòng lệnh'] }, det: hit('M3 · about:'), extra: { p: cmd([{ t: 'mshta.exe', tone: 'orange' }, { t: 'about: …script…', tone: 'red', note: 'thẻ script trong địa chỉ → M3' }], { dock: 'br' }) } }), links: L({}, { a: { style: 'infected' } }), flows: [{ route: ['a', 'b'], kind: 'attack', caption: 'script' }, ...seen(1)] } },
    { short: 'Nhìn kết quả', chapter: 'solution', title: 'Lệnh che được, dấu vết thì không',
      body: ['Dòng lệnh có thể viết theo nhiều kiểu. Detector vì vậy nhìn thêm <b>việc đã xảy ra</b>: M7 xét DLL được nạp, M8 xét file được ghi trong 60 giây đầu.', 'Ví dụ mshta nạp <b>scrobj.dll</b>, thư viện chạy scriptlet, là dấu hiệu nên xem.'],
      metrics: { rule: 'M7, M8', needs: '7, 11' }, changes: ['+ DLL được nạp', '+ file được ghi'],
      scene: { entities: cast({ who: mal, ms: { halo: 'red' }, hta: { bar: '(lệnh bị che)', barTone: 'amber' }, det: hit('M7 + M8'), extra: { d: P('brick', -10, 5, 'nạp scrobj', 'puzzle', { text: 'scrobj', tone: 'gold' }), f: P('doc', -9, 17, 'ghi ra file', 'fileCode', { ext: '.exe', tone: 'red' }) } }), links: L({ d: { from: 'd', to: 'ms' }, f: { from: 'ms', to: 'f', style: 'infected' } }), flows: [{ route: ['d'], kind: 'msg' }, { route: ['f'], kind: 'attack' }, ...seen(7, 11)] } },
    { short: 'Đổi tên', chapter: 'solution', title: 'Đổi tên cũng không thoát',
      body: ['Kẻ tấn công có thể chép mshta.exe ra chỗ khác và đặt tên mới để né rule theo tên.', `File vẫn mang ${term('OriginalFileName')} là MSHTA.EXE. M6 so tên gốc với tên đang dùng: đổi tên là <b>high</b>, chỉ nằm sai thư mục là <b>medium</b>.`],
      metrics: { rule: 'M6', level: 'high', needs: '1' }, changes: ['~ mshta đội lốt tên khác'],
      scene: { entities: cast({ who: mal, ms: { label: 'update.exe', icon: 'eyeOff', tone: 'amber', badge: bad }, det: hit('M6 · đổi tên'), extra: { p: panel('So hai cái tên', 'tag', ['tên đang dùng: update.exe', '! tên gốc: MSHTA.EXE', '# hai tên không khớp → M6'], { w: 270, dock: 'br' }) } }), links: L({}, { a: { style: 'infected' } }), flows: [{ route: ['a', 'b'], kind: 'attack' }, ...seen(1)] } },
    { short: 'Vẫn lọt', chapter: 'tradeoff', title: 'HTA nằm im trong Downloads',
      body: ['Một HTA cục bộ ở thư mục người dùng, chưa tạo tiến trình, chưa gọi mạng, chưa ghi file lạ, sẽ <b>không bị cảnh báo</b>.', 'Đây là lựa chọn có chủ đích. Bản đầu cảnh báo cả trường hợp này và báo nhầm cả 12 HTA cục bộ lành tính.'],
      metrics: { rule: 'không', level: '—' },
      callout: { kind: 'insight', text: 'Giảm báo nhầm luôn đổi bằng một khoảng có thể lọt. Phải nói rõ khoảng đó.' },
      scene: { entities: cast({ who: { who: 'neutral', label: 'chưa rõ là ai', tone: 'slate' }, hta: { bar: 'Downloads\\x.hta', barTone: 'amber', lines: ['chưa làm gì', 'đáng ngờ'] }, det: { state: 'idle', tags: [tag('chưa đủ bằng chứng', 'amber', 'alert')] } }), links: L(), flows: [{ route: ['a', 'b'], kind: 'msg' }, ...seen(1)] } },
    { short: 'Tóm tắt', chapter: 'recap', title: 'Tóm tắt',
      body: ['Mười rule nhìn mshta từ bốn phía: nguồn nội dung (M1, M3, M4, M5), tiến trình cha và con (M9, M10, M2), danh tính file (M6), DLL và file để lại (M7, M8).', 'M7 và M8 cần Event 7 và 11. Nếu Sysmon không ghi hai loại này, hai rule đó coi như không tồn tại.'],
      scene: { entities: cast({ det: { state: 'ok' }, extra: { p: panel('Mười rule mshta', 'list', [], { w: 330, dock: 'br', chart: { type: 'compare', head: ['Rule', 'Nhìn vào', 'Event'], rows: [['M1 M3 M4 M5', 'nguồn, cách gọi', '1, 3'], ['M2 M9 M10', 'tiến trình con, cha', '1'], ['M6', 'tên gốc của file', '1'], ['M7', 'DLL được nạp', '7'], ['M8', 'file được ghi', '11']] } }) } }), links: L(), flows: [{ route: ['a', 'b'], kind: 'msg' }, ...seen(1, 3, 7, 11)] } },
  ],
};
