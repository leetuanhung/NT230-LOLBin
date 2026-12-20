// Nội dung slide. Mỗi slide: title, points (tối đa 3 ý ngắn), scene, note (lời nói), time (giây).
// Đầu dòng của points: "! " đỏ, "+ " xanh, "~ " vàng, "? " xanh dương. frames = nhiều nhịp bấm trong một slide.
import { tag, B, F, P, bad, ok } from '../kit.js';

// Số liệu, lấy từ reports/*/evaluation.json. Đổi ở đây thì mọi slide đổi theo.
const pct = (x) => `${(x * 100).toFixed(0)}%`;
const R26 = { tp: 9, n: 10, lo: .596, hi: .982 };

const mal = { who: 'mallory', label: 'Kẻ tấn công', icon: 'skull' };
const hit = (t) => ({ state: 'alert', tags: [tag(t, 'red', 'bell')] });
const inf = { style: 'infected' };
const ev = (route, ...n) => n.map((g, i) => ({ route, kind: 'event', glyph: String(g), every: 2.2 + i * .3 }));

// --- các cảnh dùng nhiều lần ---
const lol = (o = {}, l = {}, flows = []) => ({
  entities: { atk: F(0, 0, 'mallory', 'Kẻ tấn công', 'skull'), pc: P('monitor', 0, 12, 'Máy Windows', 'windows', { screen: { title: 'Windows 11', lines: ['phiên của Alice'] }, ...o.pc }), bin: B(0, 24, 'mshta\nrundll32', 'package', 'blue', o.bin) },
  links: { a: { from: 'atk', to: 'pc', ...l.a }, b: { from: 'pc', to: 'bin', ...l.b } }, flows });
const ms = (o = {}, l = {}, flows = []) => ({
  entities: { who: F(0, 0, 'alice', 'Alice', 'user', o.who), ms: B(0, 11, 'mshta', 'windows', 'orange', o.ms), hta: P('window', 0, 23, 'ứng dụng HTA', 'fileCode', { bar: 'BaoCao.hta', barTone: 'green', ...o.hta }), det: P('gate', 16, 6, 'Detector', 'filter', { sign: 'RULES', ...o.det }), ...o.extra },
  links: { a: { from: 'who', to: 'ms', ...l.a }, b: { from: 'ms', to: 'hta', ...l.b }, w: { from: 'ms', to: 'det', style: 'dashed', tone: 'blue' }, ...l.extra }, flows: [...flows, ...ev(['w'], 1)] });
const ru = (o = {}, l = {}, flows = []) => ({
  entities: { who: F(0, 0, 'alice', 'Alice', 'user', o.who), ru: B(0, 11, 'rundll32', 'puzzle', 'violet', o.ru), dll: P('brick', 0, 23, 'DLL của Windows', 'puzzle', { text: 'shell32', tone: 'blue', ...o.dll }), det: P('gate', 16, 6, 'Detector', 'filter', { sign: 'RULES', ...o.det }), ...o.extra },
  links: { a: { from: 'who', to: 'ru', ...l.a }, b: { from: 'ru', to: 'dll', ...l.b }, w: { from: 'ru', to: 'det', style: 'dashed', tone: 'blue' }, ...l.extra }, flows: [...flows, ...ev(['w'], 1)] });
const pipe = (on, extra = {}, flows, flat) => {
  const at = (i) => (flat ? [i * 5.6, i * 5.6] : [0, i * 11]);
  const d = (k) => (on && !on.includes(k) ? { dim: true } : {});
  return { entities: {
    log: P('cabinet', ...at(0), 'Log Sysmon', 'database', { drawers: [{ label: 'EID 1', tone: 'violet' }, { label: 'EID 3', tone: 'blue' }, { label: 'EID 7', tone: 'gold' }, { label: 'EID 11', tone: 'green' }], ...d('log') }),
    parse: B(...at(1), 'tách lệnh', 'terminal', 'blue', d('parse')), join: B(...at(2), 'nối chuỗi', 'link', 'violet', d('join')),
    rules: P('gate', ...at(3), '26 rule', 'filter', { sign: 'RULES', ...d('rules') }), al: P('siren', ...at(4), 'cảnh báo', 'bell', { on: !on || on.includes('al'), ...d('al') }), ...extra },
  links: { a: { from: 'log', to: 'parse' }, b: { from: 'parse', to: 'join' }, c: { from: 'join', to: 'rules' }, d: { from: 'rules', to: 'al' } },
  flows: flows || [...ev(['a', 'b', 'c'], 1, 3, 7, 11), { route: ['d'], kind: 'alert', glyph: 'bell', every: 5 }] };
};
const exam = (o = {}, flows, two) => ({
  entities: { set: P('cabinet', 0, 0, 'đề mới', 'database', { drawers: [{ label: 'tấn công', tone: 'red' }, { label: 'lành tính', tone: 'green' }], ...o.set }), det: P('gate', 0, 12, 'Detector', 'filter', { sign: 'RULES', ...o.det }), ...(two ? {} : { out: B(0, 24, 'chấm điểm', 'scale', 'blue', o.out) }), ...o.extra },
  links: { a: { from: 'set', to: 'det' }, ...(two ? {} : { b: { from: 'det', to: 'out' } }) },
  flows: flows || [{ route: ['a', 'b'], kind: 'attack', every: 2.6 }, { route: ['a', 'b'], kind: 'sealed', every: 1.9 }] });

export const SLIDES = [
  { id: 'bia', layout: 'cover', time: 20, title: 'Phát hiện lạm dụng<br><em>mshta</em> và <em>rundll32</em><br>từ log Sysmon',
    note: 'Chào thầy cô và các bạn. Đề tài của nhóm là phát hiện khi hai công cụ có sẵn của Windows bị kẻ tấn công lợi dụng.',
    scene: { entities: { ms: B(-4, 2, 'mshta', 'windows', 'orange'), ru: B(5, -5, 'rundll32', 'puzzle', 'violet'), cam: P('camera', 5, 7, 'Sysmon', 'camera'), det: P('gate', 6, 18, 'Detector', 'filter', { sign: 'RULES' }) },
      links: { a: { from: 'ms', to: 'cam', style: 'dashed', tone: 'blue' }, b: { from: 'ru', to: 'cam', style: 'dashed', tone: 'blue' }, c: { from: 'cam', to: 'det' } }, flows: [...ev(['a', 'c'], 1, 7), ...ev(['b', 'c'], 3, 11)] } },

  { id: 'van-de', section: 'Vấn đề', time: 60, frames: [
    { title: 'Mang file lạ vào máy thì dễ bị chặn', points: ['File lạ, không có chữ ký', '+ Phần mềm bảo vệ có nhiều lý do để chặn'],
      note: 'Cách tấn công cũ là đưa một file lạ vào máy nạn nhân. File đó không có chữ ký nên dễ bị chặn.',
      scene: lol({ bin: { label: 'file lạ', icon: 'bug', tone: 'red', badge: bad }, pc: { tags: [tag('đã chặn', 'green', 'shieldCheck')] } }, { b: { style: 'cut' } }, [{ route: ['a'], kind: 'attack' }]) },
    { title: 'Nhờ công cụ có sẵn chạy hộ thì không', points: ['mshta và rundll32 do Microsoft viết, có sẵn trong mọi máy', '! Chữ ký hợp lệ, nên kiểm tra file không thấy gì', 'ATT&CK: T1218.005 và T1218.011'],
      note: 'Vì vậy kẻ tấn công nhờ chính công cụ của Windows chạy hộ. Cách này gọi là LOLBin. File là hàng thật của Microsoft nên kiểm tra chữ ký sẽ cho qua.\nChặn hẳn cũng không được, vì Windows dùng hai công cụ này hằng ngày.',
      scene: lol({ bin: { halo: 'red', badge: bad }, pc: { tags: [tag('chữ ký: hợp lệ', 'amber', 'search')] } }, { a: inf, b: inf }, [{ route: ['a', 'b'], kind: 'attack' }]) } ] },

  { id: 'muc-tieu', section: 'Mục tiêu', layout: 'wide', time: 45, title: 'Nhìn hành vi, rồi chỉ báo động khi có lý do',
    points: ['Đầu vào là log Sysmon, thu trong máy ảo với thao tác vô hại', 'Detector là bộ rule đọc hiểu được, không dùng học máy', '? Mục tiêu: bắt ít nhất 85% ca tấn công, báo nhầm không quá 10%'],
    note: 'Nhóm không hỏi file tên gì mà hỏi nó đang làm gì. Sysmon ghi lại hành vi, detector đọc log và đưa ra cảnh báo kèm lý do.\nHai mục tiêu được đặt trước khi đo: Recall từ 85% trở lên và báo nhầm không quá 10%.',
    scene: { entities: { vm: P('monitor', 0.0, 0.0, 'Máy ảo Windows', 'windows', { screen: { title: 'Win11 VM', lines: ['mshta', 'rundll32'] } }), cam: P('camera', 5.8, 5.8, 'Sysmon ghi log', 'camera'), det: P('gate', 11.6, 11.6, 'Detector', 'filter', { sign: 'RULES' }), al: P('siren', 17.4, 17.4, 'Cảnh báo kèm lý do', 'bell', { on: true }), out: B(23.2, 23.2, 'đánh giá', 'scale', 'green') },
      links: { a: { from: 'vm', to: 'cam' }, b: { from: 'cam', to: 'det' }, c: { from: 'det', to: 'al' }, d: { from: 'al', to: 'out' } }, flows: [...ev(['a', 'b'], 1, 3, 7, 11), { route: ['c', 'd'], kind: 'alert', glyph: 'bell', every: 4 }] } },

  { id: 'mshta', section: 'mshta.exe · T1218.005', time: 75, frames: [
    { title: 'mshta mở một trang web có quyền như phần mềm', points: ['File HTA viết bằng HTML và script, chạy ngoài trình duyệt', '+ Nhiều công ty vẫn dùng HTA cho công cụ nội bộ'],
      note: 'mshta mở file HTA. Nhìn giống trang web nhưng nó có đủ quyền của người dùng: đọc file, tạo file, mở chương trình khác. Nhiều công ty vẫn dùng hợp lệ.',
      scene: ms({ det: { state: 'ok' } }, {}, [{ route: ['a', 'b'], kind: 'msg' }]) },
    { title: 'Kẻ tấn công cho nó mở trang từ máy của họ', points: ['Chỉ cần một URL trong dòng lệnh', '! Nội dung tải về và chạy ngay', '? Rule M1 xét nguồn của nội dung'],
      note: 'Kẻ tấn công chỉ cần khiến máy chạy mshta với một địa chỉ của họ. Rule M1 xét nội dung đến từ đâu.',
      scene: ms({ who: mal, ms: { halo: 'red', badge: bad }, hta: { label: 'HTA từ xa', bar: 'http://… .hta', barTone: 'red' }, det: hit('M1 · URL lạ') }, { a: inf, b: inf }, [{ route: ['a', 'b'], kind: 'attack' }]) },
    { title: 'Rồi từ đó mở tiếp chương trình khác', points: ['Script trong HTA gọi cmd hoặc PowerShell', '! mshta là cha của cmd: dấu hiệu mạnh', '? Rule M2, mức high'],
      note: 'Bước tiếp theo thường là gọi cmd hay PowerShell. Sysmon cho biết ai sinh ra ai, nên M2 bắt đúng quan hệ cha con này và nâng lên mức high.',
      scene: ms({ who: mal, ms: { halo: 'red', badge: bad }, hta: { bar: 'http://… .hta', barTone: 'red', label: 'HTA từ xa' }, det: hit('M2 · cha là mshta'), extra: { c: B(-11, 11, 'cmd.exe', 'terminal', 'red', { badge: bad }) } }, { a: inf, b: inf, extra: { c: { from: 'ms', to: 'c', ...inf } } }, [{ route: ['a', 'c'], kind: 'attack' }]) } ] },

  { id: 'rundll32', section: 'rundll32.exe · T1218.011', time: 75, frames: [
    { title: 'rundll32 gọi hộ một hàm nằm trong DLL', points: ['DLL chứa hàm nhưng không tự chạy được', '+ Windows dùng cách này để mở nhiều mục cài đặt'],
      note: 'DLL là hộp chứa hàm. rundll32 mở hộp đó và gọi một hàm, ví dụ để mở cài đặt chuột.',
      scene: ru({ det: { state: 'ok' } }, {}, [{ route: ['a', 'b'], kind: 'msg' }]) },
    { title: 'Đưa cho nó DLL của mình thì nó cũng gọi', points: ['! DLL nằm trong thư mục tạm, chương trình chạy vẫn là của Microsoft', '? R1 xét đường dẫn trong lệnh', '? R12 xét file thực sự được nạp và chữ ký của nó'],
      note: 'Kẻ tấn công đặt DLL của mình vào thư mục tạm rồi nhờ rundll32 gọi. R1 đọc đường dẫn trong dòng lệnh. Dòng lệnh có thể bị viết khác đi, nên R12 xem Windows đã thực sự nạp file nào.',
      scene: ru({ who: mal, ru: { halo: 'red', badge: bad }, dll: { label: 'Temp\\x.dll', text: 'x.dll', tone: 'red', badge: bad }, det: hit('R1 + R12') }, { a: inf, b: inf }, [{ route: ['a', 'b'], kind: 'attack' }]) },
    { title: 'Khó nhất: DLL thật, hàm thật, việc xấu', points: ['DLL của Windows có sẵn hàm mở file, cài đặt, chụp bộ nhớ', '! Chỉ còn dữ liệu truyền vào để phân biệt', '? R3 đến R9 xét hàm được nhờ làm gì'],
      note: 'Cách khó nhất là gọi một hàm có sẵn của Windows, ví dụ hàm mở file. DLL hoàn toàn hợp lệ, nên chỉ còn cách xét hàm đó được nhờ mở cái gì, nằm ở đâu.',
      scene: ru({ who: mal, ru: { halo: 'red' }, dll: { text: 'url', badge: ok }, det: hit('R5 · mở script'), extra: { t: P('doc', -11, 23, 'script lạ', 'fileCode', { ext: '.hta', tone: 'red', badge: bad }) } }, { a: inf, b: {}, extra: { t: { from: 'dll', to: 't', ...inf } } }, [{ route: ['a', 'b', 't'], kind: 'attack' }]) } ] },

  { id: 'sysmon', section: 'Dữ liệu đầu vào', layout: 'chart', time: 50, title: 'Bốn loại bản ghi, nối bằng một mã định danh',
    chart: { title: 'Sysmon ghi gì', icon: 'camera', chart: { type: 'compare', head: ['Event', 'Ghi lại', 'Dùng để'], rows: [['1', 'chương trình chạy', 'đọc lệnh, tìm cha và con'], ['3', 'kết nối mạng', 'thấy liên lạc ra ngoài'], ['7', 'nạp DLL', 'thấy DLL thật sự được nạp'], ['11', 'tạo file', 'thấy file để lại']] } },
    points: ['ProcessGuid nối các bản ghi của cùng một tiến trình', '~ Thiếu Event 7 và 11 thì bốn rule không hoạt động'],
    note: 'Detector dùng bốn loại sự kiện. ProcessGuid giống như số căn cước của tiến trình, nhờ đó các bản ghi rời được nối thành một câu chuyện.\nNếu Sysmon không được cấu hình ghi Event 7 và 11 thì bốn rule sẽ không có dữ liệu.',
    scene: { entities: { app: P('window', 0, 0, 'mshta, rundll32', 'windows', { bar: 'tiến trình' }), cam: P('camera', 0, 12, 'Sysmon', 'camera'), log: P('cabinet', 0, 24, 'Nhật ký', 'database', { drawers: [{ label: 'EID 1', tone: 'violet' }, { label: 'EID 3', tone: 'blue' }, { label: 'EID 7', tone: 'gold' }, { label: 'EID 11', tone: 'green' }] }) },
      links: { a: { from: 'app', to: 'cam', style: 'dashed', tone: 'blue' }, b: { from: 'cam', to: 'log' } }, flows: ev(['a', 'b'], 1, 3, 7, 11) } },

  { id: 'detector', section: 'Detector', layout: 'wide', time: 60, title: 'Từ bản ghi rời đến cảnh báo có bằng chứng',
    points: ['Tách lệnh: chương trình, DLL, hàm, đường dẫn', 'Nối chuỗi: cha, con, mạng, DLL và file trong 60 giây đầu', '+ Chạy trên file log hoặc theo luồng, hai cách cho cùng kết quả'],
    note: 'Bản ghi đi qua bốn chặng. Đầu tiên dòng lệnh được tách thành từng phần. Sau đó detector nối tiến trình với cha, con, kết nối mạng, DLL và file. Cuối cùng chuỗi đi qua 26 rule.\nDetector chạy được trên file log và theo luồng thời gian thực. Kiểm tra chéo cho thấy hai cách trùng nhau hoàn toàn.',
    scene: pipe(null, {}, null, true) },

  { id: 'rules', section: 'Detector', layout: 'chart', time: 50, title: '26 rule, trả lời năm câu hỏi',
    chart: { title: 'Mỗi rule là một câu hỏi có hoặc không', icon: 'list', chart: { type: 'compare', head: ['Câu hỏi', 'mshta', 'rundll32'], rows: [['Gọi cái gì, từ đâu?', 'M1 M3 M4 M5', 'R1 R14 R16'], ['Hàm được nhờ làm gì?', '', 'R3 – R9'], ['Có bị đổi tên không?', 'M6', 'R10'], ['Ai gọi nó?', 'M9 M10', 'R15'], ['Sau đó xảy ra gì?', 'M2 M7 M8', 'R2 R11 – R13']] } },
    points: ['Cảnh báo nào cũng nêu rule, mức độ, lý do và dữ liệu đã dùng'],
    note: 'Có 10 rule cho mshta và 16 rule cho rundll32. Không cần nhớ từng rule, chỉ cần nhớ năm câu hỏi này.',
    scene: { entities: { rules: P('gate', 0, 0, '26 rule', 'filter', { sign: 'RULES', state: 'alert' }), al: P('siren', 2, 13, 'rule, mức, lý do', 'bell', { on: true }) }, links: { d: { from: 'rules', to: 'al', tone: 'red' } }, flows: [{ route: ['d'], kind: 'alert', glyph: 'bell', every: 1.6 }] } },

  { id: 'muc-do', section: 'Detector', time: 55, frames: [
    { title: 'Một dấu hiệu yếu thì chỉ ghi lại', points: ['HTA mở từ máy chủ nội bộ, không làm gì thêm', '~ Mức low: có trong log, không báo động'],
      note: 'Điểm thiết kế quan trọng nhất là không báo động chỉ vì một dấu hiệu yếu. Công ty mở HTA từ máy chủ nội bộ là chuyện bình thường, nên detector chỉ ghi lại.',
      scene: ms({ hta: { bar: 'http://10.x/app.hta', barTone: 'amber' }, det: { state: 'idle', tags: [tag('low · chỉ ghi lại', 'amber', 'scroll')] } }, {}, [{ route: ['a', 'b'], kind: 'msg' }]) },
    { title: 'Có thêm bằng chứng thì mới báo động', points: ['Cùng HTA đó, nhưng nay mở thêm cmd', '! Mức tự nâng lên, cảnh báo phát ra', 'Nhờ vậy báo nhầm giảm mà không cần bỏ rule'],
      note: 'Cùng HTA đó nhưng nay nó mở cmd để chạy lệnh. Có thêm bằng chứng thì mức tự nâng lên và cảnh báo được phát ra.',
      scene: ms({ ms: { halo: 'red' }, hta: { bar: 'http://10.x/app.hta', barTone: 'red' }, det: hit('M1 + M2'), extra: { c: B(-11, 11, 'cmd.exe', 'terminal', 'red', { badge: bad }) } }, { extra: { c: { from: 'ms', to: 'c', ...inf } } }, [{ route: ['a', 'c'], kind: 'attack' }]) } ] },

  { id: 'cach-do', section: 'Đánh giá', time: 60, frames: [
    { title: 'Trên dữ liệu đã dùng để sửa rule: điểm tuyệt đối', points: ['34/34 ca tấn công, 0/42 báo nhầm', '! Đây là bài đã học, không phải năng lực thật'],
      note: 'Trên tập phát triển, detector bắt đủ 34 ca và không báo nhầm ca nào. Nhưng nhóm đã nhìn chính các ca này để sửa rule. Giống như làm lại đề đã học, nên nhóm không dùng số này để kết luận.',
      scene: exam({ set: { label: 'đề đã học · 76 ca', drawers: [{ label: '34 xấu', tone: 'red' }, { label: '42 lành', tone: 'green' }] }, det: { state: 'ok' } }) },
    { title: 'Nên nhóm khóa detector, rồi mới lấy đề mới', points: ['Khóa mã nguồn bằng SHA-256 trước khi tải hoặc thu dữ liệu', 'Gán nhãn xong mới chấm, và chỉ chấm một lần', '+ Kết quả tốt hay xấu đều ghi lại'],
      note: 'Để đo thật, nhóm khóa detector trước, rồi mới lấy dữ liệu mới. Nhãn được chốt trước khi chấm và mỗi bộ chỉ chấm một lần. Log tấn công do bên khác thu: Splunk, OTRF và bộ EVTX công khai.',
      scene: exam({ det: { badge: { tone: 'blue', icon: 'snowflake' }, tags: [tag('đã khóa', 'blue', 'lock')] }, set: { label: 'log của bên khác' } }) } ] },

  { id: 'recall', section: 'Đánh giá', layout: 'chart', time: 60, title: 'Trên log mới, bản 26 rule bắt 9 trong 10 ca',
    chart: { title: 'Ca tấn công bị bắt, trên log bản đó chưa từng thấy', lines: ['# vạch đen: đo được. Dải màu: khoảng tin cậy 95%'], chart: { type: 'range', target: .85, rows: [{ label: 'Bản 12 rule', note: '16/39 · 41%', value: .4103, lo: .271, hi: .566, tone: 'red' }, { label: 'Bản 21 rule', note: '30/39 · 77%', value: .769, lo: .617, hi: .874, tone: 'amber' }, { label: 'Bản 23 rule', note: '15/18 · 83%', value: .833, lo: .608, hi: .942, tone: 'green' }, { label: 'Bản 26 rule', note: `${R26.tp}/${R26.n} · ${pct(R26.tp / R26.n)}`, value: R26.tp / R26.n, lo: R26.lo, hi: R26.hi, tone: 'green' }] } },
    points: ['+ Cùng 10 ca đó, bản 23 rule bắt 8', '~ Chỉ có 10 ca nên khoảng tin cậy rộng: chưa thể nói chắc là đã đạt 85%'],
    note: 'Mỗi phiên bản được chấm trên log mà nó chưa từng thấy, nên bốn dòng này không cùng một đề. Bản cuối bắt 9 trên 10 ca. Trên đúng 10 ca đó, bản trước bắt 8.\nCa bị lọt là mã độc LockBit dùng mshta để hiện ghi chú đòi tiền chuộc.\nCon số vượt mục tiêu 85 phần trăm, nhưng chỉ có 10 ca nên khoảng tin cậy từ 60 đến 98. Ba trong 10 ca chỉ gồm lệnh đã gặp ở dữ liệu trước, bỏ ra thì còn 6 trên 7. Nhóm không khẳng định là đã đạt.', scene: exam({ set: { label: 'log tấn công', drawers: [{ label: 'Splunk', tone: 'red', open: true }, { label: 'OTRF', tone: 'red' }, { label: 'EVTX', tone: 'red' }] }, det: { badge: { tone: 'blue', icon: 'snowflake' } } }, [{ route: ['a'], kind: 'attack', every: 1.4 }], true) },

  { id: 'bao-nham', section: 'Đánh giá', layout: 'chart', time: 60, title: 'Báo nhầm giảm, nhưng chưa đạt mục tiêu 10%',
    chart: { title: 'Ca lành tính bị báo nhầm, trên 50 ca mới', lines: ['# vạch đỏ đứt: mục tiêu 10%'], chart: { type: 'range', target: .1, rows: [{ label: 'Bản 23 rule', note: '12/50 · 24%', value: .24, lo: .143, hi: .374, tone: 'red' }, { label: 'Bản 26 rule, cùng 50 ca', note: '8/50 · 16%', value: .16, lo: .083, hi: .285, tone: 'amber' }, { label: 'Riêng 25 ca thường ngày', note: '0/25 · 0%', value: .003, lo: 0, hi: .133, tone: 'green' }] } },
    points: ['+ Dùng thường ngày: không báo nhầm ca nào', '~ 8 ca nhầm: 6 ca cố ý đặt sát ranh giới của rule, 2 ca quản trị từ xa'],
    note: 'Báo nhầm giảm từ 24 xuống 16 phần trăm trên cùng 50 ca, vẫn chưa đạt mục tiêu 10. Với 25 ca dùng thường ngày thì không nhầm ca nào. 8 ca nhầm nằm trong nhóm được cố ý chọn gần ranh giới và nhóm quản trị từ xa, ví dụ HTA hỗ trợ kỹ thuật có gọi PowerShell.',
    scene: exam({ set: { label: '50 ca lành tính', drawers: [{ label: '25 ca', tone: 'green', open: true }, { label: '14 ca', tone: 'amber' }, { label: '11 ca', tone: 'blue' }] }, det: { badge: { tone: 'blue', icon: 'snowflake' } } }, [{ route: ['a'], kind: 'sealed', every: 1.3 }], true) },

  { id: 'demo', section: 'Demo', layout: 'wide', time: 120, title: 'Tìm 5 chuỗi tấn công giữa 120 tiến trình lành tính',
    points: ['+ Bắt đủ 5/5 chuỗi mô phỏng', '+ Không báo nhầm ca nào trong 120 tiến trình', '~ Kịch bản minh họa, không phải phép đo năng lực'],
    note: 'Phần demo: nhóm trộn 5 chuỗi mô phỏng vào 120 tiến trình lành tính rồi phát như log thời gian thực. Detector phải tìm ra đúng 5 chuỗi.\nNếu demo trực tiếp gặp trục trặc thì dùng hình này để giải thích.',
    scene: { entities: { set: P('cabinet', 0, 0, '132 bản ghi trộn lẫn', 'database', { drawers: [{ label: '120 thường', tone: 'green' }, { label: '5 chuỗi', tone: 'red' }] }), det: P('gate', 8, 8, 'Detector theo luồng', 'filter', { sign: 'RULES' }), al: P('siren', 16, 16, '5 chuỗi: có cảnh báo', 'bell', { on: true }), ok: B(21, 3, 'để yên', 'check', 'green') },
      links: { a: { from: 'set', to: 'det' }, b: { from: 'det', to: 'al', tone: 'red' }, c: { from: 'det', to: 'ok', tone: 'green' } }, flows: [{ route: ['a', 'c'], kind: 'sealed', every: .8 }, { route: ['a', 'b'], kind: 'attack', every: 3.5 }] } },

  { id: 'gioi-han', section: 'Giới hạn', layout: 'chart', time: 60, title: 'Detector vẫn có những ca không phân biệt được',
    chart: { title: 'Nơi detector còn yếu', icon: 'alert', chart: { type: 'compare', head: ['Tình huống', 'Vì sao khó'], rows: [['HTA không để lại dấu vết khác', 'giống hệt ứng dụng nội bộ'], ['Hàm Windows chưa có trong bảng', 'rule chỉ biết những hàm đã liệt kê'], ['Phần mềm nội bộ không ký', 'làm đúng việc kẻ tấn công cũng làm']] } },
    points: ['~ Mẫu còn nhỏ, log tấn công là kỹ thuật đã công bố', '~ Chưa thử trong mạng doanh nghiệp thật'],
    note: 'Nhóm nói rõ những gì còn yếu. Ví dụ ca LockBit vừa rồi: HTA chỉ hiện một cửa sổ rồi thôi thì không khác gì ứng dụng nội bộ. Hàm chưa có trong bảng thì rule không biết. Ngoài ra mẫu còn nhỏ và mọi ca tấn công đều là kỹ thuật đã công bố.',
    scene: { entities: { hta: P('window', 0, 0, 'ứng dụng nội bộ?', 'fileCode', { bar: 'Downloads\\x.hta', barTone: 'amber' }), det: P('gate', 1, 14, 'Detector', 'filter', { sign: 'RULES', tags: [tag('chưa đủ bằng chứng', 'amber', 'alert')] }) }, links: { a: { from: 'hta', to: 'det', style: 'dashed', tone: 'blue' } }, flows: ev(['a'], 1) } },

  { id: 'ket-luan', section: 'Kết luận', time: 45, title: 'Hành vi nói lên điều mà chữ ký không nói',
    points: ['+ 26 rule đọc hiểu được, cảnh báo nào cũng kèm bằng chứng', '~ Bắt 9/10 ca mới, báo nhầm 16%, chưa đạt mục tiêu 10%', '? Tiếp theo: danh sách phần mềm được phép, thêm ca tấn công, thử trong mạng thật'],
    note: 'Tóm lại, nhóm làm được một detector dễ giải thích, đo bằng quy trình khóa trước và chấm một lần. Recall trên log mới tốt hơn qua từng bản, còn báo nhầm vẫn là điểm cần cải thiện.\nBước tiếp theo là danh sách phần mềm được phép của từng tổ chức, thu thêm ca tấn công và thử trong mạng thật.',
    scene: pipe(['log', 'rules', 'al']) },

  { id: 'hoi-dap', layout: 'cover', time: 0, title: 'Cảm ơn thầy cô và các bạn', points: ['Nhóm sẵn sàng trả lời câu hỏi.'], note: 'Phím O mở danh sách slide. Ba slide dự phòng ở cuối: ATT&CK, bảng số liệu đầy đủ và so sánh SigmaHQ.',
    scene: { entities: { al: F(0, 0, 'alice', 'Người dùng', 'user'), an: F(13, 13, 'analyst', 'Người trực', 'search'), det: P('gate', 6, 6, 'Detector', 'filter', { sign: 'RULES', state: 'ok' }) }, links: { a: { from: 'al', to: 'det' }, b: { from: 'det', to: 'an' } }, flows: [{ route: ['a', 'b'], kind: 'sealed', every: 2 }] } },

  { id: 'attck', backup: true, section: 'Dự phòng', layout: 'table', title: 'Mức phủ ATT&CK của hai kỹ thuật',
    chart: { title: 'Đối chiếu với mô tả trên ATT&CK v20.1', icon: 'shield', chart: { type: 'compare', head: ['Hành vi', 'Mức phủ', 'Rule'], rows: [['HTA từ URL, script inline', 'có', 'M1, M3, M7'], ['HTA cục bộ', 'một phần: cần thêm hành vi', 'M1, M2, M4, M8'], ['rundll32 chạy JavaScript', 'có', 'R1, M3'], ['Control Panel, ClickOnce, DLL hệ thống', 'một phần: theo bảng hàm và vị trí', 'R3 – R7, R9'], ['Ngụy trang tên hoặc đường dẫn', 'có ở vị trí đáng ngờ', 'R1, R10, R12, M6'], ['Chụp bộ nhớ qua comsvcs', 'có', 'R8, R13']] } },
    points: ['~ Một số nhánh mới chỉ có unit test, nên nhóm không nói là đã kiểm chứng toàn bộ'], note: 'Dùng khi được hỏi đã phủ hết ATT&CK chưa.' },
  { id: 'so-lieu', backup: true, section: 'Dự phòng', layout: 'table', title: 'Số liệu đầy đủ, theo đúng phiên bản đã chấm',
    chart: { title: 'Mỗi dòng là một bộ dữ liệu mới so với bản được chấm', icon: 'chart', chart: { type: 'compare', head: ['Bộ dữ liệu', 'Bản', 'Bắt được', 'Báo nhầm'], rows: [['Held-out v1 và v2', '12 rule', '4/4 và 4/4', '3/7 và 1/6'], ['Log công khai, 2 đợt', '21 rule', '30/39', ''], ['Benign v3', '21 rule', '', '9/49'], ['Vòng 2', '23 rule', '15/18', '12/50'], ['Vòng 3', '26 rule', `${R26.tp}/${R26.n}`, '8/50']] } },
    points: ['Sau mỗi vòng, bộ vừa chấm trở thành dữ liệu phát triển của bản sau'], note: 'Dùng khi được hỏi chi tiết số liệu.' },
  { id: 'sigma', backup: true, section: 'Dự phòng', layout: 'table', title: 'So với 11 rule SigmaHQ, trên 97 ca',
    chart: { title: 'Phiên bản 12 rule của đồ án', icon: 'scale', chart: { type: 'compare', head: ['Hệ', 'Bắt được', 'Báo nhầm'], rows: [['SigmaHQ', '41/42', '28/55'], ['Đồ án', '42/42', '1/55']] } },
    points: ['! So sánh này có lợi cho đồ án: 87 trong 97 ca đã được dùng để sửa rule', 'Rule SigmaHQ được giữ nguyên và chấm bằng bộ chuyển đổi tự viết'], note: 'Dùng khi được hỏi có hơn công cụ sẵn có không. Không nói là tốt hơn SigmaHQ nói chung.' },
];
