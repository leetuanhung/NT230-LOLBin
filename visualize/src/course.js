// Course configuration: site identity, modules → lessons, metric chips, flow legend.
import lolbin from './lessons/lolbin.js';
import sysmon from './lessons/sysmon.js';
import mshta from './lessons/mshta.js';
import rundll32 from './lessons/rundll32.js';
import detector from './lessons/detector.js';
import ketQua from './lessons/ket-qua.js';

export const SITE = {
  brand: ['LOLBin', 'Dưới Kính Lúp'],
  title: 'LOLBin Dưới Kính Lúp',
  lang: 'vi',
  storage: 'lolbin',
  logo: 'search',
  credit: null,
  nav: [
    { label: 'Nền tảng', icon: 'book', href: '#/lolbin/1', module: 'nen-tang' },
    { label: 'mshta', icon: 'windows', href: '#/mshta/1', module: 'mshta' },
    { label: 'rundll32', icon: 'puzzle', href: '#/rundll32/1', module: 'rundll32' },
    { label: 'Detector', icon: 'filter', href: '#/detector/1', module: 'detector' },
  ],
};

const entry = (lesson, blurb) => ({ id: lesson.id, title: lesson.title, blurb, lesson });
export const MODULES = [
  { id: 'nen-tang', num: '01', title: 'Nền tảng', color: 'gold', summary: 'LOLBin và log Sysmon', lessons: [entry(lolbin, 'Vì sao công cụ chính hãng lại nguy hiểm'), entry(sysmon, 'Bốn Event ID và ProcessGuid')] },
  { id: 'mshta', num: '02', title: 'mshta.exe', color: 'orange', summary: 'T1218.005, rule M1–M10', lessons: [entry(mshta, 'HTA, URL, tiến trình con và mười rule')] },
  { id: 'rundll32', num: '03', title: 'rundll32.exe', color: 'violet', summary: 'T1218.011, rule R1–R16', lessons: [entry(rundll32, 'DLL, export và mười sáu rule')] },
  { id: 'detector', num: '04', title: 'Detector và kết quả', color: 'blue', summary: 'Cách chạy và cách đo', lessons: [entry(detector, 'Từ bản ghi đến cảnh báo'), entry(ketQua, 'Recall, báo nhầm và giới hạn')] },
];

// level(v) → 'good' | 'bad' | 'warn' | 'none' colours the chip.
const none = () => 'none';
export const METRICS = {
  file: { label: 'File đang chạy', icon: 'package', level: (v) => (v === 'lạ' ? 'bad' : 'warn') },
  signature: { label: 'Chữ ký số', icon: 'key', level: (v) => (v === 'Microsoft' ? 'good' : 'bad') },
  basis: { label: 'Phát hiện dựa vào', icon: 'search', level: (v) => (v === 'hành vi' ? 'good' : 'warn') },
  seen: { label: 'Event ID ghi được', icon: 'eye', level: (v) => (v === 'chỉ 1' ? 'bad' : v === '1, 3, 7, 11' ? 'good' : 'none') },
  chain: { label: 'Chuỗi sự kiện', icon: 'link', level: (v) => (v === 'nối được' ? 'good' : v === '—' ? 'none' : 'bad') },
  rule: { label: 'Rule khớp', icon: 'filter', level: (v) => (v === 'không' ? 'none' : 'bad') },
  level: { label: 'Mức', icon: 'bell', level: (v) => (v === '—' ? 'none' : v === 'medium' ? 'warn' : 'bad') },
  needs: { label: 'Cần Event ID', icon: 'database', level: none },
  phase: { label: 'Chặng', icon: 'steps', level: none },
  state: { label: 'Trạng thái', icon: 'refresh', level: (v) => (v === 'khớp' ? 'good' : v === 'báo tạm' ? 'warn' : 'none') },
  version: { label: 'Bản detector', icon: 'snowflake', level: none },
  recall: { label: 'Bắt được tấn công', icon: 'target', level: (v) => (v === '34/34' || v === '4/4' ? 'good' : v === '—' ? 'none' : 'warn') },
  fpr: { label: 'Báo nhầm', icon: 'bell', level: (v) => (v === '0/42' ? 'good' : v === '—' ? 'none' : ['8/110', '1/6'].includes(v) ? 'warn' : 'bad') },
};

export const FLOW_KINDS = ['msg', 'arp', 'attack', 'sealed', 'key', 'req', 'res', 'noise', 'event', 'alert', 'file'];
