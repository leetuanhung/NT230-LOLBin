# Benign rundll32 telemetry — dataset đo báo nhầm cho R1/R2

Bộ đối chứng benign cho `rundll32.exe` (ATT&CK T1218.011), lấy từ hai dataset đã công bố. Nextron cung cấp log nền. Các tiến trình Rundll32 được chọn từ SOCBED được xem là benign dựa trên nhật ký thí nghiệm và ngữ cảnh. Mỗi file là một lượt đối chứng. Cảnh báo trên tiến trình Rundll32 mục tiêu trong file được tính là một lượt FP. Các event khác làm ngữ cảnh.

## Có gì trong thư mục

| Đường dẫn | Nội dung |
|---|---|
| `logs/` | 27 tệp JSONL, 1.289 event Sysmon đã làm phẳng: 1.251 bản ghi EID 1 tạo tiến trình `rundll32.exe`, 15 bản ghi EID 1 có cha là `rundll32.exe`, 23 bản ghi EID 3 do `rundll32.exe` tạo. Một tệp là một đơn vị chạy (một lượt mô phỏng SOCBED, hoặc một máy baseline). |
| `manifest.json` | Nhãn, URL nguồn, SHA-256 tệp nén gốc, số event từng tệp, schema trường và luật chọn event. |
| `note.md` | Nguồn gốc từng tệp, lý do coi là hành vi bình thường, nhánh rule nào đã có dữ liệu đi qua, các nguồn đã xét mà không lấy, giới hạn khi dùng số liệu. |
| `tools/` | Ba script trích và lắp bộ dữ liệu: `extract_evtx.py`, `extract_socbed.py`, `assemble.py`. |

Định dạng mỗi dòng là một JSON object phẳng, đúng tên trường Sysmon, khớp đầu vào mà `detector/detect.py` đọc. Nhãn và nguồn gốc chỉ nằm trong `manifest.json`, **không nằm trong event**: detector đọc `logs/`, không đọc `manifest.json`, nên không có đường rò nhãn vào đặc trưng.

## Cách dùng

Chạy từ gốc repo, chỉ cần Python 3.10 trở lên như phần còn lại của detector.

Một tệp, in kết quả ra stdout và dòng tóm tắt ra stderr:

```bash
python3 -m detector.detect --input dataset_benign_rundll32/logs/nextron_win10-client.jsonl
```

Cả 27 tệp, mỗi tệp một tệp kết quả riêng trong `reports/runs/` (thư mục này đã nằm trong `.gitignore`):

```bash
mkdir -p reports/runs
for f in dataset_benign_rundll32/logs/*.jsonl; do python3 -m detector.detect --input "$f" --output "reports/runs/benign-$(basename "$f")"; done
```

Đếm số alert theo từng rule trên toàn bộ kết quả vừa sinh:

```bash
python3 -c "import json,glob,collections; c=collections.Counter(a['rule_id'] for p in glob.glob('reports/runs/benign-*.jsonl') for l in open(p,encoding='utf-8') for a in json.loads(l)['alerts']); print(dict(c))"
```

Mong đợi: lệnh đếm in ra một dict kiểu `{'R1': <số>}`. Ba nhánh hỏng hay gặp, phân biệt bằng thứ hiện trên màn hình:

- `detect.py: error: ... File exists` — `--output` từ chối ghi đè tệp đã có; xóa `reports/runs/benign-*.jsonl` cũ rồi chạy lại.
- `detect.py: error: ...: thiếu EventID hợp lệ` hoặc `JSON không hợp lệ` — tệp log bị sửa hoặc bị cắt; đối chiếu lại SHA-256 trong `manifest.json`.
- Dict rỗng `{}` — kiểm `ls reports/runs/ | wc -l` phải ra 27 trước khi kết luận là không có báo nhầm, vì dict rỗng cũng là thứ nhận được khi vòng lặp chưa chạy.

Trước sửa R1, **15/27 lượt** có cảnh báo nhầm, gồm **15/20 SOCBED** và **0/7 Nextron**. Tổng cộng có 53 tiến trình Rundll32 bị báo trong 15 lượt SOCBED. Sau khi bỏ ordinal làm điều kiện cảnh báo độc lập, số lượt bị báo giảm còn **0/27**. Lệnh đếm theo rule ở trên đếm cảnh báo riêng lẻ. [Cách đếm TP, FP, FN và TN theo lượt](../docs/12-ket-qua-danh-gia-rule.md)

## Hai nguồn và giấy phép

- **NextronSystems/evtx-baseline v0.8.5** (Apache-2.0) — nhật ký Windows thu trên máy chỉ chạy phần mềm lành, bảy máy: Windows 7 x86, 10 client, 11 client (2022 và 2023), Server 2022 độc lập / domain controller / Azure. Sysmon chạy `sysmonconfig-trace.xml`, có cả EID 1 và EID 3.
- **fkie-cad/socbed-eval-acsac-2021** (MIT, Fraunhofer FKIE) — hai nhóm `host1_bestpractice` và `host2_bestpractice`, mỗi nhóm 10 lượt mô phỏng. Bộ gốc có cả chuỗi tấn công, nhưng đọc hết 20 nhật ký attack console thì không bước nào gọi `rundll32`, và mọi event `rundll32` thu được đều có cha là tiến trình hệ thống.

Chi tiết ghi công, lý do loại các nguồn khác (OTRF/Security-Datasets, splunk/attack_data, EVTX-ATTACK-SAMPLES, cerberus-trace, fkie-cad/amides, DARPA OpTC) và cách tái tạo nằm ở `note.md`.

## Giới hạn phải nói rõ khi báo số

- Phân phối lệch nặng: một dòng lệnh duy nhất chiếm 786/1.251 event EID 1 (gần 63%). Nên báo theo dòng lệnh phân biệt (84 dòng) và theo từng nhánh rule, đừng chỉ báo theo event.
- Hai nguồn có phân phối khác hẳn nhau; báo riêng từng nguồn trước khi gộp.
- Đây là máy phòng thí nghiệm và máy mẫu giai đoạn 2021–2023, không phải máy người dùng doanh nghiệp thật. Tỉ lệ báo nhầm đo ở đây là chỉ số nội bộ.
- Các nhánh rule chưa có event bình thường nào đi qua: script nhúng thẳng trong dòng lệnh, URL trong dòng lệnh, đường dẫn UNC, DLL/CPL/OCX trong thư mục người dùng ghi được, `rundll32` chạy không đối số. Vì nhánh không đối số trống, **R2 chưa đo được** trên bộ này. Chưa có dữ liệu thì ghi là chưa đo được, không ghi là không báo nhầm.
