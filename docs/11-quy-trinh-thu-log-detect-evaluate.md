# 11 — Quy trình thu log, chạy detector và evaluator

Tài liệu này mô tả pipeline hoàn chỉnh của đồ án:

```text
Scenario trong Windows VM
→ Sysmon Event ID 1/3
→ RUN_ID-sysmon.jsonl
→ detector
→ RUN_ID-results.jsonl
→ journal có ground truth
→ evaluator
→ RUN_ID-evaluation.json
```

Chỉ thực hiện trong Windows VM do nhóm kiểm soát, có snapshot/rollback. Demo dùng marker vô hại hoặc simulated abuse đã định nghĩa; không dùng malware thật, C2 Internet, credential theft, exfiltration hoặc persistence.

## 1. Các file trong một run

Với `RUN_ID=DEMO-M01-01`, pipeline tạo các file:

| File | Vai trò |
|---|---|
| `raw/runs/DEMO-M01-01/DEMO-M01-01-sysmon.jsonl` | Telemetry Sysmon gốc dùng làm input detector |
| `raw/runs/DEMO-M01-01/DEMO-M01-01-metadata.jsonl` hoặc `DEMO-M01-01-run.json` | Thời gian, mô tả và khai báo ban đầu của run |
| `reports/runs/DEMO-M01-01/DEMO-M01-01-results.jsonl` | Output của detector |
| `reports/runs/DEMO-M01-01/DEMO-M01-01-journal.jsonl` | Ground truth đã được người vận hành xác nhận |
| `reports/runs/DEMO-M01-01/DEMO-M01-01-evaluation.json` | TP/TN/FP/FN và metric của run |

Mỗi `run_id` chỉ được dùng một lần. Không xóa hoặc ghi đè run cũ để có kết quả đẹp; dùng mã mới.

## 2. Chuẩn bị trước khi thu log

Kiểm tra:

- VM `Win11-Malware` đang chạy và có snapshot `03-scenario-ready`.
- Sysmon service đang chạy.
- Sysmon thu Event ID 1; Event ID 3 phải được bật nếu cần kiểm tra R2.
- VM không chứa dữ liệu thật; mạng được kiểm soát.
- `capture-run.ps1` và `export-sysmon.ps1` nằm cùng thư mục trong VM.
- Đồng hồ của Windows VM hợp lý để đối chiếu thời gian.

Trên host Linux, kiểm tra VM và QEMU Guest Agent nếu dùng automation:

```bash
virsh -c qemu:///system list --all
virsh -c qemu:///system qemu-agent-command Win11-Malware '{"execute":"guest-ping"}'
```

Kiểm tra code trước buổi demo:

```bash
cd /home/tuanhung/Documents/LOLBin-Detection
python3 -m unittest discover -s tests -v
python3 -m py_compile detector/*.py tools/*.py
```

## 3. Thu log thủ công trong Windows VM

### 3.1 Mở PowerShell

Mở PowerShell với quyền phù hợp, đi đến thư mục chứa hai script và chỉ cho phép chạy script trong cửa sổ hiện tại:

```powershell
cd "$env:USERPROFILE\Desktop\LOLBinTools"
Set-ExecutionPolicy -Scope Process Bypass
```

### 3.2 Bắt đầu capture

Ví dụ simulated abuse vô hại:

```powershell
.\capture-run.ps1 `
  -RunId DEMO-M01-01 `
  -Label simulated_abuse `
  -Description "mshta inline harmless demo"
```

Script ghi thời điểm bắt đầu rồi dừng tại:

```text
Press Enter when the actions are finished
```

Chưa nhấn Enter.

### 3.3 Thực hiện đúng một scenario

Với demo M1 vô hại, mở hộp thoại Run bằng `Windows + R`, nhập:

```text
mshta.exe javascript:close()
```

Lệnh chỉ mở `mshta.exe` với inline JavaScript đóng cửa sổ ngay. Sau khi hành động hoàn tất, quay lại PowerShell capture và nhấn Enter.

`capture-run.ps1` gọi `export-sysmon.ps1`, chỉ xuất Event ID 1/3 từ thời điểm bắt đầu và tạo trên Desktop:

```text
DEMO-M01-01-sysmon.jsonl
DEMO-M01-01-run.json
```

Đối với benign run, dùng mã khác, khai báo `-Label benign`, mở ứng dụng bình thường như Notepad, đóng ứng dụng rồi mới nhấn Enter.

### 3.4 Chuyển file về host

Chuyển file qua cơ chế nội bộ đã được nhóm kiểm soát. Không gửi raw log qua dịch vụ công khai. Đặt telemetry tại:

```text
raw/runs/DEMO-M01-01/DEMO-M01-01-sysmon.jsonl
```

## 4. Định dạng input của detector

Detector nhận JSONL phẳng: mỗi dòng là một JSON object Sysmon.

Event ID 1 cần các trường P0:

```text
EventID
UtcTime
Computer
Image
OriginalFileName
CommandLine
ProcessGuid
ParentProcessGuid
ParentImage
ParentCommandLine
```

Event ID 3 phục vụ R2 cần:

```text
EventID
UtcTime
Computer
Image
ProcessGuid
Initiated
Protocol
DestinationIp
DestinationPort
```

Ví dụ:

```jsonl
{"EventID":1,"UtcTime":"2026-11-06T07:00:00.000Z","Computer":"LAB-VM","Image":"C:\\Windows\\System32\\mshta.exe","OriginalFileName":"MSHTA.EXE","CommandLine":"mshta.exe javascript:close()","ProcessGuid":"{GUID-1}","ParentProcessGuid":"{GUID-0}","ParentImage":"C:\\Windows\\explorer.exe","ParentCommandLine":"C:\\Windows\\explorer.exe"}
```

Không thêm `label`, `run_id` hoặc kết quả mong đợi vào input detector.

## 5. Review telemetry trước khi đánh giá

Chạy:

```bash
python3 tools/review_run.py raw/runs/DEMO-M01-01/DEMO-M01-01-sysmon.jsonl
```

Người vận hành phải kiểm tra:

- scenario đã thực sự chạy;
- đúng cửa sổ thời gian;
- có event mục tiêu;
- `Computer` và `ProcessGuid` đúng;
- không thiếu P0 fields cần cho rule;
- Event ID 3 có mặt nếu muốn kết luận về R2.

Nếu scenario lỗi, bị chặn hoặc thiếu telemetry, không gán `success/complete` chỉ để đưa run vào metric.

## 6. Chạy detector

Tạo thư mục report:

```bash
mkdir -p reports/runs/DEMO-M01-01
```

Chạy:

```bash
python3 -m detector.detect \
  --input raw/runs/DEMO-M01-01/DEMO-M01-01-sysmon.jsonl \
  --output reports/runs/DEMO-M01-01/DEMO-M01-01-results.jsonl
```

Input:

```text
RUN_ID-sysmon.jsonl
```

Output:

```text
RUN_ID-results.jsonl
```

Mỗi dòng output tương ứng một Event ID 1 và chứa:

- telemetry nhận diện process;
- feature detector trích xuất;
- `alerts` và `rule_id` nếu có;
- `status`: `alert`, `no_match` hoặc `incomplete`;
- `missing_fields`.

`no_match` không có nghĩa event đã được chứng minh benign. Detector chưa biết ground truth.

## 7. Tạo journal ground truth

Sau khi review, tạo:

```text
reports/runs/DEMO-M01-01/DEMO-M01-01-journal.jsonl
```

Nội dung một dòng:

```jsonl
{"run_id":"DEMO-M01-01","Computer":"LAB-VM","label":"simulated_abuse","process_guids":["{GUID-1}"],"run_status":"success","telemetry_status":"complete"}
```

Quy tắc:

- `Computer` và GUID phải chép từ telemetry đã review.
- `label` chỉ là `benign` hoặc `simulated_abuse`.
- `process_guids` gồm các process mục tiêu thuộc run, không phải mọi process nền.
- `run_status=success` chỉ khi hành động thực sự hoàn tất.
- `telemetry_status=complete` chỉ khi có đủ log và trường cần thiết.
- Ground truth đến từ thiết kế scenario và quan sát thực tế, không lấy alert làm nhãn.

## 8. Chạy evaluator

Evaluator nhận hai input:

```text
RUN_ID-results.jsonl
RUN_ID-journal.jsonl
```

Evaluator hiện ghi JSON ra stdout, không có tham số `--output`. Dùng chuyển hướng để lưu file:

```bash
python3 -m detector.evaluate \
  --results reports/runs/DEMO-M01-01/DEMO-M01-01-results.jsonl \
  --journal reports/runs/DEMO-M01-01/DEMO-M01-01-journal.jsonl \
  > reports/runs/DEMO-M01-01/DEMO-M01-01-evaluation.json
```

Output:

```text
RUN_ID-evaluation.json
```

Ý nghĩa:

| Ground truth | Detector | Outcome |
|---|---|---|
| `simulated_abuse` | có alert | TP |
| `simulated_abuse` | không alert | FN |
| `benign` | có alert | FP |
| `benign` | không alert | TN |

Run lỗi, telemetry thiếu hoặc thiếu P0 fields sẽ bị `excluded`, không tự biến thành FN/TN.

## 9. Xem kết quả

```bash
cat reports/runs/DEMO-M01-01/DEMO-M01-01-evaluation.json
```

Một TP M1 có dạng:

```json
{
  "counts": {"FN": 0, "FP": 0, "TN": 0, "TP": 1},
  "eligible_runs": 1,
  "excluded_runs": 0,
  "runs": [
    {
      "alerted": true,
      "label": "simulated_abuse",
      "outcome": "TP",
      "rule_ids": ["M1"],
      "run_id": "DEMO-M01-01"
    }
  ]
}
```

Metric của một run đơn lẻ chỉ chứng minh pipeline hoạt động; không được trình bày như hiệu năng tổng quát.

## 10. Tổng hợp nhiều run

Khi các run đều có `results` và `journal`:

```bash
python3 tools/summarize_runs.py
```

Output mặc định:

```text
reports/pilot-evaluation.json
```

File tổng hợp có TP/FP/TN/FN, Precision, Recall, F1 và FPR theo run. Luôn báo thêm số run, số scenario, run bị loại và giới hạn dataset.

Tệp pilot trên ghi nhận các lượt journal đủ điều kiện của pipeline. Báo cáo hiện tại chạy lại hai phiên bản detector trên một tập capture đại diện và đối chiếu cảnh báo theo chuỗi tiến trình của từng kịch bản. [Báo cáo theo kịch bản](12-ket-qua-danh-gia-rule.md)

## 11. Chạy toàn bộ pipeline tự động

Khi không cần demo thao tác thủ công, `tools/vm_lab.py` tự chạy scenario vô hại, xuất/kéo log, chạy detector, tạo journal và evaluator:

```bash
export LOLBIN_VM='Win11-Malware'
python3 tools/vm_lab.py M01-01
```

Script từ chối ghi đè run cũ. Các scenario hợp lệ được liệt kê trong `SCENARIOS` của `tools/vm_lab.py`.

## 12. Lỗi thường gặp

### Output đã tồn tại

```text
A file for RUN_ID already exists
```

Dùng `run_id` mới. Không xóa artifact cũ một cách âm thầm.

### Detector báo `incomplete`

Xem `missing_fields`. Nếu field thực sự không tồn tại, ghi giới hạn và không dùng run để kết luận rule bị bỏ sót.

### Evaluator báo process result missing

`Computer` hoặc GUID trong journal không khớp output detector. Chép lại từ event mục tiêu đã review.

### Không có Event ID 3

Không kết luận R2 âm tính. Kiểm tra Sysmon network monitoring và collector trước.

### Scenario bị chặn

Ghi `run_status=blocked` hoặc `failed`, lưu bằng chứng và dừng. Không tắt bảo vệ chỉ để tạo TP.

## 13. Checklist bàn giao

- [ ] Run ID duy nhất.
- [ ] Chỉ một scenario trong run.
- [ ] Có mục đích, nhãn dự kiến và thời gian.
- [ ] Raw Sysmon JSONL được giữ nguyên.
- [ ] Đã review event và GUID mục tiêu.
- [ ] Detector chạy mà không đọc label.
- [ ] Journal được xác nhận sau khi review.
- [ ] Evaluator tạo outcome đúng đơn vị run.
- [ ] Log nhạy cảm không được đưa lên repository công khai.
- [ ] Metric được mô tả đúng phạm vi pilot.

Liên quan: [Detector README](../detector/README.md), [Safety](../SAFETY.md), [Phương pháp và dataset](02-phuong-phap-va-kien-truc.md), [Kết quả đánh giá](12-ket-qua-danh-gia-rule.md).
