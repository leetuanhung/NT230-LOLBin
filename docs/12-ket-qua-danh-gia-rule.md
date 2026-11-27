# 12 — Đánh giá detector theo kịch bản

Kết quả cập nhật ngày 24/11/2026. Hai bản sửa giảm báo nhầm **Rundll32 từ 15 xuống 0 lượt** và **Mshta từ 15 xuống 3 lượt**. Cả hai giữ nguyên số kịch bản mô phỏng được phát hiện trên tập log đã chọn.

## Bộ dữ liệu và cách đếm

| Nhóm | Mô phỏng lạm dụng | Benign đối chứng |
|---|---|---|
| Rundll32 | 16 PoC Atomic và 4 biến thể | 27 capture từ hai bộ công khai, gồm 7 Nextron và 20 SOCBED |
| Mshta | 10 PoC Atomic và 4 biến thể | 15 lượt trong Windows VM, gồm 12 HTA cục bộ và 3 HTA mở qua HTTP loopback |

- Mỗi kịch bản mô phỏng có một capture đại diện. Các lượt chạy lặp và baseline hỗ trợ không được tính thêm. Với Rundll32 #10, capture đại diện là `POC-R10-COMMA-01`.
- Một kịch bản mô phỏng là **TP** nếu có ít nhất một cảnh báo trên tiến trình mục tiêu hoặc tiến trình hậu duệ liên kết với nó qua `Computer`, `ProcessGuid` và `ParentProcessGuid`. Nếu không có cảnh báo liên quan, kịch bản là **FN**. Chỉ số này đo khả năng phát hiện dấu hiệu mô phỏng trong log. Việc marker thực sự chạy là quan sát riêng.
- Một lượt benign là **FP** nếu có ít nhất một tiến trình mục tiêu bị cảnh báo, và là **TN** nếu tất cả tiến trình mục tiêu đều không bị cảnh báo. Mỗi file benign Rundll32 là một đơn vị đánh giá, kể cả khi chứa nhiều lần khởi chạy. Event nền không có nhãn được giữ làm ngữ cảnh.
- Nhãn benign của Mshta dựa trên chức năng đã kiểm tra của ứng dụng HTA. Các tiến trình Rundll32 được chọn từ SOCBED được xem là benign dựa trên nhật ký thí nghiệm và ngữ cảnh tiến trình. SOCBED không cung cấp nhãn benign xác nhận cho từng tiến trình này.

[Log benign Rundll32 và nguồn dữ liệu](../dataset_benign_rundll32/README.md) · [Danh mục và log benign Mshta](../dataset_benign_mshta/DATASET.md)

## Kết quả từng PoC

Cả 26 PoC có cảnh báo liên quan trong hai lần replay. Bảng liệt kê rule khớp trên tiến trình mục tiêu hoặc hậu duệ đã nối bằng GUID. ID nhóm theo bộ Atomic, nên một lượt có thể khớp rule của binary khác trong cùng chuỗi.

| PoC | Capture đại diện | Rule trước sửa | Rule sau sửa |
|---|---|---|---|
| POC-R01 | POC-R01-01 | R1 | R1 |
| POC-R02 | POC-R02-01 | R1 | R1 |
| POC-R03 | POC-R03-01 | R1 | R1 |
| POC-R04 | POC-R04-01 | R4 | R4 |
| POC-R05 | POC-R05-01 | R4 | R4 |
| POC-R06 | POC-R06-01 | R4 | R4 |
| POC-R07 | POC-R07-01 | R4 | R4 |
| POC-R08 | POC-R08-01 | M1, M2, R5 | M2, R5 |
| POC-R09 | POC-R09-01 | R3 | R3 |
| POC-R10 | POC-R10-COMMA-01 | R1 | R1 |
| POC-R11 | POC-R11-01 | R1 | R1 |
| POC-R12 | POC-R12-01 | R6 | R6 |
| POC-R13 | POC-R13-01 | R7 | R7 |
| POC-R14 | RUNDLL-BASE-03 | R1 | R1 |
| POC-R15 | POC-R15-01 | R5 | R5 |
| POC-R16 | POC-R16-01 | R3 | R3 |
| POC-M01 | POC-M01-01 | M1 | M1 |
| POC-M02 | POC-M02-01 | M1 | M1 |
| POC-M03 | POC-M03-01 | M1, M2 | M2 |
| POC-M04 | POC-M04-01 | M2, M5 | M2, M5 |
| POC-M05 | POC-M05-01 | M1, M2 | M2 |
| POC-M06 | POC-M06-01 | M1 | M1 |
| POC-M07 | POC-M07-01 | M3 | M3 |
| POC-M08 | POC-M08-01 | M3 | M3 |
| POC-M09 | POC-M09-01 | M1 | M1 |
| POC-M10 | POC-M10-01 | M3 | M3 |

## Biến thể đã đánh giá

Mỗi biến thể kiểm tra một thay đổi chính so với lượt đối chứng trong Windows VM. Tám biến thể bên dưới đã được tính trong 34 kịch bản mô phỏng.

| Binary | Mã lượt (`run_id`) | Thay đổi so với lượt đối chứng | Cảnh báo trước → sau khi giảm FP |
|---|---|---|---|
| Rundll32 | `VAR-R7-ORD-01` | Gọi cùng export bằng **số thứ tự (ordinal)** thay cho tên hàm. | R1 → R1 trên Rundll32 |
| Rundll32 | `VAR-R1-NAME-01` | Đổi **tên tệp module**, giữ nguyên nội dung tệp và thư mục chứa. | R1 → R1 trên Rundll32 |
| Rundll32 | `VAR-R3-PATH-01` | Đổi **thư mục chứa module**, giữ tên và nội dung tệp. Cả hai đường dẫn thuộc nhóm `user_writable`. | R1 → R1 trên Rundll32 |
| Rundll32 | `VAR-R8-PARENT-01` | Đổi **tiến trình cha trực tiếp** của Rundll32 từ CMD sang PowerShell. | R1 → R1 trên Rundll32 |
| Mshta | `VAR-M-H1-NAME-01` | Đổi **tên tệp HTA** trong cùng thư mục, giữ nguyên nội dung tệp. | M1 + M2 → M2 trên CMD con |
| Mshta | `VAR-M-H2-PATH-01` | Đổi **thư mục chứa HTA**, giữ tên và nội dung tệp. | M1 + M2 → M2 trên CMD con |
| Mshta | `VAR-M-H3-PARENT-01` | Đổi **tiến trình cha trực tiếp** của Mshta từ PowerShell sang CMD. | M1 + M2 → M2 trên CMD con |
| Mshta | `VAR-M-H4A-API-01` | Đổi **API mà HTA dùng để mở tiến trình con** từ `Run` sang `ShellExecute`. Chuỗi tiến trình quan sát được vẫn là Mshta → CMD. | M1 + M2 → M2 trên CMD con |

Cả bốn biến thể Rundll32 giữ R1 vì module vẫn ở đường dẫn `user_writable`. Cả bốn biến thể Mshta giữ M2 vì log xác nhận quan hệ cha–con giữa Mshta và CMD bằng GUID. Ở biến thể đổi API, Sysmon Event ID 1 ghi tiến trình được tạo. Loại API đã dùng được xác nhận từ thiết kế thí nghiệm và nội dung HTA.

## Kết quả trước và sau khi giảm FP

Cả hai phiên bản Python được chạy lại ngoại tuyến trên cùng 76 capture đại diện. Bản trước sửa lấy từ commit `05773b1`. Bản sau sửa có điều chỉnh R1 và M1. Mỗi lượt đóng góp đúng một ô TP, FP, FN hoặc TN.

| Bộ rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Rundll32 trước sửa | 20 | 15 | 0 | 12 | 57,14% | 100% | 72,73% | 55,56% |
| Rundll32 sau sửa | **20** | **0** | **0** | **27** | **100%** | **100%** | **100%** | **0%** |
| Mshta trước sửa | 14 | 15 | 0 | 0 | 48,28% | 100% | 65,12% | 100% |
| Mshta sau sửa | **14** | **3** | **0** | **12** | **82,35%** | **100%** | **90,32%** | **20%** |

Precision = `TP/(TP+FP)`. Recall = `TP/(TP+FN)`. F1 = `2TP/(2TP+FP+FN)`. FPR = `FP/(FP+TN)`.

| Nhóm benign | Số lượt | FP trước sửa | TN trước sửa | FP sau sửa | TN sau sửa |
|---|---:|---:|---:|---:|---:|
| Rundll32 — Nextron | 7 | 0 | 7 | 0 | 7 |
| Rundll32 — SOCBED | 20 | 15 | 5 | 0 | 20 |
| Mshta — HTA cục bộ | 12 | 12 | 0 | 0 | 12 |
| Mshta — HTTP loopback | 3 | 3 | 0 | 3 | 0 |

Trước sửa, 15 capture SOCBED có tổng cộng **53 tiến trình mục tiêu bị báo nhầm**. Bảng chính dùng 15 FP vì đếm theo capture. Với Mshta, PoC #3, #5 và cả bốn biến thể mất M1 trên tiến trình gốc và giữ M2 trên tiến trình con. Sáu kịch bản vẫn là TP theo cách đếm chuỗi. Số lượt có cảnh báo ngay trên tiến trình gốc giảm từ 10 xuống 8 trong các PoC Mshta và từ 4 xuống 0 trong các biến thể.

## Feature và thay đổi rule

Feature là đặc điểm rút ra từ log. Rule có thể dùng một feature để quyết định cảnh báo hoặc giữ nó làm bằng chứng phục vụ phân tích.

| Rule | Nguồn báo nhầm trước sửa | Điều chỉnh |
|---|---|---|
| **R1** | `rundll_export_style=ordinal` biểu diễn lời gọi export bằng số, chẳng hạn `#141`. Các lượt SOCBED dùng ordinal trên `EDGEHTML.dll` trong ngữ cảnh dịch vụ `wsappx`, và chỉ riêng ordinal đã đủ kích R1. | Giữ ordinal trong feature và bằng chứng của cảnh báo khi R1 đã khớp. R1 phát cảnh báo dựa trên script inline hoặc module ở đường dẫn `user_writable`/UNC. |
| **M1** | `target_path_class=user_writable` biểu diễn phân loại đường dẫn HTA cục bộ. `has_url` cho biết đối số chứa URL. Cả hai đặc điểm đều có thể xuất hiện khi mở ứng dụng HTA hợp lệ. | Giữ đường dẫn HTA cục bộ trong `features`. M1 tiếp tục cảnh báo với URL, script inline và HTA qua UNC. Hai PoC Mshta #6 và #9 vẫn có M1 nhờ nhánh URL và UNC tương ứng. |

`user_writable` là phân loại dựa trên chuỗi đường dẫn. Detector lưu nó mà không kiểm tra quyền ghi thực tế. M1 hiện vẫn cảnh báo ba lượt URL loopback. Việc gỡ riêng các điều kiện độc lập có thể làm mất dấu hiệu trên một tiến trình nếu log chỉ ghi nhận ordinal hoặc đường dẫn HTA cục bộ.

[Bảng điều kiện M1–M5 và R1–R7](../detector/README.md#mười-hai-rule-trong-python)

## Tái lập bảng kết quả từ repo

Dùng bản clone Git có lịch sử chứa `05773b1` và `b201880`, với Python 3.10 trở lên. Công cụ lấy hai phiên bản detector từ Git và xác minh SHA-256 của từng capture theo [manifest đánh giá](../evaluation/baseline-76-v1/manifest.json). Với các log trong Git, SHA-256 được tính sau khi chuẩn hóa CRLF thành LF để Windows và Linux dùng cùng manifest.

Từ thư mục gốc repo, chạy đủ 76 capture có sẵn:

```powershell
python tools/replay_rule_baseline.py --public-only
```

Repo đi kèm [bản công khai của Rundll32 #14](../evaluation/baseline-76-v1/public-captures/RUNDLL-BASE-03-sysmon.jsonl). Bản này đổi tên máy, tên hồ sơ người dùng và GUID, giữ liên kết cha–con và các tín hiệu detector cần. Manifest ghi hash riêng cho bản công khai và giữ hash của bản gốc. Nếu có bản gốc và muốn đối chiếu, truyền đường dẫn của tệp:

```powershell
python tools/replay_rule_baseline.py --recovered-capture "C:/Logs/RUNDLL-BASE-03-sysmon.jsonl" --output baseline-replay.json
```

Bảng in ra gồm bốn hàng trước/sau và mọi chỉ số đã công bố. Công cụ cũng dùng bản công khai khi chạy lệnh mặc định. Tùy chọn `--output` lưu thêm JSON với kết quả theo kịch bản và rule khớp vào một tệp mới. Phép đánh giá chỉ đọc log hiện có.

## Phạm vi kiểm chứng và tiến độ

- Đây là đánh giá phát triển. Cùng tập log đã được dùng để phân tích lỗi và kiểm tra bản sửa. Chưa có kết quả trên tập kiểm thử độc lập. Các tỷ lệ phản ánh các kịch bản và nguồn đã chọn.
- R2 đã có unit test với sự kiện mạng giả lập. Bộ đánh giá hiện chưa đo được R2 trên ca khớp ngoài bộ giả lập hoặc đo FP cho mọi nhánh của M2–M5 và R2–R7.
- Các bản clone trước khi bổ sung bản công khai của Rundll32 #14 chỉ có 75 capture. Bản công khai và bản gốc đều khớp R1 cho lượt #14 và cho cùng bảng kết quả 76 capture.
- Bảng 76 capture được đo bằng replay ngoại tuyến. Phần đọc Sysmon gần thời gian thực được kiểm chứng riêng trong Windows VM. Các file Sigma là bản tham khảo và chưa được kiểm chứng trên backend SIEM. [Kết quả của chế độ luồng](13-detector-theo-luong.md)
- [Kết quả pilot cũ](../reports/pilot-evaluation.json) thuộc một phiên bản và tập lượt riêng. Đây là mốc lịch sử của pipeline.
