# Cập nhật detector và kết quả đánh giá

Cập nhật ngày 20/12/2026. Tài liệu này ghi lại thay đổi so với mốc công khai trước đó (`ea1824f`, 27/11/2026) và kết quả của từng vòng đánh giá.

## Tóm tắt

- Detector tăng từ **12 lên 26 rule**, đọc thêm Sysmon Event ID 7 và 11.
- Bản cuối bắt **9/10 file log tấn công mới** và báo nhầm **8/50 ca lành tính mới**.
- Recall chưa đủ mẫu để khẳng định mục tiêu 85%. Báo nhầm 16% **chưa đạt** mục tiêu 10%.

## Những gì đã cập nhật

| Phần | Trước | Hiện tại |
|---|---|---|
| Rule Mshta | M1–M5 | M1–M10 |
| Rule Rundll32 | R1–R7 | R1–R16 |
| Event ID | 1, 3 | 1, 3, 7, 11 |
| Dấu hiệu yếu đứng một mình | Thành cảnh báo | Ghi ở mức `low`, không báo động |
| Nhận diện hàm của Rundll32 | Cặp tên cố định | Bảng API theo tên, hậu tố A/W và ordinal |
| Dữ liệu đánh giá | 76 capture phát triển | Thêm held-out, log công khai và benign mới |

### Rule mới

| Rule | Phát hiện | Event ID |
|---|---|---|
| M6, R10 | Binary bị đổi tên hoặc chạy ngoài thư mục hệ thống | 1 |
| M7, R12 | Nạp DLL từ vị trí đáng ngờ; M7 còn nhận `scrobj.dll` | 7 |
| M8, R13 | Ghi file thực thi hoặc script; R13 còn nhận file dump | 11 |
| M9 | Ứng dụng Office hoặc OneNote mở Mshta | 1 |
| M10, R15 | Tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler | 1 |
| R8 | `comsvcs.dll` ghi bộ nhớ tiến trình | 1 |
| R9 | ClickOnce từ URL, UNC, Temp hoặc Public | 1 |
| R11 | Rundll32 tạo tiến trình con đáng ngờ | 1 |
| R14 | Rundll32 chạy không có tham số | 1 |
| R16 | Gọi DLL thiếu đường dẫn và tên hàm, hoặc đuôi file lạ | 1 |

M1, M2, M4, R1, R3, R5, R6 và R7 cũng được chỉnh điều kiện. [Điều kiện đầy đủ](../detector/README.md)

### Công cụ và tài liệu

- Công cụ chạy kịch bản benign trong VM, chấm held-out, chấm log công khai và đo đánh đổi telemetry.
- Cấu hình Sysmon mẫu cho bốn loại sự kiện: [sysmon-lab-config.xml](../tools/sysmon-lab-config.xml).
- Unit test: 100 test đạt trên máy phát triển. Bản tải từ GitHub báo 95 đạt, 5 bỏ qua, vì năm test cần file PPTX hoặc log bên thứ ba chỉ giữ cục bộ.
- [Báo cáo đồ án](15-bao-cao-do-an.md), [đối chiếu MITRE ATT&CK](15-bao-cao-do-an.md#612-đối-chiếu-với-mitre-attck), [so sánh SigmaHQ](../reports/sigma-baseline-20261210/summary.md) và [trang giải thích bằng hình](../visualize/README.md).

## Cách đánh giá

1. Khóa detector, quy trình và danh sách dữ liệu bằng SHA-256.
2. Thu hoặc tải dữ liệu mới, gán nhãn rồi khóa nhãn.
3. Chấm một lần, không sửa rule hay nhãn theo kết quả.
4. Phân tích lỗi và sửa rule. Bộ vừa chấm trở thành dữ liệu phát triển, vòng sau phải dùng bộ khác.

## Kết quả trên dữ liệu mới

### Phát hiện tấn công

Đơn vị là một file log tấn công do bên thứ ba công bố. File được tính là phát hiện khi có ít nhất một cảnh báo đúng.

| Vòng | Phiên bản | Kết quả | Khoảng Wilson 95% | Bản trước, cùng dữ liệu |
|---|---|---:|---|---|
| [1](../reports/external-attacks2-20261219/README.md) | 21 rule | 30/39 (76,9%) | 61,7–87,4% | 12 rule: 16/39 (41,0%) |
| [2](../reports/round2-20261219/README.md) | 23 rule | 15/18 (83,3%) | 60,8–94,2% | 21 rule: 13/18 |
| [**3**](../reports/round3-20261219/README.md) | **26 rule** | **9/10 (90%)** | **59,6–98,2%** | 23 rule: 8/10 |

Mỗi vòng dùng bộ dữ liệu khác nhau, nên **không đọc ba dòng thành một đường tăng liên tục**. Chỉ cột cuối so sánh hai phiên bản trên cùng dữ liệu.

### Báo nhầm

| Bộ | Phiên bản | Thường ngày | Sát ranh giới | Quản trị từ xa | Tổng |
|---|---|---:|---:|---:|---:|
| Benign v3 | 21 rule | – | – | – | 9/49 (18,4%) |
| Benign v4 | 23 rule | 0/31 | 12/19 | – | 12/50 (24%) |
| **Benign v5** | **26 rule** | **0/25** | **6/14** | **2/11** | **8/50 (16%)** |

Trên cùng bộ v5, bản 23 rule báo nhầm 12/50. Nhóm sát ranh giới gồm các tình huống được cố ý chọn gần điều kiện của rule.

### Lỗi còn lại của bản 26 rule

| Lỗi | Tình huống | Rule | Hướng xử lý, chưa thực hiện |
|---|---|---|---|
| Báo nhầm | HTA nội bộ chạy file lệnh | M1, M2 | Danh sách máy chủ được phép |
| Báo nhầm | Công cụ hỗ trợ gọi PowerShell | M2 | Danh sách ứng dụng được phép |
| Báo nhầm | HTA mở thẳng từ trình duyệt | M4 | Chấp nhận, vì trùng cách phát tán phổ biến |
| Báo nhầm | Thông báo bảo trì qua WMI | M10 | Danh sách tài khoản quản trị |
| Báo nhầm | DLL nội bộ không ký trong AppData | R1, R12 | Ký số DLL nội bộ |
| Báo nhầm | Gõ lệnh thiếu tên hàm | R16 | Xem xét hạ xuống `low` |
| Báo nhầm | Cài phông chữ bằng file INF | R4 | Cần thêm nguồn dữ liệu |
| Báo nhầm | Đăng ký DLL từ công cụ triển khai | R15 | Danh sách công cụ được phép |
| Bỏ sót | LockBit mở ghi chú đòi tiền chuộc bằng HTA | Không có | Xem xét tiến trình cha |

## Kết quả trên dữ liệu đã biết

Các số này kiểm tra rằng sửa rule không làm hỏng phần cũ. **Chúng không đo khả năng tổng quát.**

| Bộ | Bản 26 rule |
|---|---|
| 76 capture phát triển | TP 34, FP 0, TN 42, FN 0 |
| 8 biến thể (trong 76 capture) | 8/8 phát hiện |
| Held-out v1, 11 ca | TP 3, FP 0, TN 7, **FN 1** |
| Held-out v2, 10 ca | TP 4, FP 0, TN 6, FN 0 |
| Benign mở rộng, 110 ca | 4 báo nhầm |

Ca bỏ sót ở held-out v1 (P03) là **cái giá của mức `low`**: HTA từ IP nội bộ không kèm hành vi khác không còn được báo động. Bản 12 rule trước đây bắt được ca này.

## Hiệu năng và đánh đổi

- **Độ trễ:** p95 từ 2,4 đến 2,9 ms cho một lô có cảnh báo, tối đa 6.287 sự kiện. Chưa tính Event ID 7, 11 và độ trễ của Windows Event Log.
- **Chế độ luồng:** kết quả trùng chế độ offline ở cả ba mức nhiễu.
- **Lượng log:** trên 67 file log tấn công đã biết, chỉ Event ID 1 (7,7% số bản ghi) đã bắt 62/67 file, bằng khi dùng đủ bốn loại. Event ID 3, 7 và 11 tăng số file có từ hai rule trở lên, từ 31 lên 37. [Chi tiết](../reports/tradeoff-20261220/README.md)

## Giới hạn

- Vòng 3 chỉ có 10 file tấn công hợp lệ; ba file chỉ gồm lệnh đã gặp trước đó, bỏ chúng thì còn 6/7.
- Các ca benign là kịch bản dựng trong VM, không phải hoạt động thật của một tổ chức.
- Người viết rule cũng gán nhãn và soạn ca benign. Điều kiện của R15 được viết khi đã biết nhóm quản trị từ xa.
- Ca tấn công và ca benign đến từ hai nguồn khác nhau, nên không ghép thành một Precision hay F1.
- Một số nhánh rule mới chỉ có unit test. File Sigma là bản tham khảo, chưa kiểm chứng trên SIEM.
- HTA chỉ hiện cửa sổ, không có hành vi khác, vẫn có thể bị bỏ sót.

## Dữ liệu nào có trong repository

Repository chứa code, rule, test, quy trình, nhãn, hash và số liệu tổng hợp. Log thô, kết quả từng ca của các bộ tháng 12 và log của bên thứ ba **không được đưa lên**, vì chứa tên máy, tài khoản và SID hoặc thuộc nguồn khác. Danh sách file và commit nguồn nằm trong `selection.json` của từng vòng.

Tên tài khoản và tên máy trong các file đã công bố được thay bằng `LabUser` và `LAB-VM`. Do đó hash của vài file cấu hình như `tools/heldout5/benign.json` không còn khớp `freeze.txt`; hash của mã detector vẫn khớp. Khi chạy lại trong VM, thay `LabUser` bằng tài khoản thật của VM.

Vì vậy, từ bản clone có thể chạy lại unit test, tập 76 capture và detector trên log mẫu, nhưng không chấm lại được các vòng tháng 12 nếu chưa tải hoặc thu lại log.

```bash
python3 -m pytest -q
python3 tools/replay_rule_baseline.py
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl
```
