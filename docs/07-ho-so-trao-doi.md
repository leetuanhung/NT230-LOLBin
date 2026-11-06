# 07 — Hồ sơ quyết định hiện tại

Cập nhật ngày 04/11/2026. Đây là bản tổng hợp những gì đã trao đổi và chốt cho đồ án.

## 1. Đề tài thực sự yêu cầu gì?

Đề tài là phát hiện **lạm dụng binary hợp pháp của Windows (LOLBins)**, không phải viết malware. Nhóm chọn hai binary:

- `mshta.exe` — MITRE ATT&CK T1218.005.
- `rundll32.exe` — MITRE ATT&CK T1218.011.

Đầu ra bắt buộc:

- Ít nhất 3 scenario benign và 3 PoC/biến thể có kiểm soát.
- Dataset chứa process tree, full command line và quan hệ parent–child; bổ sung network/module telemetry khi cần.
- Detector bằng rule hoặc ML; hướng hiện tại làm cả rule baseline và ML đơn giản.
- Đánh giá bằng TP, FP, TN, FN, Precision, Recall, F1 và FPR.
- Có log/telemetry, source code, sơ đồ, demo và hướng dẫn tái lập.

## 2. Cách chấm 10 điểm

| Hạng mục | Điểm | Bằng chứng nên chuẩn bị |
|---|---:|---|
| Hiểu cơ chế và thiết kế PoC | 3 | Giải thích luồng thực thi, điều kiện, giới hạn; source, sơ đồ, demo, log |
| Biến thể/evasion có kiểm soát | 2 | ≥3 biến thể và đối chứng benign; bảng scenario; kết quả trước/sau |
| Detector và kỹ thuật phát hiện | 4 | Rule/model độc lập với PoC; feature hợp lý; telemetry; phân tích false positive |
| Đánh giá, tái lập và an toàn | 1 | Metrics, README, cấu hình VM, checklist an toàn, kết quả tái chạy |

Hạng mục detector chiếm nhiều điểm nhất, nhưng detector chỉ đáng tin nếu dataset và nhãn được thiết kế trước.

## 3. LOLBin là gì?

LOLBin là binary hợp pháp, thường có sẵn hoặc được tin cậy trên Windows, nhưng có chức năng mà attacker có thể lợi dụng. Tên binary **không tự chứng minh ác ý**. Phải xét đồng thời:

- binary nào chạy;
- command line và arguments;
- đường dẫn tệp/DLL/HTA;
- parent và child process;
- chữ ký/hash nếu có;
- DNS/network/module load;
- ngữ cảnh người dùng, máy và scenario.

## 4. Hai binary được chọn

### `mshta.exe`

Chức năng hợp pháp là chạy HTML Application (HTA), có thể chứa script. Điểm đáng quan sát là nguồn HTA/script, URL hay local path, thư mục user-writable, parent gọi nó, child được sinh ra và network/DNS liên quan.

### `rundll32.exe`

Chức năng hợp pháp là gọi một exported function trong DLL. Điểm đáng quan sát là DLL path, tên export, đối số, chữ ký DLL, thư mục user-writable, parent/child, module load và network liên quan.

Không dùng payload thật. Scenario mô phỏng chỉ tạo marker vô hại và chạy trong VM có snapshot/rollback.

## 5. Telemetry cần thu

Sysmon chỉ ghi telemetry, không tự phán quyết benign/malicious.

| Event ID | Vai trò |
|---:|---|
| 1 | Process creation: Image, CommandLine, ParentImage, ProcessGuid, ParentProcessGuid, hash... |
| 3 | Network connection; cần bật/cấu hình và kiểm tra collector |
| 7 | Image/module load; hữu ích cho DLL nhưng có thể rất nhiều log |
| 22 | DNS query; hữu ích khi scenario dùng hostname |

Event ID 1 là bắt buộc. Dùng `ProcessGuid` để nối sự kiện; PID có thể được tái sử dụng.

## 6. Dataset và nhãn

Một scenario không phải một dòng. Mỗi scenario cần chạy lặp có kiểm soát để tạo nhiều process instances, nhưng các lượt lặp không được coi là nhiều kiểu hành vi độc lập.

Schema tối thiểu đề xuất:

| Nhóm | Trường |
|---|---|
| Quản lý thử nghiệm | `run_id`, `scenario_id`, `variant_id`, `label`, `status`, `timestamp`, `vm_snapshot` |
| Process | `Image`, `OriginalFileName`, `CommandLine`, `ProcessGuid`, `ParentProcessGuid`, `ParentImage`, `ParentCommandLine`, `User`, `Hashes` |
| Network/DNS | process GUID, destination IP/port/hostname, protocol, query name |
| Module | loaded image, signature/hash nếu thu được |
| Bằng chứng | marker success, đường dẫn log thô, ghi chú lỗi/bị chặn |

Nhãn phải đến từ thiết kế scenario và bằng chứng chạy, không lấy kết luận của detector làm nhãn.

## 7. Feature cho detector

- `is_mshta`, `is_rundll32`.
- `has_url`, loại scheme, loại extension.
- `command_length`, `argument_count`, tỷ lệ ký tự đặc biệt.
- đường dẫn nằm trong vùng user-writable hay không.
- parent thuộc Office/script host/shell hay parent hợp lệ đã biết.
- độ hiếm của cặp parent–child hoặc argument.
- DLL/HTA có chữ ký hoặc nguồn đáng tin hay không.
- có network/DNS/module load/child process hay không.

Feature là giá trị suy ra; log gốc phải được giữ riêng để kiểm tra lại.

## 8. Hướng detector đã chọn

1. **Rule baseline:** giải thích được, nhanh và bám sát đề bài.
2. **Supervised Logistic Regression:** detector ML chính, dùng dữ liệu đã gán nhãn benign/PoC.
3. **Decision Tree:** chỉ dùng hỗ trợ trực quan/so sánh nếu cần.
4. **Isolation Forest:** tùy chọn để so sánh với luận văn Twente; không phải hướng chính.

Không cần deep learning. Với người mới, khó nhất không phải gọi hàm `fit`, mà là thiết kế dữ liệu, nhãn và cách đánh giá không bị leakage.

## 9. Supervised, unsupervised và semi-supervised

- **Supervised learning:** học từ dữ liệu đã có nhãn benign/malicious. Phù hợp nhất vì scenario trong lab cho phép biết nhãn.
- **Unsupervised learning:** không dùng nhãn khi huấn luyện; tìm mẫu hiếm/bất thường. Hữu ích khi nhãn thiếu nhưng dễ coi hoạt động benign hiếm là bất thường.
- **Semi-supervised learning:** dùng ít dữ liệu có nhãn và nhiều dữ liệu chưa nhãn, chẳng hạn pseudo-labeling hoặc active learning. Không cần dùng trong phiên bản đầu.

## 10. Chia train/test đúng cách

Không random split theo từng row vì các lần lặp gần giống nhau có thể rơi vào cả train lẫn test, làm điểm cao giả tạo. Phải group theo `scenario_id` hoặc `variant_id`:

- GroupKFold;
- leave-one-scenario-out;
- hoặc giữ hẳn scenario chưa từng dùng để tune làm test cuối.

Các trường như `scenario_id`, `run_id`, tên marker hoặc đường dẫn có chữ `benign`/`attack` không được đưa vào feature.

## 11. Metrics

- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- F1 = 2 × Precision × Recall / (Precision + Recall).
- FPR = FP / (FP + TN).

Ngoài tỷ lệ, luôn báo confusion matrix, số lượt chạy, số scenario, cách split và trường hợp telemetry thiếu/lần chạy lỗi.

## 12. An toàn

- Chỉ dùng Windows VM do nhóm kiểm soát.
- Tạo snapshot trước khi cài Sysmon và trước mỗi nhóm thí nghiệm.
- Chỉ dùng marker vô hại; không payload thật, C2 Internet, credential theft, exfiltration, persistence hoặc phát tán mẫu.
- Thu log trước rollback.
- Nếu hành vi ngoài dự kiến, dừng VM và kiểm tra trước khi tiếp tục.

## 13. Mốc hoàn thành gần nhất

Chưa viết PoC và chưa train model. Mốc tiếp theo là dựng Windows VM, cài Sysmon, mở Notepad và đọc được một Event ID 1: `Image`, `CommandLine`, `ParentImage`, `ProcessGuid`, `ParentProcessGuid`.

