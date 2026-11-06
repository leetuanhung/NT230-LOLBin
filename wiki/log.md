# Wiki maintenance log

## Quy ước

File này là append-only. Mỗi entry dùng định dạng `## [YYYY-MM-DD] action | tiêu đề` để có thể tìm bằng công cụ dòng lệnh.

## [2026-11-04] create | Khởi tạo LOLBin Detection Wiki

- Tạo schema ba lớp: `raw/`, `wiki/`, `AGENTS.md`.
- Tạo trang index, overview, khái niệm, entity, telemetry, phương pháp, dự án và source note Twente.
- Tích hợp các quyết định đã trao đổi: `mshta + rundll32`, rule baseline + Logistic Regression, chia test theo scenario và an toàn VM.
- Giữ nguyên các tài liệu lịch sử trong `docs/`, `reports/`, `research_notes/`.

## [2026-11-05] implement | Prototype rule detector

- Thêm detector Python đọc EID 1/3 JSONL với rule M1, M2, R1, R2 và `match_reason`.
- Thêm ba Sigma rule tham khảo, script xuất log Windows, dữ liệu giả lập và kiểm thử.
- Thêm evaluator đếm TP/FP/TN/FN theo `run_id` từ journal riêng và loại lượt thiếu telemetry.
- Ghi R2 thành đặc tả tương quan riêng để giữ điều kiện cùng host/GUID và cửa sổ 60 giây.
- Chưa có bằng chứng chạy trên Windows VM hoặc metrics thực nghiệm.

## [2026-11-06] ingest | Lưu nguồn chính thức và luận văn dài hạn

- Tải và kiểm tra PDF 72 trang của luận văn Twente từ URL chính thức.
- Lưu snapshot Microsoft Sysmon, Sysmon events, rundll32, DLL và Windows 11; lưu MITRE T1218.005/T1218.011, ba Sigma YAML, Elastic correlation rule và scikit-learn metrics.
- Tạo catalog URL/SHA-256; giữ cả Markdown và HTML khi nguồn hỗ trợ.
- Tạo bốn source notes, nêu rõ fact, suy luận dự án và giới hạn.

## [2026-11-06] update | Tiến độ học, detector và Windows VM

- Ghi phần kiến thức người học đã chứng minh: field/feature, GUID correlation, journal/label, metrics, M1/M2/R1/R2 và pipeline.
- Ghi QEMU/KVM VM đã tới menu boot ISO nhưng Windows/Sysmon chưa được xác nhận bằng artifact trong vault.
- Tạo trang trạng thái, learning progress và Windows lab; cập nhật roadmap, glossary, entity, telemetry, evaluation, open questions, index và README.
- Bước kế tiếp: hoàn tất Windows, ghi build/cấu hình và tạo snapshot `01-clean-windows` trước Sysmon.

## [2026-11-06] create | Bản bàn giao phiên mới

- Tạo `HANDOFF.md` ở thư mục gốc, tổng hợp mục tiêu, artifact đã xác minh, trạng thái VM, quyết định M1/M2/R1/R2, dataset/evaluation, giới hạn và an toàn.
- Ghi bước tiếp theo chính xác: hoàn tất Windows, ghi edition/version/build/cấu hình, tạo snapshot `01-clean-windows`, rồi mới cài Sysmon.
- Thêm prompt có thể sao chép nguyên vào phiên mới và liên kết từ wiki index/README.

## [2026-11-06] update | Xác nhận Windows đã khởi động

- Ảnh PowerShell do người dùng cung cấp xác nhận Windows 10 Enterprise Evaluation, version 2009, display version 26H2, build lab `26100.1.amd64fre.ge_release.240331-1435` và firmware UEFI.
- Chưa xác nhận CPU/RAM/disk, network mode, TPM, Secure Boot hoặc snapshot; chưa cài Sysmon và chưa có telemetry thật.

## [2026-11-06] update | Ghi nhận cấu hình VM từ PowerShell

- Kết quả `Get-ComputerInfo` mới nhất: Windows 10 Enterprise Evaluation, version 2009, display version 26H2, build `26300`, 64-bit.
- Kết quả `Get-CimInstance Win32_ComputerSystem`: QEMU, Q35 + ICH9, 4 logical processors, 5373345792 bytes RAM.
- Build `26300` khác với ảnh trước hiển thị `26100.1`; cần đối soát bằng `winver` hoặc lệnh PowerShell trong cùng một phiên trước khi chốt.
- Disk, network mode, TPM, Secure Boot và snapshot vẫn chưa xác nhận.

## [2026-11-06] update | Ghi nhận dung lượng và trạng thái TPM

- Volume C: `73996955648` bytes, còn trống `44953755648` bytes.
- `Get-Tpm` không trả về giá trị cho `TpmPresent`, `TpmReady` hoặc `ManufacturerVersion`; chỉ ghi nhận là chưa xác nhận vTPM, không suy diễn trạng thái TPM.
- Secure Boot, network mode và snapshot vẫn cần kiểm tra.

## [2026-11-06] verify | Tạo snapshot Windows sạch

- Ảnh Virtual Machine Manager xác nhận snapshot `01-clean-windows` đã tạo thành công cho `Win11-Malware`.
- Snapshot có trạng thái VM `Shutoff`, mô tả Windows sạch trước khi cài Sysmon; đây là mốc rollback trước khi thay đổi lab.

## [2026-11-06] verify | Cài Sysmon trong Windows VM

- Người dùng chạy `Sysmon64.exe -accepteula -i` từ thư mục Downloads\Sysmon.
- Kết quả xác nhận `Sysmon64 installed`, `SysmonDrv installed`, cả hai driver/service đã khởi động; `Get-Service` hiển thị `Sysmon64` ở trạng thái `Running`.
- Event ID 1/3 vẫn chưa được xác minh; chưa chạy marker scenario.

## [2026-11-06] verify | Xác minh Sysmon Event ID 1

- `Get-WinEvent` trả về provider `Microsoft-Windows-Sysmon`, Event ID 1 (`Process Create`).
- Bằng chứng gồm `Notepad.exe` và `ParentImage: C:\Windows\explorer.exe`, cùng nhiều process hệ thống khác.
- Đây là telemetry thật đầu tiên từ Windows VM; Event ID 3 và dataset experiment chưa có.

## [2026-11-06] verify | Kiểm tra Sysmon Event ID 3

- Truy vấn `Microsoft-Windows-Sysmon/Operational`, Event ID 3 trong một giờ không trả về event.
- Ghi nhận là EID 3 chưa có telemetry; chưa kết luận lỗi cài đặt. Cần bật network monitoring bằng cấu hình Sysmon trước khi kiểm tra rule R2.

## [2026-11-06] verify | Xác minh Sysmon Event ID 3

- Sau khi bật cấu hình network tối thiểu, `Get-WinEvent` trả về provider `Microsoft-Windows-Sysmon`, Event ID 3 (`Network connection detected`).
- Đã quan sát DNS tới `192.168.122.1` và HTTPS của Microsoft Edge tới IP công cộng; event có `ProcessGuid`, `UtcTime`, `Initiated`, IP nguồn/đích và port.
- Đây là telemetry network thật đầu tiên; chưa chạy marker hoặc đánh giá R2.

## [2026-11-06] verify | Snapshot sau khi cài Sysmon

- `virsh snapshot-list Win11-Malware` xác nhận `02-sysmon-installed` tồn tại, tạo lúc 2026-11-06 09:37:17 +0700, trạng thái `shutoff`.
- Snapshot này được tạo sau khi cài Sysmon và xác minh Event ID 1/3; `01-clean-windows` cũng còn tồn tại.

## [2026-11-06] evaluate | Benign run B01-01

- Nhận telemetry thật `B01-01-sysmon.jsonl`: 616 event, 87 process records, không thiếu trường bắt buộc.
- Người dùng xác nhận đã mở Notepad, File Explorer và Edge; tạo journal riêng tại `reports/B01-01-journal.jsonl` với ba process GUID trực tiếp liên quan.
- Detector tạo 0 alert; evaluator ghi nhận `TN=1`, không loại run. Đây là kết quả một run, chưa phải metric tổng quát.

## [2026-11-06] implement | Thu và xem lại run bán tự động

- Thêm `tools/capture-run.ps1` để ghi thời gian, xuất Sysmon EID 1/3 và metadata của từng run trong Windows VM.
- Thêm `tools/review_run.py` để tóm tắt event, alert và GUID ứng viên trên máy phân tích; journal chỉ được xác nhận sau khi người vận hành kiểm tra hành động thực tế.

## [2026-11-06] implement | Tự động hóa QEMU Guest Agent và pilot thật

- Thêm kênh QEMU Guest Agent cho `Win11-Malware`; `guest-ping` thành công. VM XML cũng xác nhận NAT `virbr0`, TPM 2.0 emulator và UEFI Secure Boot.
- Thêm `tools/vm_lab.py` để chạy scenario vô hại, xuất/kéo Sysmon, tạo journal/result/evaluation; thêm `tools/summarize_runs.py` để tổng hợp.
- B02-01 là lượt hiệu chỉnh bị loại vì cửa sổ thu quá rộng; lỗi đã sửa và B02-02 cho TN. M01-01 khớp M1: TP; R01-01 khớp R1: TP. Pilot đủ điều kiện có `TP=2, TN=1, FP=0, FN=0`; chưa đủ để suy rộng.
- Lưu telemetry/metadata bất biến dưới `raw/runs/` và catalog SHA-256 tại `raw/catalog/lab-runs-2026-11-06.md`.

## [2026-11-06] verify | Snapshot scenario-ready

- Tắt Windows sạch qua QEMU Guest Agent, tạo snapshot `03-scenario-ready` lúc 10:19:52 và bật VM lại.
- `virsh snapshot-list` xác nhận đủ `01-clean-windows`, `02-sysmon-installed`, `03-scenario-ready`; VM trở lại trạng thái running.

## [2026-11-06] evaluate | Mở rộng pilot lên 12 run đủ điều kiện

- Tự động chạy thêm benign Notepad, rundll32 named export và mshta không argument; tất cả cho TN.
- M1 local/inline lặp lại và R1 ordinal/user-path lặp lại đều cho TP. M02-04 dùng `mshta → cmd.exe` chỉ ghi marker chữ và khớp M2.
- M02-03 dùng `mshta → notepad.exe` cho FN vì Notepad không nằm trong danh sách child M2; giữ kết quả để thể hiện giới hạn rule. M02-02 setup lỗi được giữ raw nhưng không đưa vào evaluator.
- Tổng 12 run đủ điều kiện: `TP=7, TN=4, FP=0, FN=1`; Precision 1.0, Recall 0.875, F1 0.9333, FPR 0.0. R2 vẫn chưa có phép thử thật phù hợp với ràng buộc lab.

## [2026-11-06] synthesize | Chọn lọc feature từ Twente 5.2.3

- Tạo trang feature engineering, ánh xạ 18 feature nguồn sang nhóm ưu tiên, nhóm cần corpus lớn và nhóm ngoài phạm vi `mshta`/`rundll32`.
- Ưu tiên command/path, encoding, parent-child và network feature giải thích được; trì hoãn argument rarity và thống kê corpus tới khi dataset đủ lớn.
- Ghi vấn đề cần kiểm tra lại: phần F7 trong đoạn trích diễn giải p-value đảo chiều so với kiểm định giả thuyết thông thường.

## [2026-11-06] synthesize | Contextual process features Twente 5.2.3.2

- Bổ sung ánh xạ F19–F26: image identity, filename mismatch, parent-child delta, integrity level và signature validity.
- Quyết định dự kiến: image/category encoding ổn định, time delta raw/log-scaled, scaler train-only, integrity categorical và Authenticode nội bộ.
- Ghi hai điểm cần thận trọng trong nguồn: mô tả F22 có vẻ sai tham chiếu; min–max F23 phải tránh fit trên toàn dataset gây leakage.

## [2026-11-06] review | Atomic Red Team, AMIDES và SOCBED

- Xác định link T1218.010 là Regsvr32 ngoài phạm vi; bổ sung đúng nguồn Rundll32 T1218.011.
- Chọn Atomic làm catalog scenario để chuyển thành marker vô hại; AMIDES làm benign command-line corpus phụ; SOCBED làm nguồn log nền và phương pháp iteration.
- Giữ dataset run-level của lab làm dataset chính; nguồn ngoài chỉ dùng auxiliary/external sanity check và báo metric riêng.

## [2026-11-06] ingest | Tiêu chí phân loại LOLBin/LOLLib/LOLScript

- Tạo `wiki/sources/lolbin-classification-criteria.md` để ghi nhận ba điều kiện phân loại do người dùng cung cấp: nguồn gốc Microsoft, chức năng bổ sung ngoài use case thông thường và tính hữu ích cho APT/red team.
- Cập nhật `wiki/concepts/lolbin.md` và `wiki/index.md`; giữ rõ ranh giới giữa phân loại artifact và kết luận lạm dụng từ telemetry.
- Nguồn gốc hiện ở trạng thái provisional vì chưa có URL hoặc ấn phẩm gốc để kiểm chứng độc lập.


## [2026-11-06] synthesize | Phân tích toàn diện luận văn Twente 2022 (Chương 2, 4, 5, 6, 7) và chốt bảng 15 Feature

- Cập nhật `wiki/sources/lolbin-classification-criteria.md` từ trạng thái `provisional` sang `reviewed` sau khi xác minh nguyên văn Definition 2.1.1 ở trang 5 của `raw/papers/twente-2022-lolbin-detection-unsupervised-learning.pdf` (trích dẫn dự án LOLBAS [14]).
- Mở rộng `wiki/sources/twente-2022.md` với số liệu và phân tích đầy đủ từ Chương 4, 5, 6, 7: cấu trúc `Process` (Bảng 3) và rủi ro mất sự kiện khi join cứng EID 1 của cha; bộ 44 đặc trưng (Bảng 5 & 7); yêu cầu 60k–80k mẫu train; kết quả so sánh LOF / OCSVM / IsolationForest (Bảng 9); phân tích phương sai bằng 0 (Bảng 10 — `F9` bằng 0 trên 7/7 tập dữ liệu); so sánh Parent–Child với Child-only (FPR < 2%); nguyên nhân gây False Positive cao (70%–100%) trên `.NET`, `conhost.exe`, `taskeng.exe`/`googleupdate.exe` do `F3, F4, F6, F7`; và các hạn chế Chương 7 (Test-time Poisoning trên `F4, F7, F23`, Mimicry Attack, thiên lệch chọn mẫu rõ ràng và độ sâu chuỗi tiến trình).
- Cập nhật `wiki/methods/feature-engineering.md` với bảng trường gốc Sysmon EID 1 & EID 3, bảng 15 Feature cốt lõi (`F01–F15`) kèm công thức tính tường minh và ma trận ánh xạ sang 4 Rule (`M1, M2, R1, R2`) cùng mô hình `Logistic Regression`.

## [2026-11-06] automate | Atomic Red Team qua QEMU Guest Agent

- Tạo `tools/atomic_vm_lab.py`: mỗi run chạy đúng một Atomic test local-only, xuất cửa sổ Sysmon riêng, cleanup, kéo artifact, tạo journal và đánh giá detector; không sửa định nghĩa Atomic.
- Chạy thành công `ART-R02` (`T1218.011-2`) và `ART-R03` (`T1218.011-3`), cả hai khớp R1 và cho TP.
- `ART-R09` (`T1218.011-9`) và `ART-M10` (`T1218.005-10`) thu đủ telemetry nhưng cho FN, xác định hai khoảng trống rule cần benign evidence trước khi sửa.
- Pilot mới: 16 run đủ điều kiện, `TP=9, TN=4, FP=0, FN=3`; Precision 1.0, Recall 0.75, F1 0.8571, FPR 0.0. Đây vẫn là pilot có kiểm soát.
- Ingest hai file của lượt thủ công `ART-M01`; review thấy 47 events và một alert M1, nhưng chưa đưa vào metric vì không có journal tự động cùng thời điểm.

## [2026-11-06] prepare | Chuẩn bị repository chia sẻ với team

- Viết lại README theo trạng thái lab/pilot hiện tại, thêm hướng dẫn chạy test, scenario và Atomic runner.
- Thêm `.gitignore` để loại raw telemetry, reports theo run, VM images, PDF/vendor snapshots, journal chứa hostname và file handoff cục bộ.
- Thêm hướng dẫn cộng tác và GitHub Actions chạy compile/unit tests.
- Bỏ đường dẫn tài khoản Windows cụ thể khỏi Atomic runner; VM/libvirt/remote path giờ có thể cấu hình qua environment variables.

## [2026-11-06] rewrite | Chuẩn hóa ghi chú tổng quan đồ án

- Hợp nhất ghi chú nền tảng, Sysmon, rule, dataset, ML, feature và metric thành `docs/10-ghi-chu-tong-quan-do-an.md`.
- Sửa typo/công thức hỏng, bỏ `regsvr32` khỏi phạm vi chính và giảm định dạng in đậm không cần thiết.
- Phân biệt rõ rule detector đã chạy, feature schema/Logistic Regression đang thiết kế và metric pilot có kiểm soát.
- Cập nhật wiki index từ 12 lên 16 run đủ điều kiện.
