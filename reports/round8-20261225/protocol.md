# Vòng 8: chấm bản r8 trên 5 nguồn công khai mới (Gói 8B), quy trình chốt trước

Viết ngày 25/12/2026, **trước khi tải file log hay báo cáo nào**. Detector là [bản r8](../../evaluation/detector-27-rules-r8/README.md), so sánh với [bản r3](../../evaluation/detector-26-rules-r3/README.md) trên cùng dữ liệu. Mã băm của detector, quy trình, danh sách file và công cụ được khóa ngay trước khi tải.

## Câu hỏi

1. Recall của `r8` trên mã độc thật và chiến dịch tấn công mới là bao nhiêu (tính theo mẫu lệnh, báo riêng nhóm Sysmon/EDR và nhóm CAPEv2)?
2. Tỷ lệ báo nhầm của `r8` trên ứng dụng và nền lành tính mới là bao nhiêu (tính theo mẫu lệnh, báo riêng nhóm Sysmon/EDR và nhóm CAPEv2)?
3. Có `mshta` lành tính nào không, và các rule đang ít bằng chứng (`M6–M10`, `R2`, `R7`, `R9`, `R10`, `R12`, `R13`, `R17`) có khớp ca mới nào không?
4. Năm thay đổi từ `r4` đến `r8` làm kết quả khác bản `r3` ở đâu?

Câu nào dữ liệu không chứa thì ghi "chưa đo được".

## Dữ liệu

Chỉ các file trong `selection.json`, ghim theo commit/revision, dung lượng và mã băm (`git_blob` cho GitHub, `sha256` hoặc `git_blob` cho Hugging Face). File nào không khớp dung lượng hoặc mã băm thì dừng. **Tuyệt đối không tải** các thư mục chứa binary mẫu (`malware_samples/`, `benign_samples/`).

| ID | Nguồn | Nhóm | Số file | Dung lượng | Giấy phép | Dùng để |
|---|---|---|---:|---:|---|---|
| `R8-CERBERUS` | [bazz-066/cerberus-trace](https://github.com/bazz-066/cerberus-trace) (`NLME EVTX.zip`) | Sysmon/EDR | 1 | 11,7 MB | Apache-2.0 | Sysmon `.evtx` có phần mềm độc hại và lành tính |
| `R8-PROVCON` | [NUS-Curiosity/provcon](https://github.com/NUS-Curiosity/provcon) (6 chiến dịch APT, 11 zip `*_events_logs.zip` + 6 `annotation-attack.csv`) | Sysmon/EDR | 11 (+6 nhãn tham khảo) | 69,4 MB | Không ghi (chỉ giữ cục bộ) | Sysmon `.evtx` của 6 chiến dịch APT (`APT1`, `APT17`, `APT29`, `APT32`, `APT32-variant`, `APT41`) |
| `R8-DECEPTIONPRO` | [DeceptionPro/EDR_Telemetry_Sample](https://huggingface.co/datasets/DeceptionPro/EDR_Telemetry_Sample) | Sysmon/EDR | 16 | 301,1 MB | CC BY 4.0 | Telemetry EDR dài hạn (cây tiến trình, mạng, DNS) của mã độc thật trong mạng AD |
| `R8-THCRULL-MAL` | [Thcrull/win-exe-malware-analysis](https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis) (`malware_reports/reports/`) | CAPEv2 | 1.082 | 16,86 GB (stream) | MIT | Báo cáo CAPEv2 gốc của mã độc (MalwareBazaar) |
| `R8-THCRULL-BEN` | [Thcrull/win-exe-malware-analysis](https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis) (`benign_reports/*/reports/`) | CAPEv2 | 762 | 9,07 GB (stream) | MIT | Báo cáo CAPEv2 gốc của ứng dụng/bộ cài lành tính (PortableApps, Installers, Sysinternals, Benign-NET) |

Quy tắc trích lọc theo loại nguồn:

1. **`R8-CERBERUS` & `R8-PROVCON` (Sysmon `.evtx` trong zip):** giải nén tạm vào thư mục tạm, đọc bằng `nextron_baseline.read_chunks`, giữ Event ID `1, 3, 7, 11, 22` của `mshta`, `rundll32` và tiến trình con trực tiếp. Bỏ sự kiện trùng hệt.
2. **`R8-DECEPTIONPRO` (EDR JSON / `.gz` / `.gz.gz`):**
   - Ánh xạ cây tiến trình (`process_list` + `children`) sang Event ID `1`, `network.network_connections` sang Event ID `3`, `network.dns_requests` sang Event ID `22`.
   - **Không** ánh xạ `documents[]` sang Event ID `11` vì file được mở/đánh chỉ mục không phải chắc chắn là sự kiện tạo file.
   - Dùng phần UUID đầu tên file làm `Computer` để gộp/khử trùng lặp giữa bản `.gz` và `.gz.gz` cùng phiên.
3. **`R8-THCRULL-MAL` & `R8-THCRULL-BEN` (CAPEv2 JSON):**
   - **Stream trong RAM, không lưu 25,9 GB báo cáo gốc lên ổ đĩa** (máy chỉ còn ~31 GB trống). Mỗi file được kiểm tra đúng dung lượng và mã băm ghim trước, sau đó kiểm tra nhanh chuỗi `rundll32`/`mshta` không phân biệt hoa thường trước khi `json.loads()`, rồi giải phóng bộ nhớ ngay. Lưu checkpoint tiến độ cục bộ theo từng file đã xử lý.
   - Dựng Event ID `1` từ `behavior.processes` và `behavior.processtree`. **Không** dựng Event ID `7` vì CAPEv2 không có trường chữ ký Authenticode (`Signed`/`SignatureStatus`), và không dựng Event ID `3`/`11` gộp theo cả mẫu. Do đó Recall trên nhóm CAPEv2 là **cận dưới**.
   - Bỏ thư mục chứa mẫu do sandbox tự chọn khỏi `Image` nếu khớp prefix SHA-256 của mẫu.
   - Loại tiến trình `mshta`/`rundll32` do sandbox tự khởi chạy để mở mẫu (`started_by_sandbox`, cùng quy tắc với [vòng 5](../round5-20261224/protocol.md)).
4. Bộ đọc chỉ được sửa nếu không đọc được định dạng thật của file, và **chỉ trước khi gán nhãn**. Mọi lần sửa được ghi lại trong báo cáo.

## Nhãn

5. Gán theo **mẫu lệnh** trong từng nguồn, cùng cách gộp với vòng 5 (`pattern()` trong `tools/round5.py`). Đọc các dòng lệnh trong mỗi mẫu trước khi gán. Tiến trình khác phần còn lại được gán riêng.
6. Tiêu chí:
   - `abuse`: chạy script, HTA, URL, DLL/CPL không thuộc Windows; hoặc dùng hàm của Windows để mở chương trình, ghi bộ nhớ, cài INF, xóa dấu vết, kết nối WebDAV; hoặc chạy không tham số trong ngữ cảnh tấn công/mã độc. Trong `R8-PROVCON` phải đối chiếu thêm `annotation-attack.csv` hoặc tiến trình cha/nguồn gốc file. Trong `R8-DECEPTIONPRO` phải có bằng chứng từ cây tiến trình tấn công. Trong `R8-THCRULL-MAL` phải do cây tiến trình của mã độc tạo ra.
   - `benign`: Windows, phần mềm hợp lệ hoặc bộ cài hợp lệ gọi thành phần của chính nó theo chức năng bình thường.
   - `unclear`: không đủ căn cứ. Bước cài MSI trong báo cáo mã độc luôn là `unclear`, vì bộ cài hợp lệ làm y hệt (cùng quy tắc với vòng 5).
7. Khóa `labels.json` và `freeze.txt` **trước** khi chạy detector. Không xem cảnh báo nào trước lúc đó.

## Chấm

8. Chấm **một lần**, kèm bản `r3` trên cùng dữ liệu. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tốt hay xấu.
9. Cảnh báo `M2` và `R11` tính cho tiến trình `mshta`/`rundll32` đã tạo tiến trình con. Mức `low` không phải cảnh báo.
10. **Số chính, tính theo mẫu lệnh**, báo riêng cho nhóm **Sysmon/EDR** và nhóm **CAPEv2** (và tách chi tiết theo từng nguồn):
    - Recall: một mẫu lệnh được bắt khi **mọi** tiến trình `abuse` của nó có cảnh báo.
    - Báo nhầm: một mẫu lệnh bị báo khi **bất kỳ** tiến trình `benign` nào của nó có cảnh báo.
11. Số phụ: theo tiến trình, theo máy/mẫu, số ca theo từng rule (`r8` vs `r3`, chỉ riêng rule đó, mức `low`), và riêng các mẫu lệnh chưa gặp ở tất cả các vòng 1–7.
12. Mục tiêu là Recall ≥ 85% và báo nhầm ≤ 10%. Chỉ ghi "đạt" khi cận dưới (Recall) hoặc cận trên (báo nhầm) của khoảng Wilson 95% đạt ngưỡng. Không tính Precision hay F1.

## Giới hạn biết trước

- Người gán nhãn biết rule.
- Nhóm CAPEv2 (`R8-THCRULL-MAL`/`R8-THCRULL-BEN`) không có Event ID `3`, `7`, `11` hay `OriginalFileName` đầy đủ → Recall là cận dưới và không kiểm được `M7`, `M8`, `R2`, `R12`, `R13`.
- `R8-DECEPTIONPRO` không có `OriginalFileName`, chữ ký DLL hay Event ID `11` đúng nghĩa.
- `R8-PROVCON` không ghi giấy phép rõ ràng → chỉ giữ dữ liệu thô cục bộ, không đưa lên repository.
- Các mẫu lệnh trong cùng một nguồn không hoàn toàn độc lập, khoảng Wilson 95% chỉ là gần đúng.
- Thời gian chạy sandbox CAPEv2 ngắn nên có thể bỏ lỡ hành vi trễ của mã độc.

## Đã thấy trước khi khóa

- Metadata (commit/revision, danh sách file, dung lượng, mã băm), README và cây thư mục của cả 4 kho nguồn.
- Mã nguồn `reduce_report.py` trong kho luận văn của `thcrull` để hiểu tên trường của CAPEv2 JSON.
- **Chưa tải và chưa mở** nội dung bất kỳ file log Sysmon, JSON EDR, `annotation-attack.csv` hay báo cáo CAPEv2 nào. Chưa biết mỗi nguồn chứa bao nhiêu tiến trình `mshta` và `rundll32`.
