# Benign rundll32 telemetry — dataset cho đồ án phát hiện lạm dụng LOLBins

Bộ dữ liệu hành vi **bình thường** của `rundll32.exe` (ATT&CK T1218.011), thu từ các dataset đã công bố sẵn, dùng để đo tỉ lệ báo nhầm của rule R1/R2 trong đồ án.

- `dataset_benign_rundll32/logs/` — 27 tệp JSONL, 1.289 event Sysmon: 1.251 bản ghi tạo tiến trình `rundll32.exe`, 15 bản ghi tiến trình con của nó, 23 bản ghi kết nối mạng. Mỗi tệp là một đơn vị chạy.
- `dataset_benign_rundll32/note.md` — nguồn gốc từng tệp, lý do coi là hành vi bình thường, nhánh rule nào đã có dữ liệu đi qua, nhánh nào còn trống, và giới hạn khi dùng số liệu.
- `dataset_benign_rundll32/manifest.json` — nhãn, URL nguồn, mã băm SHA-256 của tệp nén gốc, số event từng tệp. Detector chỉ đọc `logs/`, không đọc tệp này.
- `dataset_benign_rundll32/tools/` — script trích và lắp bộ dữ liệu. Đường dẫn trong `assemble.py` là đường dẫn của phiên thu; chạy lại thì sửa các biến đường dẫn ở đầu tệp.
- `project_task.md` — ghi chú tổng quan đồ án. `dry_run_plan.md` — kế hoạch chạy thử đường ống thu dữ liệu trong máy ảo (viết trước khi chuyển sang dùng dataset có sẵn).

Hai nguồn: **NextronSystems/evtx-baseline v0.8.5** (Apache-2.0) và **fkie-cad/socbed-eval-acsac-2021** (MIT, Fraunhofer FKIE). Chi tiết ghi công và cách tái tạo ở `note.md`.
