# Recall trên log tấn công công khai, đợt 2: quy trình chốt trước

Viết ngày 19/12/2026, **trước khi tải hay đọc nội dung** file nào trong danh sách. Detector là bản 21 rule đã đóng băng tại `reports/heldout3-20261219/freeze.txt`. Đợt 1 nằm ở `reports/external-attacks-20261219/`.

1. **Chọn file** (`selection.json`, ghim theo commit):
   - EVTX-ATTACK-SAMPLES: mọi file `.evtx` chưa dùng ở đợt 1.
   - EVTX-to-MITRE-Attack: file có `ID1` hoặc `sysmon` trong tên.
   - Splunk attack_data: log Sysmon gắn với ít nhất một detection của Splunk có `rundll32` hoặc `mshta` là tiến trình trong câu truy vấn. Bỏ hai file Atomic T1218.005 và T1218.011 vì trùng tập phát triển, và file Cisco/Security vì không phải Sysmon.
2. **Lọc:** giữ file có Event ID 1 của `mshta.exe` hoặc `rundll32.exe`. Bỏ file trùng SHA-256, và file có cùng tập ProcessGuid mục tiêu với file khác hoặc với đợt 1.
3. **Gán nhãn trước khi chạy detector.** Liệt kê từng tiến trình mục tiêu kèm dòng lệnh, cha, con. Nhãn là `abuse`, `benign` hoặc `unclear`, dựa trên tên file, mô tả của tác giả, detection đi kèm và cây tiến trình. Lưu vào `labels.json` và ghi SHA-256 vào `freeze.txt` trước khi chấm.
4. **Đơn vị** là một file. File hợp lệ khi có ít nhất một tiến trình `abuse`. File chỉ có `benign` hoặc `unclear` bị loại khỏi Recall và được liệt kê.
5. **TP** khi có cảnh báo trên một tiến trình `abuse` hoặc hậu duệ nối bằng GUID. Cảnh báo chỉ nằm trên tiến trình khác không được tính. Ngược lại là **FN**.
6. Báo cáo Recall riêng đợt 2, rồi gộp với đợt 1, kèm khoảng Wilson 95%, tách theo binary và nguồn. Nêu riêng ca trùng lệnh với tập phát triển hoặc đợt 1.
7. Không sửa rule và không đổi nhãn sau khi chấm. Nếu phát hiện nhãn sai thì giữ kết quả gốc và ghi đính chính bên cạnh.

**Giới hạn biết trước:** người gán nhãn biết rule, nên việc gán nhãn không hoàn toàn mù. Bốn ca bỏ sót của đợt 1 đã được biết. Kỹ thuật trong các bộ này là công khai.
