# Hướng dẫn thư mục `reports/`

Thư mục lưu quy trình (`protocol.md`), danh sách file (`selection.json`), nhãn (`labels.json`), mã băm khóa (`freeze*.txt`) và kết quả (`evaluation.json`, `README.md`) của từng vòng đánh giá. **Không đổi tên hoặc di chuyển các thư mục vòng cũ** để giữ nguyên tính hợp lệ của các file mã băm SHA-256 (`freeze*.txt`).

## 1. Kết quả mới nhất của bản `r8` (nên xem trước)

| Thư mục | Nội dung |
|---|---|
| [consolidated-r8-20261225/](consolidated-r8-20261225/README.md) | **Bảng tổng hợp `r8` trên toàn bộ mẫu cục bộ** (tách riêng dữ liệu đã dùng sửa rule và dữ liệu mới Vòng 7–8) |
| [round8-20261225/](round8-20261225/README.md) | **Vòng 8 (Gói 8B, dữ liệu mới):** chấm `r8` trên Cerberus, PROVCON, DeceptionPro và Thcrull CAPEv2 |
| [round7-20261224/](round7-20261224/README.md) | **Vòng 7 (SL300, dữ liệu mới):** chấm `r8` trên 220 máy Windows của AInception Dataset |

## 2. Phân tích kỹ thuật bổ sung

| Thư mục | Nội dung |
|---|---|
| [tradeoff-20261220/](tradeoff-20261220/README.md) | Đánh đổi giữa lượng log Sysmon thu thập (Event ID 1/3/7/11) và độ phát hiện |
| [dns-evidence-20261222/](dns-evidence-20261222/README.md) | Kiểm chứng Event ID 22 chỉ bổ sung bằng chứng DNS, không làm đổi cảnh báo |
| [sigma-baseline-20261210/](sigma-baseline-20261210/summary.md) | So sánh với bộ rule SigmaHQ công khai |
| [source-search-20261224/](source-search-20261224/README.md) | Khảo sát nguồn dữ liệu công khai cho Vòng 5 |
| [source-search-r17-20261224/](source-search-r17-20261224/README.md) | Khảo sát nguồn dữ liệu công khai riêng cho rule `R17` (`-sta`, `-localserver`) |

## 3. Lịch sử các vòng trước & thử nghiệm VM

Các vòng này đã trở thành dữ liệu kiểm tra hồi quy sau khi hoàn tất chỉnh rule:

- **Vòng 1–6 (dữ liệu công khai):**
  - [external-attacks-20261219/](external-attacks-20261219/README.md) · [external-attacks2-20261219/](external-attacks2-20261219/README.md) (Vòng 1, bản 21 rule)
  - [round2-20261219/](round2-20261219/README.md) (Vòng 2, bản 23 rule)
  - [round3-20261219/](round3-20261219/README.md) (Vòng 3, bản 26 rule)
  - [round4-20261224/](round4-20261224/README.md) (Vòng 4, bản `r2` + Nextron)
  - [round5-20261224/](round5-20261224/README.md) (Vòng 5, bản `r3` trên MELD, BOTS v2/v3, PAWS, Currentis, LMD)
  - [round6-20261224/](round6-20261224/README.md) (Vòng 6, bản `r7` cho công tắc `-sta`/`-localserver`)
- **Mốc nâng cấp & độ phủ rule:** `rules21-20261219/`, `rules23-20261219/`, `rules26-20261219/`, `mitre-gap-20261219/`, `coverage-20261210/`, `upgrade-20261210/`.
- **Thí nghiệm thu trên Windows VM:** `heldout-20261210/`, `heldout-20261210-rerun/`, `heldout2-20261210/`, `heldout3-20261219/`, `benign-expansion-20261210/`, `runs/`, `audits/`, `reproducibility/`.
- **File mốc lịch sử:** [pilot-evaluation.json](pilot-evaluation.json) (mốc pipeline đầu tiên), [stream-replay-2026-11-27.json](stream-replay-2026-11-27.json).

Quay lại [trang chủ đồ án](../README.md).
