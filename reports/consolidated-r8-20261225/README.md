# Tổng hợp và chấm lại bản `r8` trên toàn bộ mẫu cục bộ

Chấm ngày 25/12/2026 bằng [tools/scoreboard.py](../../tools/scoreboard.py) đối chiếu [bản `r8`](../../evaluation/detector-27-rules-r8/README.md) (27 rule) với **bản khóa `26-rules` v1** (`evaluation/detector-26-rules/detector`). *(Lưu ý: hai báo cáo độc lập [Vòng 7](../round7-20261224/README.md) và [Vòng 8](../round8-20261225/README.md) so `r8` với `r3`; ở đây `bản khóa` là `26-rules` v1 — bản trước các chỉnh sửa `r2–r8`.)*

Số liệu máy đọc: [scoreboard.json](scoreboard.json) (2.445 dòng kết quả, `sets_missing: []`, `attack_lost: []`, `false_positives_new: []`, `stream_mismatches: []`).

> **Nguyên tắc đọc bảng:** không gộp dữ liệu đã dùng khi viết/sửa rule (VM + Vòng 1–6) vào đánh giá độc lập của `r8` (Vòng 7–8), và không tính Precision hay F1 vì mẫu tấn công và mẫu lành đến từ các nguồn khác nhau.

---

## 1. Tóm tắt so sánh `r8` với `26-rules` v1

- **Không mất ca tấn công nào (`attack_lost: []`)**, **không phát sinh báo nhầm mới (`false_positives_new: []`)**, và **chế độ luồng trùng ngoại tuyến 100% (`stream_mismatches: []`)** trên cả 2.445 dòng kết quả.
- **So với `26-rules` v1:**
  - *Nhóm ca/file đã biết (VM + Vòng 1–4):* tăng từ `105/111` lên **`107/111` (96,4%)** (+`EX2-S002`, +`EX4-S051`); báo nhầm VM giảm từ `24/314` xuống **`19/314` (6,1%)**; báo nhầm Nextron giảm từ `66/94` xuống **`1/94` (1,1%)**.
  - *Vòng 5–6 (đã dùng sửa rule `r4–r8`):* tăng từ `11/22` (`330/460` tiến trình) lên **`16/22` (`433/460`)**; báo nhầm giảm từ `5/23` (`64/475`) xuống **`2/23` (`45/475`)**.
  - *Vòng 7–8 (chưa dùng sửa rule cho `r8`):* bắt **`4/4` mẫu lệnh (`7/7` tiến trình)** so với `3/4` (`6/7`) ở `26-rules` v1 — ca bắt thêm là **`R8-CERBERUS` `mshta.exe ...\Temp\readme.hta`** nhờ nhánh `M10` thêm ở `r2` *(bản `r3` đã có `M10` nên `r8` ngang `r3` ở Vòng 7–8)*; báo nhầm **`2/16` mẫu lệnh (`4/613` tiến trình)**, bằng `26-rules` v1.

---

## 2. Nhóm 1 — Dữ liệu đã dùng để viết/sửa rule (kiểm tra hồi quy)

### 2.1. Tập ca/file (VM + Vòng 1–4 + Nextron)

**Tấn công (`attack`):**

| Bộ | `r8` | Tỷ lệ | Wilson 95% | `26-rules` v1 |
|---|---:|---:|---|---:|
| **Tất cả** | **107/111** | **96,4%** | 91,1–98,6% | 105/111 |
| `development-76` | 34/34 | 100,0% | 89,8–100,0% | 34/34 |
| `heldout-v1` | 3/4 | 75,0% | 30,1–95,4% | 3/4 |
| `heldout-v2` | 4/4 | 100,0% | 51,0–100,0% | 4/4 |
| `external-attacks-20261219` | 19/20 | 95,0% | 76,4–99,1% | 19/20 |
| `external-attacks2-20261219` | 17/19 | 89,5% | 68,6–97,1% | 16/19 |
| `round2-20261219` | 18/18 | 100,0% | 82,4–100,0% | 18/18 |
| `round3-20261219` | 10/10 | 100,0% | 72,2–100,0% | 9/10 |
| `round4-20261224` | 2/2 | 100,0% | 34,2–100,0% | 2/2 |
| Theo binary: `mshta` | 37/38 | 97,4% | 86,5–99,5% | 36/38 |
| Theo binary: `rundll32` | 75/78 | 96,2% | 89,3–98,7% | 74/78 |

**Lành tính (`benign`):**

| Bộ / nhóm | `r8` | Tỷ lệ | Wilson 95% | `26-rules` v1 |
|---|---:|---:|---|---:|
| **Tất cả ca VM** | **19/314** | **6,1%** | 3,9–9,3% | 24/314 |
| `development-76` | 0/42 | 0,0% | 0,0–8,4% | 0/42 |
| `heldout-v1` | 0/7 | 0,0% | 0,0–35,4% | 0/7 |
| `heldout-v2` | 0/6 | 0,0% | 0,0–39,0% | 0/6 |
| `benign-expansion` | 4/110 | 3,6% | 1,4–9,0% | 4/110 |
| `benign-v3` | 4/49 | 8,2% | 3,2–19,2% | 5/49 |
| `benign-v4` | 6/50 | 12,0% | 5,6–23,8% | 7/50 |
| `benign-v5` | 5/50 | 10,0% | 4,3–21,4% | 8/50 |
| *Theo nhóm:* `thuong_ngay` | 0/56 | 0,0% | 0,0–6,4% | 0/56 |
| *Theo nhóm:* `quan_tri` | 0/11 | 0,0% | 0,0–25,9% | 2/11 |
| *Theo nhóm:* `ranh_gioi` | 11/33 | 33,3% | 19,8–50,4% | 13/33 |
| Tiến trình lành trong log tấn công | 0/371 | 0,0% | 0,0–1,0% | 0/371 |
| Tiến trình lành trên 7 máy Nextron | 1/94 | 1,1% | 0,2–5,8% | 66/94 |

*(Bắt thêm: `EX2-S002`, `EX4-S051`. Hết báo nhầm: `HLD3-B-M15`, `HLD4-B-M17`, `HLD5-B-M18`, `HLD5-B-R19`, `HLD5-B-R32`, và 65 tiến trình trên `nextron_win11-client-2023`.)*

### 2.2. Vòng 5–6 (đã dùng sửa rule `r4–r8`, tính theo mẫu lệnh)

| Tập | `abuse` (bắt hết) | Wilson 95% | Tiến trình `abuse` | `benign` (bị báo) | Wilson 95% | Tiến trình `benign` | `26-rules` v1 (`abuse` / `benign`) |
|---|---:|---|---:|---:|---|---:|---|
| Vòng 5 | 13/19 | 46,0–84,6% | 427/454 (94,1%) | 2/20 | 2,8–30,1% | 45/328 (13,7%) | 11/19 (`329/454`) / 5/20 (`64/328`) |
| Vòng 6 | 3/3 | 43,9–100,0% | 6/6 (100,0%) | 0/14 | 0,0–21,5% | 0/147 (0,0%) | 0/3 (`1/6`) / 0/14 (`0/147`) |
| **Gộp Vòng 5–6** *(khử trùng mẫu)* | **16/22** | 51,8–86,9% | **433/460 (94,1%)** | **2/23** | 2,4–26,8% | **45/475 (9,5%)** | 11/22 (`330/460`) / 5/23 (`64/475`) |

---

## 3. Nhóm 2 — Dữ liệu chưa dùng để viết/sửa rule (`r8` độc lập)

| Tập | `abuse` (bắt hết) | Wilson 95% | Tiến trình `abuse` | `benign` (bị báo) | Wilson 95% | Tiến trình `benign` | `26-rules` v1 (`abuse` / `benign`) |
|---|---:|---|---:|---:|---|---:|---|
| Vòng 7 (SL300) | 0/0 | – | 0/0 | 0/10 | 0,0–27,8% | 0/501 (0,0%) | 0/0 / 0/10 (`0/501`) |
| Vòng 8 (Gói 8B) | 4/4 | 51,0–100,0% | 7/7 (100,0%) | 2/12 | 4,7–44,8% | 4/112 (3,6%) | 3/4 (`6/7`) / 2/12 (`4/112`) |
| **Gộp Vòng 7–8** *(khử trùng mẫu)* | **4/4** | 51,0–100,0% | **7/7 (100,0%)** | **2/16** | 3,5–36,0% | **4/613 (0,7%)** | 3/4 (`6/7`) / 2/16 (`4/613`) |

*(Ngoài bảng trên còn có các tiến trình `unclear` không tính vào mẫu số Recall/FP: `113` tiến trình ở Vòng 5 và `60` tiến trình `wallpaper.exe` ở Vòng 8 với `0/60` bị báo.)*

**Tổng hợp quy mô tham khảo gộp cả Vòng 5–8 (khử trùng mẫu lệnh — *chỉ dùng để xem tổng số lượng, không dùng làm Recall/FP độc lập*):**
- `abuse`: **17/23** mẫu lệnh (`53,5–87,5%`), **440/467** tiến trình (`94,2%`); `26-rules` v1: `12/23` (`336/467`).
- `benign`: **4/30** mẫu lệnh (`5,3–29,7%`), **49/1.088** tiến trình (`4,5%`); `26-rules` v1: `7/30` (`68/1.088`).

---

## 4. Đóng góp của cả 27 rule trên toàn bộ corpus

*(Số trong ngoặc là số ca/tiến trình **chỉ duy nhất rule đó** phát hiện.)*

| Rule | Dev `abuse` (only) | Dev `benign` (only) | `RealBen` (Nextron/log) | R5–6 `abuse` (only) / `benign` | R7–8 `abuse` (only) / `benign` | `low` (Dev A/B \| R5–8 A/B) |
|---|---:|---:|---:|---|---|---|
| `M1` | 16 (6) | 3 (2) | 0 | 21 (21) / 0 | 0 (0) / 0 | 1/11 \| 0/0 |
| `M2` | 20 (9) | 2 (1) | 0 | 71 (71) / 0 | 0 (0) / 0 | 0/3 \| 0/0 |
| `M3` | 4 (1) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `M4` | 4 (1) | 1 (1) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/2 \| 0/0 |
| `M5` | 3 (1) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `M6` | 1 (0) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `M7` | 1 (0) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| **`M8`** | **0 (0)** | 0 (0) | 0 | **0 (0)** / 0 | **0 (0)** / 0 | 0/2 \| 0/0 |
| `M9` | 3 (2) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `M10` | 6 (2) | 0 (0) | 0 | 0 (0) / 0 | **1 (1)** / 0 | 0/1 \| 0/0 |
| `R1` | 35 (16) | 6 (0) | 0 | 20 (12) / 44 | **3 (3)** / **2** | 0/1 \| 0/1 |
| `R2` | 3 (0) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R3` | 6 (5) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R4` | 5 (4) | 3 (3) | 0 | 2 (2) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R5` | 6 (4) | 4 (4) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R6` | 6 (1) | 0 (0) | 0 | 294 (294) / 0 | 0 (0) / **2** | 0/0 \| 0/0 |
| `R7` | 1 (0) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/3 \| 0/0 |
| `R8` | 5 (1) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| **`R9`** | **0 (0)** | 0 (0) | 0 | **0 (0)** / 0 | **0 (0)** / 0 | 0/2 \| 0/0 |
| `R10` | 2 (0) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R11` | 15 (2) | 0 (0) | 0 | 7 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R12` | 7 (0) | 6 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 0/1 \| 0/0 |
| `R13` | 6 (0) | 0 (0) | 1 | 1 (0) / 0 | 0 (0) / 0 | 0/0 \| 0/0 |
| `R14` | 11 (4) | 1 (1) | 0 | 19 (18) / 1 | **3 (3)** / 0 | 0/0 \| 0/0 |
| `R15` | 11 (3) | 0 (0) | 0 | 2 (0) / 0 | 0 (0) / 0 | 2/8 \| 0/18 |
| `R16` | 3 (1) | 0 (0) | 0 | 0 (0) / 0 | 0 (0) / 0 | 2/1 \| 0/0 |
| `R17` | 0 (0) | 0 (0) | 0 | 6 (5) / 0 | 0 (0) / 0 | 0/0 \| 0/1 |

- **Hai rule có `0` ca tấn công thật trên toàn bộ dữ liệu:** `M8` và `R9` (chỉ có tín hiệu `low` trên dữ liệu lành tính ở tập Dev).
- **Tám rule chỉ có 1–3 ca tấn công ở tập Dev và `0` ca ở Vòng 5–8:** `M5`, `M6`, `M7`, `M9`, `R2`, `R7`, `R10`, `R16`.
- **`M10`, `R1`, `R14`** là ba rule duy nhất ghi nhận cảnh báo đúng trên dữ liệu độc lập Vòng 7–8 (và đều là bằng chứng duy nhất trên các tiến trình đó).

---

## 5. Toàn bộ các ca còn bỏ sót và còn báo nhầm

### 5.1. Bỏ sót (`abuse`)
- **Ca/file đã biết (`4/111`):**
  - `heldout-v1/HLD-20261210R-P03`
  - `external-attacks-20261219/EXT-S09`
  - `external-attacks2-20261219/EX2-S006`
  - `external-attacks2-20261219/EX2-S013`
- **Vòng 5–8 theo mẫu lệnh (`6` nhóm, toàn bộ ở `R5-MELD`):**
  - `mshta <programdata>\<f>.hta` (`1/1`)
  - `mshta <users>\<f>.hta` (`4/74`)
  - `mshta <users>\<f>.hta <guid><guid>` (`19/20`)
  - `rundll32 apphelp.dll,shimflushcache` (`1/1`)
  - `rundll32 pinv0.dll , installmydll` (`1/1`)
  - `rundll32 url.dll,openurl tg://setlanguage?lang=classic-zh-cn` (`1/1`)

### 5.2. Báo nhầm (`benign`)
- **Ca VM (`19/314`) + Nextron (`1/94`):**
  - `benign-expansion`: `BEN-20261210-R28` (`R5`), `R36` (`R5`), `R37` (`R5`), `N20` (`M1`).
  - `benign-v3`: `HLD3-B-M13` (`M1`), `R22` (`R1, R12`), `R24` (`R1, R12`), `R25` (`R4`).
  - `benign-v4`: `HLD4-B-R21` (`R14`), `R22` (`R1, R12`), `R23` (`R1, R12`), `R24` (`R4`), `R28` (`R5`), `R30` (`R1, R12`).
  - `benign-v5`: `HLD5-B-M12` (`M1, M2`), `M15` (`M2`), `M16` (`M4`), `R18` (`R1, R12`), `R22` (`R4`).
  - `nextron_win11-client-2023`: `1/94` tiến trình (`R13`).
- **Vòng 5–8 theo mẫu lệnh (`4` nhóm):**
  - `R5-BOTS2`: `rundll32 <programdata>\<f>.dll,<name> <args>` (`44/44`, `R1`)
  - `R5-LMD`: `rundll32` (`1/1`, `R14`)
  - `R8-CERBERUS`: `rundll32 shell32.dll,control_rundll <guid>.clsid` (`2/2`, `R6` — `rstrui.exe`)
  - `R8-DECEPTIONPRO`: `rundll32 <users>\<f>.tmp,<name> <args>` (`2/2`, `R1` — ScreenConnect MSI trong `AppData\Local\Temp`)

---

## 6. Kiểm tra toàn vẹn và chạy lại

- Không sửa `detector/`, `evaluation/` hay bất kỳ báo cáo `round*` cũ nào.
- Tất cả hash trong `evaluation/detector-27-rules-r8/freeze.txt`, `reports/round7-20261224/freeze.txt` và `reports/round8-20261225/freeze.txt` đều giữ nguyên `OK`.
- Test suite (`python3 -m unittest discover -s tests -q`): `158 tests OK`.

```bash
python3 -I tools/scoreboard.py --output reports/consolidated-r8-20261225/scoreboard.json
```
