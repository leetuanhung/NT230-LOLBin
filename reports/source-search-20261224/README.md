# Tìm nguồn dữ liệu công khai để chấm bản r3

Ngày 24/12/2026. Chỉ đọc tài liệu, mã nguồn và siêu dữ liệu, **chưa tải bộ nào**. Bản r3 vẫn chưa được chấm trên dữ liệu mới.

> **Cập nhật cùng ngày:** năm bộ ở mục "Nên lấy trước" đã được tải và chấm ở [vòng 5](../round5-20261224/README.md). Tổng thực tế là 534 MB, vì 329,4 của LMD là MiB (345,4 MB). LMD chỉ có CSV, không có `.evtx`. Không bộ nào có `mshta` lành tính. Phần dưới giữ nguyên như lúc tìm nguồn.

## Kết luận

- Có đủ nguồn mới cho một vòng chấm. Nên lấy trước năm bộ, tổng khoảng 520 MB.
- Nguồn tấn công tốt nhất là MELD-DS-448: 25.722 báo cáo sandbox của mã độc thật, có dòng lệnh và cây tiến trình.
- Nguồn lành tính tốt nhất là COMISET: một tháng dùng thật của sinh viên, nhưng phải tải 31,7 GB.
- **Chưa tìm được bộ nào ghi rõ có `mshta` lành tính.**
- Chưa biết mỗi bộ có bao nhiêu tiến trình `mshta` và `rundll32`. Chỉ đếm được sau khi khóa quy trình và mở log.

## Nên lấy trước

| Nguồn | File | Dung lượng | Giấy phép | Dùng để |
|---|---|---:|---|---|
| [MELD-DS-448](https://huggingface.co/datasets/MeldProject/MELD-DS-448) | `Dataset/cape_reports_to_md.zip` | 69,8 MB | CC BY-NC-SA 4.0 | Recall trên mã độc thật, 2020–2025 |
| [LMD-2023](https://github.com/ChristosSmiliotopoulos/Lateral-Movement-Dataset--LMD_Collections) | `LMD-2023.rar`, trên Google Drive của tác giả | 329,4 MB | Không ghi | Nền lành tính, Sysmon Event ID 1, 3, 7, 11, 22; có cả tấn công |
| [BOTS v2, v3](https://huggingface.co/datasets/daveherrald/echolake-bots) | Hai file `XmlWinEventLog-Microsoft-Windows-Sysmon-Operational.xml.gz` | 74,8 MB | CC0 | Nền lành tính và tấn công trong lab của Splunk |
| [PAWS](https://huggingface.co/datasets/daveherrald/echolake-paws-operation-yarn-ball) | `sysmon.xml.gz` | 33,3 MB | CC0 | Nền lành tính, 7 máy, tháng 3/2026 |
| [Currentis](https://huggingface.co/datasets/daveherrald/echolake-currentis-operation-black-start) | `microsoft_winevtlog.xml.gz` | 10,6 MB | CC0 | Nền lành tính, có Event ID 7 và 11 |

Quy trình vòng sau cần xử lý trước các điểm này:

- MELD chỉ tương đương Event ID 1. Rule cần Event ID 3, 7 hoặc 11 sẽ không chạy, nên Recall đo được là cận dưới. Đường dẫn tiến trình phải lấy từ dòng lệnh.
- Tiến trình gốc trong báo cáo do sandbox khởi chạy, ví dụ `rundll32` mở mẫu DLL. Đó không phải hành vi của mã độc, phải loại.
- Nhiều mẫu cùng họ chạy lệnh gần như nhau. Phải gộp trước khi đếm ca.
- Nhãn có sẵn của LMD và COMISET do công cụ hoặc bộ rule gán. Không dùng thay nhãn tự gán.
- MELD cấm dùng thương mại, LMD không ghi giấy phép. Chỉ giữ log cục bộ, không đưa vào repository.

## Để sau

| Nguồn | Đáng chú ý vì | Vướng |
|---|---|---|
| [COMISET](https://zenodo.org/records/15375146), CC BY 4.0 | Phòng máy đại học dùng thật trong một tháng, 202 triệu sự kiện | Bản REAL 31,7 GB, giải nén thành 934 GB, phải lọc ngay khi tải. Chưa xác nhận có Event ID 7 và 11; nên đọc bản LAB (4,9 GB) trước |
| [ATLASv2](https://bitbucket.org/sts-lab/atlasv2) | 16 log Sysmon tấn công và 10 log ngày thường của hai người dùng thật. Hai kịch bản dùng CVE-2017-0199, lỗ hổng thường chạy HTA qua `mshta` | Một file 12,2 GB, giải nén thành 160 GB. Windows 7. Không ghi giấy phép |
| [TU Delft CAPE](https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis), MIT | 762 chương trình lành và 1.082 mã độc chạy trong cùng một sandbox | Bản rút gọn bỏ dòng lệnh. Báo cáo gốc: 9 GB lành, 17 GB mã độc, tải được từng file. Kho có cả mẫu mã độc, không tải phần đó |
| [DeceptionPro](https://huggingface.co/datasets/DeceptionPro/EDR_Telemetry_Sample), CC BY 4.0 | Mã độc thật chạy nhiều giờ trong mạng AD, có dòng lệnh. 301 MB | Định dạng EDR riêng, cần viết bộ đọc |
| [BRAWL](https://github.com/mitre/brawl-public-game-001), CC BY 4.0 | 16 máy Windows 8.1 và CALDERA, chỉ 5 MB | Sysmon 3.11, không ghi tạo file và không ghi DLL của `rundll32` |
| [AAU MalData](https://github.com/rasmim/malwareDatasets), MIT | 12 log mã độc và 12 log máy sạch, Sysmon | 2,5 GB qua Git LFS |
| [AInception SL300](https://zenodo.org/records/17659656), CC BY 4.0 | 20 máy Windows, mỗi biến thể có 5 ngày lành và 1 ngày tấn công, Sysmon | Người dùng do script giả lập. Lấy riêng log máy chủ và máy trạm của bốn biến thể: khoảng 1,6 GB |
| [LLNL ACME4](https://gdo168.llnl.gov/data/ACME4/) | Mạng AD một tháng, có người làm việc thật và người kiểm thử xâm nhập | Ghi bằng Wintap, không phải Sysmon. Cần cài thư viện đọc Parquet |
| [Windows-APT 2025](https://data.mendeley.com/datasets/b8fmtzvpy8/4), CC BY 4.0 | 36 kịch bản Caldera, 248 MB | Chỉ giữ sự kiện khớp rule Wazuh. Phải tải bằng trình duyệt |
| [BOTS v1](https://github.com/splunk/botsv1), CC0 | Lab của Splunk, 145 MB | Bản trên EchoLake có hơn 1.700 tên máy trong phần đầu, chưa rõ vì sao. Nếu dùng thì lấy bản gốc của Splunk |

## Loại

| Nguồn | Lý do |
|---|---|
| [WinMET](https://zenodo.org/records/16414116) | [Công cụ tạo bộ này](https://github.com/reverseame/MALVADA) xóa trường chứa dòng lệnh của tiến trình. Dòng lệnh chỉ còn trong tham số lời gọi API |
| [DMBD](https://github.com/LLNL/Wintap-Analytics/tree/main/2025-dmbd) | Tên tiến trình bị thay bằng mã số, không có dòng lệnh |
| [SysRunLab](https://github.com/kun-n66/SysRunLab) | Không công bố log gốc và dòng lệnh |
| [SILRAD](https://zenodo.org/records/17104902) | Chỉ có ba file CSV đặc trưng fastText |
| [EchoLake ART](https://huggingface.co/datasets/daveherrald/echolake-art), [NODLINK](https://github.com/PKU-ASAL/Simulated-Data) | Dựng toàn bộ hoặc một phần từ Atomic Red Team, trùng dữ liệu phát triển |
| [Ransomware 100 lượt chạy](https://zenodo.org/records/25222837) | Mỗi lượt khoảng 60 giây. Phần Windows 4,4 GB, ít khả năng có hai binary này (suy luận, chưa kiểm) |
| [DEDALE](https://doi.org/10.57745/Y5JLDG) | Kho đang bảo trì, khoảng 63 GB, chưa xác nhận có Sysmon |
| [PWNJUTSU](https://ieee-dataport.org/documents/pwnjutsu-dataset), [LMDG](https://arxiv.org/abs/2508.02942) | PWNJUTSU cần tài khoản và nặng 82 GB. LMDG không thấy link tải |
| [CAM-LDS](https://zenodo.org/records/18861762) | Môi trường Linux |

Splunk attack_data, OTRF Security-Datasets, EVTX-to-MITRE-Attack, EVTX-ATTACK-SAMPLES và Nextron đã dùng hết; tính đến ngày này chưa có bản mới hơn.

## Đã nhìn thấy gì trước khi khóa quy trình

- Đọc tối đa 1 MB đầu của bảy file (COMISET REAL và LAB, BOTS v1–v3, PAWS, Currentis) để đếm Event ID và lấy tên trường. Không in dòng lệnh hay giá trị nào.
- Xem bố cục **một** báo cáo MELD với giá trị đã che: `00005ed250d85fc47e4c3883b8e6179a9888b8140acfeb94a40edc36bd523adb.md`. Phải loại báo cáo này khỏi bộ chấm.
- Detector r3 đã khóa trước khi tìm nguồn. Không rule nào được sửa trong lúc tìm.
