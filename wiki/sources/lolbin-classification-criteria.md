---
title: Tiêu chí phân loại LOLBin, LOLLib và LOLScript
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, lolbin, classification, scope]
sources: ["[[raw/papers/twente-2022-lolbin-detection-unsupervised-learning.pdf]]", "https://lolbas-project.github.io/#"]
---

# Tiêu chí phân loại LOLBin, LOLLib và LOLScript

## Fact từ nguồn

Theo **Definition 2.1.1** trong luận văn [[wiki/sources/twente-2022|Twente 2022]] (trang 5, trích dẫn trực tiếp từ dự án **LOLBAS** [14]), một LOLBin/Lib/Script phải đồng thời thỏa mãn ba điều kiện:

1. **Be a Microsoft-signed file, either native to the OS or downloaded from Microsoft:** Là tệp được Microsoft ký số hợp lệ, có sẵn trong hệ điều hành hoặc được tải xuống từ Microsoft.
2. **Have extra "unexpected" functionality. It is not interesting to document intended use cases (exceptions are application whitelisting bypasses):** Có chức năng bổ sung "ngoài dự kiến"; các trường hợp sử dụng đúng mục đích thiết kế thông thường không được ghi nhận, ngoại trừ các trường hợp dùng để vượt qua cơ chế kiểm soát ứng dụng (*application whitelisting bypasses*).
3. **Have functionality that would be useful to an APT or red team:** Có chức năng hữu ích cho các nhóm tấn công chủ đích (APT) hoặc red team (ví dụ: thực thi mã trung gian, tải tệp, dump bộ nhớ, ẩn giấu qua ADS).

## Tổng hợp cho dự án

- Bộ tiêu chí này giải thích rõ vì sao `mshta.exe` (thực thi `.hta`/script inline) và `rundll32.exe` (nạp DLL/export tùy ý) được xếp vào nhóm LOLBin dù việc chạy script hay nạp hàm DLL vốn là chức năng thiết kế của chúng: chúng rơi vào **ngoại lệ vượt qua kiểm soát ứng dụng (application whitelisting bypass)** và thực thi mã trung gian (*proxied execution*) dưới danh nghĩa tệp hệ thống được Microsoft ký số.
- Đồng thời, điều kiện số 1 (*Microsoft-signed*) cho thấy việc chỉ kiểm tra chữ ký số của bản thân tiến trình (`mshta.exe` hoặc `rundll32.exe`) không đủ để phát hiện lạm dụng; bộ phát hiện bắt buộc phải phân tích **ngữ cảnh dòng lệnh, nguồn tham số (`.hta`/`.dll`), quan hệ cha – con và hành vi mạng**.

## Giới hạn

- Định nghĩa của LOLBAS loại trừ các lệnh và script `powershell.exe` thông thường vì coi đó là chức năng đúng thiết kế (*intended functionality*), trong khi ở góc độ phòng thủ/phát hiện bất thường, `powershell.exe` xuất hiện dưới dạng tiến trình cha hoặc tiến trình con của `mshta.exe`/`rundll32.exe` vẫn là tín hiệu hành vi quan trọng (Rule M2).

Liên quan: [[wiki/concepts/lolbin|LOLBin]], [[wiki/sources/twente-2022|Luận văn Twente 2022]], [[wiki/entities/mshta|mshta.exe]], [[wiki/entities/rundll32|rundll32.exe]], [[wiki/index|Wiki Home]].
