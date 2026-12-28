# Rule definitions

Bản r8 ngày 24/12/2026: `r18-r17-com-server.yml` nhận thêm `rundll32 -localserver`, trừ CLSID mà Windows tự chạy. Biểu thức cho cùng kết quả với Python trên 180 lệnh mẫu và năm log của vòng 6, chưa chạy trên SIEM. Bản Sigma vẫn không nhận `rundll32` đã đổi tên. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r8)

Bản r7 ngày 24/12/2026: không đổi file Sigma nào. Python ghi thêm `rundll32 -localserver` ở mức `low`; các file Sigma ở đây không có mức này nên `r18-r17-com-server.yml` không nhận công tắc đó. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r7)

Bản r6 ngày 24/12/2026: thêm `r18-r17-com-server.yml` cho R17, đọc raw Sysmon. Biểu thức cho cùng kết quả với Python trên 33 lệnh mẫu, chưa chạy trên SIEM. Khác Python ở một điểm: bản Sigma không nhận `rundll32` đã đổi tên. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r6)

Bản r5 ngày 24/12/2026: `r1`, `r3` và `r17-r16` nhận công tắc như `/d` đứng trước tên DLL. `m3` và `r4`–`r9` đọc trường do Python tách sẵn nên tự nhận. Đã thử biểu thức trên lệnh mẫu, chưa chạy trên SIEM. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r5)

Bản r4 ngày 24/12/2026: `r16-m10` bỏ qua hai lệnh Windows tự chạy, `aepdu.dll,AePduRunUpdate` và `srrstr.dll,ExecuteScheduledSPPCreation`; Python vẫn ghi chúng ở mức `low`. `r6` đọc trường do Python tách sẵn nên tự nhận `shell32.dll,#44`. `r1` không đổi, vì bản Sigma vốn không xét tên ngắn như `PROGRA~2`. [Kết quả](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r4)

Bản r3 ngày 24/12/2026: `r5` thêm `davclnt.dll,DavSetCookie`, `r13-m8` bỏ qua DLL do bộ cài MSI giải nén. Bản Sigma lỏng hơn Python: `r5` không kiểm tra thư mục của `svchost`, `r13-m8` không đối chiếu gói MSI trong dòng lệnh và tiến trình cha. [Kết quả](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r3)

Bản r2 ngày 24/12/2026: Python hạ M8, M10, R15 và R16 xuống `low` trong một số trường hợp, và M10 nhận thêm tiến trình cha ở Temp, Public hoặc UNC. Các file Sigma không có mức `low` và **chưa có** điều kiện mới của M10. [Điều kiện](../detector/README.md#mức-low-có-ghi-lại-không-báo-động)

Bổ sung 19/12/2026: R8–R16, M6–M10, nhánh `.url` và nội dung từ xa của R5, hai child mới của M2. Tám file `r10-m6`, `r11`, `r12-m7`, `r13-m8`, `r14`, `r15-m9`, `r16-m10` (gồm cả R15), `r17-r16` đọc raw Sysmon và là bản gần đúng của Python. Sigma không có mức `low` của bản Python, nên sẽ báo nhầm nhiều hơn với HTA nội bộ và phần mềm có chữ ký. Sigma M1 đã loại URL loopback nhưng không có ngữ cảnh đi kèm. Sigma R1, R3, R5, R6 chưa có chuẩn hóa đường dẫn, vị trí bất thường, `RegisterOCX` và `ShellExec_RunDLL`. Chưa file nào được chạy trên backend SIEM. [Chi tiết và giới hạn](../detector/README.md#những-gì-cần-biết-về-bản-19122026)

## Bổ sung Mshta 10 test — 16/11/2026

Runtime thêm M3/About HTML script, M4/alternate file source và M5/COM Embedding trong `detector/mshta_rules.py`. M1/M2 và R1–R7 giữ nguyên; M3 nhận riêng Mshta #7 dùng Rundll32/About/MSHTML, không đổi các nhánh rule Rundll32 cũ.

| YAML mới | Parsed predicate |
|---|---|
| m3-about-html-script.yml | `html_inline_protocol=about`, script tag và host Mshta hoặc đúng Rundll32/MSHTML syntax |
| m4-mshta-alternate-file-source.yml | Mshta và `mshta_source_requires_review=true` |
| m5-mshta-com-embedding.yml | Mshta và first argument COM Embedding |

Ba YAML cần preprocessing bằng `detector.detect.features`, không chạy trực tiếp trên raw Sysmon. Validator mới kiểm tra selector trên output Python, chưa xác minh Sigma backend. 11 YAML parse được, UUID không trùng. M3 script hợp lệ, M4 relative HTA/alternate extension hợp lệ và M5 COM activation hợp lệ vẫn có thể alert; không gọi intent malicious hoặc FPR=0 từ các predicates này. [Audit ngày 16/11](../reports/audits/mshta-rule-set-2026-11-16/release-validation/validation.json) · [Đánh giá hiện tại](../docs/12-ket-qua-danh-gia-rule.md)

Các mục có ngày bên dưới giữ timeline chuẩn bị rule trước đó.

`m1-mshta-source.yml`, `m2-mshta-child.yml` và `r1-rundll32-invocation.yml` là Sigma rule tham khảo cho một phần điều kiện của detector Python. Chúng đã được parse bằng YAML nhưng chưa được chạy qua pySigma/SIEM. Trước khi triển khai trên SIEM, cần kiểm tra schema, field mapping, backend và benign data của môi trường đó.

M1 Sigma xét URL và script inline. M1 Python xét thêm đường dẫn HTA qua UNC. Cả hai dùng các điều kiện này để phát cảnh báo, còn đường dẫn HTA cục bộ `user_writable` được giữ làm feature trong Python.

`r2-rundll32-network.md` là đặc tả tương quan hai event. Bản thực thi kiểm thử được nằm trong [`detector/detect.py`](../detector/detect.py); không biểu diễn R2 như một Sigma rule đơn sự kiện vì như vậy sẽ làm mất điều kiện cùng host/GUID và 60 giây.

`r3-rundll32-executable-proxy.yml` tham khảo R3 Python cho pcwutl.dll/LaunchApplication và zipfldr.dll/RouteTheCall với target không rỗng, đọc được. Đây là tín hiệu điều tra mức medium; workflow được phê duyệt dùng cùng API vẫn có thể khớp. [Audit R3](../reports/audits/rundll32-executable-proxy-2026-11-14/validation.json)

Đọc [hướng dẫn detector](../detector/README.md) để biết raw fields, false positives và cách chạy.

## Chuẩn bị PoC gốc — 14/11/2026

R1 nhận cú pháp gọi module/export không phụ thuộc đuôi `.dll/.cpl/.ocx`, để nhánh user path có thể nhận cả `.init`. YAML R1 dùng regex cho cú pháp gọi và so khớp user path trên toàn command line. Python phân loại đường dẫn của module đã trích và nhận diện cả UNC. Cả hai yêu cầu thêm tín hiệu ngoài ordinal để tạo cảnh báo.

Các YAML không được nạp khi chạy `python -m detector.detect`; bản thực thi chính là các điều kiện trong Python. Đã kiểm tra parse YAML và selector regex trên host; chưa xác minh chuyển đổi/chạy bằng Sigma backend.

Đợt chuẩn bị này tập trung Rundll32 Atomic #14 và Mshta Atomic #3 trước khi mở rộng sang các PoC và biến thể còn lại. [Audit chuẩn bị](../reports/audits/poc-baseline-readiness-2026-11-14/after-and-regression.json)

## Bước nhóm executable proxy

Mốc R3 trước đây: bốn YAML parse được và 19 ca regex selector đối chiếu Python; đây là mốc riêng, chưa chạy Sigma backend.

Hiện đã có R4–R7 cho các nhóm còn lại; Python khớp cả 17 fixtures của 16 test, 36 unit tests đạt. Tám YAML parse được/UUID không trùng. YAML mới dùng **parsed fields** từ JSON output detector.detect (features.*), không phải raw Sysmon. Cần preprocessing/field mapping trước khi chuyển sang backend; chúng không tự thực thi trong detector.

| YAML | Predicate và nguồn input |
|---|---|
| r4-rundll32-inf-proxy.yml | Parsed INF handler + .inf target đúng vị trí |
| r5-rundll32-file-proxy.yml | Parsed URL handler + local script/executable target |
| r6-rundll32-control-panel.yml | Parsed Control Panel target khác CPL hoặc CPL user/UNC |
| r7-rundll32-screensaver.yml | Parsed screen saver handler + .scr target |
| r8-rundll32-comsvcs-minidump.yml | Parsed comsvcs MiniDump theo tên hoặc ordinal 24 |
| r9-rundll32-clickonce.yml | Parsed dfshim ShOpenVerb* + URL, UNC, Temp hoặc Public |

Harness kiểm tra 1.313 ca selector R4–R7, gồm source fixtures, controls và public process records; cùng parsed features nên không độc lập kiểm chứng parser. Mốc này chỉ kiểm tra selector. Kết quả theo kịch bản được báo riêng cho detector Python. [Audit selector](../reports/audits/rundll32-rule-set-2026-11-14/selector-validation.json)

