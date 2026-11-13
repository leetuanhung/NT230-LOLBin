# 01 — Kiến thức nền tảng về LOLBins

## Chương trình hợp pháp và cách sử dụng

LOLBins là các binary hợp pháp có khả năng bị lạm dụng. LOLBAS là dự án tổng hợp binaries, scripts và libraries liên quan. Không nên đồng nhất tên chương trình với kết luận độc hại. [LOLBAS](https://lolbas-project.github.io/)

T1218 mô tả dùng binary được tin cậy làm trung gian thực thi nội dung khác. Sự tin cậy đối với tệp chương trình không bảo đảm mục đích của mọi lần chạy. Khả năng vượt qua một biện pháp phòng thủ phụ thuộc cách cấu hình và hành vi cụ thể. [MITRE T1218](https://attack.mitre.org/techniques/T1218/)

## Từ vựng cần nắm

| Khái niệm | Cách hiểu |
|---|---|
| Binary | Tệp chương trình thực thi, ví dụ tệp .exe |
| Process | Một phiên chương trình đang chạy |
| Command line | Cách gọi chương trình và thông tin truyền vào |
| Argument | Tham số hoặc đối số trong lời gọi |
| Parent / child | Tiến trình cha / con; dùng để hiểu quan hệ khởi tạo |
| Process tree | Cấu trúc nối các quan hệ cha–con |
| Telemetry | Dữ liệu quan sát được về hoạt động hệ thống |
| Scenario | Tình huống thí nghiệm được mô tả trước |
| Marker | Dấu xác nhận vô hại cho một bước thực thi |
| Detector | Bộ xử lý dữ liệu để đưa ra cảnh báo |

**Ví dụ minh họa:** cùng một trình soạn thảo có thể được người dùng mở trực tiếp hoặc được một công cụ quản trị gọi. Quan hệ cha–con cung cấp ngữ cảnh; riêng tên parent chưa đủ để kết luận an toàn hay độc hại.

## Hai binary đề xuất để học

- **mshta:** thực thi HTML Application (HTA); có thể bị lạm dụng để chạy script. Mapping liên quan: T1218.005. [MITRE Mshta](https://attack.mitre.org/techniques/T1218/005/)
- **rundll32:** gọi một hàm được export từ DLL. Đây là công cụ hợp pháp của Windows nhưng có thể bị lạm dụng khi DLL, đường dẫn, hàm export hoặc ngữ cảnh gọi bất thường. Mapping liên quan: T1218.011. [Microsoft rundll32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32), [MITRE Rundll32](https://attack.mitre.org/techniques/T1218/011/)

DLL là thư viện cung cấp chức năng cho chương trình khác. `rundll32.exe` thường được gọi theo ý tưởng `rundll32 <đường-dẫn-DLL>,<tên-hàm> [đối-số]`. Ở bước đầu chỉ cần hiểu vai trò, chưa cần tự viết DLL hay payload.

**Ví dụ minh họa:** mshta mở ứng dụng HTA nội bộ có mục đích quản trị là một tình huống có thể hợp lệ. Một lần gọi với nguồn nội dung bất thường cần được xem cùng tham số, parent và các hành vi tiếp theo. Đây là cách suy luận ngữ cảnh, chưa phải luật đã được kiểm thử.

Với certutil, mapping phụ thuộc hành vi: tải tệp liên quan T1105; giải mã liên quan T1140. Không mặc định mọi cách dùng certutil đều thuộc T1218. [LOLBAS Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)

## Tự kiểm tra

1. Một tệp .exe và một process khác nhau thế nào?
2. Vì sao tên mshta.exe không đủ để kết luận tấn công?
3. Cần thêm thông tin gì ngoài command line để hiểu một lần thực thi?

Tiếp theo: [phương pháp và dataset](02-phuong-phap-va-kien-truc.md).
