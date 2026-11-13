# 04 — Nguồn tham khảo để học

Cập nhật lần cuối ngày **04/11/2026**. Phạm vi đối chiếu là các khái niệm ghi trong bảng, không phải xác nhận mọi ví dụ chạy được trên máy của người học hoặc chứng nhận hiệu quả phát hiện.

| Nguồn gốc | Dùng để học/đối chiếu |
|---|---|
| [MITRE T1218](https://attack.mitre.org/techniques/T1218/) | Khái niệm System Binary Proxy Execution |
| [MITRE Mshta](https://attack.mitre.org/techniques/T1218/005/) | Vai trò HTA và mapping T1218.005 |
| [MITRE Rundll32](https://attack.mitre.org/techniques/T1218/011/) | Cơ chế lạm dụng và mapping T1218.011 |
| [Microsoft rundll32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32) | Chức năng hợp lệ và cú pháp cơ bản |
| [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) | Loại telemetry và điều kiện cấu hình |
| [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) | Công cụ quan sát hoạt động hệ thống |
| [LOLBAS](https://lolbas-project.github.io/) | Danh mục binaries, scripts và libraries |
| [LOLBAS Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/) | Mapping thay đổi theo hành vi |
| [Sigma Rules](https://sigmahq.io/docs/basics/rules.html) | Cấu trúc luật và điều kiện phát hiện |
| [scikit-learn — Metrics and scoring](https://scikit-learn.org/stable/modules/model_evaluation.html) | Ý nghĩa và cách tính chỉ số phân loại |
| [Twente thesis (2022)](https://essay.utwente.nl/essays/93265) | Explicit feature, parent–child context, Isolation Forest và phân tích hạn chế |
| [LOLAL (2021)](https://arxiv.org/abs/2111.15039) | Command-line representation, boosting và active learning |
| [SJSU thesis (2023)](https://scholarworks.sjsu.edu/etd_theses/5422/) | Nghiên cứu học thuật khác về phát hiện LOLBins |
| [IoTBDS paper (2023)](https://www.scitepress.org/Papers/2023/119687/119687.pdf) | Một hướng nghiên cứu phát hiện LOLBin bằng ML |

## Cách sử dụng nguồn

- Đọc chức năng hợp pháp trước khi đọc hành vi lạm dụng.
- Ghi nguồn bên cạnh nhận định kỹ thuật; đối chiếu phiên bản khi đi vào thực hành.
- Ví dụ trong thư viện tham khảo không tự động phù hợp giới hạn an toàn của đề bài.
- Không lấy kết quả của người khác làm kết quả của mình.
- Không suy ra chất lượng detector từ tên công cụ hoặc một ví dụ phát hiện thành công.

Các bài học về ngữ cảnh, chất lượng telemetry, nhãn và giới hạn đánh giá nằm trong [phương pháp](02-phuong-phap-va-kien-truc.md), [hồ sơ quyết định](07-ho-so-trao-doi.md) và [phạm vi](06-threat-model.md). Chưa tìm thấy một công trình công khai mạnh nào trùng hoàn toàn tổ hợp của đồ án: `mshta + rundll32`, benign controls, safe variants, process/network/module telemetry, rule + supervised ML và full metrics/repro.
