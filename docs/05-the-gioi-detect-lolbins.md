# 05 — Thế giới phát hiện lạm dụng LOLBins như thế nào?

Tài liệu này trả lời câu hỏi: các đội phòng thủ thực tế nhìn vào đâu để phát hiện một binary hợp pháp bị dùng sai mục đích? Đây là tổng hợp từ rule và tài liệu công khai, không phải mô tả toàn bộ logic độc quyền của EDR.

## Ý chính

Họ không cảnh báo chỉ vì thấy `mshta.exe` hoặc `regsvr32.exe`. Họ ghép nhiều mảnh bằng chứng:

```text
process + command line + parent/child
        + file identity/path + user/integrity
        + network/DNS + thời gian + mức phổ biến trong môi trường
```

Một lần chạy chỉ trở nên đáng ngờ khi ngữ cảnh của nó lệch khỏi cách dùng bình thường hoặc tạo thành một chuỗi hành vi không bình thường.

## 1. Bốn lớp phát hiện thường gặp

### Lớp 1 — Luật theo command line

Luật tìm mẫu cú pháp có ý nghĩa, chẳng hạn `mshta.exe` đi kèm URL. Một rule Sigma công khai tìm image là `mshta.exe` (hoặc `OriginalFileName` tương ứng) và command line chứa `http://`, `https://` hoặc `ftp://`. [Sigma: Remotely Hosted HTA File Executed Via Mshta](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_http.yml)

Ưu điểm: dễ giải thích, triển khai nhanh. Nhược điểm: URL nội bộ hoặc công cụ quản trị hợp lệ có thể tạo báo nhầm; cách viết khác hoặc trường bị thiếu có thể bị bỏ sót. Vì thế rule phải có phần false positive và được tune trên dữ liệu thật.

### Lớp 2 — Luật theo quan hệ parent–child

Một ví dụ Splunk công khai cảnh báo khi `mshta.exe` tạo tiến trình con là `rundll32.exe` hoặc `regsvr32.exe`. Rule yêu cầu process GUID, tên process, parent process và command line đầy đủ; dữ liệu phải được chuẩn hóa vào Endpoint data model. [Splunk: Mshta spawning Rundll32 OR Regsvr32](https://research.splunk.com/endpoint/4aa5d062-e893-11eb-9eb2-acde48001122/)

Điểm quan trọng là chuỗi, không phải một tên đơn lẻ:

```text
parent = mshta.exe
child  = rundll32.exe hoặc regsvr32.exe
=> ưu tiên điều tra process tree và command line của cả hai
```

Trong đồ án, đây là lớp phù hợp nhất để học process tree.

### Lớp 3 — Tương quan process với network

Elastic có rule theo chuỗi: `regsvr32`/`RegAsm`/`RegSvcs` khởi chạy, sau đó chính process đó tạo network connection đến địa chỉ bên ngoài. Rule nối hai sự kiện bằng `process.entity_id` và loại trừ nhiều dải địa chỉ nội bộ, loopback, multicast và DNS. [Elastic: Network Connection via Registration Utility](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/execution_register_server_program_connecting_to_the_internet)

Hệ quả cho lab: một listener host-only hoặc `127.0.0.1` có thể bị rule này loại trừ có chủ ý. Nếu không có alert, đó có thể là do điều kiện của rule chứ chưa chứng minh collector sai hay detector kém.

### Lớp 4 — Identity, prevalence và investigation

EDR/SIEM thường bổ sung đường dẫn, hash, chữ ký, original filename, user, integrity level, host, destination và mức phổ biến. Microsoft Defender Advanced Hunting cung cấp bảng `DeviceProcessEvents` cho process creation và các trường liên quan; thông tin chữ ký của process mới phải lấy đúng trường/chủ động join theo hash, không suy ra từ signer của initiating process. [Microsoft DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

Elastic hướng dẫn điều tra cả cây process, command line, kết nối mạng, registry, prevalence giữa các host và chữ ký. Các yếu tố này thường giúp analyst quyết định cảnh báo có hợp lệ hay không; chúng không biến một tín hiệu đơn lẻ thành bằng chứng chắc chắn.

## 2. Phòng thủ có hai việc khác nhau

*Detection* ghi nhận và cảnh báo để analyst điều tra. *Prevention* chặn hành vi hoặc giới hạn ứng dụng bằng policy như Application Control, Exploit Protection hoặc ASR. Không nên viết “rule phát hiện” như thể nó tự động chặn được.

Microsoft nêu rằng việc ngăn `mshta.exe` tạo một số child process là bài toán control/policy riêng, không phải một ASR rule cụ thể trong tài liệu migration. [Microsoft ASR migration](https://learn.microsoft.com/nb-no/defender-endpoint/migrating-asr-rules)

## 3. Từ rule sang anomaly và machine learning

Nghiên cứu ProblemChild biểu diễn process events thành graph: node là process, edge là quan hệ tạo process, metadata gồm PID, command line và timestamp. Mô hình học trọng số cho parent–child edge bằng signature, integrity, elevation, user mismatch, entropy và TF-IDF của command line; prevalence cục bộ giúp xếp hạng chuỗi hiếm. [ProblemChild](https://arxiv.org/abs/2008.04676)

Nghiên cứu LOLAL dùng embedding của command line, boosting và active learning: hệ thống chọn những mẫu không chắc chắn hoặc bất thường để analyst gán nhãn thêm. [LOLAL](https://arxiv.org/abs/2111.15039)

Hai bài học quan trọng:

- “Hiếm” chỉ là tín hiệu ưu tiên điều tra, không đồng nghĩa “độc hại”.
- ML cần dữ liệu benign đa dạng, nhãn đáng tin và cách chia tập không để cùng một campaign lọt vào cả train lẫn test.

Đồ án sinh viên không cần bắt đầu bằng BERT, graph neural network hay EDR hoàn chỉnh. Một baseline hợp lý là so sánh: tên binary → binary + argument → binary + argument + parent/child → thêm network, rồi phân tích FP/FN.

## 4. Những trường telemetry cần có

| Câu hỏi | Trường cần thu |
|---|---|
| Chương trình nào chạy? | image/path, ProcessGuid, hash nếu có |
| Nó nhận gì? | command line và arguments |
| Ai gọi nó? | parent image, parent command line, ParentProcessGuid |
| Có chuỗi đáng ngờ không? | child process, timestamps, process tree |
| Có liên lạc không? | network event, destination, port, DNS, process identifier |
| Có phải bản sao/đổi tên không? | path, original filename, signature, prevalence |

Sysmon Event ID 1 phù hợp cho process creation; Event ID 3 cho network connection nhưng cần cấu hình và kiểm chứng vì không phải mặc định mọi cài đặt đều ghi. Security 4688 là nguồn bổ sung, nhưng command line phải được bật bằng policy. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## 5. Quy trình analyst sau một alert

1. Xác nhận event và command line có đầy đủ không.
2. Mở cây parent–child trước và sau process bị cảnh báo.
3. Kiểm tra path, hash, original filename, signer và integrity; không dùng một trường duy nhất.
4. Nối network/DNS theo process identifier nếu rule có điều kiện này.
5. So sánh với các lần chạy cùng workflow trên host hoặc toàn môi trường.
6. Tìm child process, file, registry hoặc persistence liên quan.
7. Đóng cảnh báo chỉ khi workflow hợp lệ được chứng minh; nếu chưa đủ telemetry, giữ trạng thái chưa xác định để điều tra thêm.

## 6. Bạn nên chuyển điều này thành đồ án thế nào?

Với phạm vi hiện tại, chọn `mshta` và `rundll32`, sau đó xây bốn phiên bản detector trên cùng dataset:

1. Baseline chỉ theo image.
2. Image + argument/path.
3. Thêm parent–child và chain.
4. Thêm network/module correlation nếu telemetry có thật.

Với mỗi phiên bản, báo TP/FP/TN/FN, Precision, Recall, F1 và FPR theo cùng một đơn vị: một lần thực thi mục tiêu hoặc một process subtree đã định nghĩa trước. Giữ một số scenario nguyên vẹn làm test; không chỉnh rule dựa trên test rồi gọi lại đó là đánh giá độc lập.

Mục tiêu khoa học phù hợp là cho thấy ngữ cảnh giúp giảm báo nhầm hoặc bắt được biến thể nào, không tuyên bố detector bắt mọi LOLBin.

## Nguồn chính

- [MITRE T1218](https://attack.mitre.org/techniques/T1218/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Splunk Security Content](https://research.splunk.com/endpoint/4aa5d062-e893-11eb-9eb2-acde48001122/)
- [MITRE Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- [Sigma rule repository](https://github.com/SigmaHQ/sigma)
- [ProblemChild](https://arxiv.org/abs/2008.04676)
- [LOLAL](https://arxiv.org/abs/2111.15039)
