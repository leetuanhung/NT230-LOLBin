#!/usr/bin/env python3
"""Build ../bang-event-id.pptx: behaviour -> Event ID -> field -> rule, one slide per technique.

Same look as bao-cao-lolbin.pptx, so both slides can be copied into it."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kit import HERE, Deck, problems

# One colour per Event ID, the same as the blocks above the table.
E1, E3, E7, E11, E22 = "{violet:1}", "{blue:3}", "{amber:7}", "{green:11}", "**22**"
HEAD = ["Hành vi", "Event ID", "Trường cần xem", "Rule"]
JOIN = ["Event 3, 7 và 11 được nối về tiến trình ở Event 1 bằng `Computer` + `ProcessGuid`.",
        "**Event 22 (truy vấn DNS):** chỉ ghi tên miền kèm cảnh báo đã có, không tự tạo cảnh báo."]
D = Deck()


def event_map(title, scene, widths, pad, rows, note, source):
    s = D.slide("C", title, note, 60, source)
    s.scene(scene, 36, 82)
    height = s.table(36, 238, widths, [HEAD, *rows], 12.5, pad)
    s.text(36, 238 + height + 9, 888, 37, JOIN, 12.5, gap=2, spacing=1.0)


event_map("Mshta (T1218.005): hành vi và Event ID", "vet-mshta", [252, 168, 300, 168], 7.5, [
    ["Mở HTA từ Internet", f"{E1}, thêm {E3}, {E22}", "CommandLine; DestinationIp; QueryName", "M1"],
    ["Chạy script trong câu lệnh", E1, "CommandLine", "M1, M3"],
    ["Gọi scriptlet từ xa", f"{E1}, {E7}, thêm {E22}", "CommandLine; ImageLoaded; QueryName", "M1 (ID 1), M7 (ID 7)"],
    ["Mở HTA cục bộ ở vị trí đáng ngờ", E1, "CommandLine", "M4"],
    ["Tạo tiến trình khác", f"{E1} của tiến trình con", "ParentImage, ParentProcessGuid", "M2"],
    ["Tải hoặc thả file xuống máy", E11, "TargetFilename", "M8"],
], "Slide này nối từng hành vi lạm dụng mshta với bản ghi Sysmon mà nó để lại.\n"
   "Hàng hình phía trên là các dấu vết có thể thấy. Không phải cuộc tấn công nào cũng để lại đủ cả bốn loại.\n"
   "Event 1 cho biết mshta được yêu cầu chạy gì: URL, script viết thẳng trong câu lệnh, hoặc một file HTA. "
   "Khi mshta tạo tiến trình khác, nhóm đọc Event 1 của tiến trình con và nhìn tiến trình cha.\n"
   "Event 3 bổ sung cho M1, ví dụ khi HTA nằm trong thư mục người dùng rồi kết nối ra IP công cộng. "
   "Event 7 cho thấy scrobj.dll được nạp. Event 11 cho thấy file được ghi xuống máy.\n"
   "Khối cuối là Event 22, truy vấn DNS. Khi một rule đã khớp, detector ghi thêm tên miền mà tiến trình đã hỏi vào cảnh báo. Event 22 không tự tạo cảnh báo, vì nhóm chưa có dữ liệu lành tính có DNS để đo báo nhầm.",
   "Nguồn: detector/README.md · MITRE ATT&CK T1218.005, DET0506")

event_map("Rundll32 (T1218.011): hành vi và Event ID", "vet-rundll32", [208, 122, 346, 212], 5.5, [
    ["Chạy DLL của kẻ tấn công", f"{E1}, {E7}", "CommandLine; ImageLoaded, Signed", "R1 (ID 1), R12 (ID 7)"],
    ["Chạy script", E1, "CommandLine", "R1, M3"],
    ["Mượn hàm của DLL hệ thống", E1, "CommandLine", "R3, R5"],
    ["Chạy file Control Panel", E1, "CommandLine", "R6"],
    ["Ghi bộ nhớ tiến trình", f"{E1}, {E11}", "CommandLine; file .dmp trong TargetFilename", "R8 (ID 1), R13 (ID 11)"],
    ["Cài ClickOnce từ xa", f"{E1}, thêm {E22}", "CommandLine; QueryName", "R9"],
    ["Chạy không tham số", f"{E1}, thêm {E3}, {E22}", "CommandLine; DestinationIp; QueryName", "R14 (ID 1), R2 (ID 1 + 3)"],
], "Với rundll32, cả bảy hành vi đều có dấu vết ở Event 1, vì tên DLL và tên hàm nằm trong câu lệnh.\n"
   "Nhưng câu lệnh chưa đủ. Event 7 cho biết DLL nào thực sự được nạp và có chữ ký hợp lệ hay không. "
   "Event 11 cho thấy file dump được ghi ra khi có người ghi bộ nhớ tiến trình.\n"
   "Dòng cuối là trường hợp rundll32 chạy mà không có tham số. R14 chỉ cần Event 1. "
   "R2 cần thêm Event 3, tức là có kết nối tới IP công cộng trong vòng 60 giây.\n"
   "Khối cuối là Event 22, truy vấn DNS. Khi một rule đã khớp, detector ghi thêm tên miền mà tiến trình đã hỏi vào cảnh báo. Event 22 không tự tạo cảnh báo, vì nhóm chưa có dữ liệu lành tính có DNS để đo báo nhầm.",
   "Nguồn: detector/README.md · MITRE ATT&CK T1218.011, DET0475")

out = HERE.parent / "bang-event-id.pptx"
if any(out.with_name(mark + out.name).exists() for mark in (".~", "~$", ".~lock.")):
    out = out.with_name("bang-event-id-moi.pptx")  # the file is open: never overwrite it
D.prs.core_properties.title = "Ánh xạ hành vi, Event ID và rule cho mshta và rundll32"
D.prs.core_properties.author = D.prs.core_properties.last_modified_by = ""
D.save(out)
for i, (title, seconds, _) in enumerate(D.slides, 1):
    print(f"{i} {seconds:4}s {title}")
print(out.name, f"{out.stat().st_size / 1e6:.1f} MB")
if problems:
    sys.exit("CẦN SỬA:\n" + "\n".join(problems))
