"""Bộ slide báo cáo đồ án LOLBins (phiên bản r8, 27 rule, Vòng 1–8).

Chạy ./build.sh để dựng bao-cao-lolbin-r8.pptx và xem preview/sheet-*.png.
Đổi tên nhóm, giảng viên, ngày ở đầu file (hoặc sửa trực tiếp trong PowerPoint).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tool"))
from kit import MUTED, Deck

NHOM = "[Tên sinh viên · MSSV]"
GVHD = "[Tên giảng viên]"
NGAY = "[Ngày báo cáo]"

D = Deck(
    "Phát hiện lạm dụng mshta và rundll32 từ log Sysmon (bản r8)",
    parts={
        "A": ("A · Cơ chế", "amber"),
        "B": ("B · Dữ liệu", "violet"),
        "C": ("C · Hệ luật r8", "blue"),
        "D": ("D · Kết quả", "green"),
    },
    wpm=150,
)

# ───────────────────────── 1. Bìa
D.cover(
    "Phát hiện lạm dụng LOLBins từ log Sysmon",
    "Em chào thầy cô và các bạn. Hôm nay em trình bày đồ án phát hiện lạm dụng hai công cụ có sẵn của Windows là mshta và rundll32 từ log hành vi Sysmon, bản r8 gồm 27 rule.\n"
    "Bài báo cáo không mở code mà tập trung bốn phần: cơ chế và PoC, bản chất dữ liệu, hệ luật r8, cùng kết quả độc lập và giới hạn phương pháp.",
    kicker="Báo cáo đồ án · Phiên bản r8 (27 rule)",
    lines=[f"Thực hiện: **{NHOM}**", f"Hướng dẫn: **{GVHD}**", NGAY],
    scene="bia",
)

# ───────────────────────── 2. Tóm tắt 1 phút
s = D.slide(
    "",
    "Tóm tắt: từ log Sysmon đến cảnh báo rõ lý do",
    "Trong một phút, đây là toàn cảnh đồ án. Kẻ tấn công mượn công cụ chính chủ Windows nên quét tệp không thấy mã độc; còn dùng rule cộng đồng SigmaHQ nguyên trạng thì báo nhầm trên 50 phần trăm.\n"
    "Nhóm xây hệ 27 luật tường minh r8 chạy trên log Sysmon với độ trễ 2 đến 3 mili giây, cảnh báo nào cũng có lý do. Trên hai vòng độc lập mới nhất, bản r8 đạt 0 báo nhầm trên 728 máy-ngày SL300 và bắt 4 trên 4 mẫu tấn công ở Vòng 8, đồng thời lộ hai báo nhầm thật và giới hạn cỡ mẫu.",
    "Nguồn: reports/consolidated-r8-20261225 · round7-20261224 · round8-20261225 · rules26-20261219/stream-replay.json",
)
s.scene("quytrinh", 36, 84)
s.stats(326, 134, [
    ("27 rule", "10 cho mshta, 17 cho rundll32; mọi cảnh báo đều giải thích được", "blue"),
    ("0/357", "tiến trình báo nhầm trên 728 máy-ngày SL300 (V7 độc lập)", "green"),
    ("4/4", "mẫu tấn công độc lập bị bắt ở V8 (7/7 proc; KTC còn rộng)", "amber"),
    ("2–3 ms", "độ trễ p95 xử lý lô có cảnh báo; luồng khớp offline 100%", "violet"),
])
s.text(36, 474, 888, 22, "KTC: khoảng tin cậy Wilson 95%. Tách bạch dữ liệu đã sửa rule với dữ liệu chấm độc lập.", 12, MUTED)

# ───────────────────────── 3. Khái niệm LOLBin
s = D.slide(
    "",
    "LOLBin: công cụ chính chủ bị mượn làm vũ khí",
    "LOLBin là viết tắt của Living Off the Land Binary, tức dùng chính chương trình có sẵn trên máy.\n"
    "Bên trái là cách cũ: đưa tệp lạ không chữ ký nên dễ bị chặn. Bấm sang bên phải: kẻ tấn công mượn mshta.exe hoặc rundll32.exe do Microsoft ký sẵn. Kiểm tra tệp thì hoàn toàn hợp lệ và doanh nghiệp cũng không thể xóa bỏ chúng. MITRE ATT&CK xếp hai kỹ thuật này vào T1218.005 và T1218.011.",
    "Nguồn: MITRE ATT&CK v20.1 (T1218.005, T1218.011) · LOLBAS Project",
)
s.scene("file-la", 36, 84)
s.text(36, 354, 435, 44, "**Cách cũ:** đưa tệp lạ vào máy. Không chữ ký tin cậy nên dễ bị chặn.", 13.5)
s.click()
s.scene("lolbin", 489, 84)
s.text(489, 354, 435, 44, "**LOLBin:** mượn công cụ Microsoft ký sẵn. {red:Kiểm tra tệp hoàn toàn hợp lệ.}", 13.5)
s.note_card(
    36, 412, 888, 76,
    ["**LOLBin** = chương trình hợp pháp có sẵn trên Windows bị dùng sai mục đích (System Binary Proxy Execution).",
     "Muốn phát hiện phải nhìn **hành vi lúc chạy** (ai gọi, truyền gì, đẻ ra gì), không thể chỉ quét tệp."],
    13.5,
)

# ───────────────────────── 4. Phần A: Cơ chế mshta và rundll32
s = D.slide(
    "A",
    "Cách mshta và rundll32 chạy trên Windows",
    "Sang phần A. Bên trái là mshta.exe, trình chạy ứng dụng HTML đuôi .hta. Khác trình duyệt có hộp cát, mshta chạy script đủ quyền người dùng và tạo đối tượng COM để mở thẳng cmd hoặc PowerShell.\n"
    "Bên phải là rundll32.exe, dùng để gọi hộ một hàm trong tệp DLL. Ba điểm dễ bị lợi dụng là: hàm DllMain chạy ngay khi nạp DLL; gọi theo số thứ tự ordinal như #1 làm mất tên hàm; và gọi DLL 32-bit khiến bản 64-bit tự sinh thêm tiến trình SysWOW64.",
    "Nguồn: Microsoft Learn (rundll32) · raw/runs/POC-M03-01, RUNDLL-BASE-03",
)
s.scene("mshta-co-che", 36, 84)
s.scene("rundll-co-che", 489, 84)
s.titled(
    36, 356, 435, 138,
    "mshta.exe (T1218.005)",
    ["Chạy HTML + VBScript/JScript từ tệp hoặc URL",
     "! Không có sandbox trình duyệt → chạy đủ quyền user",
     "~ Thường để lại tiến trình con (`cmd`, `powershell`)"],
    "amber", 12.5, mark=15, gap=4,
)
s.titled(
    489, 356, 435, 138,
    "rundll32.exe (T1218.011)",
    ["Tách `dll,hàm tham_số`, nạp DLL rồi gọi hàm export",
     "! `DllMain` chạy ngay khi nạp; `#1` giấu tên hàm",
     "~ DLL 32-bit khiến Windows tự mở `SysWOW64\\rundll32`"],
    "violet", 12.5, mark=15, gap=4,
)

# ───────────────────────── 5. Phần A: Ba mức độ khó khi lạm dụng
s = D.slide(
    "A",
    "Ba mức độ khó khi lạm dụng LOLBins",
    "Nhóm phân các cách lạm dụng thành ba mức độ khó tăng dần.\n"
    "Mức 1: đặt tệp DLL hoặc HTA lạ trong thư mục người dùng như Temp, AppData, đôi khi đổi đuôi thành ảnh .png — lộ ngay ở vị trí và chữ ký.\n"
    "Bấm sang mức 2: nhét thẳng JavaScript hoặc VBScript vào dòng lệnh mà không cần lưu tệp — lộ ở cú pháp script.\n"
    "Bấm sang mức 3 — khó nhất: mượn DLL thật và hàm thật của Microsoft như url.dll hay comsvcs.dll, chỉ dữ liệu đầu vào là độc hại. Detector buộc phải hiểu hàm đó làm gì và kiểm tra đích truyền vào.",
    "Nguồn: docs/12 · raw/runs/RUNDLL-BASE-03, POC-R01-01, POC-R08-01",
)
for i, (sc, head, body, pill_txt, tone) in enumerate([
    ("muc-1-vi-tri", "1. Tệp lạ ở thư mục user", "Đặt DLL/HTA ở Temp, AppData, Public hoặc đổi đuôi tệp.\n{red:Dấu hiệu: vị trí và chữ ký.}", "Rule M1, M4, R1, R12", "amber"),
    ("muc-2-script", "2. Script trong dòng lệnh", "Chạy trực tiếp JavaScript / VBScript, không cần ghi tệp.\n{red:Dấu hiệu: cú pháp script.}", "Rule M1, M3, R1", "amber"),
    ("muc-3-proxy", "3. DLL thật, hàm thật", "Mượn `url.dll`, `shell32`, `comsvcs` làm cầu nối chạy lệnh.\n{red:Khó nhất: phải xét đích truyền vào.}", "Rule R3 – R9, R17", "red"),
]):
    x = 36 + i * 302
    if i:
        s.click()
    s.scene(sc, x, 84)
    s.text(x, 308, 284, 22, f"**{head}**", 14.5, spacing=1.0)
    s.text(x, 336, 284, 102, body, 13)
    s.pill(x, 452, len(pill_txt) * 7.6 + 20, 26, pill_txt, tone, 12.5)

# ───────────────────────── 6. Phần A: 26 PoC và 8 biến thể có kiểm soát
s = D.slide(
    "A",
    "26 PoC an toàn và 8 biến thể đổi 1 yếu tố",
    "Trước khi chấm trên dữ liệu công khai, nhóm dựng phòng lab Windows 11 cô lập để kiểm chứng từng kỹ thuật.\n"
    "Cả 26 PoC gồm 16 kịch bản rundll32 và 10 kịch bản mshta đều dùng marker vô hại là mở Calculator, mỗi lượt đều quay về snapshot sạch.\n"
    "Nhóm tạo thêm 8 biến thể có kiểm soát, mỗi lần chỉ đổi đúng một yếu tố như đổi tên hàm sang ordinal, đổi tên tệp, thư mục, tiến trình cha hoặc API. Cả 8 trên 8 biến thể vẫn bị phát hiện, chứng tỏ rule bám vào hệ quả hành vi chứ không học vẹt tên tệp. Tập 76 capture này chỉ là tập phát triển, không dùng để kết luận năng lực.",
    "Nguồn: evaluation/baseline-76-v1/manifest.json · docs/12 · SAFETY.md",
)
s.table(
    36, 88, [238, 66, 126],
    [
        ["Nhóm kịch bản trong VM", "Số ca", "Rule khớp"],
        ["mshta: URL / inline / UNC", "4", "M1, M10"],
        ["mshta: about: chứa script", "3", "M3"],
        ["mshta: HTA tạo con / COM", "3", "M2, M5"],
        ["rundll32: script / DLL lạ", "6", "R1"],
        ["rundll32: cài .inf / proxy", "8", "R3, R4, R5"],
        ["rundll32: Control / .scr", "2", "R6, R7"],
        ["8 biến thể đổi 1 yếu tố", "8/8", "R1, M2"],
    ],
    12.5, 6, tones={7: "green"}, center=(1,),
)
s.text(
    36, 398, 430, 96,
    ["+ Dùng **marker vô hại** (`calc.exe`), cô lập VM, luôn khôi phục snapshot sạch",
     "~ PoC + 42 ca lành = tập phát triển 76 ca; **không dùng để kết luận**"],
    12.5, mark=15, gap=6,
)
s.scene("cay-poc", 484, 92)

# ───────────────────────── 7. Phần B: Bản chất dữ liệu — chuỗi sự kiện & ProcessGuid
s = D.slide(
    "B",
    "Dữ liệu là chuỗi nối bằng ProcessGuid",
    "Sang phần B — trọng tâm về bản chất dữ liệu. Log Sysmon không phải những dòng rời rạc mà là một chuỗi sự kiện theo thời gian: tạo tiến trình EID 1, kết nối mạng EID 3, nạp DLL EID 7, ghi tệp EID 11 và truy vấn DNS EID 22.\n"
    "Muốn ghép đúng các sự kiện này phải dùng cặp tên máy và ProcessGuid, tuyệt đối không dùng PID vì Windows tái sử dụng PID ngay khi tiến trình cũ tắt. Riêng EID 22 DNS chỉ gắn thêm làm bằng chứng bổ trợ, không tự phát cảnh báo.",
    "Nguồn: Microsoft Sysmon · detector/detect.py · reports/dns-evidence-20261222",
)
s.scene("chuoi-guid", 36, 84)
s.cards(324, 170, [
    ("Vì sao dùng ProcessGuid?",
     ["Windows **tái sử dụng PID** ngay",
      "`ProcessGuid` là mã duy nhất",
      "Nối `(Computer, GUID)` không nhầm"],
     "violet"),
    ("5 Event ID Sysmon",
     ["**EID 1:** tiến trình, lệnh, cha–con",
      "**EID 3 / 7 / 11:** mạng, DLL, tệp",
      "**EID 22:** DNS (chỉ làm bằng chứng)"],
     "blue"),
    ("Bản chất chuỗi sự kiện",
     ["Một dòng lệnh lẻ chưa đủ chắc",
      "Sự kiện tới **lệch thứ tự** hay **lặp**",
      "Ghép đủ ngữ cảnh rồi mới báo"],
     "amber"),
], 12.5, mark=15)

# ───────────────────────── 8. Phần B: Bốn đặc thù ẩn trong dữ liệu log công khai
s = D.slide(
    "B",
    "Bốn đặc thù ẩn trong log Windows thật",
    "Qua tám vòng xử lý hàng chục gigabyte log công khai, nhóm thấy dữ liệu thật có bốn đặc thù rất dễ gây đánh giá sai nếu không hiểu rõ.\n"
    "Một là lặp mẫu cực mạnh: 501 tiến trình rundll32 ở SL300 thực chất chỉ là 10 mẫu lệnh lặp lại, nên phải gom khung lệnh bằng hàm pattern thay vì chỉ đếm tiến trình.\n"
    "Hai là thiếu lớp log theo cấu hình: cả 220 máy SL300 tắt Event ID 7 theo cấu hình SwiftOnSecurity, nên chỉ thử được 14 trên 27 rule.\n"
    "Ba là cấu trúc nguồn khác hẳn nhau giữa VM, EDR và sandbox CAPEv2 — Vòng 8 phải sửa bộ đọc bốn lần trước khi gán nhãn.\n"
    "Bốn là nhãn sẵn có thể nhiễu: 18 tác vụ chuẩn của Windows ở SL300 bị gắn cờ malicious do chạy trùng giờ tấn công, nên nhóm luôn kiểm chứng tận gốc tiến trình cha và nhật ký tấn công.",
    "Nguồn: reports/round7-20261224 · round8-20261225 · tools/round5.py (pattern())",
)
for x, y, head, body, tone in [
    (36, 86, "1. Lặp mẫu cực mạnh",
     ["SL300 có **501** tiến trình `rundll32` nhưng chỉ là **10 mẫu lệnh** lặp lại",
      "Đếm trần theo tiến trình sẽ làm méo số → phải gom bằng `pattern()`",
      "Đo song song: theo mẫu lệnh, tiến trình và cảnh báo/máy-ngày"], "violet"),
    (489, 86, "2. Thiếu lớp log theo cấu hình",
     ["Cả **220 máy SL300** có `0` bản ghi EID 7 (cấu hình SwiftOnSecurity)",
      "Không thấy EID 3/7 **không đồng nghĩa** tiến trình không nối mạng hay nạp DLL",
      "Ở Vòng 7 chỉ kích hoạt kiểm thử được `14/27` rule"], "amber"),
    (36, 294, "3. Định dạng nguồn khác hẳn nhau",
     ["VM sạch ≠ EDR doanh nghiệp (DeceptionPro) ≠ Sandbox (CAPEv2)",
      "Sandbox CAPEv2 chỉ là **cận dưới** vì thiếu một phần sự kiện Sysmon",
      "Vòng 8 phải sửa bộ đọc **4 lần** (trước khi gán nhãn) để đạt `0` dòng hỏng"], "blue"),
    (489, 294, "4. Nhãn sẵn có thể nhiễu",
     ["SL300 gắn `malicious=1` theo khung giờ → **18 tiến trình Windows chuẩn** bị nhầm",
      "Chỉ coi nhãn sẵn là bằng chứng phụ; luôn đối chiếu cha và `attack_log`",
      "Không đủ căn cứ thì xếp `unclear`, không ép vào mẫu số"], "red"),
]:
    s.titled(x, y, 435, 192, head, body, tone, 13, mark=16, gap=6)

# ───────────────────────── 9. Phần B: Kỷ luật chốt trước & thước đo đúng
s = D.slide(
    "B",
    "Đánh giá chốt trước, không trộn dữ liệu",
    "Để kết quả đáng tin, từ Vòng 4 — và chặt nhất ở Vòng 7, Vòng 8 — nhóm dùng kỷ luật chốt trước pre-registration.\n"
    "Trước khi tải dữ liệu, mã băm SHA-256 của detector r8, quy trình và danh sách tệp đã bị khóa. Sau khi tải và kiểm CRC-32, nhóm gom mẫu lệnh, khóa tệp nhãn khi chưa chạy detector, rồi chấm đúng một lần.\n"
    "Hai nguyên tắc đo quan trọng: không gộp dữ liệu đã dùng sửa rule vào đánh giá độc lập; không tính Precision hay F1 khi mẫu tấn công và mẫu lành đến từ nguồn khác nhau; và luôn nêu khoảng tin cậy Wilson 95 phần trăm cho cỡ mẫu nhỏ.",
    "Nguồn: reports/round7-20261224/protocol.md, freeze.txt · round8-20261225/protocol.md",
)
s.scene("chot-truoc", 36, 84)
s.cards(324, 170, [
    ("Tách bạch vai trò dữ liệu",
     ["**VM + Vòng 1–6:** chỉ hồi quy",
      "**Vòng 7–8:** đánh giá độc lập",
      "Không trộn chung thành 1 số"],
     "green"),
    ("Không tính Precision / F1",
     ["Tấn công & lành khác nguồn nhau",
      "Tỷ lệ trộn sinh Precision giả",
      "Dùng **Recall**, **FPR**, `/máy-ngày`"],
     "amber"),
    ("Khoảng tin cậy Wilson 95%",
     ["Mục tiêu: Recall `≥ 85%`, FPR `≤ 10%`",
      "Chỉ **đạt** khi cận KTC qua ngưỡng",
      "Cần `≥ 22` mẫu tấn công, `≥ 35` lành"],
     "blue"),
], 12.5, mark=15)

# ───────────────────────── 10. Phần C: Ba lớp đặc trưng (Static · Graph · Dynamic)
s = D.slide(
    "C",
    "Ba lớp đặc trưng: Tĩnh, Đồ thị và Động",
    "Bắt đầu phần C về bộ phát hiện. Trước khi viết bất kỳ luật nào, hệ thống trích xuất đặc trưng theo ba lớp rõ ràng từ log Sysmon, hoàn toàn không dùng nhãn thí nghiệm làm đầu vào.\n"
    "Lớp thứ nhất là đặc trưng tĩnh trên Event ID 1: nhận diện nhị phân bằng cả tên tệp lẫn OriginalFileName để chống đổi tên, chuẩn hóa đường dẫn thành các nhóm như windows, user_writable hay unc, và phân loại phạm vi URL công cộng hay nội bộ.\n"
    "Lớp thứ hai là đặc trưng đồ thị: nối cặp tiến trình cha con bằng khóa Computer và ProcessGuid để xác minh quan hệ verified_guid thay vì chỉ đọc chuỗi tên cha.\n"
    "Lớp thứ ba là đặc trưng động trong cửa sổ 60 giây: ghép thêm kết nối IP công cộng ở EID 3, chữ ký và tên gốc DLL ở EID 7, đuôi tệp ghi ra đĩa ở EID 11, còn EID 22 gắn tên miền DNS làm bằng chứng bổ trợ.",
    "Nguồn: detector/detect.py (features()) · detector/mshta_rules.py (supplementary_features())",
)
s.scene("feat-tinh", 36, 84)
s.scene("feat-dothi", 338, 84)
s.scene("feat-dong", 640, 84)
s.cards(310, 186, [
    ("1. Đặc trưng tĩnh (EID 1)",
     ["`binary_kind`: `Image` + `OriginalFileName`",
      "`target_path_class`: `windows`, `user_writable`, `unc`",
      "`has_url`, `inline_script`, `no_arguments`, `url_scope`"],
     "blue"),
    ("2. Đặc trưng đồ thị (Cha–Con)",
     ["`parent_name`, `parent_child_pair` (`winword->mshta`)",
      "Nối `(Computer, ProcessGuid)` ↔ `ParentProcessGuid`",
      "`relationship`: `verified_guid` (`high`) vs tên cha"],
     "violet"),
    ("3. Đặc trưng động (60 giây)",
     ["**EID 3:** kết nối chủ động ra IP công cộng",
      "**EID 7:** chữ ký `Signed` & `OriginalFileName` DLL",
      "**EID 11/22:** đuôi tệp tạo ra; `dns_queries` làm chứng cứ"],
     "amber"),
], 12.5, mark=15)

# ───────────────────────── 11. Phần C: Parser bóc tách sâu & JSON features minh bạch
s = D.slide(
    "C",
    "Parser bóc tách sâu, xuất features minh bạch",
    "Điểm khác biệt lớn giữa detector r8 với việc dùng regex đơn giản nằm ở bộ phân tích cú pháp lệnh chuyên biệt cho mshta và rundll32.\n"
    "Bên trái là trích đoạn JSON thực tế mà hàm features xuất ra cho lệnh rundll32 gọi pcwutl.dll: hệ thống tự bỏ qua công tắc như gạch chéo d, tách riêng tên module, tên hàm, kiểu gọi theo tên hay ordinal, và nhận diện luôn đích proxy là calc.exe.\n"
    "Với mshta, bộ phân tích giải mã phần trăm trong giao thức about, phân biệt đường dẫn tương đối hay bộ nhớ đệm trình duyệt, và nhận chế độ COM Embedding.\n"
    "Bảng bên phải cho thấy bốn nhánh parser cấp đầu vào trực tiếp cho toàn bộ 27 rule, và mọi đặc trưng đều xuất nguyên vẹn ra JSONL để chuyên viên kiểm chứng.",
    "Nguồn: detector/detect.py:589-681 · detector/mshta_rules.py:71-139",
)
s.code(
    36, 88, 452, 404,
    [
        [("// features(event) thật từ detector/detect.py", "dim")],
        [("{", "")],
        [("  \"binary_kind\": ", "blue"), ("\"rundll32\"", "green"), (",", "")],
        [("  \"parent_child_pair\": ", "blue"), ("\"powershell->rundll32\"", ""), (",", "")],
        [("  \"rundll_module_name\": ", "blue"), ("\"pcwutl.dll\"", "amber"), (",", "")],
        [("  \"rundll_export_name\": ", "blue"), ("\"LaunchApplication\"", "amber"), (",", "")],
        [("  \"rundll_export_style\": ", "blue"), ("\"named\"", ""), ("  // hay ordinal", "dim")],
        [("  \"rundll_proxy_target\": ", "blue"), ("\"calc.exe\"", "red"), (",", "")],
        [("  \"rundll_proxy_target_parse_status\": ", "blue"), ("\"parsed\"", "green"), (",", "")],
        [("  \"target_path_class\": ", "blue"), ("\"other\"", ""), (",", "")],
        [("  \"no_arguments\": ", "blue"), ("false", "")],
        [("}", "")],
        "",
        [("// Bổ sung riêng cho mshta (mshta_rules.py)", "dim")],
        [("mshta_url_scope", "blue"), (": ", ""), ("\"public\"", "red"), (" | ", "dim"), ("\"private\"", "amber"), (" | ", "dim"), ("\"loopback\"", "green")],
        [("html_inline_protocol", "blue"), (": ", ""), ("\"about\"", "red"), ("  // giải mã %XX", "dim")],
        [("mshta_source_path_class", "blue"), (": ", ""), ("\"relative\"", "amber"), (" | ", "dim"), ("\"user_writable\"", "red")],
        [("mshta_com_activation", "blue"), (": ", ""), ("true", "red"), ("  // -Embedding", "dim")],
    ],
    11.5,
)
s.table(
    504, 88, [120, 212, 88],
    [
        ["Nhánh parser", "Đặc trưng cốt lõi", "Phục vụ"],
        ["mshta nguồn", "url_scope, inline, about, COM", "M1 M3–M5"],
        ["rundll32 DLL", "module, export_style, location", "R1 R16"],
        ["rundll32 API", "proxy_target, handler_kind/ext", "R3–R9"],
        ["rundll32 COM", "com_switch (-sta), com_server", "R17"],
    ],
    12, 6, center=(2,),
)
s.titled(
    504, 326, 420, 166,
    "Nguyên tắc thiết kế đặc trưng",
    ["+ Chỉ trích từ Sysmon — **không dùng nhãn làm feature**",
     "+ Tự bỏ công tắc `/d`, giải mã `%XX`, chống đổi tên PE",
     "+ Xuất đủ khối `features` ra JSONL để đối chiếu 1–1"],
    "green", 12.5, mark=15, gap=5,
)

# ───────────────────────── 12. Phần C: 27 rule r8 hoạt động như chuyên viên SOC
s = D.slide(
    "C",
    "27 rule r8 suy luận theo 4 câu hỏi SOC",
    "Sang phần C. Thay vì mở code, toàn bộ 27 rule của bản r8 — gồm 10 rule mshta và 17 rule rundll32 — thực chất là bốn câu hỏi của chuyên viên SOC.\n"
    "Một: ai gọi nó? Ví dụ Office, WMI hay dịch vụ nền. Hai: đầu vào từ đâu và có đổi tên hay chạy rỗng không? Ba: có mượn hàm Windows nguy hiểm như cài INF, MiniDump, hay COM -sta mới thêm ở R17 không? Bốn: trong 60 giây sau đó có tạo tiến trình con, nối IP công cộng, nạp DLL lạ hay ghi tệp thực thi không?\n"
    "Nhóm chọn hệ luật tường minh thay vì học máy vì tập có nhãn sạch còn nhỏ, học máy dễ học vẹt tên máy và khó giải thích lý do báo động.",
    "Nguồn: docs/17-danh-sach-27-rule.md · detector/README.md · coverage/matrix.md",
)
s.table(
    36, 88, [142, 62, 76, 150],
    [
        ["Câu hỏi SOC", "mshta", "rundll32", "Dấu hiệu chính"],
        ["1. Ai gọi?", "M9 M10", "R15", "Office, WMI, dịch vụ"],
        ["2. Đầu vào?", "M1 M3–6", "R1 R10 R14 R16", "URL, script, Temp, rỗng"],
        ["3. Hàm lạ?", "—", "R3–9 R17", "INF, MiniDump, -sta"],
        ["4. Hệ quả 60s?", "M2 M7 M8", "R2 R11–13", "Tạo con, IP, DLL, tệp"],
    ],
    12, 6, center=(1, 2),
)
s.titled(
    36, 332, 430, 162,
    "Vì sao chọn hệ luật thay vì học máy?",
    ["+ Mọi cảnh báo đều chỉ rõ **rule, mức, bằng chứng**",
     "~ Dữ liệu có nhãn sạch còn ít → ML dễ học vẹt",
     "Tiến hóa `12 → 26 → 27 rule` (`r8` thêm `R17`)"],
    "blue", 12.5, mark=15, gap=4,
)
s.scene("luong-r8", 484, 92)

# ───────────────────────── 11. Phần C: Tầng low chống bão cảnh báo
s = D.slide(
    "C",
    "Tầng low: yếu chỉ ghi, đủ chứng mới báo",
    "Cách chính để giảm báo nhầm mà không mất cảnh giác là tầng low.\n"
    "Bên trái: nhân viên mở HTA từ máy chủ nội bộ rồi thôi. Dấu hiệu này còn yếu nên detector chỉ ghi mức low để lưu vết, không rung chuông.\n"
    "Bấm sang bên phải: cùng HTA đó nhưng nó mở thêm cmd.exe. Đủ hai lớp bằng chứng, hệ thống lập tức phát cảnh báo thật mức high. Nhờ tầng lọc ngữ cảnh này, báo nhầm trên 7 máy lành Nextron giảm từ 66 trên 94 xuống chỉ còn 1 trên 94 tiến trình.",
    "Nguồn: detector/detect.py · reports/consolidated-r8-20261225/scoreboard.json",
)
s.scene("muc-low", 36, 84)
s.text(36, 344, 435, 44, "**Một dấu hiệu yếu:** HTA máy chủ nội bộ. Ghi mức `low`, không báo động.", 13)
s.click()
s.scene("muc-high", 489, 84)
s.text(489, 344, 435, 44, "**Thêm bằng chứng:** HTA mở thêm `cmd.exe`. {red:Phát cảnh báo thật.}", 13)
s.titled(
    36, 400, 435, 96,
    "Ví dụ điều kiện hạ mức low",
    ["DLL ký hợp lệ **và** trùng `OriginalFileName`; URL nội bộ; `cmd /c` chỉ chạy `ipconfig`/`ping`"],
    "amber", 12.5,
)
s.titled(
    489, 400, 435, 96,
    "Hiệu quả của tầng lọc ngữ cảnh",
    ["Nextron (7 máy lành): báo nhầm giảm **66/94 → 1/94**; nền lành trong log tấn công: **0/371**"],
    "green", 12.5,
)

# ───────────────────────── 12. Phần C: Đối chứng SigmaHQ & Độ phủ MITRE
s = D.slide(
    "C",
    "So với SigmaHQ: giữ độ phủ, giảm mạnh FP",
    "Tại sao không lấy luôn bộ rule miễn phí của cộng đồng SigmaHQ đem chạy? Nhóm đã ghim 11 rule chuẩn tương ứng của SigmaHQ và chấm trên cùng 97 ca đầu tiên.\n"
    "Hai hệ có độ phát hiện gần ngang nhau — 41 trên 42 so với 42 trên 42 — nhưng SigmaHQ báo nhầm tới 28 trên 55 ca lành tính, tương đương 51 phần trăm, do các rule đơn lẻ không lọc ngữ cảnh như cứ thấy ordinal hay http là bắn.\n"
    "Nhóm ghi rõ 87 trong 97 ca đã từng dùng để chỉnh rule đồ án, nên so sánh này nhằm minh họa giá trị thực sự của lớp lọc ngữ cảnh.",
    "Nguồn: reports/sigma-baseline-20261210/summary.md · coverage/matrix.md",
)
s.chart(
    36, 88, 456, 298,
    "Đối chứng trên 97 ca (42 tấn công, 55 lành tính)",
    ["Phát hiện (Recall)", "Báo nhầm (FPR)"],
    [
        ("11 rule SigmaHQ", (41 / 42, 28 / 55)),
        ("Detector đồ án", (42 / 42, 1 / 55)),
    ],
    ["amber", "blue"],
    top=1.18,
    percent=True,
    legend=True,
)
s.stat(508, 88, 200, 140, "28 → 1", "ca báo nhầm trên 55 ca lành (50,9% → 1,8%)", "green")
s.stat(724, 88, 200, 140, "16/17", "dòng kỹ thuật MITRE v20.1 đã có bằng chứng", "blue")
s.titled(
    508, 244, 416, 142,
    "Vì sao SigmaHQ ồn trên dữ liệu thật?",
    ["`by_ordinal` bắn mọi `,#` (12 FP trên DLL chuẩn)",
     "`mshta_http` bắn cả địa chỉ nội bộ `127.0.0.1`",
     "`susp_activity` không phân biệt đuôi tệp đích"],
    "amber", 12.5, mark=15, gap=4,
)
s.text(
    36, 404, 888, 90,
    ["~ **Minh bạch:** 87/97 ca đã dùng khi chỉnh rule đồ án (chỉ 10 ca `held-out v2` chưa xem)",
     "+ Bài học: quy tắc cộng đồng mạnh về độ phủ, nhưng **lớp lọc ngữ cảnh** quyết định khả năng vận hành"],
    13, mark=16, gap=6,
)

# ───────────────────────── 13. Phần D: Hồi quy trên dữ liệu đã biết & Đánh đổi telemetry
s = D.slide(
    "D",
    "Tập đã biết: hồi quy tốt, EID 1 là chính",
    "Sang phần D về kết quả và giới hạn. Trước hết là kiểm tra hồi quy bản r8 so với bản khóa 26-rules v1 trên toàn bộ dữ liệu đã dùng để phát triển từ VM và Vòng 1 đến 6.\n"
    "Trên tập ca cũ, r8 tăng lên 107 trên 111 và giảm báo nhầm VM còn 19 trên 314; trên Vòng 5 và 6 tăng từ 11 lên 16 trên 22 mẫu tấn công và giảm báo nhầm từ 5 còn 2 trên 23 mẫu. Cả 2.445 dòng tổng hợp không mất ca tấn công cũ nào và chế độ luồng khớp ngoại tuyến 100 phần trăm.\n"
    "Biểu đồ bên trái đo đánh đổi lượng log trên 67 tệp tấn công: riêng EID 1 chỉ chiếm 7,7 phần trăm lượng log nhưng đã bắt 62 trên 67 tệp; bật đủ bốn loại EID tốn gấp 13 lần dung lượng để tăng số tệp có từ hai bằng chứng lên từ 31 lên 37.",
    "Nguồn: reports/consolidated-r8-20261225/scoreboard.json · reports/tradeoff-20261220",
)
s.chart(
    36, 88, 434, 294,
    "Đánh đổi telemetry (67 tệp tấn công, 26 rule)",
    ["Chỉ EID 1 (7,7%)", "EID 1+3 (29,8%)", "Đủ 4 EID (100%)"],
    [
        ("Tệp bắt được (/67)", (62, 62, 62)),
        ("Có ≥ 2 rule (/67)", (31, 32, 37)),
    ],
    ["blue", "green"],
    top=74,
    percent=False,
    legend=True,
)
s.table(
    486, 88, [160, 138, 140],
    [
        ["Tập đã biết (hồi quy)", "Tấn công (r8 | v1)", "Lành tính (r8 | v1)"],
        ["VM + Vòng 1–4 (ca)", "107/111 | 105/111", "19/314 | 24/314"],
        ["Nextron (7 máy)", "—", "1/94 | 66/94"],
        ["Nền log tấn công", "—", "0/371 | 0/371"],
        ["Vòng 5–6 (mẫu)", "16/22 | 11/22", "2/23 | 5/23"],
        ["Vòng 5–6 (proc)", "433/460 | 330/460", "45/475 | 64/475"],
    ],
    12, 7, tones={4: "green"}, center=(1, 2),
)
s.text(
    36, 400, 888, 94,
    ["+ **Toàn vẹn 2.445 dòng:** `attack_lost = 0`, `false_positives_new = 0`, `stream == offline` (100%), `158` test đạt",
     "? **EID 1 quyết định độ phủ** (`62/67` tệp); EID 3, 7, 11 tăng **độ tin cậy** thêm lớp chứng cứ thứ hai (`31 → 37` tệp)"],
    13, mark=16, gap=6,
)

# ───────────────────────── 14. Phần D: Đánh giá độc lập Vòng 7 (SL300)
s = D.slide(
    "D",
    "Vòng 7 SL300: 0 báo nhầm, chưa đo Recall",
    "Đây là hai vòng đánh giá độc lập thật sự của bản r8. Ở Vòng 7 trên bộ AInception SL300 gồm 220 máy Windows, trên 728 máy-ngày bình thường r8 đạt 0 trên 8 mẫu lệnh và 0 trên 357 tiến trình báo nhầm, tức 0,0 cảnh báo trên mỗi máy-ngày.\n"
    "Tuy nhiên, toàn bộ 2.015 mục nhật ký tấn công của SL300 dùng PsExec, WMI và ActiveMQ chứ không gọi mshta hay rundll32, nên Recall và mshta lành tính đều ghi thẳng là chưa đo được. Cận trên Wilson 95 phần trăm là 32,4 phần trăm vì chỉ có 8 mẫu lệnh, nên chưa đủ điều kiện ghi đạt — và nhóm mở ngay Vòng 8 để đo Recall độc lập.",
    "Nguồn: reports/round7-20261224/README.md, evaluation.json, freeze.txt (23/23 OK)",
)
s.stats(88, 134, [
    ("0/8 mẫu", "báo nhầm ngày thường (KTC 95%: 0–32,4%; chưa đủ 35 mẫu)", "amber"),
    ("0/357", "tiến trình lành bị báo (0,0 cảnh báo / máy-ngày trên 728 máy-ngày)", "green"),
    ("0/0", "ca lạm dụng trong SL300 → Recall & mshta lành: chưa đo được", "blue"),
])
s.titled(
    36, 242, 435, 250,
    "Vì sao giữ Vòng 7 dù Recall chưa đo?",
    ["+ Đúng kỷ luật **chốt trước**: không bỏ bộ khó hay chọn bộ dễ",
     "2.015 mục `attack_log` dùng PsExec/WMI/ActiveMQ, không gọi `T1218`",
     "144 tiến trình `rundll32` ngày tấn công đều lành (`0/144` nhầm)",
     "~ Toàn bộ 220 máy có `0` `mshta` và `0` bản ghi EID 7"],
    "blue", 13, mark=16, gap=7,
)
s.titled(
    489, 242, 435, 250,
    "Giá trị thực tế & bước tiếp theo",
    ["+ Chứng minh độ **yên tĩnh** trên mạng Windows nhiều máy (`0,0`/máy-ngày)",
     "+ Có 1 mẫu lệnh mới (`AiodLite.dll` Adobe Reader) không báo nhầm",
     "~ Kết quả `r8` trùng hệt `r3` (`0/501` cảnh báo)",
     "! Để đo Recall độc lập cho `r8`, nhóm mở tiếp **Vòng 8 (Gói 8B)**"],
    "green", 13, mark=16, gap=7,
)

# ───────────────────────── 15. Phần D: Đánh giá độc lập Vòng 8 (5 nguồn mới)
s = D.slide(
    "D",
    "Vòng 8 (5 nguồn mới): bắt 4/4, 2 FP thật",
    "Vòng 8 quét 1.872 tệp từ năm nguồn công khai mới: Cerberus, PROVCON, DeceptionPro và hai kho CAPEv2 của Thcrull, lọc sạch 179 tiến trình mục tiêu với 0 dòng hỏng.\n"
    "Bản r8 bắt trọn 4 trên 4 mẫu lệnh tấn công, tức 7 trên 7 tiến trình ở cả Sysmon/EDR lẫn CAPEv2, nhờ các rule M10, R1 và R14. Trên CAPEv2 lành tính, báo nhầm là 0 trên 5 mẫu, 0 trên 86 tiến trình.\n"
    "Đổi lại, nhóm Sysmon/EDR bộc lộ hai ca báo nhầm thật trên hai mẫu chưa gặp bao giờ: rstrui.exe của Windows System Restore khớp R6, và trình cài đặt MSI ScreenConnect trong thư mục Temp khớp R1. Gộp độc lập Vòng 7 và 8 đạt 4 trên 4 tấn công và 2 trên 16 mẫu lành, nhưng cỡ mẫu nhỏ nên vẫn chưa đủ khẳng định đạt chuẩn Wilson 95 phần trăm.",
    "Nguồn: reports/round8-20261225/README.md, evaluation.json, freeze.txt (25/25 OK)",
)
s.table(
    36, 86, [238, 170, 214, 266],
    [
        ["Nhóm đánh giá độc lập (r8)", "Tấn công (mẫu | proc)", "Lành tính (mẫu | proc)", "Ghi chú / Wilson 95%"],
        ["V8 · Sysmon/EDR (Cerb/Prov/Dec)", "2/2  |  2/2", "2/9  |  4/26", "Bắt M10, R1; FP ở R6 và R1"],
        ["V8 · CAPEv2 (Thcrull, cận dưới)", "2/2  |  5/5", "0/5  |  0/86", "Bắt R14, R1; MicroSIP url.dll: 0 FP"],
        ["Gộp độc lập Vòng 7 + Vòng 8", "4/4  |  7/7", "2/16 |  4/613 (0,7%)", "Abuse: 51–100% · Benign: 3,5–36%"],
    ],
    12.5, 8, tones={3: "blue"}, center=(1, 2),
)
s.titled(
    36, 268, 435, 224,
    "Hai ca báo nhầm thật ở Vòng 8",
    ["! **R6** (`rstrui.exe`): System Restore gọi `Control_RunDLL <guid>.clsid` (khác đuôi `.cpl`)",
     "! **R1 (ScreenConnect MSI):** trình cài đặt hợp lệ chạy DLL tạm trong `AppData\\Local\\Temp`",
     "~ Cùng custom action đó ở `C:\\Windows\\Installer` (`6` proc) → **không báo nhầm**"],
    "red", 12.5, mark=15, gap=6,
)
s.titled(
    489, 268, 435, 224,
    "Đánh giá trung thực theo chuẩn thống kê",
    ["+ Giữ đúng kỷ luật: **không sửa rule hay nhãn** sau khi thấy 2 ca FP",
     "+ 60 tiến trình `unclear` (`wallpaper.exe`): `0/60` bị báo",
     "~ `mshta` lành tính độc lập vẫn là **chưa đo được** (`0` ca)",
     "~ Cỡ mẫu `n=4` tấn công còn nhỏ → cần thêm nguồn độc lập mới"],
    "amber", 12.5, mark=15, gap=6,
)

# ───────────────────────── 16. Phần D: Năm giới hạn gốc rễ của phương pháp
s = D.slide(
    "D",
    "Năm giới hạn gốc rễ của phương pháp",
    "Đây là vế thứ hai thầy yêu cầu: giới hạn thật sự của phương pháp mình nằm ở đâu?\n"
    "Thứ nhất, chỉ nhìn vỏ hành vi mà mù nội dung tệp: các tệp .hta cục bộ không sinh tiến trình con hay nối mạng ở MELD sẽ bị bỏ sót, còn trình cài đặt hợp pháp giải nén DLL vào Temp như ScreenConnect lại bị nhầm vì vỏ giống mã độc.\n"
    "Thứ hai, phụ thuộc cấu hình Sysmon: tắt EID 7 hay EID 3 sẽ làm mất lớp chứng cứ thứ hai.\n"
    "Thứ ba, khoảng trống dữ liệu: M8 và R9 chưa gặp ca tấn công thật nào, thiếu mshta lành tính và khoảng Wilson Vòng 7–8 còn rộng.\n"
    "Thứ tư, chưa mở rộng biến môi trường như %COMSPEC% và số ordinal có thể đổi theo bản Windows.\n"
    "Thứ năm, ngoài phạm vi đe dọa: đối thủ quyền Admin tắt Sysmon, giả mạo tiến trình cha, hoặc dùng LOLBin khác như regsvr32 hay certutil.",
    "Nguồn: thesis/ch07-gioi-han-va-thao-luan.tex · reports/consolidated-r8-20261225 · docs/06-threat-model.md",
)
s.text(
    36, 90, 430, 404,
    ["! **1. Mù nội dung tệp:** chỉ thấy vỏ dòng lệnh/hành vi → sót `.hta` im lặng (MELD), dễ nhầm MSI trong `Temp`",
     "! **2. Phụ thuộc cấu hình Sysmon:** tắt EID 7 hoặc EID 3 sẽ mất lớp bằng chứng ở `M7, R12, R2`",
     "~ **3. Khoảng trống dữ liệu:** `M8, R9` có `0` ca tấn công thật; thiếu `mshta` lành tính; KTC V7–8 còn rộng",
     "~ **4. Lách cú pháp sâu:** chưa giải biến môi trường (`%COMSPEC%`); số ordinal có thể đổi theo bản Windows",
     "~ **5. Ngoài phạm vi:** đối thủ quyền Admin tắt Sysmon, giả mạo PPID, hoặc dùng `regsvr32`, `certutil`"],
    13, mark=16, gap=10,
)
s.scene("gioi-han", 484, 92)

# ───────────────────────── 17. Kết luận & Hướng phát triển
s = D.slide(
    "",
    "Kết luận: hiểu dữ liệu, nói thẳng giới hạn",
    "Tóm lại, đồ án đã hoàn thành bốn trục chính: giải thích cơ chế kèm 26 PoC an toàn và 8 biến thể; làm rõ bản chất dữ liệu Sysmon cùng kỷ luật chốt trước; xây bộ 27 rule r8 tường minh, cắt mạnh báo nhầm và chạy luồng 2 đến 3 mili giây; và công bố trung thực kết quả độc lập Vòng 7–8 kèm năm giới hạn gốc rễ.\n"
    "Hướng phát triển tiếp theo là bổ sung danh sách cho phép theo tổ chức, mở rộng cỡ mẫu độc lập có mshta lành tính, kết hợp đọc nội dung qua AMSI và thử nghiệm học máy xếp hạng cảnh báo.",
    "Nguồn: README.md · thesis/khoa-luan-lolbin-r8.pdf · reports/consolidated-r8-20261225",
)
s.text(
    36, 90, 430, 224,
    ["~ **Cơ chế & PoC:** 26 PoC marker vô hại, `8/8` biến thể đổi một yếu tố vẫn bị bắt",
     "? **Dữ liệu:** nối `ProcessGuid`, gom `pattern()`, khóa SHA-256 trước khi tải",
     "+ **Hệ luật** `r8`: 27 rule tường minh, giảm mạnh FP, `stream == offline` (`2–3 ms`)",
     "! **Kết quả V7–8:** bắt `4/4` tấn công, `0/357` FP ở SL300; còn 2 FP thật & cỡ mẫu nhỏ"],
    13, mark=16, gap=6,
)
s.titled(
    36, 332, 430, 162,
    "Hướng phát triển tiếp theo",
    ["Thêm **allowlist theo tổ chức** (chứng chỉ, bộ cài đặt)",
     "Thu thêm mẫu độc lập có `mshta` lành tính, thu hẹp KTC",
     "Kết hợp đọc nội dung (AMSI) và ML xếp hạng cảnh báo"],
    "violet", 12.5, mark=15, gap=4,
)
s.scene("ket-r8", 484, 92)

# ───────────────────────── 18. Cảm ơn
D.cover(
    "Cảm ơn thầy cô và các bạn",
    "Em cảm ơn thầy cô và các bạn đã lắng nghe. Em sẵn sàng trả lời câu hỏi, và có năm slide dự phòng phía sau để mở tra cứu nhanh.",
    lines=["Em sẵn sàng trả lời câu hỏi.", "5 slide dự phòng phía sau sẵn sàng mở tra cứu."],
    scene="hoi",
)

# ═════════════════════════ DỰ PHÒNG (+) — không tính vào thời lượng

# ───────────────────────── Dự phòng 1: Bản đồ minh chứng 1-1
s = D.slide(
    "+",
    "Bản đồ minh chứng 1–1 trong repository",
    "Dùng khi thầy cô hỏi từng nhận định hay con số kiểm chứng ở tệp nào trong kho lưu trữ.",
    "Nguồn: NT230-LOLBin/README.md · thesis/khoa-luan-lolbin-r8.pdf",
)
s.table(
    36, 86, [218, 430, 240],
    [
        ["Nội dung / Khẳng định", "Artifact kiểm chứng trong repository", "Trạng thái xác minh"],
        ["Bộ phát hiện r8 (27 rule)", "detector/ · evaluation/detector-27-rules-r8/freeze.txt", "SHA-256 6/6 OK · 158 tests"],
        ["26 PoC + 8 biến thể + 76 ca", "evaluation/baseline-76-v1/manifest.json · raw/runs/", "34/34 abuse, 0/42 benign"],
        ["Đối chứng 11 rule SigmaHQ", "baseline-sigma/ · reports/sigma-baseline-20261210/", "43/43 selftest PASS"],
        ["Đánh đổi lượng telemetry", "reports/tradeoff-20261220/ · rules26/stream-replay.json", "67 tệp · p95 2,4–2,9 ms"],
        ["Đánh giá độc lập Vòng 7", "reports/round7-20261224/{protocol,freeze,evaluation}", "23/23 hash OK · 228/228 CRC"],
        ["Đánh giá độc lập Vòng 8", "reports/round8-20261225/{protocol,freeze,evaluation}", "25/25 hash OK · 0 dòng hỏng"],
        ["Tổng hợp 2.445 dòng r8", "reports/consolidated-r8-20261225/scoreboard.json", "0 lost · 0 FP mới · stream=off"],
        ["Khóa luận giải thích đầy đủ", "thesis/khoa-luan-lolbin-r8.pdf (65 trang A4)", "0 cảnh báo biên dịch"],
    ],
    12, 7, tones={7: "green"},
)
s.text(36, 446, 888, 44, "Hai video demo cũ (`alert-demo.mp4`, `detector-on-off.mp4`) quay ở bản 12 rule và lộ tên tài khoản/máy lab nên không nhúng vào bộ slide này.", 12, MUTED)

# ───────────────────────── Dự phòng 2: Độ phủ MITRE ATT&CK v20.1
s = D.slide(
    "+",
    "Độ phủ MITRE ATT&CK v20.1 của 27 rule r8",
    "Dùng khi được hỏi bộ 27 rule phủ được bao nhiêu kỹ thuật trong MITRE ATT&CK và còn khoảng trống nào.",
    "Nguồn: coverage/matrix.md · thesis/ch05-phuong-phap-va-giai-phap.tex",
)
s.table(
    36, 84, [294, 152, 152, 290],
    [
        ["Hành vi mô tả trong MITRE ATT&CK", "Mức phủ", "Rule r8", "Bằng chứng hiện có"],
        ["T1218.005 · HTA từ URL / inline / UNC", "Có", "M1, M3, M7", "Capture VM + công khai + V5"],
        ["T1218.005 · HTA cục bộ / đổi đuôi / COM", "Một phần", "M2, M4, M5, M8", "Capture VM (M8 mới unit test)"],
        ["T1218.005 · Cha Office / WMI / dịch vụ", "Có", "M9, M10", "Capture VM + V8 Cerberus"],
        ["T1218.011 · Script inline / DLL lạ / ordinal", "Có (vị trí lạ)", "R1, R12", "Capture VM + V5 + V8"],
        ["T1218.011 · Proxy DLL (url/shell32/INF/scr)", "Theo bảng hàm", "R3–R7, R9", "Capture VM + V5 (R9 unit test)"],
        ["T1218.011 · comsvcs MiniDump / chạy rỗng", "Có", "R8, R13, R14, R2", "OTRF + V5 + V8 CAPEv2"],
        ["T1218.005/.011 · Đổi tên / sai thư mục", "Có", "M6, R10", "Unit test + ca Dev"],
        ["T1546.015 · Nạp COM qua -sta/-localserver", "Trừ CLSID Win", "R17", "Capture Vòng 6 (3/3 mẫu)"],
    ],
    11.5, 5, tones={8: "blue"}, center=(2,),
)
s.text(
    36, 434, 888, 60,
    ["! **Hai rule chưa gặp ca tấn công thật:** `M8` và `R9` (giữ lại theo mô tả chính thức MITRE ATT&CK)",
     "~ **Ô trống đã biết:** HTA cục bộ không tạo con/mạng; `%COMSPEC%`; `davclnt.dll` do `svchost` gọi"],
    12.5, mark=15, gap=4,
)

# ───────────────────────── Dự phòng 3: Tra cứu nhanh 27 rule r8
s = D.slide(
    "+",
    "Tra cứu nhanh 27 rule r8 (M1–M10, R1–R17)",
    "Dùng khi thầy cô hỏi nhanh một mã rule cụ thể làm nhiệm vụ gì.",
    "Nguồn: docs/17-danh-sach-27-rule.md · detector/detect.py",
)
M_ROWS = [
    ["Rule", "EID", "Điều kiện chính (mshta)"],
    ["M1", "1,3", "URL, inline, UNC, hay HTA user nối IP công cộng"],
    ["M2", "1", "Tạo tiến trình con thuộc nhóm theo dõi / user"],
    ["M3", "1", "about: chứa thẻ HTML script"],
    ["M4", "1", "Tệp khác .hta ở user/UNC, path tương đối"],
    ["M5", "1", "Đối số đầu là -Embedding hoặc /Embedding"],
    ["M6", "1", "Bị đổi tên hoặc chạy ngoài thư mục hệ thống"],
    ["M7", "1,7", "Nạp scrobj.dll hoặc DLL từ vị trí đáng ngờ"],
    ["M8", "1,11", "Ghi tệp thực thi hoặc script trong 60 giây"],
    ["M9", "1", "Tiến trình cha là Office hoặc OneNote"],
    ["M10", "1", "Cha là WMI, dịch vụ, WinRM, MMC, spooler"],
]
R_ROWS = [
    ["Rule", "EID", "Điều kiện chính (rundll32)"],
    ["R1", "1", "Script inline, RunHTMLApplication, DLL vị trí lạ"],
    ["R2", "1,3", "Chạy rỗng không tham số + nối IP công cộng 60s"],
    ["R3–R5", "1", "pcwutl, zipfldr, advpack, cài .inf, url proxy"],
    ["R6–R7", "1", "Control_RunDLL/#44 khác .cpl; screensaver .scr"],
    ["R8–R9", "1", "comsvcs MiniDump; ClickOnce (dfshim) URL/Temp"],
    ["R10", "1", "Bị đổi tên hoặc chạy ngoài thư mục hệ thống"],
    ["R11", "1", "Tạo tiến trình con đáng ngờ (tính cho cha)"],
    ["R12–13", "7,11", "Nạp DLL vị trí lạ; ghi tệp thực thi/script/dump"],
    ["R14–16", "1", "Chạy rỗng (R14); cha WMI/dịch vụ (R15); thiếu hàm"],
    ["R17", "1", "Kích hoạt COM bằng -sta / -localserver (r6–r8)"],
]
s.table(36, 86, [54, 46, 336], M_ROWS, 11, 4, center=(0, 1))
s.table(488, 86, [58, 46, 332], R_ROWS, 11, 4, center=(0, 1), tones={10: "blue"})

# ───────────────────────── Dự phòng 4: Bảng tổng hợp đầy đủ 2.445 dòng
s = D.slide(
    "+",
    "Lịch sử Vòng 1–8 và bảng tổng hợp 2.445 dòng",
    "Dùng khi hội đồng muốn xem bức tranh tiến hóa từ Vòng 1 đến Vòng 8 và đối chiếu chi tiết giữa bản r8 với 26-rules v1.",
    "Nguồn: reports/consolidated-r8-20261225/README.md · docs/16-cap-nhat-va-ket-qua-danh-gia.md",
)
s.table(
    36, 86, [252, 134, 174, 164, 164],
    [
        ["Tập dữ liệu / Vòng chấm", "Vai trò với r8", "Tấn công (r8)", "Lành tính (r8)", "Bản 26-rules v1"],
        ["VM Dev 76 + Held-out v1, v2", "Hồi quy (đã sửa)", "41/42 ca", "0/55 ca", "41/42 | 0/55"],
        ["Vòng 1–4 công khai (69 tệp)", "Hồi quy (đã sửa)", "66/69 tệp", "—", "64/69 tệp"],
        ["VM Benign mở rộng (v3–v5, exp)", "Hồi quy (đã sửa)", "—", "19/259 ca", "24/259 ca"],
        ["Nextron (7 máy) + nền log tấn công", "Hồi quy (đã sửa)", "—", "1/94 | 0/371", "66/94 | 0/371"],
        ["Vòng 5 (MELD/BOTS2/LMD) + V6", "Hồi quy (r4–r8)", "16/22 (433/460)", "2/23 (45/475)", "11/22 | 5/23"],
        ["Vòng 7 · SL300 (220 máy Windows)", "Độc lập cho r8", "0/0 (chưa đo)", "0/10 (0/501)", "0/0 | 0/10"],
        ["Vòng 8 · Gói 8B (5 nguồn mới)", "Độc lập cho r8", "4/4 (7/7 proc)", "2/12 (4/112)", "3/4 | 2/12"],
        ["Gộp độc lập Vòng 7–8 (khử trùng)", "Độc lập cho r8", "4/4 (7/7 proc)", "2/16 (4/613)", "3/4 | 2/16"],
    ],
    11.5, 6, tones={6: "green", 7: "green", 8: "blue"}, center=(2, 3, 4),
)
s.text(36, 444, 888, 46, "Ca bắt thêm ở Vòng 8 so với `26-rules` v1 là `R8-CERBERUS` `mshta` nhờ `M10` (đã có từ `r2`, nên `r8` trùng `r3` ở V7–8).", 12, MUTED)

# ───────────────────────── Dự phòng 5: Ví dụ bản ghi Sysmon ẩn danh
s = D.slide(
    "+",
    "Ví dụ bản ghi Sysmon Event ID 1 (ẩn danh)",
    "Dùng khi thầy cô muốn xem trực tiếp một bản ghi log Sysmon trông như thế nào mà không cần mở trình soạn mã.",
    "Nguồn: raw/runs/POC-M03-01 (đã ẩn danh tên máy, tài khoản và rút gọn GUID)",
)
s.code(
    36, 92, 490, 286,
    [
        [("Event ID 1: tiến trình mới được tạo", "dim")],
        "",
        [("UtcTime", "blue"), ("           13:42:43.938", "")],
        [("Computer", "blue"), ("          LAB-VM", "")],
        [("Image", "blue"), ("             C:\\Windows\\System32\\cmd.exe", "")],
        [("OriginalFileName", "blue"), ("  Cmd.Exe", "")],
        [("CommandLine", "blue"), ("       cmd.exe /c calc.exe", "red")],
        [("ProcessGuid", "blue"), ("       {6a6236ae-…-7c01-…}", "amber")],
        "",
        [("ParentImage", "blue"), ("       C:\\Windows\\System32\\mshta.exe", "red")],
        [("ParentProcessGuid", "blue"), (" {6a6236ae-…-7b01-…}", "amber")],
        [("ParentCommandLine", "blue"), (" mshta.exe \"…\\T1218.005.hta\"", "")],
    ],
    12.5,
)
s.table(
    544, 92, [144, 236],
    [
        ["Trường Sysmon", "Trả lời câu hỏi gì?"],
        ["Image", "Chương trình nào vừa chạy?"],
        ["OriginalFileName", "Có bị đổi tên tệp không?"],
        ["CommandLine", "Truyền tham số gì?"],
        ["ParentImage", "Tiến trình nào gọi nó?"],
        ["ProcessGuid", "Khóa duy nhất để nối chuỗi"],
    ],
    12.5, 8,
)
s.note_card(
    36, 404, 888, 78,
    "Từ bản ghi này, detector nối `ParentProcessGuid` với bản ghi `mshta.exe` trước đó (sau 131 ms) và phát cảnh báo **M2** mức `high` với nhãn xác minh `verified_guid`.",
    13.5,
)

D.save("bao-cao-lolbin-r8")
