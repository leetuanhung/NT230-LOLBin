#!/usr/bin/env python3
"""Build ../bao-cao-lolbin.pptx. Needs python-pptx. Run render_scenes.py first if scenes.js changed.

Change the names on the cover here (or directly in PowerPoint)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kit import DEEP, HERE, MUTED, Deck, Pt, problems

NHOM, GVHD, NGAY = "[Tên sinh viên · MSSV]", "[Tên giảng viên]", "[Ngày báo cáo]"
D = Deck()


def cards(s, y, h, items, size=13.5, x=36, total=888, gap=16, mark=None):
    w = (total - gap * (len(items) - 1)) / len(items)
    for i, (head, body, tone) in enumerate(items):
        s.titled(x + i * (w + gap), y, w, h, head, body, tone, size, mark=mark)


# ───────────────────────── Mở đầu
s = D.slide("", "Phát hiện lạm dụng mshta và rundll32 từ log Sysmon",
            "Em xin chào thầy cô và các bạn. Đề tài của nhóm là phát hiện việc lạm dụng hai chương trình có sẵn của Windows là mshta và rundll32, dựa trên nhật ký hành vi do Sysmon ghi lại.\nBài trình bày đi theo bốn phần: cơ chế, biến thể, detector và đánh giá.", 25, cover=True)
s.text(36, 102, 420, 22, "NT230 · Đồ án LOLBins Abuse Detection", 13.5, MUTED, True)
s.text(36, 306, 440, 76, [f"Thực hiện: **{NHOM}**", f"Hướng dẫn: **{GVHD}**", NGAY], 14.5, gap=4)
s.scene("bia", 470, 70, frame=False)

s = D.slide("", "Tóm tắt đồ án trong một phút",
            "Trước khi đi vào chi tiết, em tóm tắt toàn bộ đồ án.\nVấn đề: kẻ tấn công không mang công cụ lạ vào máy mà dùng chính chương trình của Windows, nên kiểm tra file sẽ không thấy gì bất thường.\nCách làm: nhóm ghi lại hành vi trong máy ảo bằng Sysmon, viết 26 rule đọc hành vi đó, và đưa ra cảnh báo kèm lý do.\nKết quả: trên dữ liệu mới, detector phát hiện 9 trong 10 ca tấn công và báo nhầm 8 trong 50 ca lành tính. Mức báo nhầm này chưa đạt mục tiêu 10 phần trăm, và em sẽ phân tích nguyên nhân ở phần sau.", 60,
            "Nguồn: reports/round3-20261219 · reports/rules26-20261219")
s.scene("quytrinh", 36, 84)
for i, (v, l, t) in enumerate([("26 rule", "10 cho mshta, 16 cho rundll32, rule nào cũng giải thích được", "blue"), ("9/10", "ca tấn công mới được phát hiện (KTC 95%: 60–98%)", "green"), ("8/50", "ca lành tính mới bị báo nhầm, chưa đạt mục tiêu ≤ 10%", "amber"), ("3 ms", "xử lý một lô có cảnh báo (p95, đo trên máy phân tích)", "violet")]):
    s.stat(36 + i * 226, 326, 210, 130, v, l, t)
s.text(36, 474, 888, 22, "Rule là điều kiện có/không trên hành vi. KTC: khoảng tin cậy, cho biết con số có thể dao động đến đâu.", 12.5, MUTED)

s = D.slide("", "LOLBin: khi công cụ hợp pháp trở thành vũ khí",
            "LOLBin là viết tắt của Living Off the Land Binary, nghĩa là sống nhờ vào những gì có sẵn.\nHình bên trái là cách cũ: kẻ tấn công đưa một file lạ vào máy. File không có chữ ký tin cậy nên phần mềm bảo vệ có lý do để chặn.\nHình bên phải là LOLBin: kẻ tấn công nhờ chương trình do chính Microsoft ký chạy hộ. Kiểm tra file thì thấy hoàn toàn hợp lệ.\nTa cũng không thể cấm hẳn, vì Windows và nhiều doanh nghiệp vẫn dùng chúng hằng ngày. MITRE ATT&CK xếp hai kỹ thuật này vào mã T1218.005 và T1218.011.", 65)
s.scene("file-la", 36, 84)
s.text(36, 354, 435, 46, "**Cách cũ:** mang file lạ vào máy. File không có chữ ký tin cậy nên dễ bị chặn.", 13.5)
s.click()
s.scene("lolbin", 489, 84)
s.text(489, 354, 435, 46, "**LOLBin:** nhờ chương trình của Microsoft chạy hộ. {red:Kiểm tra file không thấy bất thường.}", 13.5)
with s.together():
    s.card(36, 412, 888, 76)
    s.text(52, 422, 858, 60, ["LOLBin = Living Off the Land Binary: chương trình hợp pháp, có sẵn, bị dùng sai mục đích.", "MITRE ATT&CK gọi nhóm này là **System Binary Proxy Execution**: T1218.005 (Mshta), T1218.011 (Rundll32)."], 13.5, gap=4)

s = D.slide("", "Bốn khái niệm cần biết trước",
            "Để các bạn chưa quen có thể theo dõi, em giải thích bốn khái niệm.\nTiến trình là một chương trình đang chạy. Mỗi tiến trình đều do một tiến trình khác tạo ra, gọi là tiến trình cha.\nDòng lệnh là câu lệnh đầy đủ dùng để khởi động chương trình, trong đó có tham số.\nSysmon là công cụ miễn phí của Microsoft, ghi lại các sự kiện này vào nhật ký. Nhật ký hành vi như vậy gọi là telemetry.\nĐồ án này chỉ dựa vào telemetry, không đọc nội dung file.", 60)
s.scene("nen", 36, 84)
cards(s, 340, 150, [("Tiến trình", "Một chương trình đang chạy. Windows cấp cho nó một mã định danh.", "paper"), ("Cha – con", "Tiến trình này tạo ra tiến trình kia. Quan hệ bất thường là dấu hiệu quan trọng.", "red"), ("Dòng lệnh", "Câu lệnh khởi động kèm tham số: mở file nào, gọi hàm gì.", "amber"), ("Telemetry", "Nhật ký hành vi do Sysmon ghi, là đầu vào duy nhất của detector.", "blue")], 13)

s = D.slide("", "Bài toán và cấu trúc trình bày",
            "Bài toán của nhóm: đầu vào là log Sysmon, đầu ra là cảnh báo kèm bằng chứng.\nHai mục tiêu được đặt trước khi đo. Recall, tức tỷ lệ ca tấn công bị phát hiện, ít nhất 85 phần trăm. FPR, tức tỷ lệ ca lành tính bị báo nhầm, không quá 10 phần trăm.\nPhần còn lại đi theo bốn mục A, B, C, D. Góc phải mỗi slide có nhãn cho biết đang ở mục nào.", 40)
s.titled(36, 84, 430, 124, "Bài toán", ["Đầu vào: log Sysmon của một máy Windows", "Đầu ra: cảnh báo, mức độ và bằng chứng", "Phạm vi: `mshta.exe` và `rundll32.exe`"], "blue", 13.5, mark=15, gap=3)
s.titled(36, 226, 430, 124, "Mục tiêu đặt trước", ["+ **Recall ≥ 85%**: phát hiện được phần lớn tấn công", "~ **FPR ≤ 10%**: ít báo nhầm ca lành tính", "Cảnh báo nào cũng phải giải thích được"], "green", 13.5, mark=15, gap=3)
s.titled(36, 368, 430, 124, "Nguyên tắc an toàn", ["Chỉ chạy trong máy ảo, có snapshot để khôi phục", "Dùng marker vô hại (mở Calculator), không mã độc", "Không C2, không đánh cắp dữ liệu"], "red", 13.5, mark=15, gap=3)
for i, (k, t, b, tone) in enumerate([("A", "Cơ chế và PoC", "Hai chương trình hoạt động ra sao, bị lạm dụng thế nào, và nhóm mô phỏng lại bằng cách nào", "amber"), ("B", "Biến thể có kiểm soát", "Thay đổi tên, đường dẫn, tiến trình cha, API thì detector còn nhận ra không", "violet"), ("C", "Detector", "Kiến trúc nhiều lớp, 26 rule, xử lý báo nhầm, phân tích lỗi và demo", "blue"), ("D", "Đánh giá và an toàn", "Chỉ số, khả năng tái lập, threat model và rủi ro triển khai", "green")]):
    y = 84 + i * 104
    with s.together():
        s.card(490, y, 434, 90)
        s.pill(504, y + 14, 44, 60, k, tone, 24)
        s.text(562, y + 11, 350, 20, f"**{t}**", 15, spacing=1.0)
        s.text(562, y + 34, 350, 54, b, 12.5, spacing=1.05)

# ───────────────────────── A
s = D.slide("A", "mshta.exe chạy một trang web như phần mềm",
            "mshta là trình chạy file HTA, viết tắt của HTML Application. Một file HTA chứa HTML và script.\nBước 1, mshta nạp nội dung từ file hoặc từ một URL. Bước 2, engine MSHTML phân tích HTML, còn VBScript hoặc JScript chạy phần script. Bước 3, script tạo được đối tượng COM như WScript.Shell. Bước 4, đối tượng này khởi động tiến trình khác.\nĐiểm mấu chốt: khác với trang web trong trình duyệt, HTA không bị sandbox của trình duyệt giới hạn, mà có đủ quyền của người dùng.\nKỹ thuật có giới hạn: nó không tự nâng quyền, và có thể bị chặn bằng chính sách như AppLocker hoặc WDAC.", 75)
s.scene("mshta-trong", 36, 84)
cards(s, 324, 170, [("Luồng thực thi", ["**1** Nạp HTA từ file hoặc URL", "**2** MSHTML và VBScript/JScript xử lý", "**3** Script tạo đối tượng COM", "**4** COM mở tiến trình mới"], "blue"), ("Điều kiện cần", ["mshta không bị chính sách chặn", "Nạp được HTA hoặc script", "Có người hoặc tiến trình kích hoạt"], "amber"), ("Giới hạn", ["Chỉ có quyền của người dùng hiện tại", "AppLocker, WDAC hoặc ASR có thể chặn", "Thường để lại tiến trình con"], "green")], 12.5, mark=None)

s = D.slide("A", "PoC-M03: HTA mở cmd, cmd mở Calculator",
            "Đây là cây tiến trình lấy từ log thật của nhóm, không phải hình minh họa tưởng tượng.\nPowerShell mở mshta với một file HTA. Script trong HTA gọi cmd, rồi cmd mở Calculator. Calculator là marker vô hại, đóng vai trò thay cho mã độc.\nTừ lúc mshta chạy đến lúc cmd xuất hiện chỉ 131 mili giây.\nMột ứng dụng văn phòng bình thường hiếm khi cần mở cmd. Quan hệ cha con này là dấu hiệu mạnh, và rule M2 dựa vào đó.", 65,
            "Nguồn: raw/runs/POC-M03-01 (Sysmon Event ID 1)")
s.text(36, 92, 334, 400, ["Cây tiến trình **từ log thật**, thu trong máy ảo ngày 16/11/2026", "! mshta tạo cmd sau **131 ms**: do script làm, không phải người dùng gõ", "+ Calculator là **marker vô hại**, đóng vai trò thay mã độc", "? Rule **M2** khớp: mshta là cha của một trình thông dịch lệnh", "? Quan hệ cha – con được xác minh bằng `ProcessGuid`, không chỉ bằng tên"], 14.5, mark=18, gap=14)
s.scene("cay-mshta", 394, 92)

s = D.slide("A", "rundll32.exe gọi hộ một hàm nằm trong DLL",
            "DLL là file PE chứa nhiều hàm để chương trình khác dùng, nhưng không tự chạy được. rundll32 là chương trình nhỏ giúp gọi một hàm trong DLL.\nBước 1, nó tách dòng lệnh thành tên DLL, tên hàm và tham số. Bước 2, nạp DLL bằng LoadLibrary. Bước 3, tra hàm trong bảng export của file PE, theo tên hoặc theo số thứ tự gọi là ordinal. Bước 4, gọi hàm.\nCó hai chi tiết quan trọng. Thứ nhất, hàm DllMain chạy ngay khi nạp, trước cả khi hàm được gọi. Vì vậy nạp DLL lạ đã là nguy hiểm.\nThứ hai, gọi bằng ordinal thì dòng lệnh không còn tên hàm, nên rule chỉ dò tên hàm sẽ bị qua mặt.\nTrong log của nhóm còn thấy rundll32 64-bit tự mở bản 32-bit khi DLL là 32-bit.", 80,
            "Nguồn: raw/runs/RUNDLL-BASE-03 (System32\\rundll32 tạo SysWOW64\\rundll32)")
s.scene("rundll-trong", 36, 84)
cards(s, 324, 170, [("Luồng thực thi", ["**1** Tách `dll,hàm tham_số`", "**2** LoadLibrary nạp DLL", "**3** Tra hàm theo tên hoặc ordinal", "**4** Gọi hàm với tham số"], "blue"), ("Chi tiết PE quan trọng", ["`DllMain` chạy **ngay khi nạp**", "`#1` là ordinal: mất tên hàm", "DLL 32-bit: bản SysWOW64 được mở"], "red"), ("Điều kiện và giới hạn", ["Đọc được DLL, đúng kiến trúc", "Hàm phải gọi được theo kiểu này", "Chỉ có quyền người dùng hiện tại"], "green")], 12.5)

s = D.slide("A", "Ba cách lạm dụng rundll32",
            "Cách thứ nhất là đưa DLL của kẻ tấn công vào thư mục tạm rồi nhờ rundll32 nạp. Dấu hiệu nằm ở vị trí của DLL.\nCách thứ hai là gọi mshtml.dll để chạy JavaScript ngay trong dòng lệnh. Dấu hiệu là script trong tham số.\nCách thứ ba khó nhất: DLL là hàng thật của Windows, hàm cũng là hàm thật, ví dụ url.dll dùng để mở file. Chỉ có dữ liệu truyền vào là xấu. Lúc này detector phải hiểu hàm đó làm gì, rồi xét file được mở có đáng ngờ hay không.", 60,
            "Minh chứng: RUNDLL-BASE-03, POC-R01-01, POC-R08-01")
for i, (n, head, body, rule, tone) in enumerate([("ru-dll", "1. DLL của kẻ tấn công", "DLL nằm trong thư mục mà người dùng ghi được.\n{red:Dấu hiệu: vị trí và chữ ký của DLL.}", "Rule R1, R12", "amber"), ("ru-script", "2. Script trong dòng lệnh", "Mượn mshtml.dll để chạy JavaScript, không cần file.\n{red:Dấu hiệu: script trong tham số.}", "Rule R1", "amber"), ("ru-proxy", "3. DLL thật, hàm thật", "url.dll mở giúp một file script.\n{red:Dấu hiệu: chỉ còn dữ liệu truyền vào hàm.}", "Rule R3 – R9", "red")]):
    x = 36 + i * 302
    if i:
        s.click()
    s.scene(n, x, 84)
    s.text(x, 310, 284, 22, f"**{head}**", 15, spacing=1.0)
    s.text(x, 338, 284, 100, body, 13.5)
    s.pill(x, 452, len(rule) * 7.8 + 22, 26, rule, tone)

s = D.slide("A", "26 PoC: tái hiện kỹ thuật với marker vô hại",
            "Nhóm không chỉ chạy công cụ có sẵn rồi chép kết quả. Mỗi PoC được chọn theo một nhánh cơ chế vừa trình bày, và nhóm kiểm tra log để xác nhận cơ chế đó thực sự xảy ra.\nCó 16 PoC cho rundll32 và 10 PoC cho mshta, dựa trên danh mục Atomic Red Team. Marker là mở Calculator hoặc chạy script thử.\nQuy trình là một vòng: bắt đầu từ snapshot sạch, mỗi lượt chạy đúng một kịch bản, xuất log, rà soát rồi mới gán nhãn. Công cụ của nhóm tự động hóa vòng này và từ chối ghi đè lượt cũ.", 65,
            "Nguồn: tools/vm_lab.py · tools/atomic_vm_lab.py · raw/runs · docs/12")
s.table(36, 92, [244, 58, 126], [["Nhánh cơ chế", "Số PoC", "Rule phát hiện"], ["mshta: URL, script inline", "4", "M1, M10"], ["mshta: about: chứa script", "3", "M3"], ["mshta: HTA tạo tiến trình con", "3", "M2, M5"], ["rundll32: script hoặc DLL lạ", "6", "R1"], ["rundll32: cài file INF", "4", "R4"], ["rundll32: hàm mở file, URL", "2", "R5, M2, R11"], ["rundll32: hàm mở chương trình", "2", "R3"], ["rundll32: Control Panel, .scr", "2", "R6, R7, R11"]], 12.5, 6, center=(1,))
s.text(36, 402, 430, 90, ["+ Cả 26 PoC đều có log Sysmon thu từ máy ảo", "Danh mục gốc là Atomic Red Team; nhóm viết phần tự động hóa, thu log, rà soát và gán nhãn"], 13, mark=15, gap=6)
s.scene("lab", 484, 92)

s = D.slide("A", "Đọc một bản ghi Sysmon thật",
            "Đây là bản ghi của tiến trình cmd trong PoC-M03, đã ẩn tên máy và người dùng.\nMỗi trường trả lời một câu hỏi. Image cho biết chương trình nào chạy. CommandLine cho biết nó được yêu cầu làm gì. ParentImage và ParentProcessGuid cho biết ai tạo ra nó.\nVì sao dùng ProcessGuid mà không dùng PID? Windows tái sử dụng PID sau khi tiến trình kết thúc, nên hai tiến trình khác nhau có thể trùng PID. GUID thì không trùng.\nToàn bộ detector được xây trên những trường như thế này.", 60,
            "Nguồn: raw/runs/POC-M03-01, đã ẩn tên máy, tài khoản và rút gọn GUID")
s.code(36, 92, 490, 272, [[("Event ID 1: tiến trình được tạo", "dim")], "", [("UtcTime", "blue"), ("           13:42:43.938", "")], [("Image", "blue"), ("             C:\\Windows\\System32\\cmd.exe", "")], [("OriginalFileName", "blue"), ("  Cmd.Exe", "")], [("CommandLine", "blue"), ("       cmd.exe /c calc.exe", "red")], [("ProcessGuid", "blue"), ("       {6a6236ae-…-7c01-…}", "amber")], "", [("ParentImage", "blue"), ("       C:\\Windows\\System32\\mshta.exe", "red")], [("ParentProcessGuid", "blue"), (" {6a6236ae-…-7b01-…}", "amber")], [("ParentCommandLine", "blue"), (" mshta.exe \"…\\T1218.005.hta\"", "")], [("IntegrityLevel", "blue"), ("    High", "")]], 13)
s.table(546, 92, [142, 236], [["Trường", "Trả lời câu hỏi"], ["Image", "Chương trình nào chạy?"], ["OriginalFileName", "Tên gốc là gì, có bị đổi tên không?"], ["CommandLine", "Được yêu cầu làm gì?"], ["ParentImage", "Ai tạo ra nó?"], ["ProcessGuid", "Nối bản ghi nào với bản ghi nào?"]], 12.5, 7)
with s.together():
    s.card(36, 396, 888, 84)
    s.text(52, 410, 858, 60, "**Vì sao dùng ProcessGuid thay cho PID?** Windows dùng lại PID sau khi tiến trình kết thúc, nên hai tiến trình khác nhau có thể trùng PID. GUID là duy nhất, nhờ đó ghép chuỗi không nhầm.", 14)

# ───────────────────────── B
s = D.slide("B", "Tám biến thể, mỗi lần đổi một yếu tố",
            "Sang phần B. Câu hỏi là: nếu kẻ tấn công thay đổi cách làm thì detector còn nhận ra không?\nNhóm tạo tám biến thể. Mỗi biến thể chỉ đổi một yếu tố so với lượt đối chứng, nên nếu kết quả thay đổi thì biết ngay nguyên nhân.\nCột cuối so sánh bản đầu tiên với bản hiện tại. Cả tám vẫn bị phát hiện. Ở mshta, cảnh báo M1 trên tiến trình gốc mất đi vì nhóm nới M1 để giảm báo nhầm, nhưng M2 trên tiến trình con vẫn giữ được ca đó.\nDòng cuối là đối chứng lành tính: từ 30 trên 42 lượt bị báo nhầm giảm còn 0. Lưu ý đây là tập dùng để chỉnh rule, nên chưa phải số đánh giá cuối cùng.", 75,
            "Nguồn: docs/12 · reports/tradeoff-20261220 · evaluation/baseline-76-v1. Chỉ dùng hệ thống giả lập.")
s.table(36, 88, [148, 356, 180, 204], [["Mã biến thể", "Yếu tố thay đổi (giữ nguyên phần còn lại)", "Cảnh báo, bản đầu", "Cảnh báo, bản 26 rule"],
    ["VAR-R7-ORD", "Gọi hàm bằng ordinal thay cho tên hàm", "R1", "R1"], ["VAR-R1-NAME", "Đổi tên file DLL", "R1", "R1"], ["VAR-R3-PATH", "Đổi thư mục chứa DLL", "R1", "R1"], ["VAR-R8-PARENT", "Đổi tiến trình cha: cmd → PowerShell", "R1", "R1"],
    ["VAR-M-H1-NAME", "Đổi tên file HTA", "M1 + M2", "M2 (high)"], ["VAR-M-H2-PATH", "Đổi thư mục chứa HTA", "M1 + M2", "M2 (high)"], ["VAR-M-H3-PARENT", "Đổi tiến trình cha: PowerShell → cmd", "M1 + M2", "M2 (high)"], ["VAR-M-H4A-API", "Đổi API tạo tiến trình: Run → ShellExecute", "M1 + M2", "M2 (high)"],
    ["Đối chứng benign", "42 lượt dùng hợp lệ (27 rundll32, 15 mshta)", "30/42 báo nhầm", "0/42 báo nhầm"]], 13, 7, tones={9: "green"})
s.text(36, 438, 888, 56, ["+ 8/8 biến thể vẫn bị phát hiện, dù bản sau ít báo nhầm hơn hẳn", "~ Đây là tập phát triển: đã dùng để chỉnh rule, nên không dùng để kết luận năng lực"], 13.5, mark=16, gap=4)

s = D.slide("B", "Cú pháp dễ đổi, hệ quả hành vi khó đổi",
            "Vì sao tám biến thể vẫn bị phát hiện? Kẻ tấn công dễ dàng đổi tên file, thư mục, tiến trình cha hay API. Những thứ này chỉ là hình thức bên ngoài.\nNhưng nếu mục tiêu là chạy lệnh thì cuối cùng vẫn phải có một tiến trình con. Đó là hệ quả, và Sysmon vẫn ghi lại.\nBảng bên trái cho thấy với từng thay đổi, dấu vết nào mất và dấu vết nào còn.\nNhóm cũng nói thẳng giới hạn: nếu HTA chỉ hiện một cửa sổ và không tạo gì thêm, detector không còn gì để bám. Ca LockBit ở phần sau là ví dụ.", 60,
            "Nguồn: docs/12, mục Biến thể đã đánh giá")
s.table(36, 92, [104, 110, 128], [["Đổi", "Mất dấu vết", "Còn quan sát được"], ["Ordinal", "Tên hàm", "Đường dẫn DLL"], ["Tên file", "Tên quen thuộc", "Vị trí file"], ["Thư mục", "Đường dẫn cũ", "Nơi người dùng ghi được"], ["Tiến trình cha", "Cha ban đầu", "DLL hoặc tiến trình con"], ["API", "Cách gọi", "Tiến trình con"]], 12.5, 7)
s.text(36, 372, 342, 126, ["+ Rule bám vào **hệ quả** thì bền hơn rule bám vào **cú pháp**", "! Giới hạn: HTA chỉ hiện cửa sổ, không làm gì thêm, thì không còn dấu vết"], 13.5, mark=16, gap=8)
s.scene("evasion", 394, 92)

s = D.slide("B", "Đánh đổi: thu nhiều log hơn được thêm gì?",
            "Nhóm đo hai sự đánh đổi.\nThứ nhất là lượng telemetry. Nhóm chạy cùng detector trên 67 file log tấn công công khai, nhưng lần lượt bỏ bớt loại sự kiện. Kết quả khá bất ngờ: chỉ với Event ID 1, chiếm 7,7 phần trăm số bản ghi, detector đã bắt 62 file, bằng khi thu đủ bốn loại.\nVậy Event 3, 7 và 11 có ích gì? Chúng tăng số ca có ít nhất hai bằng chứng độc lập, từ 31 lên 37. Cảnh báo chắc chắn hơn và khó né hơn, nhưng không bắt thêm ca nào trong bộ này.\nThứ hai là độ chặt của rule. Từ bản 23 lên 26 rule, trên cùng dữ liệu, phát hiện tăng từ 8 lên 9 trên 10, báo nhầm giảm từ 12 xuống 8 trên 50. Cái giá là một ca HTA nội bộ nay chỉ còn được ghi nhận ở mức low.\nPhép đo telemetry làm trên dữ liệu đã biết, nên chỉ dùng để so sánh các mức với nhau.", 85,
            "Nguồn: reports/tradeoff-20261220 (phân tích sau, trên 67 file đã biết) · reports/round3-20261219")
s.chart(36, 88, 440, 290, "Số file phát hiện được, trên 67 file log tấn công", ["Event 1", "Event 1+3", "Event 1+3+7+11"], [("Có cảnh báo", (62, 62, 62)), ("Có từ 2 rule trở lên", (31, 32, 37))], ["blue", "green"], top=70, percent=False, legend=True)
s.table(492, 92, [162, 88, 88, 94], [["Mức telemetry", "Bản ghi phải thu", "Phát hiện", "≥ 2 bằng chứng"], ["Event 1", "7,7%", "62/67", "31"], ["Event 1+3", "29,8%", "62/67", "32"], ["Đủ bốn loại", "100%", "62/67", "37"]], 12.5, 6, center=(1, 2, 3))
s.table(492, 246, [162, 135, 135], [["Độ chặt của rule", "23 rule", "26 rule"], ["Phát hiện", "8/10", "9/10"], ["Báo nhầm", "12/50", "8/50"], ["Cái giá", "", "PoC P03 còn mức low"]], 12.5, 6, center=(1, 2), tones={3: "amber"})
s.text(36, 396, 888, 98, ["? Event ID 1 quyết định **độ phủ**: một mình nó đã bắt 62/67 file", "+ Event 3, 7, 11 tăng **độ tin cậy**: thêm bằng chứng độc lập, đổi lại phải thu gấp 13 lần số bản ghi", "~ Giảm báo nhầm luôn có giá: dấu hiệu yếu đứng một mình chỉ còn được ghi lại, không cảnh báo"], 13.5, mark=16, gap=6)

# ───────────────────────── C
s = D.slide("C", "Kiến trúc: từ bản ghi đến cảnh báo",
            "Đây là phần trọng tâm. Detector viết bằng Python, chỉ dùng thư viện chuẩn.\nBản ghi đi qua năm chặng. Chuẩn hóa: tách dòng lệnh thành chương trình, DLL, hàm, tham số; gộp các kiểu viết đường dẫn khác nhau về một dạng. Nối chuỗi: ghép tiến trình với cha, con, kết nối mạng, DLL và file trong 60 giây. Sau đó đi qua 26 rule, xét mức độ, rồi mới phát cảnh báo.\nDetector độc lập với PoC: nó không đọc nhãn, mã lượt chạy hay tên marker, và được kiểm tra trên log do bên khác thu.\nCó ba chế độ chạy: trên file, theo luồng và đọc trực tiếp Sysmon. Chế độ file và chế độ luồng được đối chiếu, kết quả trùng nhau hoàn toàn.", 75,
            "Nguồn: detector/detect.py · stream.py · live.py · reports/rules26-20261219/stream-replay.json")
s.scene("kientruc", 36, 84)
cards(s, 324, 170, [("Chuẩn hóa", "Tách DLL, hàm, tham số. Đưa các cách viết `..`, `\\\\?\\`, ordinal về một dạng để khó né bằng cú pháp.", "blue"), ("Nối chuỗi", "Ghép cha, con, mạng, DLL, file bằng máy và `ProcessGuid`, trong 60 giây đầu.", "violet"), ("Độc lập với PoC", "Không đọc nhãn, mã lượt chạy hay tên marker. Được thử trên log của bên thứ ba.", "green"), ("Ba chế độ", "File, luồng và đọc trực tiếp. File và luồng cho kết quả trùng khớp.", "amber")], 12.5)

s = D.slide("C", "Ba lớp đặc trưng bổ sung cho nhau",
            "Detector có ba lớp đặc trưng.\nLớp static xét những gì thấy ngay trong một bản ghi: dòng lệnh, đường dẫn, đuôi file, tên gốc.\nLớp dynamic xét điều xảy ra sau đó: tiến trình kết nối đi đâu, thực sự nạp DLL nào, ghi ra file gì. Lớp này cần thiết vì dòng lệnh có thể bị che giấu, còn DLL đã nạp thì không.\nLớp graph xét quan hệ giữa các tiến trình: Excel mở mshta, mshta mở cmd.\nMột lớp bị né thì lớp khác vẫn còn cơ hội. Ví dụ gọi bằng ordinal làm mất tên hàm, nhưng DLL được nạp vẫn lộ ra.\nNhóm không dùng đặc trưng bộ nhớ. Đây là lựa chọn phạm vi, vì Sysmon không cung cấp nội dung bộ nhớ.", 70,
            "Nguồn: detector/README.md")
for i, (n, head, tone, body, rule) in enumerate([("lop-static", "Static", "blue", "Dòng lệnh, URL, script, đường dẫn, đuôi file, tên gốc của chương trình.", "16 rule: M1, M3–M6, R1, R3–R10, R14, R16"), ("lop-dynamic", "Dynamic", "amber", "Kết nối mạng, DLL thực sự được nạp và chữ ký, file được ghi ra.", "5 rule: M7, M8, R2, R12, R13"), ("lop-graph", "Graph", "red", "Ai tạo ra ai, nối bằng ProcessGuid, kể cả tiến trình cha là Office hoặc WMI.", "5 rule: M2, M9, M10, R11, R15")]):
    x = 36 + i * 302
    s.scene(n, x, 84)
    s.titled(x, 288, 284, 160, head, [body, f"**{rule}**"], tone, 12.5, gap=6)
s.text(36, 462, 888, 40, "Né được một lớp chưa chắc né được lớp khác. {amber:Không dùng đặc trưng bộ nhớ}: Sysmon không ghi nội dung bộ nhớ.", 13.5)

s = D.slide("C", "26 rule trả lời năm câu hỏi",
            "Không cần nhớ từng rule, chỉ cần nhớ năm câu hỏi.\nMột: nó gọi cái gì, từ đâu. Ví dụ HTA từ một URL lạ, DLL trong thư mục Temp.\nHai: hàm được nhờ làm gì. Đây là nhóm dành cho cách lạm dụng khó nhất, DLL thật và hàm thật.\nBa: chương trình có bị đổi tên không. So tên file với tên gốc ghi trong file.\nBốn: ai gọi nó. Excel hay WMI gọi mshta là điều hiếm gặp.\nNăm: sau đó xảy ra gì. Có tạo tiến trình, nạp DLL lạ hay ghi file thực thi không.\nDanh sách đầy đủ có ở slide dự phòng.", 65,
            "Nguồn: detector/README.md · rules/*.yml")
s.table(36, 90, [196, 140, 140, 412], [["Câu hỏi", "mshta", "rundll32", "Ví dụ đáng ngờ"], ["1. Gọi cái gì, từ đâu?", "M1 M3 M4 M5", "R1 R14 R16", "HTA từ URL lạ; DLL trong Temp; rundll32 chạy không tham số"], ["2. Hàm được nhờ làm gì?", "", "R3 – R9", "url.dll mở file .vbs; comsvcs.dll ghi bộ nhớ của tiến trình khác"], ["3. Có bị đổi tên không?", "M6", "R10", "File tên notepad.exe nhưng tên gốc là MSHTA.EXE"], ["4. Ai gọi nó?", "M9 M10", "R15", "Excel, PowerPoint, WMI hoặc MMC tạo ra mshta"], ["5. Sau đó xảy ra gì?", "M2 M7 M8", "R2 R11 – R13", "Mở cmd hoặc PowerShell; nạp DLL không ký; ghi file .exe"]], 13.5, 10)
with s.together():
    s.card(36, 400, 888, 88)
    s.text(52, 411, 858, 72, ["**Vì sao dùng rule mà không dùng học máy?** Dữ liệu tấn công có nhãn còn ít, dễ overfit; còn rule giải thích được từng cảnh báo.", "Đề bài cho phép chọn rule hoặc ML. Hướng Logistic Regression mới dừng ở thiết kế đặc trưng, chưa huấn luyện."], 13, gap=4)

s = D.slide("C", "Giải phẫu một cảnh báo",
            "Quay lại đúng ca PoC-M03 ở phần A. Đây là cảnh báo detector in ra.\nBên trái là đặc trưng rút được: tiến trình cha là mshta, cặp cha con là mshta tới cmd.\nBên phải là cảnh báo: rule nào khớp, mức độ, lý do bằng tiếng Việt, và bằng chứng là chính các trường trong log.\nDòng relationship verified_guid cho biết quan hệ cha con đã được xác minh bằng GUID, nên mức là high. Nếu chỉ biết tên tiến trình cha mà chưa thấy bản ghi của nó, mức chỉ là medium.\nNgười trực đọc cảnh báo này là hiểu ngay vì sao, không cần tra lại log.", 60,
            "Nguồn: đầu ra của detector.detect trên raw/runs/POC-M03-01, rút gọn")
s.code(36, 92, 416, 190, [[("Đặc trưng rút từ bản ghi", "dim")], "", [("parent_name", "blue"), ("        mshta.exe", "")], [("parent_child_pair", "blue"), ("  mshta.exe->cmd.exe", "red")], [("has_url", "blue"), ("            false", "")], [("inline_script", "blue"), ("      false", "")], [("missing_fields", "blue"), ("     []", "")]], 13)
s.code(472, 92, 452, 250, [[("Cảnh báo", "dim")], "", [("rule_id", "blue"), ("       M2", "amber")], [("level", "blue"), ("         high", "red")], [("match_reason", "blue"), ("  mshta tạo child cần xem xét", "")], [("evidence", "blue")], [("  ParentImage", "blue"), ("       …\\mshta.exe", "")], [("  child_Image", "blue"), ("       …\\cmd.exe", "")], [("  child_CommandLine", "blue"), (" cmd.exe /c calc.exe", "")], [("  relationship", "blue"), ("      verified_guid", "green")]], 13)
s.text(36, 302, 416, 46, "Cùng một ca PoC-M03: từ bản ghi thô, đến đặc trưng, đến cảnh báo.", 13.5)
cards(s, 366, 124, [("Lý do", "Câu giải thích và dữ liệu đã dùng nằm ngay trong cảnh báo.", "blue"), ("Mức độ", "Cha xác minh bằng GUID: high. Chỉ biết tên cha: medium.", "red"), ("Bằng chứng đến muộn", "Chế độ luồng có thể nâng mức hoặc thu hồi cảnh báo đã phát.", "amber")], 13)

s = D.slide("C", "Giảm báo nhầm: một dấu hiệu yếu chỉ ghi lại",
            "Báo nhầm nhiều thì người trực sẽ bỏ qua cảnh báo, nên đây là phần nhóm tốn nhiều công nhất.\nNguyên tắc là không cảnh báo chỉ vì một dấu hiệu yếu. Bên trái: nhân viên mở HTA từ máy chủ nội bộ rồi thôi. Detector ghi ở mức low, không báo động.\nBên phải: cũng HTA đó, nhưng nay nó mở cmd để chạy lệnh. Có thêm bằng chứng thứ hai, nên cảnh báo được phát ra.\nTrong 50 ca lành tính mới, có 15 ca chỉ ở mức low. Nếu không có cơ chế này, chúng có thể đã thành báo nhầm.\nNhóm cũng không nới theo kiểu thêm ngoại lệ cho từng file. Ví dụ DLL chỉ được coi là tin cậy khi vừa có chữ ký hợp lệ, vừa giữ đúng tên gốc.", 70,
            "Nguồn: docs/15 mục 5.4 · reports/round3-20261219/evaluation-benign.json")
s.scene("low", 36, 84)
s.text(36, 342, 435, 46, "**Một dấu hiệu yếu:** HTA từ máy chủ nội bộ. Ghi ở mức low, không báo động.", 13.5)
s.click()
s.scene("high", 489, 84)
s.text(489, 342, 435, 46, "**Thêm bằng chứng:** HTA đó mở cmd. {red:Cảnh báo được phát ra.}", 13.5)
s.titled(36, 398, 435, 96, "Ví dụ điều kiện hạ xuống low", "DLL ký hợp lệ **và** giữ đúng tên gốc; HTA từ IP nội bộ; `cmd /c` chỉ chạy ipconfig", "amber", 12.5)
s.titled(489, 398, 435, 96, "Tác dụng trên 50 ca lành tính mới", "15 ca chỉ ở mức low, không làm phiền người trực. Báo nhầm giảm từ 12 xuống 8 ca.", "green", 12.5)

s = D.slide("C", "Phân tích lỗi: 8 báo nhầm và 1 bỏ sót",
            "Đây là toàn bộ lỗi của bản cuối trên dữ liệu mới, không giấu ca nào.\nTám ca báo nhầm đều là phần mềm lành tính nhưng làm đúng việc mà kẻ tấn công cũng làm: HTA gọi PowerShell, DLL không ký nằm trong AppData, cài đặt từ xa qua WMI. Chỉ nhìn log của một máy thì không phân biệt được, cần biết phần mềm nào được tổ chức cho phép.\nSáu ca thuộc nhóm nhóm cố ý đặt sát ranh giới của rule, hai ca là quản trị từ xa. 25 ca dùng thường ngày không bị nhầm ca nào.\nCa bỏ sót là LockBit: mã độc dùng mshta chỉ để hiện ghi chú đòi tiền chuộc, không tạo tiến trình nào thêm, nên giống hệt một ứng dụng HTA bình thường.\nCột cuối là hướng xử lý, nhóm chưa làm, vì sửa rule sau khi đã chấm sẽ làm hỏng phép đo.", 90,
            "Nguồn: reports/round3-20261219/evaluation-benign.json · evaluation.json. Hướng xử lý là đề xuất, chưa thực hiện.")
s.table(36, 86, [62, 296, 92, 438], [["Loại", "Tình huống", "Rule", "Nguyên nhân và hướng xử lý"], ["FP", "Trang HTA nội bộ chạy file lệnh", "M1 + M2", "Giống hệt chuỗi tấn công → danh sách máy chủ được phép"], ["FP", "Công cụ hỗ trợ gọi PowerShell", "M2", "Cần biết ứng dụng được phép → danh sách cho phép"], ["FP", "HTA mở thẳng từ trình duyệt", "M4", "Cũng là cách phát tán phổ biến → chấp nhận cảnh báo"], ["FP", "Thông báo bảo trì gửi qua WMI", "M10", "Công cụ quản trị từ xa → danh sách tài khoản quản trị"], ["FP", "DLL nội bộ không ký trong AppData", "R1 + R12", "Không có chữ ký để tin cậy → ký số DLL nội bộ"], ["FP", "Gõ nhầm lệnh, thiếu tên hàm", "R16", "Lỗi người dùng, vô hại → xét hạ xuống low"], ["FP", "Cài phông chữ bằng file INF", "R4", "Rule chưa đọc nội dung INF → cần thêm nguồn dữ liệu"], ["FP", "Đăng ký DLL phần mềm từ xa", "R15", "Công cụ triển khai phần mềm → danh sách cho phép"], ["FN", "LockBit mở ghi chú tống tiền", "không có", "HTA không để lại dấu vết khác → xét tiến trình cha"]], 12.5, 6, tones={9: "red"})
s.text(36, 426, 888, 70, ["+ 25 ca dùng **thường ngày**: 0 báo nhầm. 6 ca nhầm thuộc nhóm cố ý đặt sát ranh giới, 2 ca thuộc nhóm quản trị từ xa", "~ Phần lớn báo nhầm cần **ngữ cảnh của tổ chức**, không thể sửa chỉ bằng rule chặt hơn"], 13, mark=16, gap=4)


def video(title, file, poster, seconds, note, points, source):
    s = D.slide("C", title, note, seconds, source)
    s.card(36, 92, 610, 340, "1D1B18", 6, name="Khung video")
    movie = s.shapes.add_movie(str(HERE / f"assets/{file}"), Pt(42), Pt(98), Pt(598), Pt(328), poster_frame_image=str(HERE / f"assets/{poster}"), mime_type="video/mp4")
    movie.name = f"Video: {title}"
    s.text(36, 448, 610, 50, f"Bấm vào hình để phát. Nếu không phát được, mở file `{file}` trong thư mục `pptx/assets`.", 12.5, MUTED)
    s.text(668, 94, 256, 400, points, 13.5, mark=16, gap=12)
    return s


video("Demo 1: tìm 5 chuỗi giữa 117 ca lành tính", "alert-demo.mp4", "video-1.png", 80,
      "[Video dài 58 giây, đã cắt khung hình để chữ to hơn] Trong lúc video chạy: cửa sổ phía sau là detector đang chờ log. Cửa sổ nhỏ phát log vào, trộn năm chuỗi mô phỏng với 117 tiến trình lành tính.\nMỗi dòng ALERT là một cảnh báo: mã rule, mức độ, chương trình và lý do. Cuối cùng có 6 cảnh báo đúng cho 5 chuỗi.\nNói rõ với thầy cô: video quay bằng bản 12 rule, và lượt quay này bỏ ba ca HTA loopback mà bản đó báo nhầm. Bản 26 rule hiện tại chạy lại đủ 120 ca lành tính thì vẫn bắt 5 trên 5 và không báo nhầm ca nào.",
      ["Detector đọc log **theo luồng**, cảnh báo ngay khi đủ bằng chứng", "! **5/5 chuỗi** mô phỏng bị phát hiện, 6 cảnh báo đúng", "Log đến lệch thứ tự và bị gửi lặp vẫn xử lý đúng", "~ Video quay bằng **bản 12 rule**, đã bỏ 3 ca HTA mà bản đó báo nhầm", "+ Bản 26 rule chạy lại đủ 120 ca lành tính: 5/5 chuỗi, **0 báo nhầm**"],
      "Nguồn: docs/14 · reports/rules26-20261219/mixed-stream.json")
video("Demo 2: tắt rồi bật lại vẫn không sót", "detector-on-off.mp4", "video-2.png", 80,
      "[Video dài 68 giây, đã tua nhanh 1,5 lần] Video này chạy trên Windows thật trong máy ảo. Detector đọc trực tiếp kênh Sysmon, rồi bị tắt.\nTrong lúc detector tắt, người thử chạy một bài kiểm thử của Atomic Red Team: mshta mở cmd, cmd mở Calculator.\nBật lại detector, nó đọc tiếp từ vị trí đã lưu và phát cảnh báo M2 mức high cho đúng chuỗi xảy ra lúc nó tắt.\nNếu được hỏi về an toàn: file HTA là mẫu kiểm thử công khai của Atomic Red Team, chỉ mở Calculator, tải về trong máy ảo. Video cũng quay bằng bản 12 rule.",
      ["Detector đọc **trực tiếp Sysmon** trong máy ảo Windows", "! Khi detector đang tắt, mshta mở cmd rồi Calculator", "? Vị trí đọc được lưu trong SQLite, nên bật lại là đọc tiếp", "+ Phát cảnh báo **M2, high**, xác minh bằng GUID", "~ Mẫu HTA là bài kiểm thử công khai của Atomic Red Team, chỉ mở Calculator"],
      "Nguồn: docs/14, mục 2 · quay ngày 27/11/2026 bằng bản 12 rule, tua nhanh 1,5 lần")

# ───────────────────────── D
s = D.slide("D", "Cách đánh giá: khóa trước, chấm một lần",
            "Trên 76 ca dùng để phát triển, detector bắt đủ 34 ca và không báo nhầm ca nào. Nhưng đó giống như làm lại đề đã học, nên nhóm không dùng số này để kết luận.\nĐể đo thật, nhóm làm theo năm bước. Khóa mã nguồn bằng SHA-256. Sau đó mới lấy log mới. Gán nhãn và khóa nhãn trước khi chạy detector. Chấm đúng một lần. Kết quả tốt hay xấu đều công bố.\nLog tấn công do bên thứ ba thu: kho attack_data của Splunk. Ca lành tính do nhóm thu trong máy ảo.\nSau khi chấm, nhóm không sửa rule theo dữ liệu đó nữa.", 60,
            "Nguồn: reports/round3-20261219/protocol.md · freeze.txt · labels.json")
s.scene("khoa", 36, 84)
cards(s, 324, 170, [("Tập phát triển", "76 ca: bắt 34/34, nhầm 0/42. Đã dùng để chỉnh rule nên **không dùng để kết luận**.", "red"), ("Log tấn công mới", "187 file từ splunk/attack_data. Chỉ 10 file có lạm dụng mshta hoặc rundll32.", "amber"), ("Ca lành tính mới", "50 ca thu trong máy ảo: 25 thường ngày, 14 sát ranh giới, 11 quản trị từ xa.", "blue"), ("Không chấm lại", "Không sửa rule, không đổi nhãn sau khi chấm. Lỗi vẫn giữ trong báo cáo.", "green")], 12.5)

s = D.slide("D", "Phát hiện tăng, báo nhầm chưa đạt mục tiêu",
            "Biểu đồ trái là Recall, tức tỷ lệ ca tấn công bị phát hiện. Mỗi bản được chấm trên log mà nó chưa từng thấy, nên bốn cột không cùng một đề. Xu hướng tăng từ 41 lên 90 phần trăm.\nTrên đúng 10 ca cuối, bản 23 rule bắt 8, bản 26 rule bắt 9.\nSố trong ngoặc vuông là khoảng tin cậy 95 phần trăm. Với 10 ca, khoảng này từ 60 đến 98 phần trăm, nên nhóm không khẳng định là đã đạt 85 phần trăm. Ba trong 10 ca chỉ gồm lệnh đã gặp trước đó; bỏ ra thì còn 6 trên 7.\nBiểu đồ phải là báo nhầm trên cùng 50 ca: giảm từ 24 xuống 16 phần trăm, chưa đạt mục tiêu 10. Với ca dùng thường ngày thì không nhầm ca nào.", 80,
            "Nguồn: reports/external-attacks*-20261219 · round2-20261219 · round3-20261219. Khoảng tin cậy Wilson 95%.")
s.chart(36, 88, 436, 300, "Recall trên log mới, kèm [KTC 95%]", ["12 rule 16/39 [27–57]", "21 rule 30/39 [62–87]", "23 rule 15/18 [61–94]", "26 rule 9/10 [60–98]"], [("Recall", (16 / 39, 30 / 39, 15 / 18, .9))], ["red", "amber", "blue", "green"], top=1.1)
s.chart(488, 88, 436, 300, "Báo nhầm trên 50 ca lành tính (mục tiêu ≤ 10%)", ["23 rule (12/50)", "26 rule (8/50)", "Sát ranh giới (6/14)", "Quản trị (2/11)", "Thường ngày (0/25)"], [("FPR", (.24, .16, 6 / 14, 2 / 11, 0))], ["red", "amber", "muted", "muted", "green"], top=.6, percent=True)
s.text(36, 406, 888, 92, ["+ Cùng 10 ca mới: bản 23 rule bắt 8, bản 26 rule bắt 9", "~ Chỉ có 10 ca nên KTC rộng (60–98%): **chưa thể khẳng định** đã đạt 85%", "! FPR 16% **chưa đạt** mục tiêu 10%; toàn bộ lỗi nằm ở nhóm sát ranh giới và quản trị từ xa"], 13.5, mark=16, gap=5)

s = D.slide("D", "Các chỉ số theo từng bộ dữ liệu",
            "Đây là bảng chỉ số đầy đủ. Precision là trong số cảnh báo, bao nhiêu phần trăm là đúng. F1 là trung bình điều hòa của Precision và Recall.\nHai bộ held-out v1 và v2 do nhóm tự thu, có cả ca tấn công và ca lành tính, nên tính được đủ bốn chỉ số. Chúng được chấm bằng bản 12 rule tại thời điểm đó.\nVòng 3 lấy ca tấn công và ca lành tính từ hai nguồn khác nhau, nên nhóm không ghép thành một Precision. Làm vậy sẽ cho một con số phụ thuộc vào tỷ lệ trộn chứ không phản ánh detector.\nVề tốc độ, chế độ luồng xử lý một lô có cảnh báo trong khoảng 3 mili giây ở phân vị 95. Số này chưa tính thời gian từ Windows Event Log đến detector.", 65,
            "Nguồn: docs/12 · reports/heldout-20261210 · heldout2-20261210 · round3-20261219 · rules26-20261219/stream-replay.json")
s.table(36, 90, [268, 76, 150, 98, 98, 98, 100], [["Bộ dữ liệu", "Bản", "TP / FP / FN / TN", "Precision", "Recall", "F1", "FPR"], ["Phát triển, 76 ca (đã học)", "26 rule", "34 / 0 / 0 / 42", "100%", "100%", "100%", "0%"], ["Held-out v1, 11 ca", "12 rule", "4 / 3 / 0 / 4", "57,1%", "100%", "72,7%", "42,9%"], ["Held-out v2, 10 ca", "12 rule", "4 / 1 / 0 / 5", "80,0%", "100%", "88,9%", "16,7%"], ["Vòng 3, log tấn công", "26 rule", "9 / – / 1 / –", "", "90,0%", "", ""], ["Vòng 3, ca lành tính", "26 rule", "– / 8 / – / 42", "", "", "", "16,0%"]], 13, 8, tones={1: "sand", 4: "green", 5: "amber"}, center=(1, 2, 3, 4, 5, 6))
cards(s, 324, 170, [("Cách đọc", ["**Precision**: tỷ lệ cảnh báo đúng", "**Recall**: tỷ lệ tấn công bắt được", "**F1**: cân bằng hai số trên", "**FPR**: tỷ lệ lành tính bị nhầm"], "blue"), ("Vì sao có ô trống?", "Ở vòng 3, ca tấn công và ca lành tính đến từ hai nguồn. Ghép lại sẽ ra một Precision giả, phụ thuộc tỷ lệ trộn.", "amber"), ("Độ trễ xử lý", ["p95 từ 2,4 đến 2,9 ms mỗi lô có cảnh báo, tối đa 6.287 sự kiện", "Chưa tính Event 7, 11 và độ trễ của Windows Event Log"], "green")], 12.5)

s = D.slide("D", "Tái lập được, và chỉ chạy trong lab cô lập",
            "Về tái lập: mã nguồn detector, công cụ thu log, danh mục ca với SHA-256 và lệnh chạy đều có trong repository. 100 unit test đang đạt. Máy chấm chỉ cần Python 3.10 trở lên.\nVề an toàn: thí nghiệm chạy trong máy ảo Windows 11, mạng ảo riêng không định tuyến ra Internet ở các đợt thu tháng 12. Có chín mốc snapshot, mỗi đợt thu đều bắt đầu từ một mốc sạch và khôi phục lại được.\nMarker vô hại, không dùng mã độc thật, không tắt phần mềm bảo vệ. Ca bị chặn thì ghi là bị chặn.\nLog thô có tên máy nên không đưa lên repository công khai trước khi ẩn danh.", 65,
            "Nguồn: README.md · SAFETY.md · tools/sysmon-lab-config.xml · docs/11")
s.code(36, 92, 428, 172, [[("# chạy toàn bộ kiểm thử (100 test)", "dim")], [("python3 -m pytest -q", "green")], [("# chạy detector trên log mẫu", "dim")], "python3 -m detector.detect", "  --input samples/sysmon-synthetic.jsonl", [("# tái lập bảng trước và sau, 76 ca", "dim")], "python3 tools/replay_rule_baseline.py"], 12.5)
s.titled(36, 282, 428, 98, "Cấu hình VM", ["Windows 11 build 26100, 2 CPU, 3 GB RAM", "Sysmon 15.22, ghi Event ID 1, 3, 7, 11"], "blue", 13, mark=15, gap=3)
s.titled(36, 396, 428, 100, "Checklist an toàn", ["+ Mỗi đợt thu bắt đầu từ snapshot sạch", "+ Marker vô hại; ca bị chặn ghi rõ, không né bảo vệ"], "green", 12.5, mark=15, gap=3)
s.scene("colap", 484, 92)

s = D.slide("D", "Threat model và rủi ro triển khai",
            "Nhóm giả định Sysmon hoạt động đúng và log đến được detector. Đối thủ có quyền người dùng thường, biết đổi tên, đổi đường dẫn, đổi tiến trình cha.\nNgoài phạm vi: đối thủ đã có quyền quản trị để tắt Sysmon, giả mạo tiến trình cha, hoặc dùng chương trình khác ngoài hai chương trình này.\nVề khả năng tổng quát: điểm mạnh là log tấn công do bên khác thu. Điểm yếu là chỉ có 10 ca và đều là kỹ thuật đã công bố.\nRủi ro khi triển khai thật: phần mềm nội bộ dễ bị báo nhầm nên cần danh sách cho phép; Event 7 chiếm hơn một nửa số bản ghi nên tốn chi phí lưu trữ; và nếu Sysmon không ghi Event 7, 11 thì bốn rule không hoạt động.", 75,
            "Nguồn: docs/06-threat-model.md · docs/15 chương 8 · reports/tradeoff-20261220")
G = [(36, 84, "Giả định", ["Sysmon chạy đúng, log đến được detector", "Đối thủ có quyền người dùng thường", "Đối thủ biết đổi tên, đường dẫn, API, ordinal, tiến trình cha"], "blue"), (489, 84, "Ngoài phạm vi", ["! Đối thủ có quyền quản trị để tắt Sysmon", "! Giả mạo tiến trình cha (PPID spoofing)", "! LOLBin khác như regsvr32, certutil"], "red"), (36, 294, "Khả năng tổng quát", ["+ Log tấn công do bên thứ ba thu, detector khóa trước", "~ Chỉ 10 ca mới, đều là kỹ thuật đã công bố", "~ Chưa thử trong mạng doanh nghiệp thật"], "green"), (489, 294, "Rủi ro triển khai", ["~ Phần mềm nội bộ dễ bị báo nhầm: cần danh sách cho phép", "~ Event 7 chiếm 55% số bản ghi: tốn lưu trữ", "! Thiếu Event 7, 11 thì 4 rule không hoạt động"], "amber")]
for x, y, h, b, t in G:
    s.titled(x, y, 435, 194, h, b, t, 14, mark=17, gap=8)

s = D.slide("", "Kết luận: hành vi nói lên điều chữ ký không nói",
            "Tóm lại, nhóm đã làm được bốn việc, tương ứng bốn mục.\nMột, giải thích cơ chế và tái hiện 26 PoC với marker vô hại. Hai, đo tám biến thể và sự đánh đổi giữa lượng log với khả năng phát hiện. Ba, xây detector ba lớp với 26 rule, cảnh báo nào cũng kèm bằng chứng. Bốn, đánh giá theo quy trình khóa trước, chấm một lần, và báo cáo cả phần chưa đạt.\nBước tiếp theo là danh sách phần mềm được phép theo từng tổ chức, thu thêm ca tấn công để thu hẹp khoảng tin cậy, và so sánh với mô hình học máy.", 50)
s.text(36, 92, 366, 250, ["~ **A** Giải thích cơ chế, tái hiện 26 PoC bằng marker vô hại", "**B** 8/8 biến thể vẫn bị phát hiện; Event ID 1 quyết định độ phủ", "? **C** Detector ba lớp, 26 rule, cảnh báo nào cũng kèm bằng chứng", "+ **D** Bắt 9/10 ca mới; báo nhầm 16%, chưa đạt mục tiêu 10%"], 14.5, mark=18, gap=12)
s.titled(36, 358, 366, 136, "Hướng phát triển", ["Danh sách cho phép theo tổ chức", "Thêm ca tấn công để thu hẹp KTC", "So sánh với Logistic Regression"], "violet", 13.5, mark=15, gap=4)
s.scene("ket", 424, 92)

s = D.slide("", "Cảm ơn thầy cô và các bạn", "Cảm ơn thầy cô và các bạn đã lắng nghe. Nhóm sẵn sàng trả lời câu hỏi.\nSáu slide dự phòng phía sau: bảng đối chiếu rubric, ATT&CK, danh sách rule, số liệu theo từng bản và so sánh SigmaHQ.", 10, cover=True)
s.text(36, 306, 420, 60, "Nhóm sẵn sàng trả lời câu hỏi.", 15)
s.scene("hoi", 470, 70, frame=False)

# ───────────────────────── Dự phòng
s = D.slide("+", "Minh chứng theo từng mục của bảng chấm", "Dùng khi thầy cô hỏi minh chứng nằm ở đâu.", 0)
s.table(36, 84, [130, 262, 406, 90], [["Mục", "Yêu cầu", "Minh chứng trong repository", "Slide"], ["A. Cơ chế, PoC", "Nguyên lý, luồng, điều kiện, giới hạn, PoC chạy được", "tools/vm_lab.py, raw/runs/ (log từng PoC), docs/12, hai video demo", "6 – 11"], ["B. Biến thể", "≥ 3 biến thể, đối chứng benign, đo đánh đổi", "8 lượt VAR-*, dataset_benign_*, reports/tradeoff-20261220", "12 – 14"], ["C. Detector", "Độc lập với PoC, nhiều lớp, giải thích đặc trưng, xử lý báo nhầm", "detector/, rules/ (Sigma), tests/ (100 test), reports/round3-20261219", "15 – 22"], ["D. Đánh giá, an toàn", "Chỉ số, tái lập, lab cô lập, threat model", "README.md, SAFETY.md, docs/06, docs/11, tools/sysmon-lab-config.xml, reports/rules26-20261219", "23 – 27"]], 13, 10, center=(3,))

s = D.slide("+", "Mức phủ ATT&CK của hai kỹ thuật", "Dùng khi được hỏi đã phủ hết ATT&CK chưa. Trả lời: phần lớn hành vi được mô tả đã có rule, nhưng một số nhánh mới chỉ được kiểm tra bằng unit test.", 0, "Nguồn: docs/15 mục 6.12, đối chiếu ATT&CK v20.1")
s.table(36, 90, [330, 338, 220], [["Hành vi được ATT&CK mô tả", "Mức phủ", "Rule"], ["HTA từ URL, script inline", "Có", "M1, M3, M7"], ["HTA cục bộ", "Một phần: cần thêm hành vi đi kèm", "M1, M2, M4, M8"], ["rundll32 chạy JavaScript", "Có", "R1"], ["Control Panel, ClickOnce, DLL hệ thống", "Một phần: theo bảng hàm và vị trí", "R3 – R7, R9"], ["Ngụy trang tên hoặc đường dẫn", "Có, ở vị trí đáng ngờ", "R1, R10, R12, M6"], ["Ghi bộ nhớ tiến trình qua comsvcs.dll", "Có", "R8, R13"]], 13.5, 10)
s.text(36, 400, 888, 60, ["~ Một số nhánh mới chỉ có unit test, nên nhóm không khẳng định đã kiểm chứng toàn bộ"], 13.5, mark=16)

s = D.slide("+", "Danh sách rule cho mshta (M1 – M10)", "Dùng khi được hỏi chi tiết một rule của mshta.", 0, "Nguồn: docs/15 bảng 5.1 · detector/README.md")
s.table(36, 84, [56, 92, 740], [["Rule", "Event ID", "Điều kiện tóm tắt"], ["M1", "1, 3", "Có URL, script inline hoặc HTA qua UNC; HTA ở thư mục người dùng kết nối IP công cộng trong 60 giây"], ["M2", "1", "Tạo tiến trình con là trình thông dịch lệnh, LOLBin hoặc file trong hồ sơ người dùng"], ["M3", "1", "about: chứa thẻ script"], ["M4", "1", "Mở file không phải .hta, đường dẫn tương đối, hoặc ở vị trí bất thường"], ["M5", "1", "Tham số đầu là -Embedding (kích hoạt qua COM)"], ["M6", "1", "Bị đổi tên hoặc chạy ngoài thư mục hệ thống"], ["M7", "7", "Nạp scrobj.dll hoặc DLL từ vị trí đáng ngờ"], ["M8", "11", "Ghi file thực thi hoặc script trong 60 giây"], ["M9", "1", "Tiến trình cha là ứng dụng Office hoặc OneNote"], ["M10", "1", "Tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler"]], 13, 7, center=(0, 1))

s = D.slide("+", "Danh sách rule cho rundll32 (R1 – R16)", "Dùng khi được hỏi chi tiết một rule của rundll32.", 0, "Nguồn: docs/15 bảng 5.1 · detector/README.md")
L = [("R1", "1", "Script inline hoặc DLL ở vị trí đáng ngờ"), ("R2", "1, 3", "Không tham số và kết nối IP công cộng"), ("R3", "1", "Hàm mở chương trình với đích bất thường"), ("R4", "1", "Cài đặt bằng file INF"), ("R5", "1", "Hàm mở file, URL nhận đích đáng ngờ"), ("R6", "1", "Control Panel nhận file lạ"), ("R7", "1", "Cài screensaver từ file .scr"), ("R8", "1", "comsvcs.dll ghi bộ nhớ tiến trình")]
R = [("R9", "1", "ClickOnce từ URL, UNC, Temp"), ("R10", "1", "Bị đổi tên hoặc chạy sai thư mục"), ("R11", "1", "Tạo tiến trình con đáng ngờ"), ("R12", "7", "Nạp DLL từ vị trí đáng ngờ"), ("R13", "11", "Ghi file thực thi, script hoặc dump"), ("R14", "1", "Chạy không có tham số"), ("R15", "1", "Cha là WMI, dịch vụ, WinRM, MMC"), ("R16", "1", "Thiếu tên hàm hoặc đuôi file lạ")]
for x, block in ((36, L), (489, R)):
    s.table(x, 90, [50, 62, 323], [["Rule", "Event", "Điều kiện tóm tắt"], *block], 12.5, 9, center=(0, 1))

s = D.slide("+", "Kết quả theo từng phiên bản detector", "Dùng khi được hỏi chi tiết số liệu. Sau mỗi vòng, bộ vừa chấm trở thành dữ liệu phát triển của bản sau.", 0, "Nguồn: reports/ (heldout*, external-attacks*, round2, round3)")
s.table(36, 90, [324, 116, 224, 224], [["Bộ dữ liệu mới so với bản được chấm", "Bản", "Phát hiện", "Báo nhầm"], ["Held-out v1 và v2 (nhóm thu)", "12 rule", "4/4 và 4/4", "3/7 và 1/6"], ["Log công khai, hai đợt", "12 rule", "16/39 (41,0%)", ""], ["Log công khai, hai đợt", "21 rule", "30/39 (76,9%)", ""], ["Benign v3", "21 rule", "", "9/49 (18,4%)"], ["Vòng 2", "23 rule", "15/18 (83,3%)", "12/50 (24,0%)"], ["Vòng 3", "26 rule", "9/10 (90,0%)", "8/50 (16,0%)"]], 13.5, 9, tones={6: "green"}, center=(1, 2, 3))
s.text(36, 372, 888, 110, ["Mỗi dòng là một bộ dữ liệu khác nhau, độ khó không giống nhau", "~ Benign vòng 2 và vòng 3 là hai bộ khác nhau. So sánh cùng 50 ca vòng 3: bản 23 rule nhầm 12, bản 26 rule nhầm 8", "Sau mỗi vòng, bộ vừa chấm trở thành dữ liệu phát triển của bản sau"], 13.5, mark=16, gap=6)

s = D.slide("+", "So với 11 rule SigmaHQ trên 97 ca", "Dùng khi được hỏi có hơn công cụ sẵn có không. Không nói là tốt hơn SigmaHQ nói chung.", 0, "Nguồn: reports/sigma-baseline-20261210/summary.md")
s.table(36, 90, [330, 279, 279], [["Hệ", "Phát hiện", "Báo nhầm"], ["11 rule SigmaHQ, giữ nguyên", "41/42", "28/55"], ["Bản 12 rule của đồ án", "42/42", "1/55"]], 14.5, 11, center=(1, 2))
s.text(36, 240, 888, 130, ["! So sánh này **có lợi cho đồ án**: 87 trong 97 ca đã được dùng để chỉnh rule của nhóm", "Rule SigmaHQ được chấm bằng bộ chuyển đổi tự viết, chưa chạy trên SIEM thật", "? Ý nghĩa: rule tổng quát cần được điều chỉnh theo ngữ cảnh để giảm báo nhầm"], 14.5, mark=17, gap=10)

out = HERE.parent / (sys.argv[1] if len(sys.argv) > 1 else "bao-cao-lolbin.pptx")
D.prs.core_properties.title = "Phát hiện lạm dụng mshta và rundll32 từ log Sysmon"
D.prs.core_properties.author = D.prs.core_properties.last_modified_by = ""
D.save(out)
main = [x for x in D.slides if x[2] != "+"]
print(f"{out.name}: {len(main)} slide chính + {len(D.slides) - len(main)} dự phòng, {sum(x[1] for x in main) / 60:.1f} phút, {out.stat().st_size / 1e6:.1f} MB")
for i, (t, sec, p) in enumerate(D.slides, 1):
    print(f"{i:2} {p or '·'} {sec:4}s {t}")
if problems:
    sys.exit("CẦN SỬA:\n" + "\n".join(problems))
