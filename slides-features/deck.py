"""Bộ slide chuyên sâu về 3 lớp đặc trưng phát hiện LOLBins (bản r8): Tĩnh · Đồ thị · Động."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tool"))
from kit import Deck

D = Deck(
    "Ba lớp đặc trưng phát hiện LOLBins (bản r8)",
    parts={
        "0": ("Tổng quan", "amber"),
        "1": ("Lớp 1 · Tĩnh", "blue"),
        "2": ("Lớp 2 · Đồ thị", "violet"),
        "3": ("Lớp 3 · Động", "green"),
        "4": ("Tổng hợp", "amber"),
    },
)

# Slide 1 — Bìa
D.cover(
    "Ba lớp đặc trưng phát hiện LOLBins",
    "Kính chào thầy cô và các bạn. Phần trình bày này tập trung chuyên sâu vào ba lớp đặc trưng của bộ phát hiện bản r8 đối với mshta.exe và rundll32.exe: đặc trưng Tĩnh từ Event ID 1, đặc trưng Đồ thị quan hệ Cha–Con, và đặc trưng Động tương quan đa sự kiện trong cửa sổ 60 giây. Với từng lớp, em trình bày chức năng, minh chứng thực nghiệm, tiêu chí phân mức cảnh báo và giới hạn cốt lõi.",
    kicker="Detector bản r8 · mshta.exe & rundll32.exe",
    lines=[
        "Ba lớp: **Tĩnh · Đồ thị · Động (60s)**",
        "Mã nguồn: detect.py · mshta_rules.py · stream.py",
        "Trọng tâm: **Đặc trưng · Minh chứng · Giới hạn**",
    ],
    scene="bia-feat",
)

# Slide 2 — Tổng quan 3 lớp đặc trưng
s = D.slide(
    "0",
    "Từ nhật ký Sysmon thô đến ba lớp đặc trưng",
    "Nhật ký Sysmon nguyên bản gồm các bản ghi JSON rời rạc. Nếu chỉ đối khớp chuỗi thô trên CommandLine, kẻ tấn công có thể né tránh bằng cách đổi tên tệp thực thi, mã hóa ký tự hoặc tách hành vi sang tiến trình con và kết nối mạng. Do đó bản r8 chuyển hóa dữ liệu giám sát thành ba lớp đặc trưng bổ trợ lẫn nhau: Lớp 1 chuẩn hóa và phân loại ngay tại Event ID 1; Lớp 2 liên kết cây quan hệ Cha–Con bằng khóa ProcessGuid; Lớp 3 tương quan thêm kết nối mạng, nạp thư viện, tạo tệp và truy vấn DNS trong cửa sổ 60 giây.",
    "Nguồn: detector/detect.py (r8), detector/mshta_rules.py, detector/stream.py",
)
with s.together():
    s.scene("lop-1-tinh", 36, 84)
    s.scene("lop-2-dothi", 338, 84)
    s.scene("lop-3-dong", 640, 84)
s.cards(
    312,
    184,
    [
        (
            "1 · Tĩnh (Event ID 1)",
            [
                "Chuẩn hóa Image, OriginalFileName, CommandLine",
                "Phân loại đường dẫn, phạm vi URL, hàm xuất DLL",
                "Xử lý tức thời, giảm cảnh báo giả theo ngữ cảnh",
            ],
            "blue",
        ),
        (
            "2 · Đồ thị (Cha–Con)",
            [
                "Xác định nguồn khởi chạy qua ParentImage",
                "Liên kết ProcessGuid với ParentProcessGuid",
                "Phát hiện chuỗi Office / WMI → LOLBin → shell",
            ],
            "violet",
        ),
        (
            "3 · Động (cửa sổ 60s)",
            [
                "Tương quan mạng (EID 3), DLL (7), tệp (11), DNS (22)",
                "Lưu 5 bảng tra trên RAM theo ProcessGuid",
                "Phát hiện hành vi ẩn và lọc FP bằng chữ ký DLL",
            ],
            "green",
        ),
    ],
    size=13,
    mark=15,
)

# Slide 3 — Lớp 1 (Tĩnh · Phần A): Chức năng đặc trưng tĩnh
s = D.slide(
    "1",
    "Lớp 1 · Tĩnh: chuẩn hóa & phân loại ngữ cảnh",
    "Ở lớp đặc trưng tĩnh, bộ phát hiện chỉ phân tích bản ghi Event ID 1 tại thời điểm tiến trình khởi tạo. Thứ nhất là chống giả mạo tên tệp thực thi thông qua đối chiếu đường dẫn Image với trường OriginalFileName trong PE header. Thứ hai là phân loại mức độ tin cậy đường dẫn, phân tách vùng hệ thống khỏi vùng có nguy cơ bị lạm dụng và phát hiện tiến trình khởi chạy không kèm tham số. Thứ ba là phân tích ngữ cảnh URL và tệp nguồn: tách địa chỉ cục bộ 127.0.0.1 và mạng nội bộ khỏi URL công cộng nhằm giảm cảnh báo giả, đồng thời phát hiện phần mở rộng bất thường, luồng dữ liệu thay thế NTFS ADS và cờ kích hoạt COM -Embedding.",
    "Nguồn: detector/detect.py (L589–681), reports/sigma-baseline-20261210/summary.md",
)
s.text(
    36,
    90,
    430,
    220,
    [
        "**Chống giả mạo tên tệp:** đối chiếu Image với OriginalFileName — đổi mshta.exe thành update.exe vẫn phát hiện (M6)",
        "**Phân loại đường dẫn:** tách vùng hệ thống (System32, Program Files) khỏi vùng nguy cơ (Users, Temp, UNC, URL) và khởi chạy không tham số",
        "**Phân tích URL & tệp nguồn:** tách 127.0.0.1 và mạng nội bộ khỏi URL công cộng; nhận diện đuôi bất thường (.png/.txt), NTFS ADS và -Embedding",
    ],
    13.5,
    mark=16,
    gap=10,
)
s.titled(
    36,
    330,
    430,
    164,
    "Giảm cảnh báo giả so với SigmaHQ",
    [
        "! mshta_http: **9 FP** trên 127.0.0.1 do chưa tách loopback",
        "! rundll32_susp_activity: **4 FP** (timedate.cpl, readme.txt)",
        "+ Phân loại ngữ cảnh Lớp 1 duy trì {green:0 FP} ở cả hai nhóm",
    ],
    "amber",
    12.5,
    mark=15,
    gap=5,
)
s.scene("tinh-phan-loai", 484, 92)

# Slide 4 — Lớp 1 (Tĩnh · Phần B): Phân tích dòng lệnh & minh chứng đầu ra thực tế
s = D.slide(
    "1",
    "Minh chứng Lớp 1: phân tích cấu trúc dòng lệnh",
    "Bên trái là bốn dòng lệnh kiểm thử chạy trực tiếp qua hàm features của bản r8. Trường hợp 1 giải mã ký tự phần trăm trong giao thức about của mshta và mshtml nhằm phát hiện thẻ script cho M3. Trường hợp 2 loại bỏ tham số phụ /d trước thư viện proxy pcwutl.dll và trích xuất chính xác mục tiêu thực thi calc.exe cho R3. Trường hợp 3 ánh xạ hàm gọi theo số thứ tự #24 của comsvcs.dll trên Windows 11 thành memory_dump cho R8, tránh được 14 cảnh báo giả của quy tắc SigmaHQ by_ordinal trên các lệnh hệ thống như shell32.dll #61. Trường hợp 4 phân tách cờ kích hoạt COM -sta cùng mã định danh CLSID cho R17.",
    "Nguồn: detector/detect.py & mshta_rules.py (kiểm chứng trực tiếp qua features() bản r8)",
)
s.code(
    36,
    88,
    452,
    302,
    [
        [("# 1. Giải mã ký tự phần trăm (%XX) trong about:", "dim")],
        [("mshta ", "blue"), ("about:%3Cscript%3Eclose()%3C/script%3E", "amber")],
        [("→ ", "dim"), ("html_inline_protocol='about', script_tag=True ", "green"), ("[M3]", "red")],
        "",
        [("# 2. Loại bỏ tham số /d và trích xuất proxy_target", "dim")],
        [("rundll32 ", "blue"), ("/d ", "amber"), ("pcwutl.dll,LaunchApplication calc.exe", "")],
        [("→ ", "dim"), ("module='pcwutl.dll', proxy_target='calc.exe' ", "green"), ("[R3]", "red")],
        "",
        [("# 3. Ánh xạ ordinal #24 → MiniDump", "dim")],
        [("rundll32 comsvcs.dll, ", "blue"), ("#24", "amber"), (" 624 C:\\Temp\\lsass.dmp", "")],
        [("→ ", "dim"), ("export_style='ordinal', handler='memory_dump' ", "green"), ("[R8]", "red")],
        "",
        [("# 4. Phân tích kích hoạt COM (-sta / -localserver)", "dim")],
        [("rundll32 ", "blue"), ("-sta", "amber"), (" {11111111-2222-3333-4444-555555555555}", "")],
        [("→ ", "dim"), ("com_switch='-sta', com_server='{1111…}' ", "green"), ("[R17]", "red")],
    ],
    12,
)
s.table(
    504,
    88,
    [142, 278],
    [
        ["Kỹ thuật phân tích", "Vấn đề né tránh / FP được xử lý"],
        ["Giải mã %XX", "Phát hiện thẻ <script> bị mã hóa trong about: (mshta, mshtml)"],
        ["Loại bỏ /d & tách đích", "Loại trừ cờ /d, khoảng trắng thừa để trích xuất đúng DLL và mục tiêu"],
        ["Ánh xạ ordinal Win11", "Ánh xạ comsvcs.dll #24 → memory_dump; tránh 14 FP (shell32 #61)"],
        ["Phân tích -sta / -localserver", "Phân biệt kích hoạt COM (CLSID/ProgID) với nạp DLL thông thường"],
    ],
    12.5,
    10,
)
s.note_card(
    36,
    408,
    888,
    82,
    "**Giới hạn của Lớp 1:** Khi dòng lệnh chỉ mở tệp cục bộ (mshta C:\\ProgramData\\a.hta) hoặc khởi chạy rundll32.exe không kèm tham số, riêng Event ID 1 chưa đủ cơ sở xác định hành vi thực thi → cần kết hợp **Lớp 2 (Đồ thị)** và **Lớp 3 (Động)**.",
    13,
)

# Slide 5 — Lớp 1 (Tĩnh · Phần C): Bảng điều kiện kích hoạt cảnh báo ở Lớp 1
s = D.slide(
    "1",
    "Điều kiện kích hoạt cảnh báo ở Lớp 1",
    "Bảng này tổng hợp ranh giới giữa điều kiện kích hoạt cảnh báo và trường hợp không cảnh báo hoặc hạ mức low ở Lớp 1. Chỉ các quy tắc đạt mức high và medium mới được đưa vào danh sách alerts, còn kết quả mức low được lưu riêng trong low_signals để tham khảo. Có ba trường hợp kích hoạt trực tiếp mức high từ riêng Event ID 1 gồm M6 và R10 khi giả mạo tên tệp thực thi, cùng R8 khi gọi comsvcs.dll để trích xuất bộ nhớ tiến trình. Ngược lại, địa chỉ cục bộ 127.0.0.1 đứng độc lập, tệp timedate.cpl, readme.txt hay DLL có chữ ký số hợp lệ đúng tên gốc đều không phát sinh cảnh báo.",
    "Nguồn: detector/detect.py (L852–1131) & detector/mshta_rules.py (L142–165)",
)
tbl_cond_h = s.table(
    36,
    88,
    [138, 396, 354],
    [
        ["Quy tắc (Lớp 1)", "Điều kiện kích hoạt cảnh báo (alerts)", "Trường hợp không báo / hạ mức low"],
        [
            "**M6, R10**",
            "Đổi tên khác gốc PE ({red:high}); chạy ngoài System32/SysWOW64 ({amber:medium})",
            "Đúng tên gốc trong thư mục hệ thống",
        ],
        [
            "**R8 · R14**",
            "comsvcs #24 trích xuất bộ nhớ ({red:high}); khởi chạy không tham số ({amber:medium})",
            "Gọi hàm thông thường kèm đủ tham số",
        ],
        [
            "**M1, M3**",
            "URL công cộng, inline script, UNC quản trị, about:<script> ({amber:medium})",
            "Chỉ 127.0.0.1 → không báo; IP nội bộ → {blue:low}",
        ],
        [
            "**M4, M5**",
            "Phần mở rộng bất thường, đường dẫn tương đối, ADS, cache, -Embedding",
            ".hta đầy đủ tại Program Files; trang tài liệu → {blue:low}",
        ],
        [
            "**R1**",
            "DLL/script tại Users, Temp, UNC, vị trí bất thường, ADS, hoặc mshtml",
            "System32 / Program Files; EID 7 ký đúng tên → {blue:low}",
        ],
        [
            "**R3–R9, R16–17**",
            "Proxy (pcwutl), .inf, ShellExec/URL script, .cpl lạ, .scr, ClickOnce, -sta",
            "timedate.cpl, readme.txt → không báo; .scr hệ thống → {blue:low}",
        ],
    ],
    12.5,
    8,
)
s.note_card(
    36,
    88 + tbl_cond_h + 14,
    888,
    68,
    "**Quy tắc xuất cảnh báo:** chỉ các mức {red:high} và {amber:medium} mới đưa vào **alerts**. Kết quả mức {blue:low} được lưu riêng trong **low_signals** để đối chiếu, không tính là cảnh báo.",
    13,
)

# Slide 6 — Lớp 2 (Đồ thị): Liên kết cây Cha–Con bằng ProcessGuid
s = D.slide(
    "2",
    "Lớp 2 · Đồ thị: liên kết cây Cha–Con bằng GUID",
    "Lớp thứ hai mở rộng phạm vi phân tích từ một tiến trình đơn lẻ sang quan hệ Cha–Con trên cùng máy. Thay vì sử dụng số PID vốn bị Windows tái sử dụng sau khi tiến trình kết thúc, bộ phát hiện dùng cặp khóa Computer và ProcessGuid của Sysmon để đối khớp chính xác với ParentProcessGuid của tiến trình con. Ở chiều Cha khởi chạy LOLBin, hệ thống phát hiện ứng dụng Office mở mshta cho M9, hoặc tiến trình quản trị từ xa và dịch vụ gọi rundll32 cho R15. Ở chiều LOLBin tạo tiến trình con, khi đối chiếu đầy đủ bản ghi Event ID 1 của tiến trình cha sẽ gán verified_guid ở mức high; trường hợp thiếu bản ghi cha sẽ hạ về parent_field_only ở mức medium. Đồng thời, lớp này hạ M2 xuống low_signals nếu tiến trình con chỉ thực thi lệnh chẩn đoán đọc như ipconfig hoặc ping.",
    "Nguồn: detector/detect.py (M2, M9, M10, R11, R15) & detector/stream.py",
)
s.scene("dothi-cay", 36, 84)
s.cards(
    314,
    182,
    [
        (
            "Chiều 1 · Cha → LOLBin",
            [
                "**Xác định nguồn gọi** qua ParentImage",
                "winword.exe → mshta.exe ({amber:M9 medium})",
                "wmiprvse.exe → rundll32.exe ({amber:R15 med})",
            ],
            "blue",
        ),
        (
            "Chiều 2 · LOLBin → Con",
            [
                "Liên kết (Computer, ProcessGuid) ↔ ParentProcessGuid",
                "Đủ bản ghi cha (verified_guid) → {red:M2 high}",
                "Thiếu bản ghi cha (parent_field_only) → {amber:medium}",
            ],
            "violet",
        ),
        (
            "Giảm cảnh báo giả (Lớp 2)",
            [
                "Lệnh chẩn đoán (ipconfig, ping, hostname, ver) → hạ M2 về {blue:low_signals}",
                "Loại trừ rundll32 gọi chéo 32↔64-bit mặc định của Windows (R11)",
            ],
            "green",
        ),
    ],
    size=12.5,
    mark=15,
)

# Slide 7 — Lớp 3 (Động · Phần A): Tương quan sự kiện trong 60s
s = D.slide(
    "3",
    "Lớp 3 · Động: tương quan sự kiện trong 60s",
    "Lớp thứ ba xử lý các kịch bản ẩn mình không tạo tiến trình con và có dòng lệnh tối giản hoặc không kèm tham số. Ở bên trái, nếu chỉ phân tích riêng Event ID 1 của tiến trình rundll32.exe khởi chạy không tham số hay tệp HTA cục bộ, bộ phát hiện chưa quan sát được hành vi thực thi phía sau. Bấm để xem bên phải. Khi tương quan theo cặp khóa Computer và ProcessGuid trong cửa sổ 60 giây qua năm bảng dict trên RAM, hệ thống ghi nhận đầy đủ kết nối ra IP công cộng ở EID 3, thư viện DLL nạp vào ở EID 7, tệp tạo mới ở EID 11 và truy vấn DNS ở EID 22.",
    "Nguồn: detector/stream.py (5 dict RAM) & detector/detect.py (EID 3, 7, 11, 22)",
)
s.scene("dong-tach-roi", 36, 84)
s.text(36, 354, 435, 48, "**Chỉ đọc EID 1:** khởi chạy không tham số hoặc mở tệp cục bộ → chưa quan sát được mạng, DLL nạp và tệp tạo mới.", 13)
s.click()
s.scene("dong-noi-guid", 489, 84)
s.text(489, 354, 435, 48, "**Tương quan 60 giây theo GUID:** kết hợp 4 luồng sự kiện → {green:phát hiện hành vi ẩn} và giảm FP bằng chữ ký.", 13)
s.note_card(
    36,
    414,
    888,
    78,
    "**Cấu trúc 5 bảng RAM (detector/stream.py):** processes, children, networks, side_events và dns cùng đánh chỉ mục theo (Computer, ProcessGuid). Khi EID 3/7/11/22 xuất hiện trong **60 giây**, bản r8 tự đánh giá lại tiến trình mà không cần lưu toàn bộ log ra đĩa.",
    13,
)

# Slide 8 — Lớp 3 (Động · Phần B): Bốn đặc trưng động & minh chứng đối nghịch EID 7
s = D.slide(
    "3",
    "Bốn đặc trưng động & cơ chế giảm FP của EID 7",
    "Bảng trên tổng hợp bốn luồng sự kiện động trong bản r8. Event ID 3 lọc kết nối chủ động ra IP công cộng trong 60 giây: tiến trình rundll32 khởi chạy không tham số sau 10 giây kết nối tới 8.8.8.8 cổng 443 sẽ kích hoạt R2 mức high, đồng thời điều kiện ngữ cảnh này tránh được 5 cảnh báo giả outbound của SigmaHQ. Event ID 11 phát hiện hành vi tạo tệp thực thi, script hoặc tệp bộ nhớ như dropped-marker.ps1 cho M8 và lsass.dmp cho R13, nhưng loại trừ bộ nhớ đệm INetCache và thư mục giải nén MSI. Event ID 22 chỉ đính kèm tối đa 20 tên miền DNS vào bằng chứng, không tự kích hoạt quy tắc. Đáng chú ý nhất là vai trò hai chiều của Event ID 7 ở hai thẻ bên dưới: DLL giả mạo tên SHELL32.DLL duy trì cảnh báo R1 và R12 mức medium, còn DLL ký hợp lệ đúng tên gốc sẽ hạ cả R1 và R12 về low_signals.",
    "Nguồn: detector/detect.py (kiểm chứng trực tiếp bằng bộ sự kiện EID 1+3+7+11+22 trên bản r8)",
)
s.table(
    36,
    88,
    [84, 240, 326, 238],
    [
        ["Event", "Đặc trưng trích xuất", "Minh chứng kiểm chứng trên r8", "Vai trò & lọc cảnh báo giả"],
        [
            "**EID 3**",
            "Kết nối chủ động ra IP công cộng (≤ 60s)",
            "rundll32 không tham số +10s nối 8.8.8.8:443 → {red:R2 high}",
            "Kèm ngữ cảnh; tránh 5 FP outbound của SigmaHQ",
        ],
        [
            "**EID 7**",
            "ImageLoaded, Signed, SignatureStatus, OriginalFileName",
            "Giả mạo tên SHELL32.DLL → {amber:R12 medium}; ký đúng tên → hạ R1 về {blue:low}",
            "Phát hiện giả mạo DLL và giảm FP phần mềm hợp lệ",
        ],
        [
            "**EID 11**",
            "Tệp tạo mới đuôi .ps1, .exe, .dll, .dmp (≤ 60s)",
            "mshta tạo dropped-marker.ps1 → {amber:M8 medium}; tạo .dmp → {red:R13 high}",
            "Loại trừ INetCache và thư mục giải nén MSI",
        ],
        [
            "**EID 22**",
            "Danh sách tên miền DNS (tối đa 20 / tiến trình)",
            "Đính kèm cdn.example.invalid vào bằng chứng R14, R2",
            "**Không tự kích hoạt quy tắc** — chỉ bổ sung ngữ cảnh",
        ],
    ],
    12.5,
    8,
    center=(0,),
)
s.cards(
    356,
    140,
    [
        (
            "EID 7 · Giả mạo tên DLL → GIỮ CẢNH BÁO",
            [
                "C:\\Users\\Public\\r1-marker.dll có Signed=true nhưng OriginalFileName='SHELL32.DLL' ≠ tên tệp",
                "signed_under_own_name = False → giữ {red:R1 + R12 medium}",
            ],
            "red",
        ),
        (
            "EID 7 · Ký hợp lệ đúng tên → HẠ LOW",
            [
                "AppData\\…\\Zoom\\bin\\z.dll có Signed=true, OriginalFileName='z.dll' khớp tên tệp",
                "module_signed_under_own_name = True → hạ R1, R12 về {green:low_signals (0 cảnh báo)}",
            ],
            "green",
        ),
    ],
    size=12.5,
    mark=15,
)

# Slide 9 — Tiêu chí xác định 3 mức low / medium / high kèm ví dụ kiểm chứng
s = D.slide(
    "4",
    "Tiêu chí phân mức low, medium, high của 27 rule",
    "Trong bản r8, ba mức low, medium và high không tính bằng cộng điểm mà do từng quy tắc quyết định dựa trên độ chắc chắn của bằng chứng. Khi thỏa điều kiện cơ bản, mức mặc định là medium. Nếu tồn tại ngữ cảnh hợp lệ đi kèm, quy tắc hạ xuống mức low và lưu riêng vào low_signals mà không tính là cảnh báo — chẳng hạn mshta thực thi cmd ipconfig hoặc DLL tại AppData có Event ID 7 xác thực chữ ký đúng tên gốc. Ngược lại, khi hành vi tấn công rõ rệt như comsvcs số 24 trích xuất bộ nhớ, hoặc đã xác thực chéo đa sự kiện như rundll32 không tham số nối IP công cộng hay mshta tạo cmd xác thực ProcessGuid, quy tắc nâng lên mức high. Chỉ hai mức medium và high mới xuất vào mảng alerts.",
    "Nguồn: detector/detect.py (L538–551, L719, L895–1130) & detector/stream.py (L103–113)",
)
s.scene("muc-canh-bao", 36, 84)
s.cards(
    314,
    182,
    [
        (
            "low · Lưu vết (low_signals)",
            [
                "**Tiêu chí:** có ngữ cảnh hợp lệ → tách vào low_signals",
                "**VD1 (M2):** mshta gọi cmd /c ipconfig (chẩn đoán)",
                "**VD2 (R1, R12):** z.dll tại AppData, EID 7 ký đúng tên gốc",
            ],
            "blue",
        ),
        (
            "medium · Mặc định (alerts)",
            [
                "**Tiêu chí:** khớp kỹ thuật đáng ngờ, chưa đủ chứng cứ lên high",
                "**VD1 (M2):** thiếu bản ghi cha (parent_field_only)",
                "**VD2 (R1, R12):** r1-marker.dll có chữ ký nhưng đổi từ SHELL32",
            ],
            "amber",
        ),
        (
            "high · Ưu tiên cao (alerts)",
            [
                "**Tiêu chí:** hành vi tấn công rõ rệt hoặc xác thực đa sự kiện",
                "**VD1 (R8, R13):** comsvcs.dll #24 trích xuất bộ nhớ, hoặc tạo .dmp",
                "**VD2 (R2, M2):** không tham số + 8.8.8.8; mshta→cmd xác thực GUID",
            ],
            "red",
        ),
    ],
    size=12.5,
    mark=15,
)

# Slide 10 — Tổng hợp: Lý do thiết kế 3 lớp & giới hạn cốt lõi
s = D.slide(
    "4",
    "Lý do thiết kế 3 lớp & giới hạn cốt lõi",
    "Tóm lại, ba lớp đặc trưng được thiết kế nhằm bổ khuyết điểm mù lẫn nhau thay vì sử dụng đặc trưng thống kê hộp đen. Đồ án ưu tiên hệ quy tắc trên ba lớp này để mọi cảnh báo đều giải thích được qua trường evidence trong JSON, đồng thời tránh hiện tượng quá khớp với tên máy và đường dẫn phòng lab khi kích thước tập mẫu còn nhỏ. Biểu đồ bên phải từ thực nghiệm đánh đổi trên 67 tệp nhật ký tấn công công khai cho thấy bật đủ Event ID 3, 7 và 11 đẩy tỷ lệ bản ghi từ 7,7 phần trăm lên 100 phần trăm, tổng số tệp phát hiện giữ nguyên 62 trên 67 nhưng số tệp có từ hai quy tắc độc lập trở lên tăng từ 31 lên 37 trên 67. Ba giới hạn cốt lõi gồm: chỉ quan sát bề mặt hành vi từ Sysmon, phụ thuộc cấu hình Sysmon như SL300 ghi nhận 0 Event ID 7 trên 220 máy, và cửa sổ tương quan giới hạn trong 60 giây.",
    "Nguồn: reports/tradeoff-20261220/README.md, reports/round7-20261224/README.md, detector/detect.py",
)
s.table(
    36,
    88,
    [104, 186, 162],
    [
        ["Lớp", "Giải quyết vấn đề nào?", "Giới hạn tự nhiên"],
        ["**1 · Tĩnh**", "Giả mạo PE, %XX, /d, #ordinal, lọc 127.0.0.1", "Thiếu ngữ cảnh khi không tham số / .hta cục bộ"],
        ["**2 · Đồ thị**", "Chuỗi Office/WMI → LOLBin → shell (khóa GUID)", "Không quan sát được mã thực thi nội bộ"],
        ["**3 · Động**", "Nối mạng, DLL giả mạo, tạo tệp, giảm FP bằng EID 7", "Tăng dung lượng log; mất EID 7 khi bị tắt"],
    ],
    12.5,
    7,
)
s.titled(
    36,
    316,
    452,
    180,
    "Lý do không dùng đặc trưng ML hộp đen",
    [
        "**Khả năng giải thích 100%:** mỗi cảnh báo xuất JSON gồm rule_id, match_reason và evidence cụ thể",
        "**Tránh quá khớp (overfitting):** tập mẫu còn nhỏ; đặc trưng entropy hay độ dài dễ phụ thuộc tên máy lab",
        "**Phân tầng rõ ràng:** tách high / medium (alerts) với low_signals để kiểm chứng từng trường hợp",
    ],
    "blue",
    12.5,
    mark=15,
    gap=6,
)
s.chart(
    504,
    88,
    420,
    214,
    "Đánh đổi telemetry (67 tệp, post-hoc)",
    ["Chỉ EID 1\n(31/67)", "EID 1+3\n(32/67)", "1+3+7+11\n(37/67)"],
    [
        ("Tỷ lệ log", (0.077, 0.298, 1.0)),
        ("Tệp ≥ 2 rule", (31 / 67, 32 / 67, 37 / 67)),
    ],
    ["amber", "green"],
    top=1.2,
    percent=True,
    horizontal=True,
    legend=True,
    label_size=11,
)
s.titled(
    504,
    316,
    420,
    180,
    "Ba giới hạn cốt lõi của hệ đặc trưng",
    [
        "**Chỉ quan sát bề mặt hành vi:** không đọc nội dung tệp .hta, bộ nhớ RAM hay lời gọi API nội bộ",
        "**Phụ thuộc cấu hình Sysmon:** SL300 ghi nhận 0 EID 7 trên 220 máy (SwiftOnSecurity) → mất M7, R12",
        "**Cửa sổ 60 giây:** tiến trình trì hoãn > 60s mới kết nối mạng hoặc tạo tệp sẽ tách khỏi tiến trình gốc",
    ],
    "amber",
    12.5,
    mark=15,
    gap=6,
)

# Slide 11 (Dự phòng) — Bản đồ 6 cụm trường trong đặc trưng tĩnh (Lớp 1)
s = D.slide(
    "+",
    "Phụ lục Lớp 1: 6 cụm trường trong features()",
    "Slide dự phòng dùng khi hội đồng hỏi chi tiết danh sách các trường do hàm features() và supplementary_features() trích xuất từ Event ID 1. Toàn bộ hơn bốn mươi trường được nhóm thành sáu cụm chức năng gắn trực tiếp với từng nhóm quy tắc.",
    "Nguồn: detector/detect.py (L589–681) & detector/mshta_rules.py (L71–139)",
)
tbl_h = s.table(
    36,
    88,
    [176, 356, 356],
    [
        ["Cụm trường (Lớp 1)", "Các trường chính trong features()", "Chức năng & quy tắc sử dụng"],
        [
            "**1. Định danh & tham số**",
            "`binary_kind`, `no_arguments`",
            "Chống giả mạo tên (M6, R10); phát hiện không tham số (R2, R14)",
        ],
        [
            "**2. Đường dẫn & URL**",
            "`target_path`, `target_path_class`, `mshta_url_scope`, `mshta_url_requires_context`",
            "Phân 6 vùng tin cậy; tách loopback / private khỏi public (M1, R1)",
        ],
        [
            "**3. Script nội tuyến**",
            "`inline_script`, `html_inline_protocol`, `html_script_tag`, `html_host_kind`",
            "Phát hiện javascript:/vbscript: và about:<script> sau giải mã %XX (M1, M3)",
        ],
        [
            "**4. Tệp nguồn & COM**",
            "`mshta_source_*` (đích, lớp, phần mở rộng, ADS, cache), `mshta_com_activation`",
            "Phát hiện phần mở rộng bất thường, đường dẫn tương đối, ADS, -Embedding (M4, M5)",
        ],
        [
            "**5. Phân tích rundll32**",
            "`rundll_module_name`, `export_name`, `proxy_*`, `handler_*`, `com_*`, `resolved_*`",
            "Loại bỏ /d, ánh xạ #ordinal, ghép CurrentDirectory, 10 handler + -sta (R3–R9, R16–R17)",
        ],
        [
            "**6. Cầu nối Lớp 2**",
            "`parent_name`, `parent_child_pair`",
            "Lưu sẵn tên tiến trình cha ngay tại EID 1 cho M9, R15 và dự phòng cho M2, R11",
        ],
    ],
    12.5,
    7,
)
s.note_card(
    36,
    88 + tbl_h + 12,
    888,
    60,
    "**Quy tắc trình bày:** Slide chính tập trung vào chức năng và minh chứng; khi cần tra cứu đầy đủ danh sách trường đầu ra của hàm features() và supplementary_features() sử dụng slide dự phòng này.",
    12.5,
)

D.save("slide-ba-lop-dac-trung-r8")
