# Kịch bản chạy thử đường ống thu benign

12/11/2026 · chưa thực hiện · mức thiết kế, chưa xuống lệnh

## 1. Bối cảnh

- Vòng chạy thử nghiệm đầu tiên đã khép lại: detector bắt được phần lớn các ca lạm dụng mô phỏng, bỏ sót ba ca, và chưa báo nhầm lần nào trên các ca bình thường.
- Nhưng số ca bình thường rất ít, và hầu hết chúng không đi vào đúng vùng mà rule đang canh. Rule chưa từng phải ra quyết định khó, nên "chưa báo nhầm lần nào" là một con số chưa chịu tải, không phải bằng chứng về độ chính xác.
- Việc tiếp theo là thu một tập hành vi bình thường **nằm trong tầm bắn của rule**: khoảng một chục kiểu hành vi, mỗi kiểu lặp vài lần, tổng cộng cỡ ba chục lượt chạy.

## 2. Vấn đề

Rủi ro không nằm ở detector, mà ở chỗ cả ba chục lượt chạy kia sẽ sinh ra từ một đường ống chưa ai chứng minh là sạch. Bốn kiểu hỏng âm thầm:

- **Nhãn bị nhiễm từ chính cảnh báo của detector** — sổ ghi lượt chạy còn mở khi detector đã chạy, hoặc kỳ vọng chốt sau khi nhìn cảnh báo. Lỗi này không sửa được bằng cách chạy lại, vì không còn phân biệt được lượt nào đã bị ảnh hưởng.
- **Dữ liệu rò giữa các lượt chạy** — hai lượt sát nhau không tách được, sự kiện của lượt này bị tính cho lượt kia, và kết quả vẫn ra một con số trông bình thường.
- **Thiếu đúng thứ cần đọc** — bản ghi tạo tiến trình có tồn tại nhưng để trống dòng lệnh đầy đủ hoặc tiến trình cha. Toàn bộ nhóm đặc trưng của đồ án dựng trên hai thứ đó; thiếu thì rule không câm mà sai thầm lặng.
- **Kênh quan sát không bật** — không ghi nhận kết nối mạng thì mọi đặc trưng về mạng luôn bằng không. Đọc ra thành "tiến trình không nối mạng", trong khi sự thật là không ai nhìn.

## 3. Chỗ sai trong hướng tôi đưa ở phiên trước

- Viết thành một chuỗi lệnh, nên các quyết định thiết kế — chờ bao lâu sau khi chạy, lấy bao nhiêu sự kiện khi xuất, sổ ghi lượt chạy gồm những cột gì — bị giấu trong tham số lệnh. Cái gì không phát biểu thành quyết định thì không ai rà được.
- Tuyên bố buổi thử để đo đường ống, rồi lại bắt ghi kết quả đúng/sai cho từng lượt. Làm vậy là biến lượt chạy thử thành điểm dữ liệu đầu tiên của bộ dữ liệu, phá nguyên tắc chốt kỳ vọng trước khi chạy.
- Chọn hành vi đem ra thử theo độ phủ của rule, trong khi buổi này phải chọn theo chỗ đường ống dễ gãy nhất.
- Khôi phục máy ảo về trạng thái sạch trước mỗi lượt, nên **không bao giờ thử được việc tách hai lượt chạy liền nhau** — đúng thứ sẽ hỏng ngoài thực tế, vì nhiều hành vi bình thường không thể cấp một lần khôi phục riêng.
- Đẩy quyết định hạ tầng — đặt nguồn tệp ở đâu, máy ảo có tới được không — xuống thành một bước thực thi, trong khi nó là điều kiện tiên quyết quyết định hành vi nào chạy được.

## 4. Nguyên tắc

- Buổi này đo đường ống, không đo detector. Dữ liệu sinh ra bị loại khỏi bộ dữ liệu, tuyên bố trước khi chạy chứ không quyết sau khi nhìn kết quả.
- Kỳ vọng phát biểu bằng tính chất của dữ liệu thu được — đủ trường, đúng tiến trình cha, đúng khoảng thời gian — chứ không bằng phán quyết đúng hay nhầm.
- Chọn lượt chạy theo độ gãy: một lượt sinh bằng bộ chạy tự động, một lượt do người thao tác tay. Hai cách hỏng khác hẳn nhau và cùng tồn tại trong đợt thu thật.
- Mỗi giai đoạn kết thúc bằng một phép đọc ngược từ hệ thống, không bằng quan sát màn hình.
- Cổng là cổng chặn: trượt thì dừng, sửa đúng chỗ đó, chạy lại buổi thử.

## 5. Sáu giai đoạn

- **Xác nhận năng lực quan sát.** Cả hai kênh — tạo tiến trình và kết nối mạng — đang ghi; dòng lệnh và tiến trình cha có giá trị thật; cấu hình không loại trừ hai chương trình đang nghiên cứu; nhật ký đủ chỗ cho một buổi. Đặt trước nhất vì mọi quan sát sau đều đi qua kênh này.
- **Chốt nguồn tệp và đường mạng.** Đặt tệp phục vụ cho các hành vi có tải từ xa ở đâu, và máy ảo có tới được nơi đó không. Không tới được thì những hành vi đó không phải "chưa chạy" mà là *không chạy được*, phải sửa danh sách trước chứ không sửa giữa đợt thu.
- **Hai lượt chạy liên tiếp, không khôi phục ở giữa.** Một lượt tự động, ngay sau là một lượt thao tác tay. Ép đúng câu hỏi khó nhất: hai lượt sát nhau có quy được về đúng hành vi của nó không, chỉ dựa vào mốc thời gian và mã định danh tiến trình. Lượt thao tác tay phải có tiến trình cha là trình quản lý cửa sổ của người dùng; lệch thì loại lượt đó, không sửa nhãn cho khớp.
- **Khôi phục máy ảo rồi chạy lại lượt tự động.** Xác nhận thứ tự sinh hành vi, xuất dữ liệu, kiểm, rồi mới khôi phục — khôi phục sớm là mất sạch nhật ký của lượt vừa chạy, loại sai chỉ lộ ra khi đã mất dữ liệu. Đồng thời xác nhận cùng một hành vi lặp lại cho cùng hình dạng dữ liệu.
- **Cho detector chạy mà không biết nhãn.** Chỉ để chứng minh định dạng dữ liệu xuất ra là thứ detector đọc được. Cảnh báo sinh ra ở đây đọc như dấu hiệu về định dạng, không phải kết quả đo.
- **Quyết định.** Qua hết các cổng thì chốt danh sách hành vi bình thường kèm kỳ vọng từng ca, đóng băng, mở đợt thu. Trượt thì ghi rõ cổng nào và hiện tượng đọc được, sửa, chạy lại từ giai đoạn tương ứng.

## 6. Cổng chấp nhận

- **Đủ trường.** Mọi bản ghi tạo tiến trình của hai chương trình nghiên cứu đều có dòng lệnh đầy đủ và tiến trình cha, không để trống.
- **Quy đúng lượt.** Mỗi lượt có ít nhất một bản ghi nằm trọn trong khoảng thời gian của chính nó, và không bản ghi nào của lượt trước rơi vào khoảng của lượt sau.
- **Tiến trình cha đúng thiết kế.** Lượt thao tác tay có cha là trình quản lý cửa sổ, lượt tự động có cha là bộ chạy. Lệch thì lượt đó bị loại khỏi dữ liệu.
- **Kênh mạng có mặt.** Có ít nhất một bản ghi kết nối mạng trong buổi. Không có thì ghi thẳng rằng phần đặc trưng mạng và rule tương quan hiện chưa đo được.
- **Lặp lại được.** Hai lần chạy cùng một hành vi tự động cho cùng hình dạng dữ liệu ở những trường then chốt.
- **Nhãn độc lập.** Sổ ghi lượt chạy hoàn tất và đóng băng trước khi detector chạy, chứng minh được bằng mốc thời gian.

## 7. Cố ý không làm

- Không kết luận gì về tỉ lệ báo nhầm — hai lượt chạy không nói được gì về tỉ lệ.
- Không nới rule để biến ba ca bỏ sót hiện có thành phát hiện đúng, khi chưa có hành vi bình thường đối chứng cho chúng.
- Không chạm rule tương quan về kết nối ra ngoài: chưa có cách thử an toàn trong lab.
- Không trộn bộ log nền bên ngoài vào cùng một phép tính kết quả; nó là kiểm tra độc lập, đánh giá riêng.

## 8. Đầu ra

- Ghi chú kết quả theo từng cổng, kèm hiện tượng đọc được ở cổng trượt.
- Một quyết định hai nhánh: mở đợt thu, hoặc không mở kèm danh sách phải sửa.
- Hai tài liệu chốt trước khi đợt thu bắt đầu: danh sách hành vi bình thường kèm kỳ vọng từng ca, và quy ước sổ ghi đủ để tái dựng một lượt chạy.

## 9. Chưa xác định

- Chưa đọc cấu hình ghi log hiện tại trên máy ảo — phần vấn đề ở trên là giả định, chưa phải quan sát.
- Chưa thử đường mạng từ máy ảo tới nơi đặt tệp phục vụ; nếu đặt trên WSL thì còn một lớp chuyển địa chỉ ở giữa.
- Chưa xác nhận chương trình nào mở tệp HTA theo mặc định trên máy ảo — nó quyết định cổng tiến trình cha có đo được hay không.
- Hành vi bình thường kiểu nhúng thẳng mã vào dòng lệnh gần như không có ngoài thực tế; giữ lại thì phải ghi rõ là ca gây áp lực, không phải ca điển hình.
