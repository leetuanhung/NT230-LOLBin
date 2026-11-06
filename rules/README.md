# Rule definitions

`m1-mshta-source.yml`, `m2-mshta-child.yml` và `r1-rundll32-invocation.yml` là Sigma rule tham khảo cho một phần điều kiện của detector Python. Chúng đã được parse bằng YAML nhưng chưa được chạy qua pySigma/SIEM. Trước khi triển khai trên SIEM, cần kiểm tra schema, field mapping, backend và benign data của môi trường đó.

`r2-rundll32-network.md` là đặc tả tương quan hai event. Bản thực thi kiểm thử được nằm trong [`detector/detect.py`](../detector/detect.py); không biểu diễn R2 như một Sigma rule đơn sự kiện vì như vậy sẽ làm mất điều kiện cùng host/GUID và 60 giây.

Đọc [hướng dẫn detector](../detector/README.md) để biết raw fields, false positives và cách chạy.

