# Hướng dẫn chạy demo XAI-IDS

Demo dựng một mạng lab cô lập (10.10.10.0/24, không có đường ra Internet) gồm máy tấn công Kali,
máy nạn nhân (DVWA, SSH, FTP) và một client sinh traffic bình thường. Sensor bắt gói trên mạng lab,
CICFlowMeter trích đặc trưng flow, mô hình XGBoost (model B) phát hiện tấn công, SHAP giải thích
từng cảnh báo, và giao diện SOC hiển thị kết quả tại http://localhost:8600.

## Yêu cầu

- Linux Ubuntu/Debian, hoặc Windows 10/11 có WSL2.
- Quyền root (Linux) hoặc tài khoản Windows thường (WSL).
- Có Internet ở lần chạy đầu để tải image và thư viện, khoảng 6 GB.
- RAM từ 8 GB.

## Cách chạy

### Windows

1. Nếu máy chưa có WSL: mở PowerShell bằng quyền Administrator, chạy
   `wsl --install --no-distribution`, rồi khởi động lại máy.
2. Mở PowerShell thường trong thư mục này, chạy:
   ```powershell
   powershell -ExecutionPolicy Bypass -File demo_windows.ps1
   ```
   Distro Linux được đặt ở `C:\xai-wsl` (cần khoảng 10 GB trống). Muốn đặt ở ổ khác thì thêm `-Dir E:\xai-wsl`.
3. Lần đầu mất khoảng 10–20 phút để build image. Khi thấy dòng `Mở http://localhost:8600`,
   mở địa chỉ đó bằng trình duyệt.
4. Giữ cửa sổ PowerShell mở trong suốt buổi demo. Đóng cửa sổ là dừng demo.

### Linux

```bash
sudo bash demo.sh              # cài đặt lần đầu và khởi động mọi thành phần
sudo bash demo.sh attack S1    # tấn công thật từ Kali
sudo bash demo.sh status       # xem thành phần nào đang chạy
sudo bash demo.sh stop         # dừng tất cả
```

## Kịch bản demo gợi ý

1. **Tổng quan SOC:** giới thiệu số liệu cảnh báo và trạng thái mô hình.
2. **Tấn công thật:** vào trang *Mô phỏng tấn công*, phần *Tấn công thật trong lab*, bấm **Chạy S1**
   (PortScan bằng nmap). Lệnh tương đương: `sudo bash demo.sh attack S1`.
   - Sau 30–60 giây, cảnh báo PortScan từ 10.10.10.10 xuất hiện ở *Tổng quan* và *Cảnh báo*.
     Độ trễ này là do sensor cắt pcap mỗi 25 giây.
   - Các kịch bản còn lại: S2 (DoS), S3 (BruteForce SSH/FTP), S4 (WebAttack trên DVWA).
3. **Điều tra:** mở một cảnh báo, xem tab *Giải thích* (SHAP, LIME), kỹ thuật MITRE ATT&CK
   tương ứng và khuyến nghị xử lý.
4. **Bản đồ mạng:** xem luồng tấn công giữa các máy trong lab.
5. **Mô hình & XAI:** so sánh kết quả các model.
   - A (chỉ học CICIDS2017) chỉ đạt 0.38 trên lab.
   - B (thêm dữ liệu lab) đạt 0.97.
   - C (gặp công cụ tấn công chưa từng thấy) đạt 0.70. Đây là hạn chế đã biết.
6. **Phát lại dữ liệu (không cần lab):** trang *Mô phỏng tấn công* có bộ sinh traffic. Bộ này phát lại
   flow thật đã thu từ lab (`data/lab/lab_test.parquet`) qua cùng đường xử lý. Dùng khi không có thời
   gian chờ tấn công thật.

## Cấu trúc thư mục

| Thư mục / file | Nội dung |
|---|---|
| `demo.sh` | Script all-in-one: cài đặt, khởi động, tấn công, dừng |
| `demo_windows.ps1` | Dựng WSL Ubuntu rồi gọi `demo.sh` |
| `lab/` | Docker compose của lab, script tấn công S1–S4, client benign, sensor |
| `src/xai_ids/` | Tiền xử lý, huấn luyện, giải thích SHAP/LIME, dịch vụ phát hiện live |
| `webapp/` | Giao diện SOC (server Python thuần và trang React) |
| `artifacts/` | Mô hình đã huấn luyện (A, B, Bport, C, RF) |
| `reports/` | Kết quả đánh giá offline, lab, chất lượng giải thích |
| `data/lab/lab_test.parquet` | Flow lab-test có nhãn, dùng để phát lại và phân tích flow |
| `logs/` | Nhật ký sensor, phát hiện và web, sinh ra khi chạy demo |

## Xử lý sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| Không mở được http://localhost:8600 | `sudo bash demo.sh status`; xem `logs/web.log` |
| Bấm tấn công nhưng không có cảnh báo | Chờ đủ 60 giây; xem `logs/sensor.log` và `ls data/lab/flows` |
| S4 thất bại | DVWA khởi tạo chậm, chạy lại `sudo bash demo.sh` (bỏ qua bước đã có) |
| Cổng 8600 đã bị chiếm | Tắt chương trình đang dùng cổng 8600 rồi chạy lại |
