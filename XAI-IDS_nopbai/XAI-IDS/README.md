# XAI-IDS: Explainable ML Intrusion Detection (SHAP/LIME)

Phát hiện xâm nhập đa lớp trên CICIDS2017, mỗi cảnh báo kèm lời giải thích SHAP/LIME, chạy gần
thời gian thực trên traffic thật trong một lab tấn công cô lập, hiển thị trên giao diện giám sát web (SOC).
Xem thiết kế đầy đủ trong [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md).

## Cài đặt
```bash
uv sync                         # Python 3.12, khóa phiên bản trong uv.lock
```
> Trên máy có GPU NVIDIA driver < 580, giữ `xgboost>=2.1.4,<3` (bản 3.x dò CUDA runtime mới hơn và lỗi).

## Offline: dữ liệu → mô hình → giải thích
```bash
# Bước preprocess tự tải Improved CICIDS2017 (DistriNet, ~330 MB, kiểm tra SHA-256) nếu data/raw/cicids2017/ trống
uv run python -m xai_ids.data.preprocess                      # → data/processed/*.parquet
uv run python -m xai_ids.models.train                         # RF (E01) + XGBoost (E02) → artifacts/, reports/
uv run python -m xai_ids.explain.global_importance            # độ quan trọng toàn cục + biểu đồ
uv run python -m xai_ids.models.train --only xgb --drop-dst-port --tag nodport   # kiểm tra học lối tắt (D4)
uv run python -m xai_ids.evaluation.explanation_eval          # faithfulness, SHAP↔LIME, chi phí
```

## Lab tấn công (máy cô lập, không ra Internet)
```bash
# data/lab/ đã kèm flow lab đã gán nhãn và chia tập: để train lại B/C và chạy lab_eval có thể bỏ qua 4 bước đầu
docker compose -f lab/docker-compose.yml up -d                # Kali + victim(DVWA/SSH/FTP) + client benign
bash scripts/run_lab_campaign.sh ""                           # sensor + inference(model A) + S0–S4, ghi runs.csv
bash scripts/run_lab_campaign.sh "" extra 3                   # thêm 3 vòng, mỗi vòng đủ mọi biến thể S0–S4
uv run python -m xai_ids.data.label_lab                       # gán nhãn; lab-train/val/test và lab_unseen_* theo run
uv run python -m xai_ids.models.train --only xgb --drop-dst-port --drop-env --extra data/lab/lab_train.parquet --tag B
uv run python -m xai_ids.models.train --only xgb --drop-dst-port --drop-env --extra data/lab/lab_unseen_train.parquet --tag C
uv run python -m xai_ids.evaluation.lab_eval --tags "" B --unseen-tags C   # A↔B trên lab-test, C trên biến thể chưa thấy
```
Ngưỡng cảnh báo τ được chọn trên lab-val, không chọn trên lab-test. Mô hình C không được thấy các biến thể
trong `HOLDOUT` của `label_lab.py` (nmap -sV, slow POST, mọi lần SSH, mọi lần sqlmap): điểm của C là
ước lượng khi gặp công cụ tấn công mới.

**Hạn chế đã biết.** Trên lab-test, B đạt macro-F1 0.973. C chỉ đạt 0.695 trên các biến thể chưa thấy
(BruteForce 0.41, WebAttack 0.51), nghĩa là mô hình nhận diện tốt công cụ đã gặp nhưng yếu với công cụ mới.
Đã thử hai cách và đều không giúp: đặc trưng đếm flow theo host trong 60 s (B còn 0.885, C BruteForce 0.13)
và tăng trọng số dữ liệu lab (C còn 0.54–0.65). Hướng khả dĩ là thu thêm lab bằng nhiều công cụ khác nhau.

`data/alerts_live_A.db` là bản ghi live thật của chiến dịch (độ trễ phát hiện đo từ đây:
`XAI_ALERT_DB=data/alerts_live_A.db uv run python -m xai_ids.evaluation.lab_eval ...`). `data/alerts.db` cho
giao diện web được dựng lại bằng mô hình B: `uv run python -m xai_ids.live.inference_service --mode replay-lab --tag B`.

`run_sensor.sh` bắt gói trên bridge `br-xailab`, trích đặc trưng bằng **CICFlowMeter bản đã sửa**
(GintsEngelen), cùng công cụ tạo dataset, bảo đảm đặc trưng live khớp dữ liệu huấn luyện.
Trên máy lab có thể chạy nó như service compose: `docker compose --profile lab up -d sensor` (cần image
`cicflowmeter` đã build trên host; service này chưa được chạy thử, chiến dịch đã thu dùng `run_sensor.sh`).

## Triển khai / demo
Demo đầy đủ (lab tấn công thật + sensor + phát hiện live + web) bằng một lệnh, xem `docs/HUONG_DAN_DEMO.md`:
```bash
sudo bash demo.sh                                         # Linux; rồi mở http://localhost:8600
powershell -ExecutionPolicy Bypass -File demo_windows.ps1 # Windows: tự dựng WSL2 Ubuntu rồi gọi demo.sh
bash scripts/make_nopbai.sh                               # đóng gói thư mục nopbai/ để nộp, chạy trên máy khác
```
Chỉ chạy web (không có lab):
```bash
docker compose up -d                 # inference (live) + web SOC trên cổng 8600
# hoặc chạy trực tiếp:
uv run python -m webapp.server --port 8600   # http://localhost:8600
```
Giao diện web: tổng quan SOC, danh sách cảnh báo + điều tra (SHAP/LIME, MITRE ATT&CK, xử lý sự cố),
bản đồ mạng lab, phân tích flow, mô phỏng tấn công (bộ sinh traffic, bơm theo lớp, chạy S1–S4),
hiệu năng mô hình và sức khỏe hệ thống. Kiểm tra số liệu web khớp dữ liệu gốc:
`uv run python -m webapp.audit`.

## Kiểm thử
```bash
uv run pytest                        # features, gán nhãn lab, alert store
```

Tiến độ và kết quả cập nhật realtime trong Google Sheet *"XAI-IDS: kế hoạch 1 tuần"*.
