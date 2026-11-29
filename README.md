# Hệ thống Phát hiện & Ngăn chặn Request Độc hại và Bot Spam (ML-WAF 2 Tầng)

Hệ thống Tường lửa Ứng dụng Web (WAF) tại Tầng Ứng dụng (Layer 7) kết hợp thuật toán **Token Bucket Rate Limiting** và **Học máy (Random Forest)** nhằm phát hiện, ngăn chặn các cuộc tấn công **SQL Injection, XSS, Path Traversal** và **Bot Spam / Brute-force**.

---

## 1. Kiến trúc Hệ thống (Cổng gác 2 Tầng)

Hệ thống vận hành theo nguyên tắc tối ưu hiệu năng Backend (**Nhanh & Nhẹ kiểm tra trước – Sâu & Nặng kiểm tra sau**):

```text
HTTP Request (IP, URL, Headers)
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│ TẦNG 1: TokenBucketLimiter  [O(1), capacity=15, rate=2/s]│
│  • Nếu tokens < 1  ──► Chặn ngay: 429 Too Many Requests  │
│  • Nếu tokens >= 1 ──► Trừ 1 token, cho qua Tầng 2       │
└──────────────────────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│ TẦNG 2: Trích xuất 12 Đặc trưng + Random Forest (B = 10) │
│  • P(malicious) >= 0.5 ──► Chặn: 403 Forbidden           │
│                            + Phạt âm Token (-120 tokens) │
│  • P(malicious) <  0.5 ──► Cho vào Backend (/home, ...)  │
│                            + Ghi lịch sử BehaviorTracker │
└──────────────────────────────────────────────────────────┘
```

---

## 2. Bộ 12 Đặc trưng & Kết quả Thực nghiệm

### Bộ 12 Đặc trưng đầu vào (`feature_extractor.py`)
* **Nhóm 1 – Hành vi & Trạng thái (Sliding Window 10 giây):**
  1. `req_count_10s`: Tổng số request từ cùng IP trong 10 giây gần nhất.
  2. `mean_inter_arrival`: Khoảng thời gian nghỉ trung bình giữa 2 request liên tiếp.
  3. `std_inter_arrival`: Độ lệch chuẩn khoảng nghỉ (người thật cao, bot tự động rất thấp).
  4. `error_4xx_rate`: Tỉ lệ phản hồi lỗi `401/403/404`.
  5. `error_5xx_rate`: Tỉ lệ phản hồi lỗi `500`.
  6. `unique_endpoint_ratio`: Tỉ lệ đường dẫn khác nhau trên tổng số request.
* **Nhóm 2 – Nội dung Payload:**
  7. `url_length`: Độ dài chuỗi URL và tham số.
  8. `special_char_count`: Số lượng ký tự đặc biệt nguy hiểm (`'`, `"`, `<`, `>`, `;`, `--`, `/*`, `../`, ...).
  9. `sql_keyword_count`: Số lượng từ khóa SQL nhạy cảm (`SELECT`, `UNION`, `OR`, `DROP`, ...).
  10. `xss_keyword_count`: Số lượng từ khóa XSS (`<script`, `alert(`, `onerror`, ...).
  11. `digit_ratio`: Tỉ lệ chữ số trên tổng độ dài URL.
  12. `shannon_entropy`: Độ hỗn loạn chuỗi ký tự (phát hiện payload mã hóa/lách luật).

### Kết quả Đánh giá trên Tập Test Set (20% – 300 mẫu chưa từng thấy)
Bộ dữ liệu gồm **1.500 mẫu** cân bằng (`750 normal` / `750 malicious`), chia theo tỉ lệ `60% Train – 20% Validation – 20% Test`:

| Mô hình | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (`B = 10`)** *(Chủ lực)* | **99.33%** | **98.68%** | **100.00%** | **99.34%** | **0.9988** |

---

## 3. Cấu trúc Thư mục

```text
BTL_Request_Filter/
├── feature_extractor.py          # Tầng 1 (TokenBucketLimiter) & Trích xuất 12 đặc trưng
├── dataset_requests.csv          # Tập dữ liệu huấn luyện & kiểm thử (1.500 mẫu)
├── 01_data_and_overfitting.py    # Chuẩn bị dữ liệu, StandardScaler, L1/L2 Regularization
├── 02_logistic_early_stopping.py # Thực nghiệm Logistic Regression + Early Stopping
├── 03_decision_tree.py           # Thực nghiệm Cây quyết định CART (Gini Index)
├── 04_random_forest_and_eval.py  # Huấn luyện Random Forest, đánh giá Test Set & đóng gói
├── saved_models/                 # Mô hình đã đóng gói (random_forest.pkl, ...)
├── target_web_server.py          # Máy chủ mục tiêu tích hợp WAF 2 tầng (Port 8000)
├── traffic_simulator.py          # Tool bắn Request giả lập 4 kịch bản
├── waf_dashboard.py              # Giao diện Web giám sát thời gian thực (Port 8501)
├── dashboard/                    # Giao diện tách riêng (index.html, style.css, app.js)
├── requirements.txt              # Danh sách thư viện Python cần cài đặt
└── README.md                     # Tài liệu hướng dẫn dự án
```

---

## 4. Yêu cầu Môi trường & Cài đặt

* **Python:** 3.10 trở lên

Khuyên dùng môi trường ảo (`venv`) để tránh xung đột thư viện:

```bash
# 1. Tạo và kích hoạt môi trường ảo (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt các thư viện cần thiết
pip install -r requirements.txt
```

---

## 5. Hướng dẫn Chạy Demo 3 Thành phần

Mở **3 cửa sổ Terminal** tại thư mục `BTL_Request_Filter` và chạy lần lượt:

1. **Khởi động Máy chủ mục tiêu + WAF 2 tầng (cổng `8000`):**
   ```bash
   python target_web_server.py
   ```
2. **Khởi động Giao diện giám sát (cổng `8501`):**
   ```bash
   python waf_dashboard.py
   ```
   Sau đó mở trình duyệt truy cập: `http://127.0.0.1:8501`
3. **Chạy Tool giả lập lưu lượng để quan sát trực tiếp trên Dashboard:**
   ```bash
   python traffic_simulator.py --mode all --reset
   ```
   *(Có thể chọn riêng từng kịch bản với `--mode normal`, `--mode spam`, `--mode bruteforce`, `--mode hacker`).*

---

## 6. Thông tin Học phần

* **Đồ án / Bài tập lớn:** Học máy (Machine Learning)
* **Chế độ chạy:** Độc lập hoàn toàn trên máy cục bộ (Local / Offline).
