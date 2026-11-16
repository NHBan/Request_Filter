
import math
import time
from collections import Counter, defaultdict, deque

#Cấu hình cơ bản
WINDOW_SECONDS = 10.0  # Cửa sổ trượt cho Nhóm 1

# Danh sách mẫu ký tự đặc biệt và từ khóa tấn công phổ biến ở Tầng Ứng dụng (L7)
SPECIAL_CHARS = ["'", '"', "<", ">", ";", "--", "/*", "../", "%27", "%3c", "%3e"]
SQL_KEYWORDS = ["select", "union", " or ", "drop", "insert", "sleep", "1=1", "information_schema"]
XSS_KEYWORDS = ["<script", "alert(", "onerror", "onload", "iframe", "javascript:", "document.cookie"]

# Thứ tự CHUẨN của 12 đặc trưng: Hành vi trước -> Nội dung Payload sau
FEATURE_NAMES = [
    # Nhóm 1 – Hành vi & Status (Sliding Window 10s)
    "req_count_10s", "mean_inter_arrival", "std_inter_arrival",
    "error_4xx_rate", "error_5xx_rate", "unique_endpoint_ratio",
    # Nhóm 2 – Nội dung Payload
    "url_length", "special_char_count", "sql_keyword_count",
    "xss_keyword_count", "digit_ratio", "shannon_entropy",
]

class TokenBucketLimiter:
   #Giới hạn tốc độ request
    def __init__(self, capacity: float = 15, refill_rate: float = 2.0, penalty_tokens: float = -120):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.penalty_tokens = penalty_tokens
        # buckets[ip] = [tokens_hiện_tại, thời_điểm_cập_nhật_cuối]
        self.buckets = {}

    def _refill(self, ip: str, now: float) -> float:
        """Hồi phục token cho IP theo thời gian đã trôi qua Δt."""
        if ip not in self.buckets:
            self.buckets[ip] = [self.capacity, now]  # IP mới: xô đầy
        t_old, last_time = self.buckets[ip]
        delta_t = now - last_time
        #Số token hiện tại
        t_now = min(self.capacity,t_old+(delta_t*self.refill_rate))
        self.buckets[ip] = [t_now, now]
        return t_now

    def allow_request(self, ip: str, port: int = 0, raw_packet_bytes: int = 0, now: float = None) -> dict:
        """Kiểm tra tức thì ở cửa ngoài. Trả về kết quả của Tầng 1."""
        if now is None:
            now = time.time()
        t_now = self._refill(ip, now)

        # TODO_2: Nếu t_now < 1 -> allowed = False, status = 429
        #         Ngược lại      -> trừ 1 token (cập nhật self.buckets[ip][0]),
        #                           allowed = True, status = None (đi tiếp Tầng 2)
        allowed, status = None, None
        if allowed is None:
            raise NotImplementedError("TODO_2: điều kiện chặn / trừ token")

        return {
            "source_ip": ip,
            "source_port": port,
            "raw_packet_bytes": raw_packet_bytes,
            "allowed": allowed,
            "status": status,
            "remaining_tokens": round(self.buckets[ip][0], 2),
        }

    def apply_penalty(self, ip: str, now: float = None) -> None:
        """Dynamic Token Penalty: gọi khi mô hình ML kết luận Request độc hại."""
        if now is None:
            now = time.time()
        # TODO_3: Đổ xô token của IP về số âm self.penalty_tokens tại thời điểm now
        # Gợi ý: self.buckets[ip] = [ ..., ... ]
        raise NotImplementedError("TODO_3: phạt âm token")


# ===================== TẦNG 2 – NHÓM 1: HÀNH VI (10s) =====================
class BehaviorTracker:
    """Lưu lịch sử (timestamp, endpoint, status_code) của mỗi IP trong cửa sổ trượt 10s."""

    def __init__(self, window: float = WINDOW_SECONDS):
        self.window = window
        self.history = defaultdict(deque)

    def record(self, ip: str, endpoint: str, status_code: int, now: float) -> None:
        self.history[ip].append((now, endpoint, status_code))
        self._evict(ip, now)

    def _evict(self, ip: str, now: float) -> None:
        """Loại bỏ các bản ghi cũ hơn `window` giây (cửa sổ trượt)."""
        q = self.history[ip]
        while q and now - q[0][0] > self.window:
            q.popleft()

    def extract_group1_behavior_features(self, ip: str, now: float) -> dict:
        self._evict(ip, now)
        q = self.history[ip]
        n = len(q)
        if n == 0:
            return {name: 0.0 for name in FEATURE_NAMES[:6]}

        timestamps = [rec[0] for rec in q]
        endpoints = [rec[1] for rec in q]
        statuses = [rec[2] for rec in q]

        # 1. Số request trong 10s
        req_count_10s = n

        # 2. Khoảng nghỉ trung bình giữa 2 request liên tiếp
        gaps = [timestamps[i] - timestamps[i - 1] for i in range(1, n)]
        mean_inter_arrival = sum(gaps) / len(gaps) if gaps else WINDOW_SECONDS

        # 3. TODO_4: Độ lệch chuẩn khoảng nghỉ  σ = sqrt( (1/m) * Σ (g_i - mean)^2 )
        #    (Người thật: σ cao; Bot: σ ≈ 0). Nếu không có gaps -> 0.0
        std_inter_arrival = None
        if std_inter_arrival is None:
            raise NotImplementedError("TODO_4: std_inter_arrival")

        # 4. TODO_5: Tỉ lệ lỗi 4xx (400 <= status < 500) trên tổng n request
        #    (Làm theo mẫu error_5xx_rate ngay bên dưới)
        error_4xx_rate = None
        if error_4xx_rate is None:
            raise NotImplementedError("TODO_5: error_4xx_rate")

        # 5. Tỉ lệ lỗi 5xx (mẫu tham khảo)
        error_5xx_rate = sum(1 for s in statuses if s >= 500) / n

        # 6. Tỉ lệ số endpoint khác nhau trên tổng số request
        unique_endpoint_ratio = len(set(endpoints)) / n

        return {
            "req_count_10s": req_count_10s,
            "mean_inter_arrival": round(mean_inter_arrival, 4),
            "std_inter_arrival": round(std_inter_arrival, 4),
            "error_4xx_rate": round(error_4xx_rate, 4),
            "error_5xx_rate": round(error_5xx_rate, 4),
            "unique_endpoint_ratio": round(unique_endpoint_ratio, 4),
        }


# ===================== TẦNG 2 – NHÓM 2: NỘI DUNG PAYLOAD =====================
def calculate_shannon_entropy(text: str) -> float:
    """
    Đặc trưng 12: Shannon Entropy  H(X) = - Σ p(c) * log2(p(c))
    Phát hiện Payload bị mã hóa (Base64, Hex, URL-encoding lách luật).
    """
    if not text:
        return 0.0
    n = len(text)
    entropy = 0.0
    for count in Counter(text).values():
        p_c = count / n
        entropy -= p_c * math.log2(p_c)
    return round(entropy, 4)


def extract_group2_payload_features(url: str) -> dict:
    """Trích xuất 6 đặc trưng Nội dung Payload từ URL/Request."""
    url_lower = url.lower()
    url_length = len(url)
    special_char_count = sum(url_lower.count(ch) for ch in SPECIAL_CHARS)
    sql_keyword_count = sum(url_lower.count(kw) for kw in SQL_KEYWORDS)
    xss_keyword_count = sum(url_lower.count(kw) for kw in XSS_KEYWORDS)
    digit_count = sum(1 for c in url if c.isdigit())
    digit_ratio = round(digit_count / url_length, 4) if url_length > 0 else 0.0
    shannon_entropy = calculate_shannon_entropy(url)

    return {
        "url_length": url_length,
        "special_char_count": special_char_count,
        "sql_keyword_count": sql_keyword_count,
        "xss_keyword_count": xss_keyword_count,
        "digit_ratio": digit_ratio,
        "shannon_entropy": shannon_entropy,
    }


# ===================== GỘP VECTOR 12 CHIỀU =====================
def extract_12_features(tracker: BehaviorTracker, ip: str, url: str, now: float) -> list:
    """Trả về vector x ∈ R^12 theo đúng thứ tự FEATURE_NAMES (Hành vi -> Payload)."""
    feats = {}
    feats.update(tracker.extract_group1_behavior_features(ip, now))
    feats.update(extract_group2_payload_features(url))
    return [feats[name] for name in FEATURE_NAMES]


# ===================== KIỂM THỬ =====================
if __name__ == "__main__":
    # --- Kiểm thử Tầng 1: Bot bắn 20 request trong 1 giây ---
    print("=== TẦNG 1: TOKEN BUCKET (capacity=15, r=2) ===")
    try:
        limiter = TokenBucketLimiter()
        t0 = 1000.0
        for i in range(20):
            res = limiter.allow_request("10.0.0.66", now=t0 + i * 0.05)
            print(f" Req {i + 1:2d}: allowed={res['allowed']}, status={res['status']}, "
                  f"tokens={res['remaining_tokens']}")
        limiter.apply_penalty("10.0.0.66", now=t0 + 1)
        print(" Sau penalty, 59s sau:", limiter.allow_request("10.0.0.66", now=t0 + 60))
        print(" Sau penalty, 61s sau:", limiter.allow_request("10.0.0.66", now=t0 + 62))
    except NotImplementedError as e:
        print(" [CHƯA XONG]", e)

    # --- Kiểm thử Nhóm 1: Bot brute-force /login đều tăm tắp, toàn 401 ---
    print("\n=== TẦNG 2 – NHÓM 1: HÀNH VI 10s ===")
    try:
        tracker = BehaviorTracker()
        for i in range(8):
            tracker.record("10.0.0.77", "/login", 401, now=2000.0 + i * 1.0)
        print(" Bot brute-force:", tracker.extract_group1_behavior_features("10.0.0.77", now=2007.0))
    except NotImplementedError as e:
        print(" [CHƯA XONG]", e)

    # --- Kiểm thử Nhóm 2: Payload ---
    print("\n=== TẦNG 2 – NHÓM 2: PAYLOAD ===")
    sample_urls = [
        ("Normal User", "/products?category=laptop&page=1"),
        ("SQL Injection", "/login?user=admin' OR 1=1 -- &pass=123"),
        ("XSS Attack", "/search?q=<script>alert(document.cookie)</script>"),
        ("Obfuscated Payload", "/api?data=%3C%73%63%72%69%70%74%3E%61%6C%65%72%74%28%31%29"),
    ]
    for label, u in sample_urls:
        print(f" [{label}] {extract_group2_payload_features(u)}")
