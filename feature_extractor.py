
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
        if now is None:
            now = time.time() #truyền giả lập time
        t_now = self._refill(ip, now)
        if(t_now<1):
            allowed=False;
            status=429;
        else:
            allowed=True;
            status=None;
            #t_now-=1;
            self.buckets[ip][0]-=1;
        return {
            "source_ip": ip,
            "source_port": port,
            "raw_packet_bytes": raw_packet_bytes,
            "allowed": allowed,
            "status": status,
            "remaining_tokens": round(self.buckets[ip][0], 2),
        }
    def apply_penalty(self, ip: str, now: float = None) -> None:
        if now is None:
            now = time.time()
        self.buckets[ip]=[self.penalty_tokens,now]

class BehaviorTracker:
    #Lưu lịch sử (timestamp:thời gian thực thi , endpoint: đường dẫn, status_code) của mỗi ip trong khoang 10s.

    def __init__(self, window: float = WINDOW_SECONDS):
        self.window = window
        self.history = defaultdict(deque)

    def record(self, ip: str, endpoint: str, status_code: int, now: float) -> None:
        self.history[ip].append((now, endpoint, status_code)) # list của list
        self._evict(ip, now)

    def _evict(self, ip: str, now: float) -> None:
        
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

        #  Số request trong 10s
        req_count_10s = n

        #  Khoảng nghỉ trung bình giữa 2 request liên tiếp
        gaps = [timestamps[i] - timestamps[i - 1] for i in range(1, n)]
        mean_inter_arrival = sum(gaps) / len(gaps) if gaps else WINDOW_SECONDS

        # Độ lệch chuẩn khoảng nghỉ  σ = sqrt( (1/m) * Σ (g_i - mean)^2 )
        if not gaps:
            std_inter_arrival=0.0
        else:
            variance =(1/len(gaps))*sum((g-mean_inter_arrival)**2 for g in gaps)
            std_inter_arrival=math.sqrt(variance)
        #Tỉ lệ lỗi 4xx trên tổng n request
        error_4xx_rate = sum(1 for s in statuses if (s>=400 and s<500))/n


        # Tỉ lệ lỗi 5xx 
        error_5xx_rate = sum(1 for s in statuses if s >= 500) / n

        # Tỉ lệ số endpoint khác nhau trên tổng số request
        unique_endpoint_ratio = len(set(endpoints)) / n

        return {
            "req_count_10s": req_count_10s,
            "mean_inter_arrival": round(mean_inter_arrival, 4),
            "std_inter_arrival": round(std_inter_arrival, 4),
            "error_4xx_rate": round(error_4xx_rate, 4),
            "error_5xx_rate": round(error_5xx_rate, 4),
            "unique_endpoint_ratio": round(unique_endpoint_ratio, 4),
        }
        
#Kiểm soát nội dung payload
def calculate_shannon_entropy(text: str) -> float:
    """
    Shannon Entropy  H(X) = - Σ p(c) * log2(p(c))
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
    # đưa ra 6 nội dung về nội dung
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
def extract_12_features(tracker: BehaviorTracker, ip: str, url: str, now: float) -> list:
    feats = {}
    feats.update(tracker.extract_group1_behavior_features(ip, now))
    feats.update(extract_group2_payload_features(url))
    return [feats[name] for name in FEATURE_NAMES]