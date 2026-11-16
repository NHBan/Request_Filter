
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

    