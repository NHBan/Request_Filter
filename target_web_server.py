import json
import os
import pickle
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from feature_extractor import (
    FEATURE_NAMES,
    BehaviorTracker,
    TokenBucketLimiter,
    extract_12_features,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RF_MODEL_PATH = os.path.join(BASE_DIR, "saved_models", "random_forest.pkl")

with open(RF_MODEL_PATH, "rb") as f:
    rf_model = pickle.load(f)

# Khởi tạo bộ gác 2 tầng dùng chung cho toàn bộ Server (kèm Lock chống xung đột luồng)
state_lock = threading.Lock()
limiter = TokenBucketLimiter(capacity=15, refill_rate=2.0, penalty_tokens=-120)
tracker = BehaviorTracker()
recent_logs = deque(maxlen=200)
counters = {
    "total_requests": 0,
    "allowed_2xx_4xx": 0,
    "blocked_tier1_429": 0,
    "blocked_tier2_403": 0,
}


def simulate_backend(path: str, query_params: dict) -> tuple[int, dict]:
    if path == "/home":
        return 200, {"page": "home", "message": "Chao mung den voi trang chu!"}
    if path == "/products":
        cat = query_params.get("category", ["all"])[0]
        return 200, {"page": "products", "category": cat, "items": ["Laptop", "Phone"]}
    if path == "/login":
        user = query_params.get("user", [""])[0]
        pwd = query_params.get("pass", [""])[0]
        if user == "student" and pwd == "123456":
            return 200, {"page": "login", "message": "Dang nhap thanh cong!"}
        return 401, {"page": "login", "error": "Sai tai khoan hoac mat khau!"}
    if path == "/search":
        q = query_params.get("q", [""])[0]
        return 200, {"page": "search", "query": q, "results": []}
    return 404, {"error": f"Khong tim thay duong dan {path}"}


def inspect_and_route(ip: str, port: int, full_url: str, path: str, query_params: dict, raw_bytes: int) -> tuple[int, dict]:
    now = time.time()

    with state_lock:
        counters["total_requests"] += 1

        # token buget
        t1 = limiter.allow_request(ip, port=port, raw_packet_bytes=raw_bytes, now=now)
        if not t1["allowed"]:
            counters["blocked_tier1_429"] += 1
            append_log(ip, full_url, 429, "tier1_token_bucket", None, t1["remaining_tokens"])
            return 429, {
                "error": "Too Many Requests",
                "layer": "tier1_token_bucket",
                "remaining_tokens": t1["remaining_tokens"],
            }

        #trích xuất 12 đặc trưng
        features = extract_12_features(tracker, ip, full_url, now)
        # Xử lý Cold-start: IP mới chưa có lịch sử (req_count_10s == 0) -> gán hành vi trung tính, giữ nguyên 6 đặc trưng Payload
        if features[0] == 0:
            features[:6] = [1, 10.0, 1.0, 0.0, 0.0, 1.0]
        mal_prob = float(rf_model.predict_proba([features])[0][1])

        # điểm nghi ngờ lớn hơn 0.5 => phạt
        if mal_prob >= 0.5:
            limiter.apply_penalty(ip, now=now)
            counters["blocked_tier2_403"] += 1
            remaining = limiter.buckets[ip][0]
            append_log(ip, full_url, 403, "tier2_random_forest", mal_prob, remaining)
            return 403, {
                "error": "Forbidden - Malicious Request Detected",
                "layer": "tier2_random_forest",
                "mal_prob": round(mal_prob, 4),
                "remaining_tokens": round(remaining, 2),
            }

        # đưa vòa backend
        status_code, body = simulate_backend(path, query_params)
        tracker.record(ip, path, status_code, now)
        counters["allowed_2xx_4xx"] += 1
        append_log(ip, full_url, status_code, "backend", mal_prob, t1["remaining_tokens"])
        return status_code, body


def append_log(ip: str, full_url: str, status_code: int, layer: str, mal_prob: float | None, remaining_tokens: float) -> None:

    recent_logs.appendleft({
        "timestamp": round(time.time(), 2),
        "ip": ip,
        "url": full_url,
        "status": status_code,
        "layer": layer,
        "mal_prob": round(mal_prob, 4) if mal_prob is not None else None,
        "remaining_tokens": round(remaining_tokens, 2),
    })


class WAFRequestHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # Endpoint nội bộ phục vụ Dashboard đọc thống kê (không qua bộ lọc WAF)
        if path == "/waf/stats":
            with state_lock:
                snapshot = {
                    "counters": dict(counters),
                    "buckets": {
                        ip: {"tokens": round(vals[0], 2), "last_seen": round(vals[1], 2)}
                        for ip, vals in limiter.buckets.items()
                    },
                    "recent_logs": list(recent_logs),
                    "feature_names": FEATURE_NAMES,
                }
            self._send_json(200, snapshot)
            return

        if path == "/waf/reset":
            with state_lock:
                limiter.buckets.clear()
                tracker.history.clear()
                recent_logs.clear()
                for k in counters:
                    counters[k] = 0
            self._send_json(200, {"message": "Da reset trang thai WAF!"})
            return

        # Hỗ trợ header X-Simulated-IP để traffic_simulator giả lập nhiều IP từ localhost
        client_ip = self.headers.get("X-Simulated-IP") or self.client_address[0]
        client_port = self.client_address[1]
        raw_bytes = len(self.path.encode("utf-8")) + len(str(self.headers).encode("utf-8"))
        query_params = parse_qs(parsed.query)

        status_code, body = inspect_and_route(
            ip=client_ip,
            port=client_port,
            full_url=self.path,
            path=path,
            query_params=query_params,
            raw_bytes=raw_bytes,
        )
        self._send_json(status_code, body)

    def log_message(self, format: str, *args) -> None:
        # Tắt log mặc định của BaseHTTPRequestHandler để console gọn hơn
        return


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    server = ThreadingHTTPServer((host, port), WAFRequestHandler)
    print(f"[*] Target Web Server + WAF 2 Tang (Random Forest) dang chay tai http://{host}:{port}")
    print("[*] Endpoints: /home, /products, /login, /search | Stats: /waf/stats")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dang dung server...")
        server.server_close()


if __name__ == "__main__":
    run_server()
