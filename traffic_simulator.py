import argparse
import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request

# Địa chỉ mặc định của máy chủ web
DEFAULT_BASE_URL = "http://127.0.0.1:8000"


# Gửi 1 yêu cầu (GET mặc định, hoặc POST nếu có post_data) tới máy chủ
def send_request(
    base_url: str,
    path_and_query: str,
    sim_ip: str,
    post_data: dict | str | None = None,
    as_json: bool = False,
) -> tuple[int, dict]:
    url = f"{base_url}{path_and_query}"
    headers = {"X-Simulated-IP": sim_ip}
    raw_data = None

    if post_data is not None:
        if as_json:
            raw_data = json.dumps(post_data).encode("utf-8")
            headers["Content-Type"] = "application/json"
        else:
            body_str = urllib.parse.urlencode(post_data) if isinstance(post_data, dict) else str(post_data)
            raw_data = body_str.encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

    # Gắn thêm địa chỉ IP giả để máy chủ phân biệt từng người dùng
    req = urllib.request.Request(url, data=raw_data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body
    except urllib.error.HTTPError as e:
        # Đọc nội dung trả về khi máy chủ báo lỗi hoặc chặn
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"raw": raw}
        return e.code, body


# Kịch bản 1: Người dùng thật xem trang với thời gian nghỉ ngẫu nhiên
def run_normal_user(base_url: str, ip: str = "192.168.1.10", count: int = 6) -> None:
    print(f"\n USER THAT ({ip}) ")
    paths = [
        "/home",
        "/products?category=laptop",
        "/products?category=mouse",
        "/search?q=ban+phim+co",
        "/products?category=monitor",
        "/home",
    ]
    for i in range(count):
        target = paths[i % len(paths)]
        status, body = send_request(base_url, target, ip)
        print(f"  [{i+1:02d}] GET {target:<32} -> {status} | {body.get('message', body.get('page', body))}")
        # Nghỉ ngẫu nhiên từ 0.5 đến 1.5 giây giống người thật
        time.sleep(random.uniform(0.5, 1.5))


# Kịch bản 2A: Máy tự động gửi cực nhanh để kiểm tra lớp chặn tốc độ
def run_spam_flood(base_url: str, ip: str = "10.0.0.66", count: int = 20) -> None:
    print(f"\n BOT SPAM TOC DO CAO ({ip})")
    for i in range(count):
        status, body = send_request(base_url, "/home", ip)
        layer = body.get("layer", "backend")
        rem = body.get("remaining_tokens", "-")
        print(f"  [{i+1:02d}] GET /home -> {status} | layer={layer} | tokens={rem}")
        # Gửi liên tục mỗi 0.05 giây cho cạn lượt cho phép
        time.sleep(0.05)


# Kịch bản 2B: Máy tự động dò mật khẩu đều đặn từng nhịp chậm
def run_bruteforce_bot(base_url: str, ip: str = "10.0.0.77", count: int = 10) -> None:
    print(f"\n===  BOT BRUTE-FORCE LOW-AND-SLOW ({ip}) ")
    for i in range(count):
        target = f"/login?user=admin&pass=guess{i}"
        status, body = send_request(base_url, target, ip)
        print(f"  [{i+1:02d}] GET {target:<32} -> {status} | {body}")
        # Nghỉ đều đặn 0.7 giây để tránh bị chặn ở cửa ngoài
        time.sleep(0.7)


# Kịch bản 3: Gửi đường dẫn chứa mã độc để kiểm tra lớp AI phát hiện
def run_hacker_payloads(base_url: str, ip: str = "10.0.0.99") -> None:
    print(f"     HACKER SQLi / XSS ({ip})")
    # Mã hóa ký tự đặc biệt để gửi hợp lệ qua đường dẫn web
    payloads = [
        "/login?user=" + urllib.parse.quote("admin' OR 1=1 --"),
        "/search?q=" + urllib.parse.quote("<script>alert(document.cookie)</script>"),
        "/products?category=" + urllib.parse.quote("1 UNION SELECT username, password FROM users"),
    ]
    for i, target in enumerate(payloads, 1):
        status, body = send_request(base_url, target, ip)
        print(f"  [{i:02d}] GET {target[:42]:<42} -> {status} | {body}")
        time.sleep(0.3)


# Kịch bản 4: Gửi dữ liệu qua POST (Form & JSON) gồm cả người dùng thật và mã độc giấu trong body
def run_post_demo(base_url: str, ip_normal: str = "192.168.1.20", ip_attacker: str = "10.0.0.105") -> None:
    print(f"\n===  KIEM TRA POST REQUEST (Form & JSON) ===")
    status, body = send_request(
        base_url,
        "/login",
        ip_normal,
        post_data={"user": "student", "pass": "123456"},
    )
    print(f"  [01] POST /login (User that - Form) -> {status} | {body}")
    time.sleep(0.3)

    post_attacks = [
        ("/login", {"user": "admin' OR 1=1 --", "pass": "123"}, False, "SQLi trong Form body"),
        ("/search", {"q": "<script>alert(document.cookie)</script>"}, True, "XSS trong JSON body"),
    ]
    for i, (target, payload, use_json, desc) in enumerate(post_attacks, 2):
        status, body = send_request(base_url, target, ip_attacker, post_data=payload, as_json=use_json)
        print(f"  [{i:02d}] POST {target:<10} ({desc}) -> {status} | {body}")
        time.sleep(0.3)


# Đọc lựa chọn từ dòng lệnh và chạy các kịch bản tương ứng
def main() -> None:
    parser = argparse.ArgumentParser(description="Tool gia lap luu luong Request cho WAF 2 tang")
    parser.add_argument("--url", default=DEFAULT_BASE_URL, help="Dia chi Target Web Server")
    parser.add_argument(
        "--mode",
        choices=["normal", "spam", "bruteforce", "hacker", "post", "all"],
        default="all",
        help="Chon kich ban ban request",
    )
    parser.add_argument("--reset", action="store_true", help="Reset trang thai WAF truoc khi chay")
    args = parser.parse_args()

    # Xóa sạch dữ liệu cũ trên máy chủ nếu có cờ --reset
    if args.reset:
        status, body = send_request(args.url, "/waf/reset", "127.0.0.1")
        print(f"[*] Reset WAF ({status}): {body}")

    if args.mode in ("normal", "all"):
        run_normal_user(args.url)
    if args.mode in ("spam", "all"):
        run_spam_flood(args.url)
    if args.mode in ("bruteforce", "all"):
        run_bruteforce_bot(args.url)
    if args.mode in ("hacker", "all"):
        run_hacker_payloads(args.url)
    if args.mode in ("post", "all"):
        run_post_demo(args.url)


if __name__ == "__main__":
    main()
