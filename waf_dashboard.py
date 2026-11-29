import json
import os
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_DIR = os.path.join(BASE_DIR, "dashboard")
PLOTS_DIR = os.path.join(BASE_DIR, "plots")
TARGET_SERVER = "http://127.0.0.1:8000"


# Gửi yêu cầu sang target_web_server và nhận về mã trạng thái + JSON
def forward_to_waf(path: str, sim_ip: str = "127.0.0.1") -> tuple[int, dict]:
    url = f"{TARGET_SERVER}{path}"
    req = urllib.request.Request(url, headers={"X-Simulated-IP": sim_ip})
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


class DashboardHandler(BaseHTTPRequestHandler):
    def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    # Phục vụ file tĩnh (HTML, CSS, JS, ảnh PNG)
    def _serve_file(self, file_path: str, content_type: str) -> None:
        if not os.path.isfile(file_path):
            self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")
            return
        with open(file_path, "rb") as f:
            self._send_bytes(200, content_type, f.read())

    def do_GET(self) -> None:
        if self.path == "/":
            self._serve_file(os.path.join(DASHBOARD_DIR, "index.html"), "text/html; charset=utf-8")
        elif self.path == "/static/style.css":
            self._serve_file(os.path.join(DASHBOARD_DIR, "style.css"), "text/css; charset=utf-8")
        elif self.path == "/static/app.js":
            self._serve_file(os.path.join(DASHBOARD_DIR, "app.js"), "application/javascript; charset=utf-8")
        elif self.path.startswith("/plots/"):
            filename = os.path.basename(self.path)
            self._serve_file(os.path.join(PLOTS_DIR, filename), "image/png")
        elif self.path == "/api/stats":
            try:
                status, data = forward_to_waf("/waf/stats")
                self._send_json(status, data)
            except Exception as exc:
                self._send_json(503, {"error": f"Khong ket noi duoc target_web_server: {exc}"})
        else:
            self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")

    def do_POST(self) -> None:
        if self.path == "/api/reset":
            try:
                status, data = forward_to_waf("/waf/reset")
                self._send_json(status, data)
            except Exception as exc:
                self._send_json(503, {"error": str(exc)})
        elif self.path == "/api/test":
            length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw_body)
            ip = payload.get("ip", "192.168.1.50")
            raw_url = payload.get("url", "/home")
            # Mã hóa ký tự đặc biệt nếu người dùng gõ trực tiếp trên ô nhập
            safe_url = urllib.parse.quote(raw_url, safe="/?=&")
            try:
                status, body = forward_to_waf(safe_url, sim_ip=ip)
                self._send_json(200, {"http_status": status, "response": body})
            except Exception as exc:
                self._send_json(503, {"error": str(exc)})
        else:
            self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")

    def log_message(self, format: str, *args) -> None:
        return


def run_dashboard(host: str = "127.0.0.1", port: int = 8501) -> None:
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"[*] WAF Dashboard dang chay tai http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dang dung Dashboard...")
        server.server_close()


if __name__ == "__main__":
    run_dashboard()
