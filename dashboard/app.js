// Lấy số liệu mới nhất từ máy chủ trung gian và cập nhật giao diện
async function refreshStats() {
  const statusBadge = document.getElementById("server-status");
  try {
    const res = await fetch("/api/stats");
    if (!res.ok) throw new Error("Khong ket noi duoc server");
    const data = await res.json();

    statusBadge.textContent = "Đang hoạt động";
    statusBadge.className = "badge badge-ok";

    // Cập nhật 4 thẻ đếm tổng quan
    const c = data.counters || {};
    document.getElementById("stat-total").textContent = c.total_requests ?? 0;
    document.getElementById("stat-allowed").textContent = c.allowed_2xx_4xx ?? 0;
    document.getElementById("stat-tier1").textContent = c.blocked_tier1_429 ?? 0;
    document.getElementById("stat-tier2").textContent = c.blocked_tier2_403 ?? 0;

    renderBuckets(data.buckets || {});
    renderLogs(data.recent_logs || []);
  } catch (err) {
    statusBadge.textContent = "Mất kết nối tới Server (8000)";
    statusBadge.className = "badge badge-red";
  }
}

// Vẽ thanh tiến trình số token còn lại của từng IP
function renderBuckets(buckets) {
  const container = document.getElementById("buckets-list");
  const entries = Object.entries(buckets);
  if (entries.length === 0) {
    container.innerHTML = '<p class="empty-note">Chưa có IP nào gửi yêu cầu.</p>';
    return;
  }

  container.innerHTML = entries
    .map(([ip, info]) => {
      const tokens = info.tokens;
      const pct = Math.max(0, Math.min(100, (tokens / 15) * 100));
      let fillClass = "fill-ok";
      let note = `${tokens} / 15`;

      if (tokens < 0) {
        fillClass = "fill-penalty";
        note = `${tokens} (Đang bị phạt khóa)`;
      } else if (tokens < 5) {
        fillClass = "fill-low";
      }

      return `
        <div class="bucket-item">
          <div class="bucket-head">
            <strong>${escapeHtml(ip)}</strong>
            <span>${escapeHtml(note)}</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill ${fillClass}" style="width: ${tokens < 0 ? 100 : pct}%"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

// Hiển thị bảng nhật ký các yêu cầu gần đây
function renderLogs(logs) {
  const tbody = document.getElementById("logs-body");
  if (logs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-note">Chưa có dữ liệu.</td></tr>';
    return;
  }

  tbody.innerHTML = logs
    .slice(0, 30)
    .map((row) => {
      const timeStr = new Date(row.timestamp * 1000).toLocaleTimeString("vi-VN");
      const badgeClass =
        row.status === 403 ? "badge-red" : row.status === 429 ? "badge-amber" : "badge-ok";
      const probText = row.mal_prob !== null ? `${(row.mal_prob * 100).toFixed(1)}%` : "-";

      return `
        <tr>
          <td>${timeStr}</td>
          <td>${escapeHtml(row.ip)}</td>
          <td class="url-cell" title="${escapeHtml(row.url)}">${escapeHtml(row.url)}</td>
          <td><span class="badge ${badgeClass}">${row.status}</span></td>
          <td>${escapeHtml(row.layer)}</td>
          <td>${probText}</td>
          <td>${row.remaining_tokens}</td>
        </tr>
      `;
    })
    .join("");
}

// Tránh lỗi hiển thị khi URL có chứa ký tự HTML như <script>
function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// Gắn sự kiện cho các nút mẫu test nhanh
document.querySelectorAll(".chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("test-url").value = btn.dataset.url;
  });
});

// Gửi yêu cầu kiểm tra trực tiếp lên server
document.getElementById("test-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ip = document.getElementById("test-ip").value.trim();
  const url = document.getElementById("test-url").value.trim();
  const resultBox = document.getElementById("test-result");

  resultBox.textContent = "Đang gửi...";
  try {
    const res = await fetch("/api/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, url }),
    });
    const data = await res.json();
    resultBox.textContent = JSON.stringify(data, null, 2);
    refreshStats();
  } catch (err) {
    resultBox.textContent = "Lỗi khi gửi kiểm tra: " + err.message;
  }
});

// Xóa dữ liệu thống kê hiện tại trên WAF
document.getElementById("btn-reset").addEventListener("click", async () => {
  await fetch("/api/reset", { method: "POST" });
  refreshStats();
});

// Tự động làm mới dữ liệu mỗi 1.5 giây
refreshStats();
setInterval(refreshStats, 1500);
