/* Lá Chắn Số — Widget Nhúng 1 Dòng Miễn phí Cho Website Trường học & CLB (Shadow DOM Cô lập — Cấp 10) */
(() => {
  if (window.__laChanSoWidgetLoaded) return;
  window.__laChanSoWidgetLoaded = true;

  const currentScript = document.currentScript;
  const apiBase = (
    (currentScript && currentScript.getAttribute("data-api-base")) ||
    window.location.origin
  ).replace(/\/+$/, "");
  const apiKey = (currentScript && currentScript.getAttribute("data-api-key")) || "";

  function mountWidget() {
    if (!document.body || document.getElementById("lachanso-shield-widget-host")) return;
    const host = document.createElement("div");
    host.id = "lachanso-shield-widget-host";
    document.body.appendChild(host);
    const shadow = host.attachShadow({ mode: "open" });

  shadow.innerHTML = `
    <style>
      :host { all: initial; font-family: "Be Vietnam Pro", "Segoe UI", system-ui, -apple-system, sans-serif; }
      *, *::before, *::after { box-sizing: border-box; }
      .fab {
        position: fixed; right: 16px; bottom: 16px; z-index: 2147483000;
        display: inline-flex; align-items: center; gap: 8px;
        max-width: calc(100vw - 32px);
        background: linear-gradient(135deg, #0284c7, #10b981);
        color: #fff; border: none; border-radius: 999px;
        padding: 11px 16px; font-weight: 700; font-size: 13.5px;
        cursor: pointer; box-shadow: 0 12px 30px rgba(2, 132, 199, 0.45);
        transition: transform 0.15s ease;
        white-space: nowrap;
      }
      .fab:hover { transform: translateY(-2px); }
      .panel {
        position: fixed; right: 16px; left: 16px; bottom: 72px; z-index: 2147483000;
        width: auto; max-width: 368px; margin-left: auto;
        background: #0f172a; color: #f1f5f9;
        border: 1px solid rgba(56, 189, 248, 0.45); border-radius: 16px;
        box-shadow: 0 22px 55px rgba(0, 0, 0, 0.6);
        padding: 16px; display: none;
      }
      .panel.open { display: block; }
      .hdr { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; }
      .title { font-weight: 800; font-size: 14px; color: #38bdf8; }
      .close {
        background: transparent; border: none; color: #94a3b8;
        font-size: 20px; line-height: 1; padding: 2px 6px; cursor: pointer;
      }
      .close:hover { color: #f8fafc; }
      .desc { font-size: 12.5px; color: #94a3b8; margin: 0 0 10px; line-height: 1.5; }
      .row { display: flex; gap: 6px; }
      input {
        flex: 1; min-width: 0; padding: 9px 10px; border-radius: 8px;
        border: 1px solid #334155; background: #070d19; color: #f8fafc;
        font-size: 13px; outline: none; font-family: inherit;
      }
      input:focus { border-color: #38bdf8; }
      .btn {
        padding: 9px 14px; border-radius: 8px; border: none; flex-shrink: 0;
        background: #0ea5e9; color: #fff; font-weight: 700; font-size: 13px;
        cursor: pointer; font-family: inherit;
      }
      .btn:disabled { opacity: 0.65; cursor: not-allowed; }
      .res {
        margin-top: 12px; padding: 10px 12px; border-radius: 10px;
        font-size: 12.5px; display: none; line-height: 1.5; word-break: break-word;
      }
      .res.show { display: block; }
      .res.safe { background: rgba(16,185,129,0.16); border: 1px solid #10b981; color: #d1fae5; }
      .res.suspicious { background: rgba(245,158,11,0.16); border: 1px solid #f59e0b; color: #fef3c7; }
      .res.dangerous { background: rgba(239,68,68,0.18); border: 1px solid #ef4444; color: #fee2e2; }
      .res-head { font-weight: 800; margin-bottom: 4px; }
      .deep-link { display: inline-block; margin-top: 8px; color: #7dd3fc; font-weight: 700; text-decoration: none; font-size: 12px; }
      .deep-link:hover { text-decoration: underline; }
      .foot { margin-top: 10px; font-size: 11px; color: #64748b; text-align: right; }
    </style>
    <button class="fab" id="lcsFab" type="button">🛡️ Kiểm tra Link · Lá Chắn Số</button>
    <div class="panel" id="lcsPanel" role="dialog" aria-label="Kiểm tra đường link Lá Chắn Số">
      <div class="hdr">
        <span class="title">🛡️ Lá Chắn Số — Bảo vệ Trường học</span>
        <button class="close" id="lcsClose" type="button" aria-label="Đóng">×</button>
      </div>
      <p class="desc">Dán bất kỳ đường link nào bạn vừa nhận để AI 5 Tầng kiểm tra siêu tốc trước khi bấm:</p>
      <form class="row" id="lcsForm" novalidate>
        <input id="lcsInput" type="text" placeholder="https://..." aria-label="Đường link cần kiểm tra" />
        <button class="btn" id="lcsSubmit" type="submit">Quét</button>
      </form>
      <div class="res" id="lcsRes"></div>
      <div class="foot">Hỗ trợ miễn phí bởi dự án STEM ViSEF 2027 — Lá Chắn Số</div>
    </div>
  `;

  const fab = shadow.getElementById("lcsFab");
  const panel = shadow.getElementById("lcsPanel");
  const closeBtn = shadow.getElementById("lcsClose");
  const form = shadow.getElementById("lcsForm");
  const input = shadow.getElementById("lcsInput");
  const resBox = shadow.getElementById("lcsRes");
  const submitBtn = shadow.getElementById("lcsSubmit");

  fab.addEventListener("click", () => {
    panel.classList.toggle("open");
    if (panel.classList.contains("open")) input.focus();
  });
  closeBtn.addEventListener("click", () => panel.classList.remove("open"));

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = input.value.trim();
    if (!url) {
      resBox.className = "res show suspicious";
      resBox.textContent = "Vui lòng dán đường link cần kiểm tra vào ô phía trên.";
      input.focus();
      return;
    }
    submitBtn.disabled = true;
    submitBtn.textContent = "...";
    resBox.className = "res";
    try {
      const headers = { "Content-Type": "application/json" };
      if (apiKey) headers["X-API-Key"] = apiKey;
      const resp = await fetch(`${apiBase}/api/v1/quick-check`, {
        method: "POST",
        headers,
        body: JSON.stringify({ url })
      });
      let data = {};
      try { data = await resp.json(); } catch { /* ignore */ }
      if (!resp.ok) {
        const msg = (data.detail && data.detail.message) || (typeof data.detail === "string" ? data.detail : "") || "Đường link không hợp lệ hoặc bị chặn SSRF.";
        resBox.className = "res show dangerous";
        resBox.textContent = msg;
      } else {
        resBox.className = `res show ${data.verdict}`;
        resBox.innerHTML = "";
        const h = document.createElement("div");
        h.className = "res-head";
        h.textContent = `${data.verdict_label} (${data.risk_score}/100 · ${data.latency_ms} ms)`;
        const p = document.createElement("div");
        p.textContent = data.reason_vi;
        const a = document.createElement("a");
        a.className = "deep-link";
        a.href = `${apiBase}/?scan=${encodeURIComponent(url)}`;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = "Mở báo cáo đầy đủ 5 Tầng + Xem trước Hộp cát →";
        resBox.appendChild(h);
        resBox.appendChild(p);
        resBox.appendChild(a);
      }
    } catch {
      resBox.className = "res show suspicious";
      resBox.textContent = "Không kết nối được tới máy chủ Lá Chắn Số (nếu dùng bản Cloud miễn phí, máy chủ có thể đang khởi động trong ~20 giây — hãy bấm Quét lại).";
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Quét";
    }
  });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountWidget, { once: true });
  } else {
    mountWidget();
  }
})();
