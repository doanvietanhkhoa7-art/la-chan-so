/* Lá Chắn Số Extension v2.0.0 — Content Script (Cấp 62: Chấm màu rê chuột + Cấp 63: Nhắc dừng nhập Mật khẩu/OTP) */
(() => {
  if (window.__lachansoV2Injected) return;
  window.__lachansoV2Injected = true;

  const hoverCache = new Map();
  const MAX_HOVER_CACHE = 200;
  const HOVER_DEBOUNCE_MS = 180;
  let hoverTimer = null;
  let pageRiskResult = null;
  let bannerShown = false;

  // Bỏ qua chính trang Lá Chắn Số & localhost để tránh tự kiểm tra chính mình
  const SELF_HOSTS = new Set(["localhost", "127.0.0.1", "la-chan-so.onrender.com"]);
  if (SELF_HOSTS.has((window.location.hostname || "").toLowerCase())) return;

  function setHoverCache(key, val) {
    hoverCache.set(key, val);
    if (hoverCache.size > MAX_HOVER_CACHE) {
      const oldest = hoverCache.keys().next().value;
      hoverCache.delete(oldest);
    }
  }

  // ==================== CẤP 62: CHẤM MÀU AN TOÀN KHI RÊ CHUỘT QUA LINK (DEBOUNCE 180ms + LRU 200) ====================
  function createDotBadge(score, verdict, reason) {
    const span = document.createElement("span");
    span.className = "lcs-hover-dot";
    const bg = verdict === "dangerous" ? "#ef4444" : verdict === "suspicious" ? "#f59e0b" : "#10b981";
    const icon = verdict === "dangerous" ? "🔴" : verdict === "suspicious" ? "🟡" : "🟢";
    span.textContent = ` ${icon}`;
    span.title = `Lá Chắn Số: ${score}/100 — ${reason || verdict}`;
    span.style.cssText = `display:inline-block;margin-left:3px;font-size:11px;vertical-align:middle;cursor:help;border-bottom:2px solid ${bg};`;
    return span;
  }

  document.addEventListener(
    "mouseover",
    (e) => {
      const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
      if (!a || a.dataset.lcsChecked === "1") return;
      const href = a.href || "";
      if (!/^https?:\/\//i.test(href)) return;
      try {
        const u = new URL(href);
        if (u.hostname === window.location.hostname || SELF_HOSTS.has(u.hostname.toLowerCase())) return;
      } catch {
        return;
      }

      if (hoverTimer) clearTimeout(hoverTimer);
      hoverTimer = setTimeout(() => {
        if (!a.isConnected || a.dataset.lcsChecked === "1") return;
        a.dataset.lcsChecked = "1";
        const cached = hoverCache.get(href);
        if (cached) {
          a.appendChild(createDotBadge(cached.risk_score, cached.verdict, cached.reason_vi));
          return;
        }
        if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
          chrome.runtime.sendMessage({ type: "QUICK_CHECK", url: href }, (resp) => {
            if (chrome.runtime.lastError || !resp || !resp.ok || !resp.data) return;
            setHoverCache(href, resp.data);
            a.appendChild(createDotBadge(resp.data.risk_score, resp.data.verdict, resp.data.reason_vi));
          });
        }
      }, HOVER_DEBOUNCE_MS);
    },
    { passive: true }
  );

  document.addEventListener(
    "mouseout",
    (e) => {
      if (hoverTimer && e.target && e.target.closest && e.target.closest("a[href]")) {
        clearTimeout(hoverTimer);
        hoverTimer = null;
      }
    },
    { passive: true }
  );

  // ==================== CẤP 63: NHẮC DỪNG KHI NHẬP MẬT KHẨU / OTP VÀO TRANG RỦI RO ====================
  const SENSITIVE_NAME_RE = /(otp|smartotp|password|passwd|pin|cvv|cccd|seed|mnemonic|cardnumber)/i;

  function showStopTypingBanner(riskData) {
    if (bannerShown) return;
    bannerShown = true;
    const bar = document.createElement("div");
    bar.id = "lcs-password-guard-banner";
    bar.setAttribute("role", "alert");
    bar.style.cssText =
      "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#b91c1c;color:#fff;" +
      "padding:14px 18px;font-family:Arial,sans-serif;font-size:15px;font-weight:700;" +
      "display:flex;align-items:center;justify-content:space-between;gap:12px;box-shadow:0 4px 18px rgba(0,0,0,0.45);";
    const msg = document.createElement("span");
    msg.textContent =
      `🛑 DỪNG NHẬP MẬT KHẨU / OTP! Lá Chắn Số phát hiện trang này có rủi ro ${riskData.risk_score}/100 ` +
      `(${riskData.reason_vi || "nghi vấn giả mạo"}). Hãy đóng tab ngay để bảo vệ tài khoản!`;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "Đã hiểu";
    closeBtn.style.cssText =
      "background:#fff;color:#b91c1c;border:none;border-radius:6px;padding:6px 12px;font-weight:800;cursor:pointer;";
    closeBtn.addEventListener("click", () => bar.remove());
    bar.appendChild(msg);
    bar.appendChild(closeBtn);
    document.documentElement.appendChild(bar);
  }

  function isSensitiveInput(el) {
    if (!el || el.tagName !== "INPUT") return false;
    if ((el.type || "").toLowerCase() === "password") return true;
    const sig = `${el.name || ""} ${el.id || ""} ${el.placeholder || ""} ${el.autocomplete || ""}`;
    return SENSITIVE_NAME_RE.test(sig);
  }

  document.addEventListener(
    "focusin",
    (e) => {
      if (!isSensitiveInput(e.target)) return;
      if (pageRiskResult) {
        if (pageRiskResult.risk_score >= 35 || pageRiskResult.verdict !== "safe") {
          showStopTypingBanner(pageRiskResult);
        }
        return;
      }
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "QUICK_CHECK", url: window.location.href }, (resp) => {
          if (chrome.runtime.lastError || !resp || !resp.ok || !resp.data) return;
          pageRiskResult = resp.data;
          if (pageRiskResult.risk_score >= 35 || pageRiskResult.verdict !== "safe") {
            showStopTypingBanner(pageRiskResult);
          }
        });
      }
    },
    true
  );
})();
