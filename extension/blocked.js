(() => {
  const DEFAULT_API_BASE = "https://la-chan-so.onrender.com";
  const qs = new URLSearchParams(window.location.search);
  const rawTarget = (qs.get("target") || "").trim();
  const target = /^https?:\/\//i.test(rawTarget) ? rawTarget : "";
  const defanged = qs.get("defanged") || target;
  const score = qs.get("score") || "85";
  const reason = qs.get("reason") || "Phát hiện giả mạo thương hiệu hoặc dấu hiệu lừa đảo nguy hiểm cao.";
  const rawApi = (qs.get("api") || DEFAULT_API_BASE).trim().replace(/\/+$/, "");
  const apiBase = /^https?:\/\/[^/\s]+/i.test(rawApi) ? rawApi : DEFAULT_API_BASE;

  document.getElementById("scoreTag").textContent = `LÁ CHẮN SỐ — ĐIỂM RỦI RO ${score}/100`;
  document.getElementById("defangedUrl").textContent = `Đích đến đã chặn (Defanged): ${defanged}`;
  document.getElementById("reasonText").textContent = reason;

  document.getElementById("backBtn").addEventListener("click", () => {
    if (window.history.length > 1) window.history.back();
    else window.location.href = "about:blank";
  });

  document.getElementById("sandboxBtn").addEventListener("click", () => {
    window.location.href = target ? `${apiBase}/?scan=${encodeURIComponent(target)}` : apiBase;
  });

  document.getElementById("bypassBtn").addEventListener("click", () => {
    if (!target || !/^https?:\/\//i.test(target)) return;
    chrome.runtime.sendMessage({ type: "ALLOW_ONCE", url: target }, () => {
      window.location.href = target;
    });
  });
})();
