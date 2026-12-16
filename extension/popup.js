(async () => {
  const DEFAULT_API_BASE = "https://la-chan-so.onrender.com";
  const verdictText = document.getElementById("verdictText");
  const scoreVal = document.getElementById("scoreVal");
  const tabUrlEl = document.getElementById("tabUrl");
  const reasonText = document.getElementById("reasonText");
  const deepScanBtn = document.getElementById("deepScanBtn");
  const realtimeToggle = document.getElementById("realtimeToggle");
  const apiBaseInput = document.getElementById("apiBaseInput");
  const saveCfgBtn = document.getElementById("saveCfgBtn");
  const statusPill = document.getElementById("statusPill");

  function safeHttpBase(raw) {
    const s = String(raw || "").trim().replace(/\/+$/, "");
    return /^https?:\/\/[^/\s]+/i.test(s) ? s : DEFAULT_API_BASE;
  }

  const cfg = await chrome.storage.local.get({
    apiBase: DEFAULT_API_BASE,
    realtimeEnabled: true
  });
  realtimeToggle.checked = Boolean(cfg.realtimeEnabled);
  apiBaseInput.value = safeHttpBase(cfg.apiBase);
  statusPill.textContent = cfg.realtimeEnabled ? "Đang bảo vệ" : "Đang tạm tắt";

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const currentUrl = tab && tab.url ? tab.url : "";
  tabUrlEl.textContent = currentUrl || "Không có trang web công khai";

  if (!/^https?:\/\//i.test(currentUrl)) {
    verdictText.textContent = "Trang nội bộ trình duyệt";
    scoreVal.textContent = "OK";
    reasonText.textContent = "Lá Chắn Số chỉ quét các địa chỉ website HTTP/HTTPS công khai.";
  } else {
    chrome.runtime.sendMessage({ type: "QUICK_CHECK", url: currentUrl }, (resp) => {
      if (!resp || !resp.ok || !resp.data) {
        verdictText.textContent = "Chưa kết nối được API";
        scoreVal.textContent = "?";
        scoreVal.className = "score suspicious";
        reasonText.textContent = "Máy chủ Lá Chắn Số có thể đang khởi động (Cloud Free ~20s) hoặc chưa chạy tại địa chỉ API bên dưới.";
        return;
      }
      const d = resp.data;
      scoreVal.textContent = String(d.risk_score);
      scoreVal.className = `score ${d.verdict}`;
      verdictText.textContent = d.verdict_label;
      reasonText.textContent = d.reason_vi;
    });
  }

  deepScanBtn.addEventListener("click", () => {
    const base = safeHttpBase(apiBaseInput.value);
    const target = /^https?:\/\//i.test(currentUrl) ? `${base}/?scan=${encodeURIComponent(currentUrl)}` : base;
    chrome.tabs.create({ url: target });
  });

  saveCfgBtn.addEventListener("click", async () => {
    const raw = (apiBaseInput.value || "").trim();
    if (raw && !/^https?:\/\/[^/\s]+/i.test(raw)) {
      saveCfgBtn.textContent = "Địa chỉ phải bắt đầu bằng http:// hoặc https://";
      setTimeout(() => (saveCfgBtn.textContent = "Lưu cấu hình"), 2200);
      return;
    }
    const apiBase = safeHttpBase(raw);
    apiBaseInput.value = apiBase;
    await chrome.storage.local.set({ apiBase, realtimeEnabled: realtimeToggle.checked });
    statusPill.textContent = realtimeToggle.checked ? "Đang bảo vệ" : "Đang tạm tắt";
    saveCfgBtn.textContent = "Đã lưu cấu hình ✓";
    setTimeout(() => (saveCfgBtn.textContent = "Lưu cấu hình"), 1500);
  });
})();
