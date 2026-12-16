/* Lá Chắn Số — Chrome / Edge Extension Background Service Worker (Manifest V3 — v1.5.0) */
const DEFAULT_API_BASE = "https://la-chan-so.onrender.com";
const CACHE_TTL_MS = 5 * 60 * 1000;
const ALLOW_ONCE_TTL_MS = 15 * 60 * 1000;
const QUICK_CHECK_TIMEOUT_MS = 6000;
const quickCache = new Map();
const allowedOnceMemory = new Map();

function sanitizeHttpBase(raw) {
  const s = String(raw || "").trim().replace(/\/+$/, "");
  if (/^https?:\/\/[^/\s]+/i.test(s)) return s;
  return DEFAULT_API_BASE;
}

async function getConfig() {
  const data = await chrome.storage.local.get({
    apiBase: DEFAULT_API_BASE,
    realtimeEnabled: true,
    blockThreshold: 72
  });
  data.apiBase = sanitizeHttpBase(data.apiBase);
  return data;
}

async function isAllowedOnce(urlStr) {
  const now = Date.now();
  const memExp = allowedOnceMemory.get(urlStr);
  if (memExp && memExp > now) return true;
  if (chrome.storage && chrome.storage.session) {
    try {
      const store = await chrome.storage.session.get({ allowedOnceMap: {} });
      const map = store.allowedOnceMap || {};
      if (map[urlStr] && map[urlStr] > now) {
        allowedOnceMemory.set(urlStr, map[urlStr]);
        return true;
      }
    } catch { /* ignore */ }
  }
  return false;
}

async function markAllowedOnce(urlStr) {
  const exp = Date.now() + ALLOW_ONCE_TTL_MS;
  allowedOnceMemory.set(urlStr, exp);
  if (chrome.storage && chrome.storage.session) {
    try {
      const store = await chrome.storage.session.get({ allowedOnceMap: {} });
      const map = store.allowedOnceMap || {};
      const now = Date.now();
      for (const k of Object.keys(map)) {
        if (map[k] <= now) delete map[k];
      }
      map[urlStr] = exp;
      await chrome.storage.session.set({ allowedOnceMap: map });
    } catch { /* ignore */ }
  }
}

function isInspectableUrl(urlStr, apiBase) {
  if (!urlStr) return false;
  if (!urlStr.startsWith("http://") && !urlStr.startsWith("https://")) return false;
  try {
    const u = new URL(urlStr);
    const h = u.hostname.toLowerCase();
    // Không tự chặn trang localhost/127.0.0.1 hoặc chính máy chủ API Lá Chắn Số (chống vòng lặp tự chặn!)
    if (h === "127.0.0.1" || h === "localhost" || h.endsWith(".local")) return false;
    if (apiBase) {
      try {
        const apiHost = new URL(apiBase).hostname.toLowerCase();
        if (apiHost && h === apiHost) return false;
      } catch { /* ignore */ }
    }
    return true;
  } catch {
    return false;
  }
}

async function quickCheckUrl(targetUrl) {
  const now = Date.now();
  const cached = quickCache.get(targetUrl);
  if (cached && now - cached.ts < CACHE_TTL_MS) {
    return cached.data;
  }

  const cfg = await getConfig();
  const apiUrl = `${cfg.apiBase}/api/v1/quick-check`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), QUICK_CHECK_TIMEOUT_MS);

  try {
    const resp = await fetch(apiUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
      signal: controller.signal
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    quickCache.set(targetUrl, { ts: now, data });
    if (quickCache.size > 300) {
      const oldestKey = quickCache.keys().next().value;
      quickCache.delete(oldestKey);
    }
    return data;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// 1. Tạo menu chuột phải kiểm tra nhanh mọi đường link trên Zalo Web, Facebook, Gmail
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "lachanso-check-link",
      title: "Kiểm tra nhanh bằng Lá Chắn Số AI",
      contexts: ["link"]
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId === "lachanso-check-link" && info.linkUrl && /^https?:\/\//i.test(info.linkUrl)) {
    const cfg = await getConfig();
    const webUrl = `${cfg.apiBase}/?scan=${encodeURIComponent(info.linkUrl)}`;
    chrome.tabs.create({ url: webUrl });
  }
});

// 2. Bảo vệ thời gian thực khi người dùng mở trang web mới (chống tự chặn & lưu Allow-Once qua session storage)
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const url = changeInfo.url || (changeInfo.status === "loading" ? tab.url : null);
  const cfg = await getConfig();
  if (!url || !isInspectableUrl(url, cfg.apiBase)) return;
  if (!cfg.realtimeEnabled) return;
  if (await isAllowedOnce(url)) return;

  const result = await quickCheckUrl(url);
  if (!result) return;

  // Cập nhật huy hiệu màu trên biểu tượng Extension
  const score = Number(result.risk_score || 0);
  const badgeColor = score >= 61 ? "#ef4444" : score >= 26 ? "#f59e0b" : "#10b981";
  chrome.action.setBadgeText({ tabId, text: String(score) }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor }).catch(() => {});

  if (score >= Number(cfg.blockThreshold || 72)) {
    const blockedUrl =
      chrome.runtime.getURL("blocked.html") +
      `?target=${encodeURIComponent(url)}` +
      `&defanged=${encodeURIComponent(result.defanged_url || url)}` +
      `&score=${encodeURIComponent(String(score))}` +
      `&reason=${encodeURIComponent(result.reason_vi || "Phát hiện nguy cơ lừa đảo cao")}` +
      `&api=${encodeURIComponent(cfg.apiBase)}`;
    chrome.tabs.update(tabId, { url: blockedUrl }).catch(() => {});
  }
});

// 3. Kênh giao tiếp với popup.js & blocked.js
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "QUICK_CHECK") {
    quickCheckUrl(msg.url).then((data) => sendResponse({ ok: Boolean(data), data }));
    return true;
  }
  if (msg.type === "ALLOW_ONCE" && msg.url && /^https?:\/\//i.test(msg.url)) {
    markAllowedOnce(msg.url).then(() => sendResponse({ ok: true }));
    return true;
  }
  return false;
});

// 4. Cấp 64: Cảnh báo tức thì khi tải tệp nguy hiểm (.apk, .exe, .scr, .msi, .bat, .ps1) từ tên miền lạ!
const DANGEROUS_DOWNLOAD_EXT_RE = /\.(apk|exe|scr|msi|bat|cmd|ps1|vbs|jar)(\?.*)?$/i;
if (chrome.downloads && chrome.downloads.onCreated) {
  chrome.downloads.onCreated.addListener(async (item) => {
    const dlUrl = item.finalUrl || item.url || "";
    const fname = item.filename || dlUrl;
    if (!DANGEROUS_DOWNLOAD_EXT_RE.test(fname) && !DANGEROUS_DOWNLOAD_EXT_RE.test(dlUrl)) return;
    const cfg = await getConfig();
    if (!isInspectableUrl(dlUrl, cfg.apiBase)) return;
    const result = await quickCheckUrl(dlUrl);
    if (result && result.verdict === "safe" && Number(result.risk_score || 0) <= 10) return;

    const noteMsg =
      `⚠️ CẢNH BÁO TẢI TỆP NGUY HIỂM (.apk/.exe/.scr)! ` +
      `Tệp từ nguồn không chính thức (${(result && result.defanged_url) || dlUrl.slice(0, 70)}). ` +
      `Hãy kiểm tra tĩnh tệp này trên Lá Chắn Số trước khi mở!`;
    if (chrome.notifications && chrome.notifications.create) {
      chrome.notifications.create(`lcs-dl-${item.id || Date.now()}`, {
        type: "basic",
        iconUrl: "icons/icon128.png",
        title: "🚨 Lá Chắn Số — Cảnh báo Tải Tệp Rủi ro",
        message: noteMsg,
        priority: 2
      });
    }
  });
}
