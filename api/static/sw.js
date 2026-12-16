/* Service Worker PWA — Lá Chắn Số (Cấp 7 → v1.5.1: Cài đặt điện thoại & hỗ trợ tài nguyên tĩnh ngoại tuyến) */
const CACHE_NAME = "lachanso-pwa-v15";
const STATIC_ASSETS = [
  "/",
  "/static/styles.css?v=1.5.1",
  "/static/app.js?v=1.5.1",
  "/static/manifest.json",
  "/static/icon-shield.svg",
  "/static/shield-widget.js"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.pathname.startsWith("/api/")) return;

  event.respondWith(
    fetch(req)
      .then((resp) => {
        if (resp && resp.status === 200) {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(req))
  );
});
