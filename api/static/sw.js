/* Service Worker PWA — Lá Chắn Số AI v3.1 Motion Edition (100/100 Cấp + Tin giả + Bill ELA + Interactive Motion) */
const CACHE_NAME = "lachanso-pwa-v31";
const STATIC_ASSETS = [
  "/",
  "/privacy",
  "/static/styles.css?v=3.1",
  "/static/app.js?v=3.1",
  "/static/manifest.json",
  "/static/icon-shield.svg",
  "/static/hero-shield-3d.webp",
  "/static/shield-widget.js"
];
const OFFLINE_API_ENDPOINTS = [
  "/api/offline-pack",
  "/api/emergency/hotlines",
  "/api/emergency/android-guide",
  "/api/bulletins"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll([...STATIC_ASSETS, ...OFFLINE_API_ENDPOINTS])).catch(() => {})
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

  const isOfflineCacheableApi = OFFLINE_API_ENDPOINTS.some((p) => url.pathname === p);
  if (url.pathname.startsWith("/api/") && !isOfflineCacheableApi) return;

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
