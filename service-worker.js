const CACHE_NAME = "malvo-pwa-shell-v2";
const PRECACHE = [
  "/offline.html",
  "/manifest.webmanifest",
  "/pwa.js",
  "/malvo-icon-192.png",
  "/malvo-icon-512.png",
  "/malvo-icon.svg"
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(PRECACHE))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(key => key.startsWith("malvo-pwa-") && key !== CACHE_NAME).map(key => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // API und geschützte Portale werden niemals zwischengespeichert.
  if (url.pathname.startsWith("/api/") || ["/admin", "/dj", "/team"].includes(url.pathname)) return;

  // Nur die öffentliche Startseite erhält einen Offline-Fallback.
  if (request.mode === "navigate" && url.pathname === "/") {
    event.respondWith(fetch(request).catch(() => caches.match("/offline.html")));
    return;
  }

  const cacheable = [
    "/offline.html", "/manifest.webmanifest", "/pwa.js",
    "/malvo-icon-192.png", "/malvo-icon-512.png", "/malvo-icon.svg"
  ];
  if (cacheable.includes(url.pathname)) {
    event.respondWith(
      caches.match(request).then(cached => cached || fetch(request).then(response => {
        if (response.ok) {
          const copy = response.clone();
          caches.open(CACHE_NAME).then(cache => cache.put(request, copy));
        }
        return response;
      }))
    );
  }
});