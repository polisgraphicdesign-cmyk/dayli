// Dayli offline cache. Change VERSION when you update the app so phones pick up the new files.
const VERSION = 'dayli-v94';
const FILES = ['./', 'index.html', 'manifest.webmanifest', 'icons/dayli3-180.png', 'icons/dayli3-192.png', 'icons/dayli3-512.png', 'icons/cheese-180.png', 'icons/cheese-192.png', 'icons/cheese-512.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

// Network first, so updates show up straight away; cached copy when offline.
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  e.respondWith(
    fetch(e.request, e.request.mode === 'navigate' || e.request.destination === 'document' ? { cache: 'no-store' } : {})
      .then(res => {
        if (res.ok && new URL(e.request.url).origin === location.origin) {
          const copy = res.clone();
          caches.open(VERSION).then(c => c.put(e.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(e.request).then(r => r || caches.match('index.html')))
  );
});

// Tapping a Dayli notification opens the app.
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(cs => cs.length ? cs[0].focus() : self.clients.openWindow('./')));
});

// Push from the Dayli server: morning summary and due reminders.
self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (x) { d = { body: e.data && e.data.text() }; }
  e.waitUntil(self.registration.showNotification(d.title || 'Dayli', {
    body: d.body || 'Open Dayli to see today.',
    tag: d.tag || 'dayli',
    icon: 'icons/dayli3-192.png',
    badge: 'icons/dayli3-192.png'
  }));
});
