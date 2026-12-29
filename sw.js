// Hält nur die App selbst offline bereit, niemals Daten oder Anfragen an die Tabelle.
const CACHE = 'kalkulation-app-v32';
const DATEIEN = ['./', 'index.html', 'app.js', 'app.css', 'manifest.webmanifest', 'icon-180.png', 'icon-192.png', 'icon-512.png', 'favicon-32.png'];

// Immer frisch vom Server: GitHub lässt Dateien sonst zehn Minuten im Browser liegen, und neue Seite und altes Programm geraten durcheinander.
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(DATEIEN.map(d => new Request(d, { cache: 'reload' })))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(k => Promise.all(k.filter(n => n !== CACHE).map(n => caches.delete(n)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  // Erst aus dem Speicher (schnell), im Hintergrund die neue Version holen.
  e.respondWith(caches.open(CACHE).then(async c => {
    const treffer = await c.match(e.request, { ignoreSearch: true });
    const netz = fetch(e.request.url, { cache: 'no-cache' }).then(r => { if (r.ok) c.put(e.request, r.clone()); return r; }).catch(() => treffer);
    return treffer || netz;
  }));
});
