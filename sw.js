const CACHE = 'accounts-v1';
const CDN = ['https://cdnjs.cloudflare.com', 'https://cdn.jsdelivr.net'];

self.addEventListener('install', () => self.skipWaiting());

self.addEventListener('activate', e => e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k.startsWith('accounts-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())
));

self.addEventListener('fetch', e => {
    const req = e.request;
    const url = new URL(req.url);
    if (req.method !== 'GET' || (url.origin !== location.origin && !CDN.includes(url.origin))) return;
    e.respondWith(
        fetch(req).then(res => {
            if (res.ok || res.type === 'opaque') {
                const copy = res.clone();
                e.waitUntil(caches.open(CACHE).then(c => c.put(req, copy)));
            }
            return res;
        }).catch(() => caches.match(req).then(hit => hit || Response.error()))
    );
});
