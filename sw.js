/* Decrypts the site's files on the fly: every request under this scope is served from e/<hash>.bin. */
const SCOPE = new URL(self.registration.scope).pathname;
const MIME = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json', glb: 'model/gltf-binary', png: 'image/png', jpg: 'image/jpeg', txt: 'text/plain; charset=utf-8', wasm: 'application/wasm', mp3: 'audio/mpeg', svg: 'image/svg+xml' };
const OPEN = new Set(['', 'index.html', 'sw.js']);
let key = null;
async function getKey() {
  if (key) return key;
  const r = await (await caches.open('a320-key')).match('key');
  if (!r) return null;
  return key = await crypto.subtle.importKey('raw', await r.arrayBuffer(), 'AES-GCM', false, ['decrypt']);
}
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => { if (e.data === 'reset') key = null; });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || !u.pathname.startsWith(SCOPE) || e.request.method !== 'GET') return;
  const rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (OPEN.has(rel) || rel.startsWith('e/')) return;
  e.respondWith(serve(rel, e.request));
});
async function serve(rel, req) {
  const k = await getKey();
  if (!k) return req.mode === 'navigate' ? Response.redirect(SCOPE, 302) : new Response('locked', { status: 401 });
  const name = hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rel))).slice(0, 32);
  const r = await fetch(SCOPE + 'e/' + name + '.bin');
  if (!r.ok) return new Response('not found', { status: 404 });
  const buf = new Uint8Array(await r.arrayBuffer());
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.subarray(0, 12) }, k, buf.subarray(12));
    return new Response(plain, { headers: { 'Content-Type': MIME[rel.split('.').pop().toLowerCase()] || 'application/octet-stream' } });
  } catch {
    if (req.mode === 'navigate') return Response.redirect(SCOPE + '#reset', 302);
    return new Response('bad key', { status: 403 });
  }
}
