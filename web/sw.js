const APP_BASE_URL = new URL('./', self.location.href);
const CACHE_NAME = `lucky-pwa-v3:${APP_BASE_URL.href}`;
const APP_INDEX_URL = new URL('./index.html', APP_BASE_URL).href;
const APP_ENTRIES = [APP_BASE_URL.href, APP_INDEX_URL];
const APP_SHELL = new Map([
  ...APP_ENTRIES.map((url) => [url, ['text/html']]),
  [new URL('./manifest.webmanifest', APP_BASE_URL).href, ['application/manifest+json', 'application/json']],
  [new URL('./logo.svg', APP_BASE_URL).href, ['image/svg+xml']],
]);

function withoutSearch(rawURL) {
  const url = new URL(rawURL);
  url.search = '';
  url.hash = '';
  return url.href;
}

async function cacheShellResponse(url, response) {
  // Cache API ignores HTTP cache directives. In particular, a WebAuth bootstrap
  // is a 200 HTML response at the app URL, but must never replace the app shell.
  if (response.status !== 200 || !response.url ||
      /(?:^|,)\s*no-store\s*(?:,|$)/i.test(response.headers.get('Cache-Control') || '') ||
      /^\s*attachment(?:\s*;|\s*$)/i.test(response.headers.get('Content-Disposition') || '')) {
    return;
  }

  const responseURL = withoutSearch(response.url);
  const expectedURL = APP_ENTRIES.includes(url) ? APP_ENTRIES.includes(responseURL) : responseURL === url;
  const contentType = (response.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  if (!expectedURL || !APP_SHELL.get(url)?.includes(contentType)) {
    return;
  }

  const copy = response.clone();
  const cache = await caches.open(CACHE_NAME);
  await cache.put(APP_ENTRIES.includes(url) ? APP_INDEX_URL : url, copy);
}

async function removeLegacyShells() {
  for (const name of await caches.keys()) {
    if (name !== 'lucky-pwa-v1' && name !== 'lucky-pwa-v2') {
      continue;
    }
    // Older versions shared one cache across paths. Remove only this app's
    // entries; another Lucky installation or application may still use the rest.
    const cache = await caches.open(name);
    await Promise.all([...APP_SHELL.keys()].map((url) => cache.delete(url, { ignoreVary: true })));
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    Promise.allSettled([...APP_SHELL.keys()].map(async (url) => {
      const response = await fetch(url, { cache: 'reload' });
      await cacheShellResponse(url, response);
    })).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    removeLegacyShells()
      .catch(() => {})
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET' || request.mode !== 'navigate' || request.headers.has('Range')) {
    return;
  }

  const url = withoutSearch(request.url);
  if (!APP_ENTRIES.includes(url)) {
    return;
  }

  const networkResponse = fetch(request);
  // Keep cache writes alive without letting a quota/storage failure replace a
  // successful network response with stale HTML.
  event.waitUntil(networkResponse.then((response) => cacheShellResponse(url, response)).catch(() => {}));
  event.respondWith(networkResponse.catch(async (error) => {
    try {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(APP_INDEX_URL);
      if (cached) {
        return cached;
      }
    } catch {
      // A missing/unavailable cache must preserve the original network failure.
    }
    throw error;
  }));
});
