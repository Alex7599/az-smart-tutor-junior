// AZ SMART TUTOR service worker — push reminders only (kept tiny on purpose).
// A service worker must be a separate file; this is the only extra file besides the 3 HTML pages.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (event) => {
  let d = {};
  try { d = event.data ? event.data.json() : {}; } catch { d = { notification: { title: 'AZ SMART TUTOR', body: event.data ? event.data.text() : '' } }; }
  const n = d.notification || d.data || {};
  event.waitUntil(self.registration.showNotification(n.title || 'AZ SMART TUTOR', { body: n.body || 'Time to study!', icon: n.icon, badge: n.badge, tag: 'az-study-reminder', data: { url: (d.fcmOptions && d.fcmOptions.link) || (d.webpush && d.webpush.fcm_options && d.webpush.fcm_options.link) || './app.html#/schedule' } }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || './app.html';
  event.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
    for (const c of list) if ('focus' in c) { c.navigate(url).catch(() => {}); return c.focus(); }
    return self.clients.openWindow(url);
  }));
});
