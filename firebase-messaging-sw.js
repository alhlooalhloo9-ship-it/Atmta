// إشعارات دفع الحلو شات (FCM) — يعمل والتطبيق مغلق.
// نطاقه منفصل (/firebase-cloud-messaging-push-scope) فلا يتعارض مع sw.js
// الخاص بكاش PWA. الضغط على إشعار مكالمة يفتح التطبيق على المكالمة الواردة.
importScripts('https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js');
importScripts('https://www.gstatic.com/firebasejs/10.14.1/firebase-messaging-compat.js');
firebase.initializeApp({apiKey:"AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w",authDomain:"alhloo1100.firebaseapp.com",projectId:"alhloo1100",storageBucket:"alhloo1100.firebasestorage.app",messagingSenderId:"568861798940",appId:"1:568861798940:web:47dfc637d0ee7b7da2e5d9"});
const messaging = firebase.messaging();
messaging.onBackgroundMessage(payload => {
  const d = (payload && payload.data) || {};
  const n = (payload && payload.notification) || {};
  const isCall = d.kind === 'call';
  const title = n.title || (isCall ? '📞 مكالمة واردة' : '💬 الحلو شات');
  const options = {
    body: n.body || '',
    icon: '/api/icon?size=192&v=3',
    badge: '/api/icon?size=192&v=3',
    tag: isCall ? 'alhloo-call-' + (d.callId || '') : 'alhloo-message',
    renotify: isCall,
    requireInteraction: isCall,
    vibrate: isCall ? [400, 200, 400, 200, 400] : [200],
    data: { kind: d.kind || '', callId: d.callId || '', chatId: d.chatId || '' }
  };
  self.registration.showNotification(title, options);
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  const d = (event.notification && event.notification.data) || {};
  const url = d.kind === 'call' && d.callId ? '/?call=' + encodeURIComponent(d.callId) : '/';
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
      for (const client of list) {
        if ('focus' in client) {
          client.postMessage({ type: 'alhloo-notification', kind: d.kind, callId: d.callId, chatId: d.chatId });
          return client.focus();
        }
      }
      return clients.openWindow(url);
    })
  );
});
