const CACHE='alhloo-chat-shell-v20';
const ASSETS=['/','/manifest.webmanifest','/icon.svg','/api/icon?size=192&v=3','/api/icon?size=512&v=3',
'https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js',
'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth-compat.js',
'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore-compat.js'];
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(CACHE).then(c=>Promise.allSettled(ASSETS.map(a=>c.add(a)))))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
 const url=new URL(e.request.url);
 if(e.request.method!=='GET')return;
 const sameOrigin=url.origin===location.origin;
 if(sameOrigin&&url.pathname.startsWith('/api/')&&url.pathname!=='/api/icon')return;
 if(!sameOrigin&&url.hostname!=='www.gstatic.com')return;
 // مكتبات Firebase بإصدار ثابت: كاش أولاً دون أي طلب شبكة في الفتح الدافئ
 if(!sameOrigin){e.respondWith(caches.match(e.request).then(cached=>cached||fetch(e.request).then(r=>{if(r&&(r.ok||r.type==='opaque')){const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));}return r;})));return;}
 // الهيكل: stale-while-revalidate، اعرض المخزن فوراً وحدّث بالخلفية
 e.respondWith(caches.match(e.request).then(cached=>{
  const network=fetch(e.request).then(r=>{
   if(r&&(r.ok||r.type==='opaque')){const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));}
   return r;
  }).catch(()=>cached||(sameOrigin?caches.match('/'):undefined));
  return cached||network;
 }));
});
