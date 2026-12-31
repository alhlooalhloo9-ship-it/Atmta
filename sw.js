const CACHE='raselni-shell-v48';
const ASSETS=['/','/manifest.webmanifest','/icon.svg','/api/icon?size=192&v=29','/api/icon?size=512&v=29',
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
 // الصفحة نفسها: الشبكة أولاً حتى تصل التحديثات فوراً، والكاش احتياط دون اتصال
 if(e.request.mode==='navigate'||url.pathname==='/'||url.pathname.endsWith('.html')){
  // مهلة قصيرة: على بيانات هاتف بطيئة لا نعلّق الفتح بانتظار الشبكة،
  // نعرض النسخة المخزنة إن وجدت ويصل التحديث في الفتحة التالية.
  const net=fetch(e.request).then(r=>{if(r&&r.ok){const cp=r.clone();caches.open(CACHE).then(c=>c.put('/',cp));}return r;});
  e.respondWith(Promise.race([net,new Promise(res=>setTimeout(()=>res(null),3500))]).then(r=>r||caches.match('/').then(c=>c||net)).catch(()=>caches.match('/')));
  return;
 }
 // باقي الهيكل: stale-while-revalidate
 e.respondWith(caches.match(e.request).then(cached=>{
  const network=fetch(e.request).then(r=>{
   if(r&&(r.ok||r.type==='opaque')){const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));}
   return r;
  }).catch(()=>cached||(sameOrigin?caches.match('/'):undefined));
  return cached||network;
 }));
});
