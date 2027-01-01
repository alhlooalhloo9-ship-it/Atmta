// لوحة الأدمن — تنبيهات «حساب جديد»: قائمة أحدث الحسابات، عدّاد
// غير المقروء، وتعليم كمقروء. التنبيه يُنشأ من العميل مرة واحدة عند
// أول إنشاء لملف المستخدم (adminNewAccountAlerts/{uid})، ولا يحمل أي
// كلمة مرور أو سر — الاسم واسم المستخدم ووقت الإنشاء فقط.
// الأمان: القراءة والتعليم كمقروء من الخادم فقط بعد التحقق من
// Firebase ID token لحساب في ADMIN_UIDS و/أو ADMIN_EMAILS؛ قواعد
// Firestore تمنع أي مستخدم عادي من قراءة التنبيهات أو تعديلها.
// إجراء record_location وحده متاح لصاحب الحساب الجديد نفسه: الخادم
// يقرأ الدولة/المدينة التقريبية من ترويسات Vercel الجغرافية ويحفظها
// في تنبيهه مرة واحدة (لا GPS ولا IP خام؛ VPN قد يغيّر الظاهر).
// دُمج هنا بدل نقطة منفصلة حتى لا يتجاوز عدد دوال الخادم حد الخطة.
const crypto = require('crypto');

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}
function parseServiceAccount() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!raw) return null;
  try {
    const sa = JSON.parse(raw);
    if (!sa.client_email || !sa.private_key || !sa.project_id) return null;
    sa.private_key = String(sa.private_key).replace(/\\n/g, '\n');
    return sa;
  } catch (e) { return null; }
}
function allowList() {
  const emails = String(process.env.ADMIN_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const uids = String(process.env.ADMIN_UIDS || '').split(',').map(s => s.trim()).filter(Boolean);
  return { emails, uids };
}
function b64url(input) {
  return Buffer.from(input).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
async function verifyIdToken(idToken, apiKey) {
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + encodeURIComponent(apiKey), {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ idToken })
  });
  if (!r.ok) return null;
  const data = await r.json().catch(() => null);
  const user = data && data.users && data.users[0];
  if (!user || !user.localId) return null;
  return { uid: user.localId, email: String(user.email || '').toLowerCase() };
}
let cachedToken = null;
async function serviceAccountToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.exp > now + 60) return cachedToken.token;
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(header + '.' + claims);
  const signature = signer.sign(sa.private_key, 'base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  const jwt = header + '.' + claims + '.' + signature;
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + encodeURIComponent(jwt)
  });
  if (!r.ok) throw new Error('token_exchange_failed');
  const data = await r.json();
  cachedToken = { token: data.access_token, exp: now + (data.expires_in || 3600) };
  return cachedToken.token;
}
function fsBase(sa) {
  return 'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(sa.project_id) + '/databases/(default)/documents';
}
async function fsReq(sa, token, method, path, body) {
  const r = await fetch(fsBase(sa) + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}
function val(v) {
  if (!v || typeof v !== 'object') return null;
  if ('stringValue' in v) return v.stringValue;
  if ('booleanValue' in v) return v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('timestampValue' in v) return v.timestampValue;
  return null;
}
function docFields(doc) {
  const out = {};
  const f = (doc && doc.fields) || {};
  for (const k of Object.keys(f)) out[k] = val(f[k]);
  out._id = String((doc && doc.name) || '').split('/').pop();
  out._name = (doc && doc.name) || '';
  return out;
}
async function listAlerts(sa, token) {
  const docs = [];
  let pageToken = '';
  for (let page = 0; page < 10; page++) {
    let path = '/adminNewAccountAlerts?pageSize=300';
    if (pageToken) path += '&pageToken=' + encodeURIComponent(pageToken);
    const r = await fsReq(sa, token, 'GET', path);
    if (!r.ok) throw new Error('firestore_list_failed');
    for (const d of (r.data.documents || [])) docs.push(docFields(d));
    pageToken = r.data.nextPageToken || '';
    if (!pageToken) break;
  }
  return docs;
}


function cleanHeader(raw, max) {
  let s = String(raw || '').trim();
  try { s = decodeURIComponent(s); } catch (e) { /* اتركها كما هي */ }
  s = s.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return s.slice(0, max || 80);
}
function geoFromHeaders(headers) {
  const countryRaw = cleanHeader(headers['x-vercel-ip-country'], 8).toUpperCase();
  return {
    country: /^[A-Z]{2}$/.test(countryRaw) ? countryRaw : '',
    region: cleanHeader(headers['x-vercel-ip-country-region'], 40),
    city: cleanHeader(headers['x-vercel-ip-city'], 80),
    timezone: cleanHeader(headers['x-vercel-ip-timezone'], 60)
  };
}
// تسجيل موقع التسجيل التقريبي لصاحب الحساب الجديد نفسه، مرة واحدة.
async function recordSignupLocation(sa, token, caller, headers) {
  const geo = geoFromHeaders(headers || {});
  if (!geo.country && !geo.city) return { recorded: false, reason: 'geo_unavailable' };
  const alertPath = '/adminNewAccountAlerts/' + encodeURIComponent(caller.uid);
  const alertRes = await fsReq(sa, token, 'GET', alertPath);
  const nowIso = new Date().toISOString();
  const locFields = {
    signupCountry: { stringValue: geo.country },
    signupRegion: { stringValue: geo.region },
    signupCity: { stringValue: geo.city },
    signupTimezone: { stringValue: geo.timezone },
    signupLocationAt: { timestampValue: nowIso }
  };
  const mask = Object.keys(locFields).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&');
  if (alertRes.ok) {
    const alert = docFields(alertRes.data);
    if (alert.signupCountry || alert.signupCity) return { recorded: false, reason: 'already_recorded' };
    const createdMs = alert.createdAt ? Date.parse(alert.createdAt) : NaN;
    if (!createdMs || Date.now() - createdMs > 7 * 24 * 60 * 60 * 1000) {
      return { recorded: false, reason: 'not_new_account' };
    }
    const patch = await fsReq(sa, token, 'PATCH', alertPath + '?' + mask, { fields: locFields });
    if (!patch.ok) throw new Error('location_patch_failed');
    return { recorded: true };
  }
  if (alertRes.status !== 404) throw new Error('alert_lookup_failed');
  const profRes = await fsReq(sa, token, 'GET', '/users/' + encodeURIComponent(caller.uid));
  if (!profRes.ok) return { recorded: false, reason: 'no_profile' };
  const prof = docFields(profRes.data);
  const profCreatedMs = prof.createdAt ? Date.parse(prof.createdAt) : NaN;
  const isPendingNew = prof.adminAlertPending === true &&
    profCreatedMs && Date.now() - profCreatedMs <= 7 * 24 * 60 * 60 * 1000;
  if (!isPendingNew) return { recorded: false, reason: 'not_new_account' };
  const fields = Object.assign({
    uid: { stringValue: caller.uid },
    displayName: { stringValue: String(prof.displayName || 'مستخدم').slice(0, 80) },
    username: { stringValue: String(prof.username || '').slice(0, 30) },
    createdAt: { timestampValue: prof.createdAt },
    read: { booleanValue: false }
  }, locFields);
  const create = await fsReq(sa, token, 'PATCH', alertPath, { fields });
  if (!create.ok) throw new Error('alert_create_failed');
  try {
    await fsReq(sa, token, 'PATCH',
      '/users/' + encodeURIComponent(caller.uid) + '?updateMask.fieldPaths=adminAlertPending',
      { fields: { adminAlertPending: { booleanValue: false } } });
  } catch (e) { /* التنبيه أُنشئ؛ بقاء العلم يعيد المحاولة بأمان */ }
  return { recorded: true };
}

// إشعار دفع للأدمن عند تسجيل حساب جديد، حتى لو التطبيق مغلق:
// FCM لأجهزة الأدمن المسجلة (أندرويد أصلي + ويب)، مرة واحدة لكل
// تنبيه (pushSentAt)، بلا كلمة مرور، ولا يصل لأي مستخدم عادي.
// الضغط يفتح محادثة «الإدارة — حسابات جديدة» عبر chatId خاص.
async function adminUids(sa, token) {
  const { emails, uids } = allowList();
  const out = new Set(uids);
  for (const email of emails) {
    try {
      const r = await fsReq(sa, token, 'POST', ':runQuery', {
        structuredQuery: {
          from: [{ collectionId: 'users' }],
          where: { fieldFilter: { field: { fieldPath: 'email' }, op: 'EQUAL', value: { stringValue: email } } },
          limit: 1
        }
      });
      const doc = r.ok && Array.isArray(r.data) && r.data[0] && r.data[0].document;
      if (doc) out.add(String(doc.name || '').split('/').pop());
    } catch (e) { /* بريد بلا ملف بعد */ }
  }
  return [...out].filter(Boolean);
}
async function sendFcm(sa, token, device, title, body) {
  const data = { kind: 'new_account', chatId: 'adminnewaccounts' };
  const message = device.platform === 'android' ? {
    token: device.token,
    data: Object.assign({}, data, { title, body }),
    android: { priority: 'high', ttl: '86400s' }
  } : {
    token: device.token,
    notification: { title, body },
    data,
    webpush: {
      headers: { Urgency: 'high', TTL: '86400' },
      notification: { title, body, icon: '/api/icon?size=192&v=3', badge: '/api/icon?size=192&v=3', tag: 'alhloo-new-account', vibrate: [200] },
      fcm_options: { link: '/?chatId=adminnewaccounts' }
    }
  };
  const r = await fetch('https://fcm.googleapis.com/v1/projects/' +
    encodeURIComponent(sa.project_id) + '/messages:send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: JSON.stringify({ message })
  });
  if (r.ok) return true;
  const err = await r.json().catch(() => ({}));
  const status = err && err.error && err.error.status;
  if ((status === 'UNREGISTERED' || status === 'INVALID_ARGUMENT') && device.path) {
    await fsReq(sa, token, 'DELETE', device.path).catch(() => {});
  }
  return false;
}
async function pushNewAccountToAdmins(sa, token, caller) {
  const alertPath = '/adminNewAccountAlerts/' + encodeURIComponent(caller.uid);
  const alertRes = await fsReq(sa, token, 'GET', alertPath);
  if (!alertRes.ok) return { pushed: 0 };
  const alert = docFields(alertRes.data);
  if (alert.pushSentAt) return { pushed: 0, skipped: 'already_sent' };
  const createdMs = alert.createdAt ? Date.parse(alert.createdAt) : NaN;
  if (!createdMs || Date.now() - createdMs > 7 * 24 * 60 * 60 * 1000) return { pushed: 0, skipped: 'stale' };
  // علّم قبل الإرسال حتى لا يتكرر الإشعار عند أي إعادة محاولة.
  const mark = await fsReq(sa, token, 'PATCH',
    alertPath + '?updateMask.fieldPaths=pushSentAt',
    { fields: { pushSentAt: { timestampValue: new Date().toISOString() } } });
  if (!mark.ok) return { pushed: 0 };
  const title = '🆕 حساب جديد في راسلني';
  const loc = [alert.signupCity, alert.signupCountry].filter(Boolean).join('، ');
  const body = 'سجّل ' + (alert.displayName || 'مستخدم') +
    (alert.username ? ' @' + alert.username : '') + ' حساباً جديداً' +
    (loc ? ' · 📍 ' + loc : '');
  let pushed = 0;
  for (const uid of await adminUids(sa, token)) {
    if (uid === caller.uid) continue;
    const devRes = await fsReq(sa, token, 'GET',
      '/users/' + encodeURIComponent(uid) + '/devices?pageSize=20');
    const docs = (devRes.ok && devRes.data.documents) || [];
    for (const d of docs) {
      const f = docFields(d);
      if (!f.token) continue;
      const device = { token: f.token, platform: f.platform || '', path: '/' + String(d.name || '').split('/documents/')[1] };
      if (await sendFcm(sa, token, device, title, body)) pushed++;
    }
  }
  return { pushed };
}

module.exports = async (req, res) => {
  const sa = parseServiceAccount();
  const { emails, uids } = allowList();
  const apiKey = process.env.FIREBASE_WEB_API_KEY || 'AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w';
  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!idToken) return send(res, 401, { ok: false, error: 'unauthorized' });
  let caller;
  try { caller = await verifyIdToken(idToken, apiKey); } catch (e) { return send(res, 502, { ok: false, error: 'verify_failed' }); }
  if (!caller) return send(res, 401, { ok: false, error: 'unauthorized' });
  const isAdmin = uids.includes(caller.uid) || (caller.email && emails.includes(caller.email));
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });

  // إجراء موقع التسجيل: لصاحب الحساب الجديد نفسه فقط، دون صلاحية أدمن.
  let earlyBody = req.body;
  if (typeof earlyBody === 'string') { try { earlyBody = JSON.parse(earlyBody); } catch (e) { earlyBody = {}; } }
  if (req.method === 'POST' && earlyBody && earlyBody.action === 'record_location') {
    try {
      const token = await serviceAccountToken(sa);
      let out;
      try { out = await recordSignupLocation(sa, token, caller, req.headers); }
      catch (e) { out = { recorded: false, reason: 'location_failed' }; }
      // إشعار الأدمن بالحساب الجديد حتى لو التطبيق مغلق (مرة واحدة).
      let push = { pushed: 0 };
      try { push = await pushNewAccountToAdmins(sa, token, caller); } catch (e) { /* الإشعار لا يعطّل التسجيل */ }
      return send(res, 200, Object.assign({ ok: true }, out, push));
    } catch (e) {
      return send(res, 502, { ok: false, error: 'signup_location_failed' });
    }
  }
  if (!isAdmin) return send(res, 403, { ok: false, error: 'forbidden' });

  try {
    const token = await serviceAccountToken(sa);
    const alerts = await listAlerts(sa, token);

    if (req.method === 'GET') {
      // إثراء الاسم/اسم المستخدم من الملف الحالي (قد يتحدث بعد الإنشاء)
      const sorted = alerts
        .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
        .slice(0, 50);
      const accounts = [];
      for (const a of sorted) {
        let displayName = a.displayName || '';
        let username = a.username || '';
        const prof = await fsReq(sa, token, 'GET', '/users/' + encodeURIComponent(a._id) +
          '?mask.fieldPaths=displayName&mask.fieldPaths=username');
        if (prof.ok) {
          const p = docFields(prof.data);
          if (p.displayName) displayName = p.displayName;
          if (p.username) username = p.username;
        }
        accounts.push({
          uid: a._id,
          displayName: displayName,
          username: username,
          createdAt: a.createdAt || null,
          signupCountry: a.signupCountry || '',
          signupRegion: a.signupRegion || '',
          signupCity: a.signupCity || '',
          signupTimezone: a.signupTimezone || '',
          read: a.read === true
        });
      }
      const unseen = alerts.filter(a => a.read !== true).length;
      return send(res, 200, { ok: true, accounts, unseen });
    }

    if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });
    let body = req.body;
    if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
    body = body || {};
    const action = String(body.action || '');
    const nowIso = new Date().toISOString();
    const markRead = async (alert) => {
      const r = await fsReq(sa, token, 'PATCH',
        '/adminNewAccountAlerts/' + encodeURIComponent(alert._id) +
        '?updateMask.fieldPaths=read&updateMask.fieldPaths=readAt',
        { fields: { read: { booleanValue: true }, readAt: { timestampValue: nowIso } } });
      if (!r.ok) throw new Error('mark_read_failed');
    };

    const deleteAlert = async (alert) => {
      const r = await fsReq(sa, token, 'DELETE', '/adminNewAccountAlerts/' + encodeURIComponent(alert._id));
      if (!r.ok && r.status !== 404) throw new Error('delete_alert_failed');
      // امنع إعادة إنشاء التنبيه المحذوف عند دخول المستخدم التالي:
      // علم الانتظار في ملفه قد يبقى true لو فشل مسحه عند التسجيل.
      // هذا لا يحذف حساب المستخدم ولا يمس ملفه غير هذا العلم.
      try {
        await fsReq(sa, token, 'PATCH',
          '/users/' + encodeURIComponent(alert._id) + '?updateMask.fieldPaths=adminAlertPending',
          { fields: { adminAlertPending: { booleanValue: false } } });
      } catch (e) { /* التنبيه حُذف؛ بقاء العلم نادر ولا يعطّل الحذف */ }
    };
    // حذف رسالة/سجل التنبيه فقط — لا يمس حساب المستخدم نفسه أبداً.
    if (action === 'delete_all') {
      for (const a of alerts) await deleteAlert(a);
      return send(res, 200, { ok: true, action, deleted: alerts.length, unseen: 0 });
    }
    if (action === 'delete_one') {
      const uid = String(body.uid || '').trim();
      const alert = alerts.find(a => a._id === uid);
      // حذف متكرر/تنبيه محذوف أصلاً: نجاح حتى يختفي من واجهة الأدمن.
      await deleteAlert(alert || { _id: uid });
      const unseen = alerts.filter(a => a.read !== true && a._id !== uid).length;
      return send(res, 200, { ok: true, action, uid, unseen });
    }
    if (action === 'mark_all_read') {
      const unread = alerts.filter(a => a.read !== true);
      for (const a of unread) await markRead(a);
      return send(res, 200, { ok: true, action, marked: unread.length, unseen: 0 });
    }
    if (action === 'mark_read') {
      const uid = String(body.uid || '').trim();
      const alert = alerts.find(a => a._id === uid);
      if (!alert) return send(res, 404, { ok: false, error: 'alert_not_found' });
      if (alert.read !== true) await markRead(alert);
      const unseen = alerts.filter(a => a.read !== true && a._id !== uid).length;
      return send(res, 200, { ok: true, action, uid, unseen });
    }
    return send(res, 400, { ok: false, error: 'unknown_action' });
  } catch (e) {
    return send(res, 502, { ok: false, error: 'admin_new_accounts_failed' });
  }
};
