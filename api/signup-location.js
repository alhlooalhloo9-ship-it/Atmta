// موقع التسجيل التقريبي للأدمن: عند أول إنشاء حساب يستدعي العميل هذه
// النقطة مرة واحدة، فيقرأ الخادم الدولة/المنطقة/المدينة التقريبية من
// ترويسات الموقع الجغرافي التي يضيفها Vercel (x-vercel-ip-*) ويحفظها
// في وثيقة تنبيه «حساب جديد» adminNewAccountAlerts/{uid} فقط.
// لا GPS، لا إذن موقع، لا حفظ لعنوان IP الخام، ولا يرى أي مستخدم
// موقع غيره: قواعد Firestore تمنع قراءة التنبيهات لأي مستخدم عادي،
// والأدمن وحده يقرأها عبر api/admin-new-accounts.js وapi/admin-users.js
// بعد التحقق من توكنه وقائمة الأدمن.
// حماية من التزوير/الإعادة: الطلب يجب أن يحمل Firebase ID token صالحاً
// لصاحب الحساب نفسه، والموقع يُكتب مرة واحدة فقط (أول قيمة تبقى)،
// وفقط لحساب جديد فعلاً (تنبيه قائم حديث أو ملف بانتظار التنبيه)،
// فلا يستطيع حساب قديم ادعاء موقع تسجيل لاحقاً. ملاحظة: VPN قد يغيّر
// الدولة/المدينة الظاهرة، فالموقع تقريبي لا دقيق.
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
    scope: 'https://www.googleapis.com/auth/datastore',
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
  if ('timestampValue' in v) return v.timestampValue;
  return null;
}
function docFields(doc) {
  const out = {};
  const f = (doc && doc.fields) || {};
  for (const k of Object.keys(f)) out[k] = val(f[k]);
  return out;
}
// تنظيف قيمة ترويسة موقع: فك ترميز المدينة (Vercel يرسلها مرمّزة)،
// قصّ الطول، ورفض أي محارف تحكم.
function cleanHeader(raw, max) {
  let s = String(raw || '').trim();
  try { s = decodeURIComponent(s); } catch (e) { /* اتركها كما هي */ }
  s = s.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return s.slice(0, max || 80);
}
function geoFromHeaders(headers) {
  const countryRaw = cleanHeader(headers['x-vercel-ip-country'], 8).toUpperCase();
  const country = /^[A-Z]{2}$/.test(countryRaw) ? countryRaw : '';
  const region = cleanHeader(headers['x-vercel-ip-country-region'], 40);
  const city = cleanHeader(headers['x-vercel-ip-city'], 80);
  const timezone = cleanHeader(headers['x-vercel-ip-timezone'], 60);
  return { country, region, city, timezone };
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });
  const sa = parseServiceAccount();
  const apiKey = process.env.FIREBASE_WEB_API_KEY || 'AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w';
  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!idToken) return send(res, 401, { ok: false, error: 'unauthorized' });
  let caller;
  try { caller = await verifyIdToken(idToken, apiKey); } catch (e) { return send(res, 502, { ok: false, error: 'verify_failed' }); }
  if (!caller) return send(res, 401, { ok: false, error: 'unauthorized' });
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });

  const geo = geoFromHeaders(req.headers || {});
  if (!geo.country && !geo.city) return send(res, 200, { ok: true, recorded: false, reason: 'geo_unavailable' });

  try {
    const token = await serviceAccountToken(sa);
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
      // أول قيمة تبقى: لا إعادة كتابة لموقع مسجل.
      if (alert.signupCountry || alert.signupCity) return send(res, 200, { ok: true, recorded: false, reason: 'already_recorded' });
      // فقط تنبيه حديث (حساب جديد فعلاً) يقبل الموقع.
      const createdMs = alert.createdAt ? Date.parse(alert.createdAt) : NaN;
      if (!createdMs || Date.now() - createdMs > 7 * 24 * 60 * 60 * 1000) {
        return send(res, 200, { ok: true, recorded: false, reason: 'not_new_account' });
      }
      const patch = await fsReq(sa, token, 'PATCH', alertPath + '?' + mask, { fields: locFields });
      if (!patch.ok) throw new Error('location_patch_failed');
      return send(res, 200, { ok: true, recorded: true });
    }
    if (alertRes.status !== 404) throw new Error('alert_lookup_failed');

    // لا تنبيه بعد (مثلاً القواعد لم تُنشر عند إنشاء الحساب): أنشئه من
    // الخادم فقط إن كان الملف جديداً بانتظار التنبيه، مع الموقع.
    const profRes = await fsReq(sa, token, 'GET', '/users/' + encodeURIComponent(caller.uid));
    if (!profRes.ok) return send(res, 200, { ok: true, recorded: false, reason: 'no_profile' });
    const prof = docFields(profRes.data);
    const profCreatedMs = prof.createdAt ? Date.parse(prof.createdAt) : NaN;
    const isPendingNew = prof.adminAlertPending === true &&
      profCreatedMs && Date.now() - profCreatedMs <= 7 * 24 * 60 * 60 * 1000;
    if (!isPendingNew) return send(res, 200, { ok: true, recorded: false, reason: 'not_new_account' });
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
    return send(res, 200, { ok: true, recorded: true });
  } catch (e) {
    return send(res, 502, { ok: false, error: 'signup_location_failed' });
  }
};
