// لوحة دعم الأدمن — حفظ مفتاح VAPID العام لإشعارات الويب (FCM).
// المفتاح العام ليس سراً؛ يُحفظ في appConfig/push ليقرأه العملاء عند
// تفعيل الإشعارات. الكتابة للأدمن فقط (ADMIN_UIDS/ADMIN_EMAILS) عبر
// حساب الخدمة، وقواعد Firestore تمنع كتابة العملاء لهذه الوثيقة.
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
  return Buffer.from(input).toString('base64')
    .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
async function verifyIdToken(idToken, apiKey) {
  const r = await fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + encodeURIComponent(apiKey),
    { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }) });
  if (!r.ok) return null;
  const data = await r.json().catch(() => null);
  const user = data && data.users && data.users[0];
  if (!user || !user.localId) return null;
  return { uid: user.localId, email: String(user.email || '').toLowerCase() };
}
async function serviceAccountToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/cloud-platform',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(header + '.' + claims);
  const signature = signer.sign(sa.private_key, 'base64')
    .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  const jwt = header + '.' + claims + '.' + signature;
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') +
      '&assertion=' + encodeURIComponent(jwt)
  });
  if (!r.ok) throw new Error('token_exchange_failed');
  const data = await r.json();
  return data.access_token;
}
function readBody(req) {
  return new Promise(resolve => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    let raw = '';
    req.on('data', c => { raw += c; if (raw.length > 10000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(raw || '{}')); } catch (e) { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}
module.exports = async (req, res) => {
  const apiKey = process.env.FIREBASE_WEB_API_KEY || 'AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w';
  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!idToken) return send(res, 401, { ok: false, error: 'unauthorized' });
  let caller;
  try { caller = await verifyIdToken(idToken, apiKey); }
  catch (e) { return send(res, 502, { ok: false, error: 'verify_failed' }); }
  if (!caller) return send(res, 401, { ok: false, error: 'unauthorized' });
  const emails = String(process.env.ADMIN_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const uids = String(process.env.ADMIN_UIDS || '').split(',').map(s => s.trim()).filter(Boolean);
  const isAdmin = uids.includes(caller.uid) || (caller.email && emails.includes(caller.email));
  if (!isAdmin) return send(res, 403, { ok: false, error: 'forbidden' });
  if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });
  const body = await readBody(req);
  const vapidKey = String(body.vapidKey || '').trim();
  // مفتاح VAPID العام: base64url لنقطة EC غير مضغوطة (65 بايت) ≈ 87 حرفاً
  if (!/^[A-Za-z0-9_-]{80,120}$/.test(vapidKey))
    return send(res, 400, { ok: false, error: 'invalid_vapid' });
  const sa = parseServiceAccount();
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });
  try {
    const accessToken = await serviceAccountToken(sa);
    const url = 'https://firestore.googleapis.com/v1/projects/' +
      encodeURIComponent(sa.project_id) +
      '/databases/(default)/documents/appConfig/push' +
      '?updateMask.fieldPaths=vapidKey&updateMask.fieldPaths=updatedAt';
    const r = await fetch(url, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + accessToken },
      body: JSON.stringify({ fields: {
        vapidKey: { stringValue: vapidKey },
        updatedAt: { timestampValue: new Date().toISOString() }
      } })
    });
    if (!r.ok) return send(res, 502, { ok: false, error: 'save_failed' });
    return send(res, 200, { ok: true, saved: true });
  } catch (e) {
    return send(res, 502, { ok: false, error: 'save_failed' });
  }
};
