// لوحة دعم الأدمن — إعادة تعيين كلمة مرور مستخدم نسيها.
// الأمان: مفتاح حساب الخدمة يُقرأ من متغير بيئة Vercel فقط
// (FIREBASE_SERVICE_ACCOUNT_JSON) ولا يوجد في الكود أو المستودع.
// الطلب يجب أن يحمل Firebase ID token لحساب في قائمة السماح
// (ADMIN_EMAILS و/أو ADMIN_UIDS في متغيرات بيئة Vercel).
// لا تُسجَّل كلمات المرور في أي لوج.
const crypto = require('crypto');

const USERNAME_DOMAIN = 'users.alhloo-chat.app';
const USERNAME_RE = /^[a-z][a-z0-9_]{2,19}$/;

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
  } catch (e) {
    return null;
  }
}

function allowList() {
  const emails = String(process.env.ADMIN_EMAILS || '')
    .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const uids = String(process.env.ADMIN_UIDS || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  return { emails, uids };
}

function b64url(input) {
  return Buffer.from(input).toString('base64')
    .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

// التحقق من ID token عبر Identity Toolkit (يرفض التوكن المنتهي/المزور)
async function verifyIdToken(idToken, apiKey) {
  const r = await fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + encodeURIComponent(apiKey),
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken })
    }
  );
  if (!r.ok) return null;
  const data = await r.json().catch(() => null);
  const user = data && data.users && data.users[0];
  if (!user || !user.localId) return null;
  return { uid: user.localId, email: String(user.email || '').toLowerCase() };
}

let cachedToken = null; // {token, exp}
async function serviceAccountToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.exp > now + 60) return cachedToken.token;
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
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
  cachedToken = { token: data.access_token, exp: now + (data.expires_in || 3600) };
  return cachedToken.token;
}

async function adminApi(sa, accessToken, action, body) {
  const url = 'https://identitytoolkit.googleapis.com/v1/projects/' +
    encodeURIComponent(sa.project_id) + '/accounts:' + action;
  const r = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + accessToken
    },
    body: JSON.stringify(body)
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}

// سجل تدقيق في Firestore (دون كلمة المرور). فشله لا يوقف العملية.
async function auditLog(sa, accessToken, entry) {
  try {
    const url = 'https://firestore.googleapis.com/v1/projects/' +
      encodeURIComponent(sa.project_id) +
      '/databases/(default)/documents/adminAudit';
    await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + accessToken
      },
      body: JSON.stringify({
        fields: {
          adminUid: { stringValue: entry.adminUid },
          adminEmail: { stringValue: entry.adminEmail || '' },
          targetUsername: { stringValue: entry.targetUsername },
          action: { stringValue: 'reset_password' },
          at: { timestampValue: new Date().toISOString() }
        }
      })
    });
  } catch (e) { /* تجاهل */ }
}

function generateTempPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const bytes = crypto.randomBytes(12);
  let out = '';
  for (let i = 0; i < 12; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

module.exports = async (req, res) => {
  const sa = parseServiceAccount();
  const { emails, uids } = allowList();
  // مفتاح الويب عام بطبيعته (ظاهر في index.html) وليس سراً؛ يمكن تجاوزه بمتغير بيئة.
  const apiKey = process.env.FIREBASE_WEB_API_KEY || 'AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w';

  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!idToken) return send(res, 401, { ok: false, error: 'unauthorized' });
  if (!apiKey) return send(res, 503, { ok: false, error: 'not_configured' });

  let caller;
  try {
    caller = await verifyIdToken(idToken, apiKey);
  } catch (e) {
    return send(res, 502, { ok: false, error: 'verify_failed' });
  }
  if (!caller) return send(res, 401, { ok: false, error: 'unauthorized' });

  const isAdmin = uids.includes(caller.uid) ||
    (caller.email && emails.includes(caller.email));
  if (!isAdmin) return send(res, 403, { ok: false, error: 'forbidden' });

  if (req.method === 'GET') {
    return send(res, 200, { ok: true, admin: true, configured: !!sa });
  }
  if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });

  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch (e) { body = {}; }
  }
  body = body || {};
  const username = String(body.username || '').trim().replace(/^@/, '').toLowerCase();
  if (!USERNAME_RE.test(username)) {
    return send(res, 400, { ok: false, error: 'invalid_username' });
  }
  let tempPassword = String(body.tempPassword || '');
  if (tempPassword && tempPassword.length < 8) {
    return send(res, 400, { ok: false, error: 'weak_temp_password' });
  }
  if (!tempPassword) tempPassword = generateTempPassword();

  try {
    const accessToken = await serviceAccountToken(sa);
    const email = username + '@' + USERNAME_DOMAIN;
    const lookup = await adminApi(sa, accessToken, 'lookup', { email: [email] });
    const target = lookup.data && lookup.data.users && lookup.data.users[0];
    if (!lookup.ok || !target || !target.localId) {
      return send(res, 404, { ok: false, error: 'user_not_found' });
    }
    const update = await adminApi(sa, accessToken, 'update', {
      localId: target.localId,
      password: tempPassword
    });
    if (!update.ok) {
      return send(res, 502, { ok: false, error: 'reset_failed' });
    }
    await auditLog(sa, accessToken, {
      adminUid: caller.uid,
      adminEmail: caller.email,
      targetUsername: username
    });
    // تُعاد الكلمة المؤقتة مرة واحدة للأدمن ليرسلها للمستخدم؛ لا تُسجَّل في لوج.
    return send(res, 200, { ok: true, username, tempPassword });
  } catch (e) {
    return send(res, 502, { ok: false, error: 'reset_failed' });
  }
};
