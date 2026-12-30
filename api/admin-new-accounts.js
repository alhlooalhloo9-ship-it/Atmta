// لوحة الأدمن — تنبيهات «حساب جديد»: قائمة أحدث الحسابات، عدّاد
// غير المقروء، وتعليم كمقروء. التنبيه يُنشأ من العميل مرة واحدة عند
// أول إنشاء لملف المستخدم (adminNewAccountAlerts/{uid})، ولا يحمل أي
// كلمة مرور أو سر — الاسم واسم المستخدم ووقت الإنشاء فقط.
// الأمان: القراءة والتعليم كمقروء من الخادم فقط بعد التحقق من
// Firebase ID token لحساب في ADMIN_UIDS و/أو ADMIN_EMAILS؛ قواعد
// Firestore تمنع أي مستخدم عادي من قراءة التنبيهات أو تعديلها.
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
  if (!isAdmin) return send(res, 403, { ok: false, error: 'forbidden' });
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });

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
