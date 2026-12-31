// إشعارات دفع (FCM) للمكالمات الواردة والرسائل والتطبيق مغلق.
// الأمان: الطلب موثّق بـFirebase ID token، والخادم يتحقق من Firestore
// أن المتصل/المرسل طرف فعلي في مكالمة ترن الآن أو رسالة حديثة قبل
// الإرسال، فلا يمكن إزعاج أي مستخدم بإشعارات اعتباطية. منع تكرار:
// تُعلَّم المكالمة/الرسالة pushSentAt بحساب الخدمة فلا يُرسل مرتين.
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
let cachedToken = null;
async function serviceAccountToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.exp > now + 60) return cachedToken.token;
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/cloud-platform',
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
  cachedToken = { token: data.access_token, exp: now + (data.expires_in || 3600) };
  return cachedToken.token;
}
function fsBase(sa) {
  return 'https://firestore.googleapis.com/v1/projects/' +
    encodeURIComponent(sa.project_id) + '/databases/(default)/documents';
}
async function fsGet(sa, accessToken, path) {
  const r = await fetch(fsBase(sa) + '/' + path, {
    headers: { 'Authorization': 'Bearer ' + accessToken } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('firestore_get_failed');
  return r.json();
}
async function fsPatchField(sa, accessToken, path, field, value) {
  const r = await fetch(fsBase(sa) + '/' + path +
    '?updateMask.fieldPaths=' + encodeURIComponent(field), {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + accessToken },
    body: JSON.stringify({ fields: { [field]: value } }) });
  return r.ok;
}
async function fsDelete(sa, accessToken, path) {
  await fetch(fsBase(sa) + '/' + path, {
    method: 'DELETE', headers: { 'Authorization': 'Bearer ' + accessToken } }).catch(() => {});
}
function str(fields, key) {
  return fields && fields[key] && typeof fields[key].stringValue === 'string'
    ? fields[key].stringValue : '';
}
function tsMs(fields, key) {
  const v = fields && fields[key] && fields[key].timestampValue;
  const t = v ? Date.parse(v) : NaN;
  return Number.isFinite(t) ? t : 0;
}
async function deviceTokens(sa, accessToken, uid) {
  const data = await fsGet(sa, accessToken,
    'users/' + encodeURIComponent(uid) + '/devices?pageSize=20');
  const docs = (data && data.documents) || [];
  return docs.map(d => ({
    name: d.name, token: str(d.fields, 'token'),
    platform: str(d.fields, 'platform')
  })).filter(d => d.token);
}
async function sendFcm(sa, accessToken, device, title, body, data, ttlSec) {
  const r = await fetch('https://fcm.googleapis.com/v1/projects/' +
    encodeURIComponent(sa.project_id) + '/messages:send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + accessToken },
    body: JSON.stringify({ message: device.platform === 'android' ? {
      // أندرويد أصلي: بيانات فقط بأولوية عالية حتى تبني خدمة FCM
      // في التطبيق الإشعار بنفسها (رنين مكالمة/فتح المحادثة) والتطبيق مغلق.
      token: device.token,
      data: Object.assign({}, data, { title, body }),
      android: { priority: 'high', ttl: ttlSec + 's' }
    } : {
      token: device.token,
      notification: { title, body },
      data,
      webpush: {
        headers: { Urgency: 'high', TTL: String(ttlSec) },
        notification: {
          title, body, icon: '/api/icon?size=192&v=3',
          badge: '/api/icon?size=192&v=3',
          tag: data.kind === 'call' ? 'alhloo-call-' + data.callId : 'alhloo-message',
          renotify: data.kind === 'call',
          requireInteraction: data.kind === 'call',
          vibrate: data.kind === 'call' ? [400, 200, 400, 200, 400] : [200]
        },
        fcm_options: { link: data.kind === 'call' ? '/?call=' + encodeURIComponent(data.callId) : '/' }
      }
    } })
  });
  if (r.ok) return 'sent';
  const err = await r.json().catch(() => ({}));
  const status = err && err.error && err.error.status;
  if (status === 'UNREGISTERED' || status === 'INVALID_ARGUMENT') {
    // رمز جهاز منتهٍ: نظّفه حتى لا يتراكم
    const path = device.name.split('/documents/')[1];
    if (path) await fsDelete(sa, accessToken, path);
    return 'cleaned';
  }
  return 'failed';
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
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

module.exports = async (req, res) => {
  const apiKey = process.env.FIREBASE_WEB_API_KEY || 'AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w';
  const authHeader = String(req.headers.authorization || '');
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!idToken) return send(res, 401, { ok: false, error: 'unauthorized' });
  let caller;
  try { caller = await verifyIdToken(idToken, apiKey); }
  catch (e) { return send(res, 502, { ok: false, error: 'verify_failed' }); }
  if (!caller) return send(res, 401, { ok: false, error: 'unauthorized' });
  if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });
  const sa = parseServiceAccount();
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });
  const body = await readBody(req);

  try {
    const accessToken = await serviceAccountToken(sa);
    let targetUid = '', title = '', text = '', data = {}, ttl = 3600;

    if (body.kind === 'call') {
      if (!ID_RE.test(String(body.callId || ''))) return send(res, 400, { ok: false, error: 'bad_request' });
      const doc = await fsGet(sa, accessToken, 'calls/' + encodeURIComponent(body.callId));
      if (!doc) return send(res, 404, { ok: false, error: 'not_found' });
      const f = doc.fields || {};
      if (str(f, 'caller') !== caller.uid) return send(res, 403, { ok: false, error: 'forbidden' });
      if (str(f, 'status') !== 'ringing') return send(res, 200, { ok: true, sent: 0, skipped: 'not_ringing' });
      if (Date.now() - tsMs(f, 'createdAt') > 60000) return send(res, 200, { ok: true, sent: 0, skipped: 'stale' });
      if (f.pushSentAt) return send(res, 200, { ok: true, sent: 0, skipped: 'already_sent' });
      await fsPatchField(sa, accessToken, 'calls/' + encodeURIComponent(body.callId),
        'pushSentAt', { timestampValue: new Date().toISOString() });
      targetUid = str(f, 'callee');
      const video = str(f, 'type') === 'video';
      title = video ? '🎥 مكالمة فيديو واردة' : '📞 مكالمة صوتية واردة';
      text = (str(f, 'callerName') || 'مستخدم') + ' يتصل بك الآن على راسلني';
      data = { kind: 'call', callId: String(body.callId), callType: video ? 'video' : 'audio' };
      ttl = 45;
    } else if (body.kind === 'message') {
      if (!ID_RE.test(String(body.chatId || '')) || !ID_RE.test(String(body.messageId || '')))
        return send(res, 400, { ok: false, error: 'bad_request' });
      const chat = await fsGet(sa, accessToken, 'chats/' + encodeURIComponent(body.chatId));
      if (!chat) return send(res, 404, { ok: false, error: 'not_found' });
      const parts = ((chat.fields || {}).participants || {}).arrayValue;
      const uids = ((parts && parts.values) || []).map(v => v.stringValue).filter(Boolean);
      if (!uids.includes(caller.uid)) return send(res, 403, { ok: false, error: 'forbidden' });
      const msgPath = 'chats/' + encodeURIComponent(body.chatId) +
        '/messages/' + encodeURIComponent(body.messageId);
      const msg = await fsGet(sa, accessToken, msgPath);
      if (!msg) return send(res, 404, { ok: false, error: 'not_found' });
      const mf = msg.fields || {};
      if (str(mf, 'senderId') !== caller.uid) return send(res, 403, { ok: false, error: 'forbidden' });
      if (Date.now() - tsMs(mf, 'createdAt') > 5 * 60000) return send(res, 200, { ok: true, sent: 0, skipped: 'stale' });
      if (mf.pushSentAt) return send(res, 200, { ok: true, sent: 0, skipped: 'already_sent' });
      await fsPatchField(sa, accessToken, msgPath, 'pushSentAt',
        { timestampValue: new Date().toISOString() });
      targetUid = uids.find(u => u !== caller.uid) || '';
      const info = ((chat.fields || {}).participantInfo || {}).mapValue;
      const mine = info && info.fields && info.fields[caller.uid] &&
        info.fields[caller.uid].mapValue && info.fields[caller.uid].mapValue.fields;
      const myName = str(mine, 'displayName') || 'رسالة جديدة';
      const type = str(mf, 'type');
      title = '💬 ' + myName;
      text = type === 'voice' ? '🎤 رسالة صوتية'
        : type === 'image' ? '📷 صورة'
        : (str(mf, 'text').slice(0, 120) || 'رسالة جديدة');
      data = { kind: 'message', chatId: String(body.chatId) };
      ttl = 86400;
    } else {
      return send(res, 400, { ok: false, error: 'bad_request' });
    }

    if (!targetUid) return send(res, 200, { ok: true, sent: 0 });
    const devices = await deviceTokens(sa, accessToken, targetUid);
    let sent = 0;
    for (const device of devices) {
      if (await sendFcm(sa, accessToken, device, title, text, data, ttl) === 'sent') sent++;
    }
    return send(res, 200, { ok: true, sent, devices: devices.length });
  } catch (e) {
    console.error('notify-push', e && e.message);
    return send(res, 502, { ok: false, error: 'notify_failed' });
  }
};
