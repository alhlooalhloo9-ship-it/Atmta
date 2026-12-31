// لوحة الأدمن — إدارة المستخدمين: قائمة، إيقاف مؤقت، تقييد،
// حذف حساب، مسح محادثات، تنبيه إداري.
// الأمان: حساب الخدمة من متغير بيئة Vercel فقط، والطلب يجب أن يحمل
// Firebase ID token لحساب في ADMIN_UIDS و/أو ADMIN_EMAILS.
// لا أسرار في العميل، وكل إجراء يُسجَّل في adminAudit دون أسرار.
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
    scope: 'https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging',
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
async function identityAdmin(sa, token, action, body) {
  const url = 'https://identitytoolkit.googleapis.com/v1/projects/' + encodeURIComponent(sa.project_id) + '/accounts:' + action;
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: JSON.stringify(body)
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}
// --- Firestore REST ---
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
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(val);
  if ('mapValue' in v) {
    const out = {};
    const f = v.mapValue.fields || {};
    for (const k of Object.keys(f)) out[k] = val(f[k]);
    return out;
  }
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
async function listCollection(sa, token, collection, pageSize, maskFields) {
  const docs = [];
  let pageToken = '';
  for (let page = 0; page < 10; page++) {
    let path = '/' + collection + '?pageSize=' + (pageSize || 300);
    if (maskFields) for (const m of maskFields) path += '&mask.fieldPaths=' + encodeURIComponent(m);
    if (pageToken) path += '&pageToken=' + encodeURIComponent(pageToken);
    const r = await fsReq(sa, token, 'GET', path);
    if (!r.ok) throw new Error('firestore_list_failed');
    for (const d of (r.data.documents || [])) docs.push(docFields(d));
    pageToken = r.data.nextPageToken || '';
    if (!pageToken) break;
  }
  return docs;
}
async function patchFields(sa, token, docPath, fields) {
  const mask = Object.keys(fields).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&');
  const r = await fsReq(sa, token, 'PATCH', '/' + docPath + '?' + mask, { fields });
  if (!r.ok) throw new Error('firestore_patch_failed');
  return r;
}
function identityError(data){return String((data&&data.error&&data.error.message)||'').slice(0,160);}
async function audit(sa, token, caller, action, targetUid, targetUsername, extra) {
  try {
    await fsReq(sa, token, 'POST', '/adminAudit', {
      fields: {
        adminUid: { stringValue: caller.uid },
        adminEmail: { stringValue: caller.email || '' },
        action: { stringValue: action },
        targetUid: { stringValue: targetUid || '' },
        targetUsername: { stringValue: targetUsername || '' },
        detail: { stringValue: String(extra || '').slice(0, 200) },
        at: { timestampValue: new Date().toISOString() }
      }
    });
  } catch (e) { /* فشل التدقيق لا يوقف الإجراء */ }
}
async function wipeChat(sa, token, chatId) {
  // امسح الرسائل دفعات ثم وثيقة المحادثة.
  for (let round = 0; round < 50; round++) {
    const msgs = await listCollection(sa, token, 'chats/' + encodeURIComponent(chatId) + '/messages', 300, ['senderId']);
    if (!msgs.length) break;
    const writes = msgs.map(m => ({ delete: m._name }));
    const r = await fsReq(sa, token, 'POST', ':commit', { writes });
    if (!r.ok) throw new Error('wipe_messages_failed');
    if (msgs.length < 300) break;
  }
  const del = await fsReq(sa, token, 'DELETE', '/chats/' + encodeURIComponent(chatId));
  if (!del.ok && del.status !== 404) throw new Error('wipe_chat_failed');
}
async function userChats(sa, token, uid) {
  // خصوصية: لا تُقرأ أسماء الأطراف ولا آخر رسالة؛ المشاركون فقط لغرض المسح الإداري دون عرض
  const chats = await listCollection(sa, token, 'chats', 500, ['participants']);
  return chats.filter(c => Array.isArray(c.participants) && c.participants.includes(uid));
}


async function sendBroadcastPush(sa, token, uid, title, body, chatId) {
  let sent = 0;
  try {
    const devs = await listCollection(sa, token, 'users/' + encodeURIComponent(uid) + '/devices', 20);
    for (const d of devs) {
      if (!d.token) continue;
      const data = { kind: 'message', chatId: String(chatId || '') };
      const message = d.platform === 'android' ? {
        token: d.token, data: Object.assign({}, data, { title, body }),
        android: { priority: 'high', ttl: '3600s' }
      } : {
        token: d.token, notification: { title, body }, data,
        webpush: { headers: { Urgency: 'high', TTL: '3600' },
          notification: { title, body, icon: '/api/icon?size=192&v=3', badge: '/api/icon?size=192&v=3', tag: 'alhloo-message', vibrate: [200] },
          fcm_options: { link: '/' } }
      };
      const r = await fetch('https://fcm.googleapis.com/v1/projects/' + encodeURIComponent(sa.project_id) + '/messages:send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
        body: JSON.stringify({ message })
      });
      if (r.ok) sent++;
    }
  } catch (e) { /* فشل الإشعار لا يوقف الرسالة */ }
  return sent;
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

    if (req.method === 'GET') {
      const users = await listCollection(sa, token, 'users', 300);
      // موقع التسجيل التقريبي من تنبيهات «حساب جديد» (للأدمن فقط؛
      // الحسابات القديمة بلا تنبيه تظهر «غير معروف» في الواجهة)
      const alerts = await listCollection(sa, token, 'adminNewAccountAlerts', 300,
        ['createdAt', 'signupCountry', 'signupRegion', 'signupCity', 'signupTimezone']);
      const alertByUid = {};
      for (const a of alerts) alertByUid[a._id] = a;
      // حالة التعطيل في Firebase Auth دفعة واحدة
      const disabled = {}; const authExists = {}; const authProvider = {};
      const ids = users.map(u => u._id).filter(Boolean);
      if (ids.length) {
        const look = await identityAdmin(sa, token, 'lookup', { localId: ids.slice(0, 100) });
        for (const u of ((look.data && look.data.users) || [])) {
          disabled[u.localId] = !!u.disabled; authExists[u.localId] = true;
          authProvider[u.localId] = ((u.providerUserInfo||[]).map(p=>p.providerId).join(',')) || 'password';
        }
      }
      const list = users.map(u => ({
        uid: u._id,
        displayName: u.displayName || '',
        username: u.username || '',
        email: u.email || '',
        lastSeenAt: u.lastSeenAt || null,
        createdAt: u.createdAt || (alertByUid[u._id] && alertByUid[u._id].createdAt) || null,
        signupCountry: (alertByUid[u._id] && alertByUid[u._id].signupCountry) || '',
        signupRegion: (alertByUid[u._id] && alertByUid[u._id].signupRegion) || '',
        signupCity: (alertByUid[u._id] && alertByUid[u._id].signupCity) || '',
        signupTimezone: (alertByUid[u._id] && alertByUid[u._id].signupTimezone) || '',
        accountStatus: u.accountStatus || 'active',
        permissions: Object.assign(
          { text: true, image: true, voice: true, calls: true, saveImages: true, screenshot: true },
          (u.permissions && typeof u.permissions === 'object') ? u.permissions : {}),
        disabled: !!disabled[u._id],
        authExists: !!authExists[u._id],
        authProvider: authProvider[u._id] || '',
        orphan: !authExists[u._id],
        isSelf: u._id === caller.uid,
        isAdmin: uids.includes(u._id)
      })).sort((a, b) => String(b.lastSeenAt || '').localeCompare(String(a.lastSeenAt || '')));
      let imageShareEnabled = true;
      try {
        const feat = await fsReq(sa, token, 'GET', '/appConfig/features');
        if (feat.ok && docFields(feat.data).imageShareEnabled === false) imageShareEnabled = false;
      } catch (e) {}
      return send(res, 200, { ok: true, users: list, imageShareEnabled });
    }

    if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });
    let body = req.body;
    if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = {}; } }
    body = body || {};
    const action = String(body.action || '');
    if (action === 'create_account') {
      const username = String(body.username || '').trim().replace(/^@+/, '').toLowerCase();
      const displayName = String(body.displayName || '').trim().slice(0, 80) || username;
      let password = String(body.password || '');
      if (!/^[a-z][a-z0-9_]{2,19}$/.test(username)) return send(res, 400, { ok: false, error: 'invalid_username' });
      if (password && password.length < 8) return send(res, 400, { ok: false, error: 'weak_password' });
      if (!password) password = crypto.randomBytes(9).toString('base64').replace(/[^a-zA-Z0-9]/g, '').slice(0, 12);
      const email = username + '@users.alhloo-chat.app';
      const su = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=' + encodeURIComponent(apiKey), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, displayName, returnSecureToken: false })
      });
      const suData = await su.json().catch(() => ({}));
      if (!su.ok || !suData.localId) {
        const msg = String((suData.error && suData.error.message) || '');
        if (msg.includes('EMAIL_EXISTS')) return send(res, 409, { ok: false, error: 'username_taken' });
        return send(res, 502, { ok: false, error: 'create_failed' });
      }
      const newUid = suData.localId;
      const nowIso2 = new Date().toISOString();
      const permFields = {};
      for (const k of ['text','image','voice','calls','saveImages','screenshot']) permFields[k] = { booleanValue: true };
      const prof = await fsReq(sa, token, 'PATCH', '/users/' + encodeURIComponent(newUid), {
        fields: {
          uid: { stringValue: newUid },
          displayName: { stringValue: displayName },
          nameLower: { stringValue: displayName.toLowerCase() },
          username: { stringValue: username },
          usernameLower: { stringValue: username },
          email: { stringValue: '' },
          emailLower: { stringValue: '' },
          photoURL: { stringValue: '' },
          online: { booleanValue: false },
          showPresence: { booleanValue: true },
          adminAlertPending: { booleanValue: false },
          createdByAdmin: { booleanValue: true },
          accountStatus: { stringValue: 'active' },
          permissions: { mapValue: { fields: permFields } },
          createdAt: { timestampValue: nowIso2 },
          lastSeenAt: { timestampValue: nowIso2 },
          updatedAt: { timestampValue: nowIso2 }
        }
      });
      if (!prof.ok) return send(res, 502, { ok: false, error: 'profile_failed', uid: newUid, username });
      await audit(sa, token, caller, 'create_account', newUid, username);
      // كلمة المرور تُعاد مرة واحدة فقط للأدمن ليعطيها للمستخدم؛ لا تُحفظ ولا تُسجَّل.
      return send(res, 200, { ok: true, action, uid: newUid, username, displayName, password });
    }
    if (action === 'set_image_share_global') {
      if (typeof body.value !== 'boolean') return send(res, 400, { ok: false, error: 'invalid_value' });
      await patchFields(sa, token, 'appConfig/features', {
        imageShareEnabled: { booleanValue: body.value },
        imageShareAt: { timestampValue: new Date().toISOString() }
      });
      await audit(sa, token, caller, action, '', '', 'imageShareEnabled=' + body.value);
      return send(res, 200, { ok: true, action, imageShareEnabled: body.value });
    }

    if (action === 'broadcast') {
      const message = String(body.message || '').trim().slice(0, 2000);
      if (!message) return send(res, 400, { ok: false, error: 'empty_message' });
      const displayName = (String(body.displayName || 'الإدارة').trim().slice(0, 40)) || 'الإدارة';
      const target = String(body.uid || 'all').trim();
      const allUsers = await listCollection(sa, token, 'users', 300);
      let recipients = allUsers.filter(u => u._id && u._id !== caller.uid);
      if (target !== 'all') {
        recipients = recipients.filter(u => u._id === target);
        if (!recipients.length) return send(res, 404, { ok: false, error: 'user_not_found' });
      }
      const nowIso2 = new Date().toISOString();
      const base = 'projects/' + sa.project_id + '/databases/(default)/documents';
      let delivered = 0, pushed = 0;
      for (let i = 0; i < recipients.length; i += 100) {
        const chunk = recipients.slice(i, i + 100);
        const writes = [];
        const jobs = [];
        for (const u of chunk) {
          const chatId = [caller.uid, u._id].sort().join('_');
          const msgId = 'b' + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
          const info = {};
          info[caller.uid] = { mapValue: { fields: {
            displayName: { stringValue: displayName }, email: { stringValue: '' },
            username: { stringValue: '' }, isAdmin: { booleanValue: true } } } };
          info[u._id] = { mapValue: { fields: {
            displayName: { stringValue: u.displayName || 'مستخدم' },
            email: { stringValue: u.username ? '' : (u.email || '') },
            username: { stringValue: u.username || '' } } } };
          writes.push({
            update: { name: base + '/chats/' + chatId, fields: {
              participants: { arrayValue: { values: [caller.uid, u._id].sort().map(x => ({ stringValue: x })) } },
              participantInfo: { mapValue: { fields: info } },
              lastMessage: { stringValue: message.slice(0, 200) },
              lastSenderId: { stringValue: caller.uid },
              updatedAt: { timestampValue: nowIso2 }
            } },
            updateMask: { fieldPaths: ['participants', 'participantInfo', 'lastMessage', 'lastSenderId', 'updatedAt'] },
            updateTransforms: [
              { fieldPath: 'unreadCounts.' + u._id, increment: { integerValue: '1' } }
            ]
          });
          writes.push({
            update: { name: base + '/chats/' + chatId + '/messages/' + msgId, fields: {
              senderId: { stringValue: caller.uid },
              text: { stringValue: message },
              broadcast: { booleanValue: true },
              createdAt: { timestampValue: nowIso2 }
            } }
          });
          jobs.push({ uid: u._id, chatId });
        }
        const r = await fsReq(sa, token, 'POST', ':commit', { writes });
        if (!r.ok) return send(res, 502, { ok: false, error: 'broadcast_failed', detail: JSON.stringify(r.data).slice(0, 160) });
        delivered += chunk.length;
        for (const j of jobs) pushed += await sendBroadcastPush(sa, token, j.uid, '💬 ' + displayName, message.slice(0, 120), j.chatId);
      }
      await audit(sa, token, caller, 'broadcast', target === 'all' ? '' : target, '', 'recipients=' + delivered + ' ' + message.slice(0, 80));
      return send(res, 200, { ok: true, action, recipients: delivered, pushed });
    }
    const targetUid = String(body.uid || '').trim();
    if (!targetUid || targetUid.length > 200) return send(res, 400, { ok: false, error: 'invalid_uid' });

    // خصوصية: لا يوجد إجراء لعرض محادثات المستخدمين أو آخر رسائلهم في لوحة الأدمن.

    const destructive = ['suspend', 'restrict', 'delete_account', 'wipe_all_chats'];
    if (destructive.includes(action) && targetUid === caller.uid) {
      return send(res, 400, { ok: false, error: 'cannot_target_self' });
    }
    if (['suspend', 'delete_account'].includes(action) && uids.includes(targetUid)) {
      return send(res, 400, { ok: false, error: 'cannot_target_admin' });
    }

    // اسم المستخدم للتدقيق والعرض
    let targetUsername = '';
    const prof = await fsReq(sa, token, 'GET', '/users/' + encodeURIComponent(targetUid));
    if (prof.ok) targetUsername = docFields(prof.data).username || '';
    const nowIso = new Date().toISOString();

    if (action === 'suspend' || action === 'unsuspend' || action === 'reactivate_account') {
      const suspend = action === 'suspend';
      const upd = await identityAdmin(sa, token, 'update', {
        localId: targetUid,
        disableUser: suspend,
        validSince: String(Math.floor(Date.now() / 1000))
      });
      const updErr = identityError(upd.data);
      const authMissing = !upd.ok && /USER_NOT_FOUND|NOT_FOUND/i.test(updErr);
      if (!upd.ok && !authMissing) return send(res, 502, { ok: false, error: 'identity_update_failed', detail: updErr });
      if (prof.ok) await patchFields(sa, token, 'users/' + encodeURIComponent(targetUid), {
        accountStatus: { stringValue: suspend ? 'suspended' : 'active' },
        statusAt: { timestampValue: nowIso }
      });
      else if (suspend) return send(res, 404, { ok: false, error: 'user_not_found' });
      await audit(sa, token, caller, action, targetUid, targetUsername, authMissing ? 'auth_missing' : '');
      return send(res, 200, { ok: true, action, uid: targetUid, authMissing: !!authMissing,
        warning: authMissing ? 'auth_missing' : '' });
    }
    if (action === 'set_username') {
      const username = String(body.username || '').trim().replace(/^@+/, '').toLowerCase();
      const password = String(body.password || '');
      if (!/^[a-z][a-z0-9_]{2,19}$/.test(username)) return send(res, 400, { ok: false, error: 'invalid_username' });
      if (password && password.length < 8) return send(res, 400, { ok: false, error: 'weak_password' });
      if (!prof.ok) return send(res, 404, { ok: false, error: 'user_not_found' });
      const all = await listCollection(sa, token, 'users', 300, ['usernameLower','username']);
      const taken = all.some(x => x._id !== targetUid && String(x.usernameLower || x.username || '').toLowerCase() === username);
      if (taken) return send(res, 409, { ok: false, error: 'username_taken' });
      let loginEnabled = false;
      if (password) {
        // تفعيل الدخول باسم المستخدم: بريد اصطناعي + كلمة مرور (يستبدل دخول Google)
        const upd = await identityAdmin(sa, token, 'update', {
          localId: targetUid, email: username + '@users.alhloo-chat.app',
          emailVerified: true, password, disableUser: false,
          validSince: String(Math.floor(Date.now() / 1000))
        });
        if (!upd.ok) {
          const e = identityError(upd.data);
          if (/EMAIL_EXISTS/i.test(e)) return send(res, 409, { ok: false, error: 'username_taken', detail: e });
          return send(res, 502, { ok: false, error: 'identity_update_failed', detail: e });
        }
        loginEnabled = true;
      }
      await patchFields(sa, token, 'users/' + encodeURIComponent(targetUid), {
        username: { stringValue: username },
        usernameLower: { stringValue: username },
        accountStatus: { stringValue: 'active' },
        statusAt: { timestampValue: nowIso },
        updatedAt: { timestampValue: nowIso }
      });
      await audit(sa, token, caller, 'set_username', targetUid, username, 'loginEnabled=' + loginEnabled);
      return send(res, 200, { ok: true, action, uid: targetUid, username, loginEnabled });
    }
    if (action === 'restrict' || action === 'unrestrict') {
      if (!prof.ok) return send(res, 404, { ok: false, error: 'user_not_found' });
      await patchFields(sa, token, 'users/' + encodeURIComponent(targetUid), {
        accountStatus: { stringValue: action === 'restrict' ? 'restricted' : 'active' },
        statusAt: { timestampValue: nowIso }
      });
      await audit(sa, token, caller, action, targetUid, targetUsername);
      return send(res, 200, { ok: true, action, uid: targetUid });
    }
    if (action === 'set_permission') {
      const KEYS = ['text', 'image', 'voice', 'calls', 'saveImages', 'screenshot'];
      const key = String(body.key || '');
      if (!KEYS.includes(key) || typeof body.value !== 'boolean') {
        return send(res, 400, { ok: false, error: 'invalid_permission' });
      }
      if (targetUid === caller.uid) return send(res, 400, { ok: false, error: 'cannot_target_self' });
      if (uids.includes(targetUid)) return send(res, 400, { ok: false, error: 'cannot_target_admin' });
      if (!prof.ok) return send(res, 404, { ok: false, error: 'user_not_found' });
      const cur = docFields(prof.data).permissions;
      const perms = Object.assign(
        { text: true, image: true, voice: true, calls: true, saveImages: true, screenshot: true },
        (cur && typeof cur === 'object') ? cur : {});
      perms[key] = body.value;
      const fields = {};
      for (const k of KEYS) fields[k] = { booleanValue: perms[k] !== false };
      await patchFields(sa, token, 'users/' + encodeURIComponent(targetUid), {
        permissions: { mapValue: { fields } },
        permissionsAt: { timestampValue: nowIso }
      });
      await audit(sa, token, caller, 'set_permission', targetUid, targetUsername, key + '=' + body.value);
      return send(res, 200, { ok: true, action, uid: targetUid, key, value: body.value, permissions: perms });
    }
    if (action === 'notify') {
      const message = String(body.message || '').trim().slice(0, 1000);
      if (!message) return send(res, 400, { ok: false, error: 'empty_message' });
      const r = await fsReq(sa, token, 'PATCH', '/adminNotices/' + encodeURIComponent(targetUid), {
        fields: {
          uid: { stringValue: targetUid },
          message: { stringValue: message },
          noticeId: { stringValue: crypto.randomBytes(8).toString('hex') },
          at: { timestampValue: nowIso }
        }
      });
      if (!r.ok) return send(res, 502, { ok: false, error: 'notify_failed' });
      await audit(sa, token, caller, 'notify', targetUid, targetUsername, message.slice(0, 80));
      return send(res, 200, { ok: true, action, uid: targetUid });
    }
    if (action === 'wipe_all_chats') {
      const chats = await userChats(sa, token, targetUid);
      for (const c of chats) await wipeChat(sa, token, c._id);
      await audit(sa, token, caller, 'wipe_all_chats', targetUid, targetUsername, String(chats.length));
      return send(res, 200, { ok: true, action, uid: targetUid, wiped: chats.length });
    }
    if (action === 'delete_account') {
      let wiped = 0;
      if (body.wipeChats) {
        const chats = await userChats(sa, token, targetUid);
        for (const c of chats) await wipeChat(sa, token, c._id);
        wiped = chats.length;
      }
      for (const sub of ['devices','hiddenChats']) {
        try {
          const docs = await listCollection(sa, token, 'users/' + encodeURIComponent(targetUid) + '/' + sub, 100, ['uid']);
          for (const d of docs) await fsReq(sa, token, 'DELETE', '/users/' + encodeURIComponent(targetUid) + '/' + sub + '/' + encodeURIComponent(d._id));
        } catch (e) { /* أكمل الحذف */ }
      }
      const delProf = await fsReq(sa, token, 'DELETE', '/users/' + encodeURIComponent(targetUid));
      await fsReq(sa, token, 'DELETE', '/adminNotices/' + encodeURIComponent(targetUid));
      await fsReq(sa, token, 'DELETE', '/adminNewAccountAlerts/' + encodeURIComponent(targetUid));
      const del = await identityAdmin(sa, token, 'delete', { localId: targetUid });
      const delErr = identityError(del.data);
      const authMissing = !del.ok && /USER_NOT_FOUND|NOT_FOUND/i.test(delErr);
      if (!del.ok && !authMissing) return send(res, 502, { ok: false, error: 'identity_delete_failed', detail: delErr, wiped, profileDeleted: delProf.ok || delProf.status === 404 });
      await audit(sa, token, caller, 'delete_account', targetUid, targetUsername, 'wipeChats=' + !!body.wipeChats + ' wiped=' + wiped + (authMissing ? ' auth_missing' : ''));
      return send(res, 200, { ok: true, action, uid: targetUid, wiped, authMissing: !!authMissing });
    }
    return send(res, 400, { ok: false, error: 'unknown_action' });
  } catch (e) {
    return send(res, 502, { ok: false, error: 'admin_users_failed' });
  }
};
