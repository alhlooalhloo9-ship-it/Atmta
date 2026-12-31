// لوحة دعم الأدمن — نشر قواعد Firestore من داخل التطبيق.
// الأمان: لا يُقبل أي نص قواعد من العميل إطلاقاً؛ النص ثابت مضمّن هنا
// ومطابق تماماً لملف firestore.rules في المستودع. الطلب يجب أن يحمل
// Firebase ID token لحساب في ADMIN_UIDS (و/أو ADMIN_EMAILS)، ومفتاح
// حساب الخدمة من متغير بيئة Vercel فقط ولا يوجد في الكود.
const crypto = require('crypto');

const RULES_TEXT = `rules_version = '2';

// راسلني — قواعد أمان Firestore
// انسخ محتوى هذا الملف كاملاً إلى Firebase Console > Firestore Database > Rules ثم اضغط Publish.

service cloud.firestore {
  match /databases/{database}/documents {

    function signedIn() {
      return request.auth != null;
    }

    // حالة الحساب من لوحة الأدمن (accountStatus في ملف المستخدم):
    // active يرسل ويتصل، restricted/suspended يقرأ فقط ولا يرسل ولا يتصل.
    // الخادم وحده يغيّر الحالة؛ المستخدم لا يقدر يمسحها عن نفسه (أدناه).
    // صلاحيات لكل مستخدم يضبطها الأدمن (permissions في ملفه):
    // كلها مفعّلة افتراضياً عند إنشاء الحساب، والمستخدم لا يقدر
    // تغييرها بنفسه (أدناه)؛ الخادم وحده يبدّلها من لوحة الأدمن.
    function userPerm(name) {
      return signedIn()
        && (!exists(/databases/$(database)/documents/users/$(request.auth.uid))
            || get(/databases/$(database)/documents/users/$(request.auth.uid))
                 .data.get('permissions', {}).get(name, true) == true);
    }

    function accountActive() {
      return signedIn()
        && (!exists(/databases/$(database)/documents/users/$(request.auth.uid))
            || get(/databases/$(database)/documents/users/$(request.auth.uid))
                 .data.get('accountStatus', 'active') == 'active');
    }

    // ملفات المستخدمين: أي مستخدم مسجل يقدر يبحث ويقرأ الملفات،
    // لكن كل واحد يكتب/يعدّل ملفه هو فقط.
    match /users/{userId} {
      allow read: if signedIn();
      // إنشاء الملف: بلا حالة إدارية. التحديث: لا يقدر المستخدم تغيير
      // accountStatus/statusAt بنفسه (يبقيان كما ضبطهما الأدمن).
      allow create: if signedIn()
        && request.auth.uid == userId
        && request.resource.data.uid == userId
        && (!('photoURL' in request.resource.data)
            || (request.resource.data.photoURL is string
                && request.resource.data.photoURL.size() <= 130000))
        && request.resource.data.get('accountStatus', 'active') == 'active'
        && (!('permissions' in request.resource.data)
            || (request.resource.data.permissions is map
                && request.resource.data.permissions.keys().hasOnly(
                     ['text', 'image', 'voice', 'calls', 'saveImages', 'screenshot'])));
      allow update: if signedIn()
        && request.auth.uid == userId
        && request.resource.data.uid == userId
        && (!('photoURL' in request.resource.data)
            || (request.resource.data.photoURL is string
                && request.resource.data.photoURL.size() <= 130000))
        && request.resource.data.get('accountStatus', 'active')
             == resource.data.get('accountStatus', 'active')
        && request.resource.data.get('statusAt', '')
             == resource.data.get('statusAt', '')
        && request.resource.data.get('permissions', {})
             == resource.data.get('permissions', {});
      allow delete: if false;

      // رموز إشعارات أجهزة المستخدم (FCM): صاحب الحساب فقط يقرأ/يكتب/يحذف
      // رموز أجهزته؛ الخادم يقرأها بحساب الخدمة لإرسال إشعار مكالمة/رسالة.
      // أسماء مستعارة خاصة بصاحب الحساب: يغيّر من طرفه اسم أي شخص
      // يراسله فيظهر الاسم الجديد عنده فقط، ولا يراه الطرف الآخر ولا
      // أي مستخدم آخر، ولا يتغير اسم العرض الأصلي.
      match /aliases/{peerId} {
        allow read, delete: if signedIn() && request.auth.uid == userId;
        allow create, update: if signedIn()
          && request.auth.uid == userId
          && peerId != userId
          && request.resource.data.keys().hasOnly(['alias', 'updatedAt'])
          && request.resource.data.alias is string
          && request.resource.data.alias.size() > 0
          && request.resource.data.alias.size() <= 60;
      }


      // حذف لديّ: ما أخفاه صاحب الحساب عنده فقط (رسائل محددة أو محادثة
      // كاملة حتى وقت معيّن). صاحب الحساب وحده يقرأ/يكتب، ولا يمسّ
      // رسائل الطرف الآخر ولا يراها أحد غيره.
      match /hiddenChats/{chatId} {
        allow read, delete: if signedIn() && request.auth.uid == userId;
        allow create, update: if signedIn()
          && request.auth.uid == userId
          && request.resource.data.keys().hasOnly(['clearedAtMs', 'msgIds', 'updatedAt'])
          && (!('clearedAtMs' in request.resource.data)
              || (request.resource.data.clearedAtMs is number
                  && request.resource.data.clearedAtMs >= 0))
          && (!('msgIds' in request.resource.data)
              || (request.resource.data.msgIds is list
                  && request.resource.data.msgIds.size() <= 5000));
      }

      match /devices/{deviceId} {
        allow read, delete: if signedIn() && request.auth.uid == userId;
        allow create, update: if signedIn()
          && request.auth.uid == userId
          && request.resource.data.uid == userId
          && request.resource.data.token is string
          && request.resource.data.token.size() > 20
          && request.resource.data.token.size() <= 500;
      }
    }

    // إعدادات عامة غير سرية (مفتاح VAPID العام لإشعارات الويب):
    // المسجلون يقرأون، والكتابة للخادم فقط عبر لوحة الأدمن.
    match /appConfig/{configId} {
      allow read: if signedIn();
      allow write: if false;
    }

    // تنبيه إداري لمستخدم: يقرأ تنبيهه هو فقط، والكتابة للخادم فقط.
    match /adminNotices/{noticeUid} {
      allow read: if signedIn() && request.auth.uid == noticeUid;
      allow write: if false;
    }

// تنبيه «حساب جديد» للأدمن: يُنشأ مرة واحدة عند أول إنشاء لملف
    // المستخدم (وثيقة باسم uid نفسه) وفيه الاسم واسم المستخدم ووقت
    // الإنشاء فقط — لا كلمة مرور ولا أي سر أبداً. لا قراءة ولا تعديل
    // ولا حذف لأي مستخدم عادي؛ الأدمن يقرأ ويعلّم كمقروء عبر الخادم
    // (api/admin-new-accounts.js) بعد التحقق من توكنه وقائمة الأدمن.
    // اسم المستخدم يجب أن يطابق البريد الاصطناعي للحساب، أو فارغاً
    // لحسابات Google، فلا تزوير تنبيه باسم غيرك.
    match /adminNewAccountAlerts/{alertUid} {
      allow read, update, delete: if false;
      allow create: if signedIn()
        && request.auth.uid == alertUid
        && request.resource.data.keys().hasOnly(
             ['uid', 'displayName', 'username', 'createdAt', 'read'])
        && request.resource.data.uid == alertUid
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() > 0
        && request.resource.data.displayName.size() <= 80
        && request.resource.data.username is string
        && request.resource.data.username.size() <= 30
        && (request.resource.data.username == ''
            || request.auth.token.email
                 == request.resource.data.username + '@users.alhloo-chat.app')
        && request.resource.data.createdAt == request.time
        && request.resource.data.read == false;
    }

    // روابط دعوة «مشاركة حسابي»: رمز عشوائي طويل صالح 24 ساعة.
    // القراءة المفردة عامة لمن يحمل الرابط (فيه الاسم واسم المستخدم فقط،
    // بلا أي بيانات حساسة) حتى يرى الزائر صفحة الدعوة قبل إنشاء حسابه؛
    // لا سرد (list) إطلاقاً، والرمز 48 حرفاً عشوائياً فلا يُخمَّن.
    // الإنشاء لصاحب الحساب النشط فقط وبانتهاء خلال 25 ساعة كحد أقصى،
    // والحذف (الإلغاء) للمالك فقط، ولا تعديل.
    match /inviteLinks/{token} {
      allow get: if true;
      allow list: if false;
      allow create: if accountActive()
        && token.size() >= 32 && token.size() <= 64
        && request.resource.data.keys().hasOnly(
             ['ownerUid', 'ownerName', 'ownerUsername', 'createdAt', 'expiresAt'])
        && request.resource.data.ownerUid == request.auth.uid
        && request.resource.data.ownerName is string
        && request.resource.data.ownerName.size() <= 80
        && request.resource.data.ownerUsername is string
        && request.resource.data.ownerUsername.size() <= 30
        && request.resource.data.createdAt is number
        && request.resource.data.expiresAt is number
        && request.resource.data.expiresAt > request.time.toMillis()
        && request.resource.data.expiresAt
             <= request.time.toMillis() + 25 * 60 * 60 * 1000;
      allow update: if false;
      allow delete: if signedIn() && resource.data.ownerUid == request.auth.uid;
    }

    // المحادثات الفردية: المشاركون فقط.
    match /chats/{chatId} {
      allow read: if signedIn()
        && request.auth.uid in resource.data.participants;

      allow create: if accountActive()
        && request.auth.uid in request.resource.data.participants
        && request.resource.data.participants.size() == 2;

      // التحديث للمشاركين فقط دون تغيير المشاركين. حقل deletingBy
      // لا يُضبط إلا باسم الحاذف نفسه (يُستخدم لحذف المحادثة كاملة).
      allow update: if signedIn()
        && request.auth.uid in resource.data.participants
        && request.resource.data.participants == resource.data.participants
        && (!('deletingBy' in request.resource.data)
            || request.resource.data.deletingBy == request.auth.uid
            || request.resource.data.deletingBy == resource.data.get('deletingBy', ''));

      // حذف المحادثة كاملة: فقط المشارك الذي علّمها deletingBy باسمه
      // بعد مسح رسائلها، فيختفي كل شيء من البيانات عند الطرفين.
      allow delete: if signedIn()
        && request.auth.uid in resource.data.participants
        && resource.data.get('deletingBy', '') == request.auth.uid;

      // الرسائل داخل المحادثة: المشاركون يقرأون،
      // والمرسل يجب أن يكون هو المستخدم المسجل نفسه.
      match /messages/{messageId} {
        allow read: if signedIn()
          && request.auth.uid in get(/databases/$(database)/documents/chats/$(chatId)).data.participants;

        allow create: if accountActive()
          && request.resource.data.senderId == request.auth.uid
          && request.auth.uid in get(/databases/$(database)/documents/chats/$(chatId)).data.participants
          && (
            // رسالة نصية
            (userPerm('text')
              && request.resource.data.text is string
              && request.resource.data.text.size() > 0
              && request.resource.data.text.size() <= 4000
              && !('type' in request.resource.data)
              && !('audioData' in request.resource.data)
              && !('imageData' in request.resource.data))
            ||
            // رسالة صوتية مضغوطة داخل الوثيقة حتى 4 دقائق (حد صارم للحجم والمدة والنوع)
            (userPerm('voice')
              && request.resource.data.type == 'voice'
              && request.resource.data.text == '🎤 رسالة صوتية'
              && request.resource.data.audioData is string
              && request.resource.data.audioData.size() > 0
              && request.resource.data.audioData.size() <= 850000
              && request.resource.data.audioData.matches('data:audio/(webm|mp4|ogg|mpeg|wav).*')
              && request.resource.data.durationSec is number
              && request.resource.data.durationSec > 0
              && request.resource.data.durationSec <= 245
              && !('imageData' in request.resource.data))
            ||
            // صورة مضغوطة داخل الوثيقة (حد صارم للحجم والنوع، والتعليق في text)
            (userPerm('image')
              && request.resource.data.type == 'image'
              && request.resource.data.text is string
              && request.resource.data.text.size() > 0
              && request.resource.data.text.size() <= 4000
              && request.resource.data.imageData is string
              && request.resource.data.imageData.size() > 0
              && request.resource.data.imageData.size() <= 850000
              && request.resource.data.imageData.matches('data:image/(jpeg|png|webp|gif);base64,.*')
              && !('audioData' in request.resource.data)
              && (!('imageWidth' in request.resource.data)
                  || (request.resource.data.imageWidth is number
                      && request.resource.data.imageWidth > 0
                      && request.resource.data.imageWidth <= 10000))
              && (!('imageHeight' in request.resource.data)
                  || (request.resource.data.imageHeight is number
                      && request.resource.data.imageHeight > 0
                      && request.resource.data.imageHeight <= 10000)))
          );

        allow update: if false;

        // حذف للجميع: المرسل يحذف رسائله هو فقط (مفردة أو محددة).
        // الاستثناء الوحيد حذف المحادثة كاملة: من علّمها deletingBy
        // باسمه يمسح رسائل الطرفين ثم وثيقة المحادثة — وهي الصلاحية
        // نفسها التي يملكها أي مشارك بحذف المحادثة كلها أصلاً.
        allow delete: if signedIn()
          && request.auth.uid in get(/databases/$(database)/documents/chats/$(chatId)).data.participants
          && (resource.data.senderId == request.auth.uid
              || get(/databases/$(database)/documents/chats/$(chatId)).data.get('deletingBy', '') == request.auth.uid);
      }
    }

    // مكالمات صوت/فيديو 1-لـ1: إشارات WebRTC فقط (offer/answer/ICE)،
    // الوسائط تمر مباشرة بين الهاتفين ولا تُحفظ. الطرفان فقط.
    match /calls/{callId} {
      function isParty() {
        return signedIn()
          && (request.auth.uid == resource.data.caller
              || request.auth.uid == resource.data.callee);
      }
      allow read: if isParty();
      allow create: if accountActive() && userPerm('calls')
        && request.resource.data.caller == request.auth.uid
        && request.resource.data.callee is string
        && request.resource.data.callee != request.auth.uid
        && request.resource.data.type in ['audio', 'video']
        && request.resource.data.status == 'ringing'
        && request.resource.data.offer is map
        && request.resource.data.offer.sdp is string
        && request.resource.data.offer.sdp.size() <= 20000;
      allow update: if isParty()
        && request.resource.data.caller == resource.data.caller
        && request.resource.data.callee == resource.data.callee
        && request.resource.data.type == resource.data.type
        && request.resource.data.status in
             ['ringing', 'accepted', 'rejected', 'busy', 'cancelled', 'ended', 'missed']
        && (!('answer' in request.resource.data)
            || (request.resource.data.answer is map
                && request.resource.data.answer.sdp is string
                && request.resource.data.answer.sdp.size() <= 20000));
      allow delete: if isParty();

      match /{candidates}/{candidateId} {
        allow read, create, delete: if signedIn()
          && candidates in ['callerCandidates', 'calleeCandidates']
          && (request.auth.uid == get(/databases/$(database)/documents/calls/$(callId)).data.caller
              || request.auth.uid == get(/databases/$(database)/documents/calls/$(callId)).data.callee);
        allow update: if false;
      }
    }

    // أي شيء آخر مرفوض افتراضياً.
    match /{document=**} {
      allow read, write: if false;
    }
  }
}`;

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

async function verifyIdToken(idToken, apiKey) {
  const r = await fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + encodeURIComponent(apiKey),
    { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }) }
  );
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
    scope: 'https://www.googleapis.com/auth/firebase https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/datastore',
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

async function rulesApi(accessToken, method, path, body) {
  const r = await fetch('https://firebaserules.googleapis.com/v1/' + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + accessToken },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}

async function auditLog(sa, accessToken, caller) {
  try {
    const url = 'https://firestore.googleapis.com/v1/projects/' +
      encodeURIComponent(sa.project_id) +
      '/databases/(default)/documents/adminAudit';
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + accessToken },
      body: JSON.stringify({ fields: {
        adminUid: { stringValue: caller.uid },
        adminEmail: { stringValue: caller.email || '' },
        targetUsername: { stringValue: '' },
        action: { stringValue: 'publish_firestore_rules' },
        at: { timestampValue: new Date().toISOString() }
      } })
    });
  } catch (e) { /* فشل التدقيق لا يكسر النشر */ }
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

  const { emails, uids } = allowList();
  const isAdmin = uids.includes(caller.uid) ||
    (caller.email && emails.includes(caller.email));
  if (!isAdmin) return send(res, 403, { ok: false, error: 'forbidden' });
  if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' });

  const sa = parseServiceAccount();
  if (!sa) return send(res, 503, { ok: false, error: 'not_configured' });
  const project = sa.project_id;

  try {
    const accessToken = await serviceAccountToken(sa);
    // 1) إنشاء ruleset جديد بالنص الثابت المضمّن
    const created = await rulesApi(accessToken, 'POST',
      'projects/' + encodeURIComponent(project) + '/rulesets', {
        source: { files: [{ name: 'firestore.rules', content: RULES_TEXT }] }
      });
    if (!created.ok || !created.data.name) {
      return send(res, 502, { ok: false, error: 'ruleset_failed' });
    }
    // 2) توجيه إصدار cloud.firestore إلى الـruleset الجديد
    const releaseName = 'projects/' + project + '/releases/cloud.firestore';
    const patched = await rulesApi(accessToken, 'PATCH',
      releaseName + '?updateMask=rulesetName', {
        release: { name: releaseName, rulesetName: created.data.name }
      });
    if (!patched.ok) {
      // قد لا يوجد release بعد في مشروع جديد: أنشئه
      const made = await rulesApi(accessToken, 'POST',
        'projects/' + encodeURIComponent(project) + '/releases', {
          name: releaseName, rulesetName: created.data.name
        });
      if (!made.ok) return send(res, 502, { ok: false, error: 'release_failed' });
    }
    await auditLog(sa, accessToken, caller);
    return send(res, 200, { ok: true, published: true });
  } catch (e) {
    return send(res, 502, { ok: false, error: 'publish_failed' });
  }
};
