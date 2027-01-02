package app.alhloo.chat;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.IntentFilter;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.PermissionRequest;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.JavascriptInterface;
import android.webkit.WebViewClient;
import android.widget.Toast;

import com.google.firebase.messaging.FirebaseMessaging;

import java.lang.ref.WeakReference;

import java.util.ArrayList;
import java.util.List;

/**
 * راسلني — غلاف أندرويد أصلي خفيف حول تطبيق الويب.
 * الحسابات والبيانات والمكالمات نفسها تماماً كما في المتصفح.
 */
public class MainActivity extends Activity {

    private static final String HOME_URL = "https://alhloo-chat.vercel.app/?source=android";
    private static final String HOST = "alhloo-chat.vercel.app";
    private static final int REQ_PERMISSIONS = 1001;
    private static final int REQ_FILE_CHOOSER = 1002;
    private static final int REQ_NOTIFICATIONS = 1004;
    private static WeakReference<MainActivity> currentInstance;
    static volatile boolean isForeground=false;
    static volatile String openChatId="";

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private long updateDownloadId = -1;
    private Uri pendingInstallUri;
    private BroadcastReceiver downloadReceiver;
    private AlertDialog updateProgressDialog;
    private final Handler updateProgressHandler = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        currentInstance = new WeakReference<>(this);
        FirebaseInit.ensure(this);
        RaselniMessagingService.ensureChannels(this);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        webView = new WebView(this);
        webView.setBackgroundColor(0xFF0B3D2E); // لا شاشة بيضاء أثناء تحميل الصفحة
        // إن أوقف الأدمن تصوير الشاشة عن هذا الحساب سابقاً يبقى المنع
        // مطبقاً من أول لحظة قبل تحميل الصفحة (يُحفظ على الجهاز).
        if (!getSharedPreferences("raselni", MODE_PRIVATE)
                .getBoolean("screenshotAllowed", true)) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        webView.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(webView);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false); // رنين/صوت مكالمة دون لمس
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(true);
        s.setLoadWithOverviewMode(false); // الصفحة متجاوبة أصلاً؛ لا تصغير/تكبير تلقائي
        s.setUseWideViewPort(true);
        s.setSupportZoom(false);
        s.setTextZoom(100); // مقياس خط ثابت: لا تتضخم الواجهة مع حجم خط النظام
        s.setLayoutAlgorithm(WebSettings.LayoutAlgorithm.NORMAL);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setUserAgentString(s.getUserAgentString() + " AlhlooChatAndroid/2.0");

        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true);

        // جسر أندرويد: صلاحية تصوير الشاشة (FLAG_SECURE) وتحديث
        // الغلاف داخل التطبيق نفسه (تنزيل APK ثم فتح مثبّت أندرويد
        // مباشرة) دون متصفح ودون صفحة ويب.
        webView.addJavascriptInterface(new RaselniBridge(), "RaselniAndroid");
        registerDownloadReceiver();

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri url = request.getUrl();
                if ("/api/apk".equals(url.getPath())
                        && (HOST.equals(url.getHost()) || (HOST + ".").equals(url.getHost()))) {
                    downloadAndInstallUpdate(url.toString()); // تحديث داخلي، لا متصفح
                    return true;
                }
                if (HOST.equals(url.getHost())
                        || "accounts.google.com".equals(url.getHost())
                        || (url.getHost() != null && url.getHost().endsWith(".firebaseapp.com"))
                        || (url.getHost() != null && url.getHost().endsWith(".googleapis.com"))) {
                    return false; // يبقى داخل التطبيق (يشمل تسجيل Google)
                }
                // روابط خارجية تفتح في المتصفح
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, url));
                } catch (Exception ignored) { }
                return true;
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            // كاميرا/ميكروفون للمكالمات والرسائل الصوتية (WebRTC)
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> {
                    List<String> needed = new ArrayList<>();
                    for (String r : request.getResources()) {
                        if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) {
                            needed.add(Manifest.permission.CAMERA);
                        } else if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(r)) {
                            needed.add(Manifest.permission.RECORD_AUDIO);
                        }
                    }
                    if (hasPermissions(needed)) {
                        request.grant(request.getResources());
                    } else {
                        pendingPermissionRequest = request;
                        requestPermissions(needed.toArray(new String[0]), REQ_PERMISSIONS);
                    }
                });
            }

            // اختيار صورة من المعرض/الكاميرا
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                Intent intent = params.createIntent();
                try {
                    startActivityForResult(intent, REQ_FILE_CHOOSER);
                } catch (Exception e) {
                    filePathCallback = null;
                    Toast.makeText(MainActivity.this,
                            "تعذّر فتح اختيار الصور", Toast.LENGTH_SHORT).show();
                    return false;
                }
                return true;
            }
        });

        // تنزيل الملفات عبر مدير تنزيل النظام. ملف APK التحديث
        // يُنزَّل داخل التطبيق ثم يفتح مثبّت أندرويد مباشرة.
        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, contentLength) -> {
            if ("application/vnd.android.package-archive".equals(mimeType)
                    || url.contains("/api/apk") || url.endsWith(".apk")) {
                downloadAndInstallUpdate(url);
                return;
            }
            try {
                DownloadManager.Request request = new DownloadManager.Request(Uri.parse(url));
                request.setMimeType(mimeType);
                String cookies = CookieManager.getInstance().getCookie(url);
                if (cookies != null) request.addRequestHeader("Cookie", cookies);
                request.addRequestHeader("User-Agent", userAgent);
                request.setTitle(URLUtil.guessFileName(url, contentDisposition, mimeType));
                request.setNotificationVisibility(
                        DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                request.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS,
                        URLUtil.guessFileName(url, contentDisposition, mimeType));
                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                if (dm != null) dm.enqueue(request);
                Toast.makeText(this, "بدأ التنزيل…", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                } catch (Exception ignored) { }
            }
        });

        requestNotificationPermissionIfNeeded();
        // خروج مؤقت (زر الهاتف/تطبيق آخر) ثم عودة: النشاط نفسه باقٍ
        // فلا إعادة تحميل ويبقى المستخدم بنفس المحادثة/الصفحة.
        // إن قتل النظام العملية بالخلفية وأعاد الإنشاء بحالة محفوظة،
        // نستعيد نفس المحادثة. الإغلاق الكامل (إزالة من الأخيرة)
        // إنشاء جديد بلا حالة محفوظة فيفتح الرئيسية (قائمة المحادثات).
        String restoredChat = savedInstanceState != null
                ? savedInstanceState.getString("openChatId") : null;
        Intent startIntent = getIntent();
        boolean hasDeepLink = startIntent != null
                && (startIntent.getStringExtra("raselni_chatId") != null
                    || startIntent.getStringExtra("raselni_callId") != null
                    || startIntent.getData() != null);
        if (!hasDeepLink && restoredChat != null
                && restoredChat.matches("[A-Za-z0-9_-]{3,200}")) {
            webView.loadUrl("https://" + HOST + "/?chatId=" + Uri.encode(restoredChat));
        } else {
            loadFromIntent(startIntent);
        }
    }


    /** جسر JavaScript: تصوير الشاشة + تحديث الغلاف داخل التطبيق. */
    public class RaselniBridge {
        @JavascriptInterface
        public void setScreenshotAllowed(final boolean allowed) {
            getSharedPreferences("raselni", MODE_PRIVATE).edit()
                    .putBoolean("screenshotAllowed", allowed).apply();
            runOnUiThread(() -> {
                if (allowed) {
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
                } else {
                    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                }
            });
        }

        /** هل إذن إشعارات أندرويد 13+ ممنوح؟ */
        @JavascriptInterface
        public boolean hasNotificationPermission() {
            return Build.VERSION.SDK_INT < 33
                    || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                            == PackageManager.PERMISSION_GRANTED;
        }

        /** طلب إذن الإشعارات من زر التفعيل في صفحة الويب. */
        @JavascriptInterface
        public void requestNotificationPermission() {
            runOnUiThread(() -> {
                if (hasNotificationPermission()) {
                    deliverNotifPermission(true);
                } else if (Build.VERSION.SDK_INT >= 33) {
                    requestPermissions(new String[]{
                            Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATIONS);
                } else {
                    deliverNotifPermission(true);
                }
            });
        }

        /** رمز FCM لهذا الجهاز: يصل صفحة الويب عبر __raselniFcmToken
         *  فتحفظه في حساب المستخدم (users/{uid}/devices) للخادم. */
        @JavascriptInterface
        public void getFcmToken() {
            FirebaseInit.ensure(MainActivity.this);
            try {
                FirebaseMessaging.getInstance().getToken()
                        .addOnCompleteListener(task -> {
                            String token = task.isSuccessful() ? task.getResult() : null;
                            if (token != null) {
                                getSharedPreferences("raselni", MODE_PRIVATE).edit()
                                        .putString("fcmToken", token).apply();
                            }
                            deliverFcmToken(token);
                        });
            } catch (Throwable e) {
                deliverFcmToken(null);
            }
        }

        /** المحادثة المفتوحة حالياً — لكتم إشعارها داخل التطبيق. */
        @JavascriptInterface
        public void setOpenChat(final String chatId) {
            openChatId = chatId == null ? "" : chatId;
        }

        /** تستدعيها صفحة الويب من نافذة/زر التحديث داخل الغلاف. */
        @JavascriptInterface
        public void downloadAndInstallUpdate(final String url) {
            runOnUiThread(() -> MainActivity.this.downloadAndInstallUpdate(url));
        }
    }

    /** تسليم رمز FCM لصفحة الويب إن كان التطبيق مفتوحاً. */
    static void deliverFcmToken(String token) {
        MainActivity activity = currentInstance != null ? currentInstance.get() : null;
        if (activity == null || activity.webView == null) return;
        String arg = token == null ? "null"
                : "'" + token.replace("\\", "").replace("'", "") + "'";
        activity.runOnUiThread(() -> activity.webView.evaluateJavascript(
                "window.__raselniFcmToken&&window.__raselniFcmToken(" + arg + ")", null));
    }

    private void deliverNotifPermission(boolean granted) {
        if (webView == null) return;
        webView.evaluateJavascript(
                "window.__raselniNotifPermission&&window.__raselniNotifPermission("
                        + granted + ")", null);
    }

    private void registerDownloadReceiver() {
        downloadReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                long id = intent.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1);
                if (id != updateDownloadId) return;
                hideUpdateProgress();
                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                if (dm == null) return;
                try (Cursor c = dm.query(new DownloadManager.Query().setFilterById(id))) {
                    if (c != null && c.moveToFirst()) {
                        int status = c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS));
                        if (status == DownloadManager.STATUS_SUCCESSFUL) {
                            Uri uri = dm.getUriForDownloadedFile(id);
                            if (uri != null) {
                                Toast.makeText(MainActivity.this,
                                        "اكتمل تنزيل التحديث — ثبّته فوق النسخة الحالية دون حذف",
                                        Toast.LENGTH_LONG).show();
                                installApk(uri);
                                return;
                            }
                        }
                    }
                } catch (Exception ignored) { }
                Toast.makeText(MainActivity.this,
                        "تعذّر تنزيل التحديث — تحقق من الاتصال وحاول مجدداً من «حسابي ← التحقق من التحديث»",
                        Toast.LENGTH_LONG).show();
            }
        };
        IntentFilter filter = new IntentFilter(DownloadManager.ACTION_DOWNLOAD_COMPLETE);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(downloadReceiver, filter, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(downloadReceiver, filter);
        }
    }

    /** ينزّل APK التحديث داخل التطبيق ثم يفتح مثبّت أندرويد مباشرة. */
    private void downloadAndInstallUpdate(String url) {
        try {
            Uri uri = Uri.parse(url);
            String host = uri.getHost();
            if (!"https".equals(uri.getScheme())
                    || !(HOST.equals(host) || (HOST + ".").equals(host))) {
                Toast.makeText(this, "رابط التحديث غير صالح", Toast.LENGTH_LONG).show();
                return;
            }
            String clean = "https://" + HOST + uri.getPath()
                    + (uri.getQuery() != null ? "?" + uri.getQuery() : "");
            DownloadManager.Request request = new DownloadManager.Request(Uri.parse(clean));
            request.setMimeType("application/vnd.android.package-archive");
            request.setTitle("تحديث راسلني");
            request.setDescription("جارٍ تنزيل تحديث راسلني داخل التطبيق…");
            request.setNotificationVisibility(
                    DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            request.setDestinationInExternalFilesDir(this,
                    Environment.DIRECTORY_DOWNLOADS, "raselni-update.apk");
            DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
            if (dm == null) throw new IllegalStateException("no download manager");
            updateDownloadId = dm.enqueue(request);
            showUpdateProgress();
        } catch (Exception e) {
            Toast.makeText(this,
                    "تعذّر بدء تنزيل التحديث — تحقق من الاتصال وحاول مجدداً",
                    Toast.LENGTH_LONG).show();
        }
    }

    /** نافذة نسبة تنزيل التحديث داخل التطبيق نفسه. */
    private void showUpdateProgress() {
        hideUpdateProgress();
        updateProgressDialog = new AlertDialog.Builder(this)
                .setTitle("تحديث راسلني")
                .setMessage("جارٍ تنزيل التحديث داخل التطبيق… 0%")
                .setCancelable(false)
                .create();
        updateProgressDialog.show();
        updateProgressHandler.post(new Runnable() {
            @Override public void run() {
                if (updateProgressDialog == null || !updateProgressDialog.isShowing()) return;
                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                int pct = -1;
                if (dm != null) {
                    try (Cursor c = dm.query(new DownloadManager.Query().setFilterById(updateDownloadId))) {
                        if (c != null && c.moveToFirst()) {
                            long done = c.getLong(c.getColumnIndexOrThrow(DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR));
                            long total = c.getLong(c.getColumnIndexOrThrow(DownloadManager.COLUMN_TOTAL_SIZE_BYTES));
                            if (total > 0) pct = (int) Math.min(100, done * 100 / total);
                        }
                    } catch (Exception ignored) { }
                }
                updateProgressDialog.setMessage(pct >= 0
                        ? "جارٍ تنزيل التحديث داخل التطبيق… " + pct + "%"
                        : "جارٍ تنزيل التحديث داخل التطبيق…");
                updateProgressHandler.postDelayed(this, 400);
            }
        });
    }

    private void hideUpdateProgress() {
        updateProgressHandler.removeCallbacksAndMessages(null);
        if (updateProgressDialog != null) {
            try { updateProgressDialog.dismiss(); } catch (Exception ignored) { }
            updateProgressDialog = null;
        }
    }

    private void installApk(Uri uri) {
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            // أندرويد يطلب سماح «تثبيت تطبيقات غير معروفة» لراسلني مرة واحدة.
            pendingInstallUri = uri;
            Toast.makeText(this,
                    "اسمح لراسلني بتثبيت التطبيقات غير المعروفة مرة واحدة، ثم ارجع وسيكمل التثبيت",
                    Toast.LENGTH_LONG).show();
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName())));
            } catch (Exception ignored) { }
            return;
        }
        pendingInstallUri = null;
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                    | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent); // مثبّت أندرويد: تثبيت فوق القديم دون حذف
        } catch (Exception e) {
            Toast.makeText(this,
                    "تعذّر فتح مثبّت أندرويد — افتح ملف التحديث من التنزيلات وثبّته فوق النسخة الحالية",
                    Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        isForeground=true;
        if (pendingInstallUri != null
                && (Build.VERSION.SDK_INT < 26
                    || getPackageManager().canRequestPackageInstalls())) {
            installApk(pendingInstallUri); // أكمل بعد منح سماح التثبيت
        }
    }

    private PermissionRequest pendingPermissionRequest;

    private boolean hasPermissions(List<String> perms) {
        for (String p : perms) {
            if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) return false;
        }
        return true;
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1003);
        }
    }

    private void loadFromIntent(Intent intent) {
        Uri data = intent != null ? intent.getData() : null;
        // ضغط إشعار أصلي: افتح المحادثة/المكالمة نفسها داخل التطبيق.
        String chatId = intent != null ? intent.getStringExtra("raselni_chatId") : null;
        String callId = intent != null ? intent.getStringExtra("raselni_callId") : null;
        if (chatId != null && chatId.matches("[A-Za-z0-9_-]{3,200}")) {
            webView.loadUrl("https://" + HOST + "/?chatId=" + Uri.encode(chatId));
        } else if (callId != null && callId.matches("[A-Za-z0-9_-]{1,128}")) {
            webView.loadUrl("https://" + HOST + "/?call=" + Uri.encode(callId));
        } else if (data != null && HOST.equals(data.getHost())) {
            webView.loadUrl(data.toString()); // فتح من إشعار/رابط عميق
        } else if (webView.getUrl() == null) {
            webView.loadUrl(HOME_URL);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        // الضغط على أيقونة التطبيق وهو بالخلفية: ابقَ بنفس المكان،
        // لا إعادة تحميل ولا رجوع لقائمة المحادثات. الإشعار/الرابط
        // العميق فقط يفتح محادثته.
        if (intent != null && Intent.ACTION_MAIN.equals(intent.getAction())
                && intent.getData() == null
                && intent.getStringExtra("raselni_chatId") == null
                && intent.getStringExtra("raselni_callId") == null
                && webView != null && webView.getUrl() != null) {
            return;
        }
        loadFromIntent(intent);
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putString("openChatId", openChatId);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_NOTIFICATIONS) {
            boolean granted = grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            deliverNotifPermission(granted);
            return;
        }
        if (requestCode == REQ_PERMISSIONS && pendingPermissionRequest != null) {
            boolean all = grantResults.length > 0;
            for (int r : grantResults) {
                if (r != PackageManager.PERMISSION_GRANTED) all = false;
            }
            if (all) {
                pendingPermissionRequest.grant(pendingPermissionRequest.getResources());
            } else {
                pendingPermissionRequest.deny();
                Toast.makeText(this,
                        "المكالمة تحتاج إذن الكاميرا والميكروفون من إعدادات التطبيق",
                        Toast.LENGTH_LONG).show();
            }
            pendingPermissionRequest = null;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER && filePathCallback != null) {
            Uri[] results = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                results = new Uri[]{data.getData()};
            }
            filePathCallback.onReceiveValue(results);
            filePathCallback = null;
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack(); // رجوع داخل التطبيق كما في الويب
        } else {
            moveTaskToBack(true); // لا يخرج كلياً من أول ضغطة
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        isForeground=false;
        CookieManager.getInstance().flush();
    }

    @Override
    protected void onDestroy() {
        if (downloadReceiver != null) {
            try { unregisterReceiver(downloadReceiver); } catch (Exception ignored) { }
            downloadReceiver = null;
        }
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
