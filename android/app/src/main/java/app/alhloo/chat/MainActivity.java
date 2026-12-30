package app.alhloo.chat;

import android.Manifest;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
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

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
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
        s.setUserAgentString(s.getUserAgentString() + " AlhlooChatAndroid/1.4");

        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true);

        // جسر صلاحيات الأدمن: منع تصوير الشاشة فعلياً (FLAG_SECURE)
        // عندما يوقف الأدمن صلاحية «تصوير الشاشة» عن المستخدم.
        webView.addJavascriptInterface(new Object() {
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
        }, "RaselniAndroid");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri url = request.getUrl();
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

        // تنزيل الملفات (مثل APK التحديث) عبر مدير تنزيل النظام:
        // بدونه لا يحدث شيء عند ضغط رابط تنزيل داخل WebView.
        // (يُبنى هذا في نسخة الغلاف القادمة؛ النسخ الأقدم تفتح التنزيل
        // في المتصفح الخارجي من صفحة الويب نفسها.)
        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, contentLength) -> {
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
        loadFromIntent(getIntent());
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
        if (data != null && HOST.equals(data.getHost())) {
            webView.loadUrl(data.toString()); // فتح من إشعار/رابط عميق
        } else if (webView.getUrl() == null) {
            webView.loadUrl(HOME_URL);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        loadFromIntent(intent);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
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
        CookieManager.getInstance().flush();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
