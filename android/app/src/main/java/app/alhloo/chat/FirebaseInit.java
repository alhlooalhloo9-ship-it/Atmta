package app.alhloo.chat;

import android.content.Context;

import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;

/**
 * تهيئة Firebase للإشعارات الأصلية (FCM).
 * إن وُضع google-services.json الحقيقي (تطبيق أندرويد مسجل في
 * Firebase Console) تتم التهيئة تلقائياً منه. بدونه نهيّئ يدوياً
 * بقيم مشروع alhloo1100 العامة نفسها المنشورة في تطبيق الويب
 * (apiKey الويب العام ومعرّف المرسل) حتى يعمل FCM دون انتظار.
 * لا أسرار هنا: هذه قيم عامة، والحماية بقواعد Firestore والخادم.
 */
final class FirebaseInit {
    private FirebaseInit() {}

    static void ensure(Context context) {
        try {
            if (!FirebaseApp.getApps(context).isEmpty()) return;
            FirebaseOptions options = new FirebaseOptions.Builder()
                    .setApiKey("AIzaSyBLhi--ZCnIN5U86EywBm1xDCUQ0RncK0w")
                    .setApplicationId("1:568861798940:web:47dfc637d0ee7b7da2e5d9")
                    .setGcmSenderId("568861798940")
                    .setProjectId("alhloo1100")
                    .setStorageBucket("alhloo1100.firebasestorage.app")
                    .build();
            FirebaseApp.initializeApp(context, options);
        } catch (Throwable ignored) { /* لا انهيار أبداً: التطبيق يفتح حتى لو فشلت FCM */ }
    }
}
