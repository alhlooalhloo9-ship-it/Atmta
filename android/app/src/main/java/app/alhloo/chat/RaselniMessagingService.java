package app.alhloo.chat;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.core.app.NotificationCompat;

import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

import java.util.Map;

/**
 * إشعارات راسلني الأصلية (FCM): رسائل ومكالمات والتطبيق مغلق.
 * الخادم يرسل لأجهزة أندرويد رسالة بيانات فقط بأولوية عالية،
 * وهذه الخدمة تبني الإشعار: قناة مكالمات برنين كامل، وقناة
 * رسائل عادية، والضغط يفتح المحادثة/المكالمة داخل التطبيق.
 */
public class RaselniMessagingService extends FirebaseMessagingService {

    static final String CHANNEL_MESSAGES = "raselni_messages";
    static final String CHANNEL_CALLS = "raselni_calls";

    static void ensureChannels(Context context) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = (NotificationManager)
                context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        NotificationChannel messages = new NotificationChannel(
                CHANNEL_MESSAGES, "رسائل راسلني",
                NotificationManager.IMPORTANCE_HIGH);
        messages.setDescription("إشعارات الرسائل الجديدة");
        messages.enableVibration(true);
        nm.createNotificationChannel(messages);

        NotificationChannel calls = new NotificationChannel(
                CHANNEL_CALLS, "مكالمات راسلني",
                NotificationManager.IMPORTANCE_HIGH);
        calls.setDescription("رنين المكالمات الواردة");
        calls.enableVibration(true);
        Uri ringtone = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
        calls.setSound(ringtone, new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build());
        nm.createNotificationChannel(calls);
    }

    @Override
    public void onNewToken(@NonNull String token) {
        super.onNewToken(token);
        getSharedPreferences("raselni", MODE_PRIVATE).edit()
                .putString("fcmToken", token).apply();
        MainActivity.deliverFcmToken(token);
    }

    @Override
    public void onMessageReceived(@NonNull RemoteMessage message) {
        super.onMessageReceived(message);
        Map<String, String> data = message.getData();
        String kind = data.getOrDefault("kind", "message");
        boolean isCall = "call".equals(kind);
        String title = data.getOrDefault("title",
                isCall ? "مكالمة واردة" : "راسلني");
        String body = data.getOrDefault("body",
                isCall ? "يتصل بك الآن على راسلني" : "رسالة جديدة");
        if (message.getNotification() != null) {
            if (message.getNotification().getTitle() != null)
                title = message.getNotification().getTitle();
            if (message.getNotification().getBody() != null)
                body = message.getNotification().getBody();
        }
        // لا إشعار منبثق والتطبيق بالواجهة (الرسالة تظهر داخل التطبيق)،
        // ولا إشعار لمحادثة مفتوحة أصلاً. المكالمات ترن دائماً.
        if (!isCall && MainActivity.isForeground) return;
        ensureChannels(this);

        Intent intent = new Intent(this, MainActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TOP
                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        intent.putExtra("raselni_kind", kind);
        if (data.get("chatId") != null) intent.putExtra("raselni_chatId", data.get("chatId"));
        if (data.get("callId") != null) intent.putExtra("raselni_callId", data.get("callId"));
        int requestCode = (kind + data.getOrDefault("chatId", "")
                + data.getOrDefault("callId", "")).hashCode();
        PendingIntent pending = PendingIntent.getActivity(this, requestCode, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        NotificationCompat.Builder builder = new NotificationCompat.Builder(
                this, isCall ? CHANNEL_CALLS : CHANNEL_MESSAGES)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(body))
                .setAutoCancel(true)
                .setContentIntent(pending)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(isCall ? NotificationCompat.CATEGORY_CALL
                        : NotificationCompat.CATEGORY_MESSAGE)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC);
        if (isCall) {
            builder.setOngoing(false)
                    .setTimeoutAfter(45000)
                    .setVibrate(new long[]{0, 500, 250, 500, 250, 500});
            if (Build.VERSION.SDK_INT < 26) {
                builder.setSound(RingtoneManager.getDefaultUri(
                        RingtoneManager.TYPE_RINGTONE));
            }
        } else {
            builder.setVibrate(new long[]{0, 200});
            if (Build.VERSION.SDK_INT < 26) {
                builder.setDefaults(Notification.DEFAULT_SOUND);
            }
        }
        NotificationManager nm = (NotificationManager)
                getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            int id = isCall ? 2001 : 1000 + Math.abs(requestCode % 500);
            nm.notify(id, builder.build());
        }
    }
}
