// أحدث نسخة من غلاف أندرويد (APK) — يقرأها التطبيق داخل الغلاف فقط
// لتنبيه المستخدم إذا توفرت نسخة غلاف أجدد من نسخته.
//
// كيف تحدّث مستقبلاً عند بناء APK جديد:
// 1) ارفع versionCode وversionName في android/app/build.gradle،
//    وحدّث رقم النسخة في User-Agent داخل MainActivity.java
//    (AlhlooChatAndroid/x.y) بنفس versionName تماماً.
// 2) ارفع الملف لمكان تنزيل ثابت (مثلاً GitHub Release في المستودع)
//    وضع رابطه المباشر في apkUrl هنا.
// 3) حدّث القيم هنا وادفع — سيظهر التنبيه داخل التطبيق عند كل
//    مستخدم نسخته أقدم، مع رابط التنزيل، والتثبيت فوق القديم دون حذف.
//
// ملاحظة: تحديثات الويب (الواجهة والميزات) لا تحتاج أياً من هذا؛
// تصل تلقائياً عند فتح التطبيق. هذا الملف لتغيير الغلاف نفسه فقط.
export default function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({
    android: {
      versionCode: 6,
      versionName: '1.5',
      apkUrl: '/api/apk',
      notes: 'تحديث داخل التطبيق دون متصفح — ثبّتها فوق النسخة الحالية دون حذف.'
    }
  });
}
