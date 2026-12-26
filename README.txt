Zaka MITM Proxy (Shizuku) — Free Fire HTTPS logger
==================================================

شنو هذا التطبيق؟
-----------------
تطبيق أندرويد يشغّل بروكسي MITM محلي على 127.0.0.1:8888، يولّد شهادة CA خاصة فيه،
يتعامل مع اتصالات HTTPS (CONNECT + وضع شفاف عبر SNI)، ويسجّل كل طلب وجواب
(الرابط، الهيدرز، البودي) في ملف سجل.

المتطلبات
---------
1. أندرويد 8.0 (API 26) أو أحدث.
2. تطبيق Shizuku مثبّت وشغّال:
   - عبر root: تشغيل Shizuku بوضع root (يفتح صلاحيات كتابة /system لتثبيت الشهادة + iptables).
   - بدون root: تشغيل Shizuku عبر Wireless Debugging (ADB) — يشتغل بأذونات shell (uid 2000).

خطوات الاستخدام
---------------
1) ثبّت ShizukuMitmFF-debug.apk وشغّله.
2) زر "1) طلب إذن Shizuku" → وافق من نافذة Shizuku.
3) زر "2) تثبيت شهادة CA":
   - إذا Shizuku شغّال بـ root: ينسخ الشهادة إلى
     /system/etc/security/cacerts/<hash>.0 و /data/misc/user/0/cacerts-added/
     (لو النظام read-only استعمل موديول Magisk مثل Move Certificates أو LSPosed
      وحدة AlwaysTrustUserCerts).
   - بدون root: تنفتح شاشة تثبيت شهادة (User CA).
     ملاحظة: التطبيقات اللي targeting API 24+ ما تثق بشهادات المستخدم افتراضياً،
     لازم تثبيت كـ system CA أو استخدام سكربت Frida المرفق.
4) زر "3) تشغيل البروكسي + توجيه النظام" → يشغّل البروكسي (Foreground Service)
   ويضبط: settings put global http_proxy 127.0.0.1:8888
5) (اختياري — يحتاج root) زر "5) تفعيل التوجيه الكامل iptables":
   يعمل REDIRECT لكل TCP 443/80 تبع uid تطبيق فري فاير (com.dts.freefireth / com.dts.freefiremax)
   على منفذ 8888 → يلتقط كل الترافيك اللي يتجاهل بروكسي النظام، والبروكسي
   يقرأ SNI من ClientHello ويكمّل TLS بشهادة مولّدة لنفس الدومين.
6) شغّل فري فاير.
7) زر "7) نسخ السجل إلى /sdcard/Download" → الملف:
   /sdcard/Download/ff_mitm.log   (ونسخة في /data/local/tmp/ff_mitm.log)
   أو زر "8) تحديث / عرض السجل" لعرض آخر 30KB داخل التطبيق.

ملاحظة مهمة عن Certificate Pinning
---------------------------------
فري فاير (Unity/IL2CPP) على الأغلب يعمل SSL Pinning (تحقق من الشهادة).
لذلك حتى بعد تثبيت الـ CA، ممكن يرفض الاتصال.
الحل المرفق: frida/ff_bypass.js
  frida -U -f com.dts.freefireth -l ff_bypass.js --no-pause
السكربت يهوك:
  - javax.net.ssl.X509TrustManager / SSLContext.init
  - com.android.org.conscrypt.TrustManagerImpl.verifyChain
  - okhttp3.CertificatePinner.check
  - OKHostnameVerifier.verify
  - Native: SSL_get_verify_result, X509_verify_cert, SSL_CTX_set_verify, X509_STORE_CTX_get_error
    (libssl.so / libboringssl.so / libcrypto.so / libil2cpp.so)

تنسيق السجل
-----------
[yyyy-MM-dd HH:mm:ss.SSS] >>> POST https://host/path  [123b body]
[time]     H Header: value
[time]     REQ-BODY: {...}
[time] <<< HTTP/1.1 200 OK
[time]     RH Content-Type: application/json
[time]     RESP-BODY[456]: {...}
[time] --- end host /path

الأزرار
-------
1) طلب إذن Shizuku
2) تثبيت شهادة CA
3) تشغيل البروكسي + توجيه النظام
4) إيقاف البروكسي (وينظّف http_proxy)
5) تفعيل التوجيه الكامل iptables (root)
6) إزالة توجيه iptables
7) نسخ السجل إلى /sdcard/Download
8) تحديث / عرض السجل

بنية المشروع
------------
app/src/main/java/com/zaka/shizukumitm/
  MainActivity.java    واجهة عربية + الأزرار
  MitmProxy.java       بروكسي MITM (CONNECT + TLS شفاف + SNI)
  CertManager.java     توليد CA + شهادات لكل دومين (BouncyCastle)
  ShizukuShell.java    تنفيذ أوامر shell عبر Shizuku
  MitmService.java     Foreground service
  Engine.java          حالة مشتركة / تهيئة
  LogWriter.java       كتابة السجل
frida/ff_bypass.js     سكربت تجاوز الـ pinning
build_apk.sh           بناء APK يدوي (aapt2/javac/d8/apksigner)
