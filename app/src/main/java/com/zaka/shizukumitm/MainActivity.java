package com.zaka.shizukumitm;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.security.KeyChain;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;

import rikka.shizuku.Shizuku;

public class MainActivity extends Activity {

    private TextView statusView;
    private TextView logView;
    private final StringBuilder statusBuf = new StringBuilder();

    private final Shizuku.OnRequestPermissionResultListener permListener =
            (requestCode, grantResult) -> {
                if (grantResult == PackageManager.PERMISSION_GRANTED) append("تم منح إذن Shizuku ✔");
                else append("تم رفض إذن Shizuku ✘ لازم توافق من نافذة Shizuku");
                refresh();
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            Engine.init(this);
        } catch (Exception e) {
            // shown below
        }

        Shizuku.addRequestPermissionResultListener(permListener);

        if (Build.VERSION.SDK_INT >= 33) {
            try {
                requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 22);
            } catch (Throwable ignored) {
            }
        }

        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("Zaka MITM Proxy (Shizuku)\nاعتراض HTTPS + تسجيل الطلبات");
        title.setTextSize(18f);
        root.addView(title);

        statusView = new TextView(this);
        statusView.setTextSize(13f);
        statusView.setPadding(0, pad / 2, 0, pad / 2);
        root.addView(statusView);

        addButton(root, "1) طلب إذن Shizuku", this::askShizuku);

        addButton(root, "2) تثبيت شهادة CA", this::installCa);

        addButton(root, "3) تشغيل البروكسي + توجيه النظام", () -> {
            try {
                Intent i = new Intent(this, MitmService.class);
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
                else startService(i);
                append("تم تشغيل البروكسي على 127.0.0.1:" + MitmProxy.PORT);
            } catch (Throwable t) {
                append("start ERR: " + t);
            }
            refresh();
        });

        addButton(root, "4) إيقاف البروكسي", () -> {
            stopService(new Intent(this, MitmService.class));
            Engine.stopProxy();
            if (ShizukuShell.hasPermission()) {
                ShizukuShell.exec("settings delete global http_proxy");
            }
            append("تم الإيقاف وإزالة بروكسي النظام");
            refresh();
        });

        addButton(root, "5) تفعيل التوجيه الكامل iptables (root)", () -> {
            route(true);
            refresh();
        });

        addButton(root, "6) إزالة توجيه iptables", () -> {
            route(false);
            refresh();
        });

        addButton(root, "7) نسخ السجل إلى /sdcard/Download", this::exportLog);

        addButton(root, "8) تحديث / عرض السجل", () -> {
            logView.setText(tailLog());
            refresh();
        });

        logView = new TextView(this);
        logView.setTextSize(11f);
        logView.setPadding(0, pad, 0, pad);
        root.addView(logView);

        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(scroll);
        refresh();
    }

    private void addButton(LinearLayout parent, String text, Runnable action) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setOnClickListener(v -> {
            try {
                action.run();
            } catch (Throwable t) {
                append("ERR: " + t);
                refresh();
            }
        });
        parent.addView(b, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    private void append(String s) {
        statusBuf.append(s).append('\n');
        if (statusBuf.length() > 8000) statusBuf.delete(0, statusBuf.length() - 4000);
        refresh();
    }

    private void refresh() {
        if (statusView == null) return;
        String st = "Shizuku: " + (ShizukuShell.binderAlive() ? "شغّال" : "غير متوفر")
                + " | الإذن: " + (ShizukuShell.hasPermission() ? "نعم" : "لا")
                + " | البروكسي: " + (Engine.isRunning() ? "يعمل ✔" : "متوقف")
                + "\n" + statusBuf;
        statusView.setText(st);
    }

    private void askShizuku() {
        if (!ShizukuShell.binderAlive()) {
            append("Shizuku مش شغّال. ثبّت Shizuku وشغّله (عبر ADB أو root) وبعدها ارجع.");
            refresh();
            return;
        }
        if (ShizukuShell.hasPermission()) {
            append("الإذن موجود أصلاً ✔");
            refresh();
            return;
        }
        Shizuku.requestPermission(ShizukuShell.REQ_CODE);
    }

    private void installCa() {
        try {
            CertManager cm = Engine.certs();
            String pem = cm.caPem();
            String hash = cm.androidFileName();
            File pemFile = new File(getFilesDir(), "ca.pem");
            try (FileOutputStream fos = new FileOutputStream(pemFile)) {
                fos.write(pem.getBytes(StandardCharsets.UTF_8));
            }
            append("CA hash = " + hash);

            if (ShizukuShell.hasPermission()) {
                String cmd =
                        "id; " +
                        "cp " + ShizukuShell.q(pemFile.getAbsolutePath()) + " /data/local/tmp/zaka-ca.pem; " +
                        "chmod 644 /data/local/tmp/zaka-ca.pem; " +
                        "mkdir -p /data/misc/user/0/cacerts-added 2>/dev/null; " +
                        "cp /data/local/tmp/zaka-ca.pem /data/misc/user/0/cacerts-added/" + hash + " 2>/dev/null && echo COPIED_USER_CACERTS; " +
                        "if [ -d /system/etc/security/cacerts ]; then " +
                        "  mount -o rw,remount / 2>/dev/null; mount -o rw,remount /system 2>/dev/null; " +
                        "  cp /data/local/tmp/zaka-ca.pem /system/etc/security/cacerts/" + hash + " && echo COPIED_SYSTEM_CACERTS; " +
                        "  chmod 644 /system/etc/security/cacerts/" + hash + " 2>/dev/null; " +
                        "  chcon u:object_r:system_file:s0 /system/etc/security/cacerts/" + hash + " 2>/dev/null; " +
                        "fi; " +
                        "ls -l /system/etc/security/cacerts/" + hash + " 2>/dev/null; " +
                        "ls -l /data/misc/user/0/cacerts-added/" + hash + " 2>/dev/null";
                String res = ShizukuShell.exec(cmd);
                append("نتيجة التثبيت:\n" + res);
            } else {
                append("ما في إذن Shizuku → رح نفتح شاشة تثبيت شهادة عادية (User CA).");
            }

            Intent i = KeyChain.createInstallIntent();
            i.putExtra(KeyChain.EXTRA_CERTIFICATE, pem.getBytes(StandardCharsets.UTF_8));
            i.putExtra(KeyChain.EXTRA_NAME, "Zaka MITM CA");
            startActivity(i);
        } catch (Exception e) {
            append("installCa ERR: " + e);
        }
        refresh();
    }

    private void route(boolean add) {
        if (!ShizukuShell.hasPermission()) {
            append("لازم إذن Shizuku أول.");
            return;
        }
        String op = add ? "-A" : "-D";
        StringBuilder cmd = new StringBuilder();
        for (String pkg : new String[]{"com.dts.freefireth", "com.dts.freefiremax"}) {
            cmd.append("U=$(pm list packages -U | grep 'package:").append(pkg).append(" ' | sed 's/.*uid://'); ");
            cmd.append("echo ").append(pkg).append(" uid=$U; ");
            cmd.append("if [ -n \"$U\" ]; then ");
            cmd.append("iptables -t nat ").append(op)
                    .append(" OUTPUT -p tcp --dport 443 -m owner --uid-owner $U -j REDIRECT --to-ports ")
                    .append(MitmProxy.PORT).append(" 2>&1; ");
            cmd.append("iptables -t nat ").append(op)
                    .append(" OUTPUT -p tcp --dport 80 -m owner --uid-owner $U -j REDIRECT --to-ports ")
                    .append(MitmProxy.PORT).append(" 2>&1; ");
            cmd.append("fi; ");
        }
        cmd.append("echo DONE");
        append(ShizukuShell.exec(cmd.toString()));
    }

    private void exportLog() {
        try {
            File f = Engine.log().getFile();
            append("log file: " + f.getAbsolutePath() + " (" + f.length() + " bytes)");
            if (ShizukuShell.hasPermission()) {
                String cmd = "mkdir -p /sdcard/Download 2>/dev/null; " +
                        "cp " + ShizukuShell.q(f.getAbsolutePath()) + " /sdcard/Download/ff_mitm.log 2>&1; " +
                        "cp " + ShizukuShell.q(f.getAbsolutePath()) + " /data/local/tmp/ff_mitm.log 2>&1; " +
                        "ls -l /sdcard/Download/ff_mitm.log /data/local/tmp/ff_mitm.log 2>&1";
                append(ShizukuShell.exec(cmd));
            } else {
                append("بدون إذن Shizuku ما في تصدير — السجل بمجلد التطبيق.");
            }
        } catch (Exception e) {
            append("export ERR: " + e);
        }
        refresh();
    }

    private String tailLog() {
        try {
            File f = Engine.log().getFile();
            if (!f.exists()) return "(ما في سجل بعد)";
            long len = f.length();
            long start = Math.max(0, len - 30000);
            RandomAccessFile raf = new RandomAccessFile(f, "r");
            raf.seek(start);
            byte[] b = new byte[(int) (len - start)];
            raf.readFully(b);
            raf.close();
            return new String(b, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "ERR " + e;
        }
    }

    @Override
    protected void onDestroy() {
        try {
            Shizuku.removeRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {
        }
        super.onDestroy();
    }
}
