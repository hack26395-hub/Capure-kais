package com.zaka.shizukumitm;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public class MitmService extends Service {
    private static final String CHANNEL = "mitm";
    private static final int NOTIF_ID = 4711;

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            Engine.init(this);
        } catch (Exception e) {
            // ignore
        }
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CHANNEL, "Zaka MITM Proxy", NotificationManager.IMPORTANCE_LOW);
        nm.createNotificationChannel(ch);
        Notification n = new Notification.Builder(this, CHANNEL)
                .setContentTitle("Zaka MITM يعمل")
                .setContentText("127.0.0.1:" + MitmProxy.PORT)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setOngoing(true)
                .build();
        startForeground(NOTIF_ID, n);

        try {
            Engine.startProxy();
            if (ShizukuShell.hasPermission()) {
                String out = ShizukuShell.exec("settings put global http_proxy 127.0.0.1:" + MitmProxy.PORT);
                Engine.log().line("set global http_proxy -> " + out.trim());
            } else {
                Engine.log().line("no shizuku permission: proxy NOT set globally (only manual)");
            }
        } catch (Exception e) {
            Engine.log().line("service start error: " + e);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        try {
            if (ShizukuShell.hasPermission()) {
                ShizukuShell.exec("settings delete global http_proxy");
            }
        } catch (Throwable ignored) {
        }
        Engine.stopProxy();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
