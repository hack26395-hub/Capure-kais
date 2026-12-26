package com.zaka.shizukumitm;

import android.content.Context;

import java.io.File;

public class Engine {
    private static MitmProxy proxy;
    private static LogWriter log;
    private static CertManager certs;
    private static File baseDir;

    public static synchronized void init(Context ctx) throws Exception {
        if (certs != null) return;
        baseDir = ctx.getFilesDir();
        if (!baseDir.exists()) baseDir.mkdirs();
        log = new LogWriter(new File(baseDir, "mitm.log"));
        certs = new CertManager(new File(baseDir, "certs"));
    }

    public static CertManager certs() {
        return certs;
    }

    public static LogWriter log() {
        return log;
    }

    public static boolean isRunning() {
        return proxy != null && proxy.isRunning();
    }

    public static synchronized void startProxy() throws Exception {
        if (isRunning()) return;
        proxy = new MitmProxy(certs, log);
        proxy.start();
    }

    public static synchronized void stopProxy() {
        if (proxy != null) {
            proxy.stop();
            proxy = null;
        }
    }
}
