package com.zaka.shizukumitm;

import android.content.pm.PackageManager;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;

import rikka.shizuku.Shizuku;

public class ShizukuShell {
    public static final int REQ_CODE = 1001;

    public static boolean binderAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean hasPermission() {
        try {
            return Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Shizuku 13.x keeps newProcess() package-private, so we call it via reflection.
     * Runs "sh -c <cmd>" with the uid Shizuku service is running as (shell 2000, or root).
     */
    private static Process spawn(String[] cmd) throws Exception {
        Method m = Shizuku.class.getDeclaredMethod("newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        return (Process) m.invoke(null, cmd, null, null);
    }

    public static String exec(String command) {
        StringBuilder out = new StringBuilder();
        try {
            Process p = spawn(new String[]{"sh", "-c", command});
            try {
                p.getOutputStream().close();
            } catch (Throwable ignored) {
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            final byte[] buf = new byte[8192];

            final InputStream stdout = p.getInputStream();
            final InputStream stderr = p.getErrorStream();

            final ByteArrayOutputStream ebos = new ByteArrayOutputStream();
            Thread errThread = new Thread(() -> {
                try {
                    byte[] b = new byte[4096];
                    int r;
                    while ((r = stderr.read(b)) > 0) ebos.write(b, 0, r);
                } catch (Throwable ignored) {
                }
            });
            errThread.start();

            int r;
            while ((r = stdout.read(buf)) > 0) bos.write(buf, 0, r);
            errThread.join(3000);
            int code = p.waitFor();

            out.append(bos.toString("UTF-8"));
            String err = ebos.toString("UTF-8");
            if (!err.trim().isEmpty()) out.append("\n[stderr] ").append(err.trim());
            out.append("\n[exit ").append(code).append("]");
        } catch (Throwable t) {
            out.append("ERR: ").append(t);
        }
        return out.toString();
    }

    public static String q(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }
}
