package com.zaka.shizukumitm;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public class LogWriter {
    private final File file;
    private final Object lock = new Object();
    private final SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US);
    private final long maxBytes = 64L * 1024 * 1024;

    public LogWriter(File file) {
        this.file = file;
    }

    public File getFile() {
        return file;
    }

    public String getPath() {
        return file.getAbsolutePath();
    }

    public void line(String s) {
        synchronized (lock) {
            try {
                if (!file.getParentFile().exists()) file.getParentFile().mkdirs();
                if (file.exists() && file.length() > maxBytes) {
                    File old = new File(file.getAbsolutePath() + ".1");
                    if (old.exists()) old.delete();
                    file.renameTo(old);
                }
                try (Writer w = new OutputStreamWriter(new FileOutputStream(file, true), StandardCharsets.UTF_8)) {
                    w.write("[" + fmt.format(new Date()) + "] " + s + "\n");
                }
            } catch (IOException ignored) {
            }
        }
    }

    public static String printable(byte[] data, int max) {
        if (data == null || data.length == 0) return "";
        int n = Math.min(data.length, max);
        boolean ascii = true;
        for (int i = 0; i < n; i++) {
            int c = data[i] & 0xff;
            if (c < 9 || (c > 13 && c < 32) || c == 127) {
                ascii = false;
                break;
            }
        }
        if (ascii) {
            String s = new String(data, 0, n, StandardCharsets.UTF_8);
            s = s.replace("\r", "\\r").replace("\n", "\\n");
            if (data.length > n) s += " ...(" + data.length + " bytes)";
            return s;
        }
        StringBuilder sb = new StringBuilder("hex:");
        for (int i = 0; i < n; i++) sb.append(String.format(Locale.US, "%02x", data[i]));
        if (data.length > n) sb.append("...(").append(data.length).append(" bytes)");
        return sb.toString();
    }
}
