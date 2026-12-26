package com.zaka.shizukumitm;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Local MITM proxy.
 *
 * Modes:
 *  1) HTTP proxy mode (port 8888): handles CONNECT host:port and plain HTTP.
 *     Activated with `settings put global http_proxy 127.0.0.1:8888`.
 *  2) Transparent TLS mode: anything whose first byte is 0x16 (TLS ClientHello)
 *     is sniffed for SNI, then terminated with a generated leaf certificate.
 *     Used with `iptables -t nat ... -j REDIRECT --to-ports 8888`.
 */
public class MitmProxy {
    public static final int PORT = 8888;
    private static final int MAX_BODY = 8 * 1024 * 1024;

    private final CertManager certs;
    private final LogWriter log;
    private ServerSocket server;
    private volatile boolean running;
    private final ExecutorService pool = Executors.newCachedThreadPool();

    public MitmProxy(CertManager certs, LogWriter log) {
        this.certs = certs;
        this.log = log;
    }

    public boolean isRunning() {
        return running;
    }

    public void start() throws IOException {
        server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress("127.0.0.1", PORT), 256);
        running = true;
        Thread t = new Thread(this::acceptLoop, "mitm-accept");
        t.setDaemon(true);
        t.start();
        log.line("========== PROXY STARTED 127.0.0.1:" + PORT + " ==========");
    }

    public void stop() {
        running = false;
        try {
            if (server != null) server.close();
        } catch (IOException ignored) {
        }
        pool.shutdownNow();
        log.line("========== PROXY STOPPED ==========");
    }

    private void acceptLoop() {
        while (running) {
            try {
                final Socket s = server.accept();
                pool.execute(() -> handleClient(s));
            } catch (IOException e) {
                if (running) log.line("accept error: " + e);
            }
        }
    }

    private void handleClient(Socket client) {
        try {
            client.setSoTimeout(60000);
            // NOTE: unbuffered on purpose — we must not over-read bytes that belong to TLS.
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            in.mark(1);
            int first = in.read();
            if (first < 0) return;
            in.reset();

            if (first == 0x16) {
                byte[] hello = readClientHello(in);
                if (hello == null) {
                    log.line("TLS: failed to read ClientHello");
                    return;
                }
                String sni = parseSni(hello);
                if (sni == null || sni.isEmpty()) {
                    log.line("TLS: no SNI in ClientHello, dropped");
                    return;
                }
                log.line("TLS transparent -> " + sni + ":443");
                SSLContext ctx = certs.contextFor(sni);
                Socket prefix = new PrefixSocket(client, hello);
                SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(prefix, sni, 443, true);
                ssl.setUseClientMode(false);
                ssl.startHandshake();
                handleHttp(new BufferedInputStream(ssl.getInputStream()),
                        new BufferedOutputStream(ssl.getOutputStream()), sni, 443, true);
                return;
            }

            String firstLine = readLine(in);
            if (firstLine == null || firstLine.isEmpty()) return;
            TreeMap<String, String> headers = readHeaders(in);
            String[] parts = firstLine.split(" ");
            if (parts.length < 3) return;
            String method = parts[0];
            String target = parts[1];

            if ("CONNECT".equalsIgnoreCase(method)) {
                int idx = target.lastIndexOf(':');
                if (idx <= 0) return;
                String host = target.substring(0, idx);
                int port = Integer.parseInt(target.substring(idx + 1));
                out.write(("HTTP/1.1 200 Connection Established\r\n" +
                        "Proxy-Agent: ZakaMitm\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                log.line("CONNECT " + host + ":" + port);
                SSLContext ctx = certs.contextFor(host);
                SSLSocket ssl = (SSLSocket) ctx.getSocketFactory()
                        .createSocket(client, host, client.getPort(), true);
                ssl.setUseClientMode(false);
                ssl.startHandshake();
                handleHttp(new BufferedInputStream(ssl.getInputStream()),
                        new BufferedOutputStream(ssl.getOutputStream()), host, port, true);
            } else {
                URL url = new URL(target);
                String host = url.getHost();
                int port = url.getPort() == -1 ? 80 : url.getPort();
                String path = url.getFile();
                if (path == null || path.isEmpty()) path = "/";
                byte[] body = readBody(in, headers);
                forward(out, host, port, method, path, headers, body, false);
            }
        } catch (Throwable t) {
            log.line("client error: " + t);
        } finally {
            try {
                client.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void handleHttp(InputStream cin, OutputStream cout, String host, int port, boolean tls) {
        try {
            String reqLine = readLine(cin);
            if (reqLine == null || reqLine.isEmpty()) return;
            TreeMap<String, String> headers = readHeaders(cin);
            String[] parts = reqLine.split(" ");
            if (parts.length < 3) return;
            String method = parts[0];
            String path = parts[1];
            byte[] body = readBody(cin, headers);
            forward(cout, host, port, method, path, headers, body, tls);
        } catch (Throwable t) {
            log.line("http error " + host + ": " + t);
        }
    }

    private void forward(OutputStream cout, String host, int port, String method, String path,
                         TreeMap<String, String> headers, byte[] body, boolean tls) throws Exception {
        String scheme = tls ? "https" : "http";
        log.line(">>> " + method + " " + scheme + "://" + host + (port == 443 || port == 80 ? "" : ":" + port) + path
                + "  [" + body.length + "b body]");
        for (Map.Entry<String, String> e : headers.entrySet()) {
            log.line("    H " + e.getKey() + ": " + e.getValue());
        }
        if (body.length > 0) {
            log.line("    REQ-BODY: " + LogWriter.printable(body, 4096));
        }

        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(host, port), 15000);
        raw.setSoTimeout(60000);
        Socket up = raw;
        if (tls) {
            SSLSocketFactory sf = (SSLSocketFactory) SSLSocketFactory.getDefault();
            SSLSocket ss = (SSLSocket) sf.createSocket(raw, host, port, true);
            ss.startHandshake();
            up = ss;
        }

        OutputStream uout = new BufferedOutputStream(up.getOutputStream());
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
        boolean hasHost = false;
        for (Map.Entry<String, String> e : headers.entrySet()) {
            String k = e.getKey();
            if (k.equalsIgnoreCase("Proxy-Connection") || k.equalsIgnoreCase("Connection")
                    || k.equalsIgnoreCase("Accept-Encoding")) continue;
            if (k.equalsIgnoreCase("Host")) hasHost = true;
            sb.append(k).append(": ").append(e.getValue()).append("\r\n");
        }
        if (!hasHost) sb.append("Host: ").append(host).append("\r\n");
        sb.append("Connection: close\r\n");
        sb.append("\r\n");
        uout.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        if (body.length > 0) uout.write(body);
        uout.flush();

        InputStream uin = new BufferedInputStream(up.getInputStream());
        String statusLine = readLine(uin);
        if (statusLine == null) {
            log.line("    !! empty response from " + host);
            up.close();
            return;
        }
        TreeMap<String, String> respHeaders = readHeaders(uin);
        long contentLength = -1;
        StringBuilder rsb = new StringBuilder();
        rsb.append(statusLine).append("\r\n");
        for (Map.Entry<String, String> e : respHeaders.entrySet()) {
            String k = e.getKey();
            if (k.equalsIgnoreCase("Connection")) continue;
            if (k.equalsIgnoreCase("Content-Length")) {
                try {
                    contentLength = Long.parseLong(e.getValue().trim());
                } catch (Exception ignored) {
                }
            }
            rsb.append(k).append(": ").append(e.getValue()).append("\r\n");
        }
        rsb.append("Connection: close\r\n\r\n");
        cout.write(rsb.toString().getBytes(StandardCharsets.ISO_8859_1));
        cout.flush();

        log.line("<<< " + statusLine);
        for (Map.Entry<String, String> e : respHeaders.entrySet()) {
            log.line("    RH " + e.getKey() + ": " + e.getValue());
        }

        ByteArrayOutputStream capture = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int r;
        while ((r = uin.read(buf)) > 0) {
            cout.write(buf, 0, r);
            if (capture.size() < 4096) {
                capture.write(buf, 0, Math.min(r, 4096 - capture.size()));
            }
        }
        cout.flush();
        if (capture.size() > 0) {
            log.line("    RESP-BODY[" + (contentLength >= 0 ? contentLength : "?") + "]: "
                    + LogWriter.printable(capture.toByteArray(), 4096));
        }
        log.line("--- end " + host + " " + path);
        up.close();
    }

    // ---------------- parsing helpers ----------------

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int b;
        boolean any = false;
        while ((b = in.read()) >= 0) {
            any = true;
            if (b == '\n') break;
            if (b != '\r') bos.write(b);
        }
        if (!any) return null;
        return bos.toString("ISO-8859-1");
    }

    private static TreeMap<String, String> readHeaders(InputStream in) throws IOException {
        TreeMap<String, String> map = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        while (true) {
            String line = readLine(in);
            if (line == null || line.isEmpty()) break;
            int idx = line.indexOf(':');
            if (idx > 0) {
                String k = line.substring(0, idx).trim();
                String v = line.substring(idx + 1).trim();
                String prev = map.get(k);
                if (prev != null) map.put(k, prev + ", " + v);
                else map.put(k, v);
            }
        }
        return map;
    }

    private static byte[] readN(InputStream in, int n) throws IOException {
        byte[] buf = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(buf, off, n - off);
            if (r < 0) return off == 0 ? null : Arrays.copyOf(buf, off);
            off += r;
        }
        return buf;
    }

    private static byte[] readBody(InputStream in, TreeMap<String, String> headers) throws IOException {
        String te = headers.get("Transfer-Encoding");
        if (te != null && te.toLowerCase(Locale.US).contains("chunked")) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            while (true) {
                String sizeLine = readLine(in);
                if (sizeLine == null) break;
                int semi = sizeLine.indexOf(';');
                String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
                if (hex.isEmpty()) continue;
                int n;
                try {
                    n = Integer.parseInt(hex, 16);
                } catch (NumberFormatException e) {
                    break;
                }
                if (n == 0) {
                    String l;
                    do {
                        l = readLine(in);
                    } while (l != null && !l.isEmpty());
                    break;
                }
                byte[] chunk = readN(in, n);
                if (chunk == null) break;
                bos.write(chunk);
                readLine(in);
                if (bos.size() > MAX_BODY) break;
            }
            headers.remove("Transfer-Encoding");
            headers.put("Content-Length", String.valueOf(bos.size()));
            return bos.toByteArray();
        }
        String cl = headers.get("Content-Length");
        if (cl == null) return new byte[0];
        int len;
        try {
            len = Integer.parseInt(cl.trim());
        } catch (Exception e) {
            return new byte[0];
        }
        if (len <= 0) return new byte[0];
        if (len > MAX_BODY) len = MAX_BODY;
        byte[] b = readN(in, len);
        return b == null ? new byte[0] : b;
    }

    private static byte[] readClientHello(InputStream in) throws IOException {
        byte[] head = readN(in, 5);
        if (head == null || head.length < 5) return null;
        if ((head[0] & 0xff) != 0x16) return null;
        int len = ((head[3] & 0xff) << 8) | (head[4] & 0xff);
        if (len <= 0 || len > 16384) return null;
        byte[] body = readN(in, len);
        if (body == null) return null;
        byte[] all = new byte[5 + body.length];
        System.arraycopy(head, 0, all, 0, 5);
        System.arraycopy(body, 0, all, 5, body.length);
        return all;
    }

    private static String parseSni(byte[] rec) {
        try {
            int p = 5;
            if ((rec[p] & 0xff) != 0x01) return null;
            p += 4; // handshake type(1) + length(3)
            p += 2 + 32; // client version + random
            if (p >= rec.length) return null;
            int sidLen = rec[p] & 0xff;
            p += 1 + sidLen;
            if (p + 2 > rec.length) return null;
            int csLen = ((rec[p] & 0xff) << 8) | (rec[p + 1] & 0xff);
            p += 2 + csLen;
            if (p + 1 > rec.length) return null;
            int compLen = rec[p] & 0xff;
            p += 1 + compLen;
            if (p + 2 > rec.length) return null;
            int extLen = ((rec[p] & 0xff) << 8) | (rec[p + 1] & 0xff);
            p += 2;
            int end = Math.min(rec.length, p + extLen);
            while (p + 4 <= end) {
                int type = ((rec[p] & 0xff) << 8) | (rec[p + 1] & 0xff);
                int len = ((rec[p + 2] & 0xff) << 8) | (rec[p + 3] & 0xff);
                p += 4;
                if (type == 0) {
                    if (p + 5 > end) return null;
                    int q = p + 2; // skip server_name_list length
                    int nameType = rec[q] & 0xff;
                    int nameLen = ((rec[q + 1] & 0xff) << 8) | (rec[q + 2] & 0xff);
                    q += 3;
                    if (nameType == 0 && q + nameLen <= rec.length) {
                        return new String(rec, q, nameLen, StandardCharsets.US_ASCII);
                    }
                    return null;
                }
                p += len;
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    /** Socket wrapper that replays already-consumed bytes before the real stream. */
    static class PrefixSocket extends Socket {
        private final Socket base;
        private final InputStream baseIn;
        private final InputStream in;

        PrefixSocket(Socket base, byte[] prefix) throws IOException {
            this.base = base;
            this.baseIn = base.getInputStream();
            final ByteArrayInputStream pre = new ByteArrayInputStream(prefix);
            this.in = new InputStream() {
                @Override
                public int read() throws IOException {
                    int b = pre.read();
                    if (b >= 0) return b;
                    return baseIn.read();
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int n = pre.read(b, off, len);
                    if (n > 0) return n;
                    return baseIn.read(b, off, len);
                }
            };
        }

        @Override
        public InputStream getInputStream() {
            return in;
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            return base.getOutputStream();
        }

        @Override
        public void setSoTimeout(int timeout) throws SocketException {
            base.setSoTimeout(timeout);
        }

        @Override
        public int getSoTimeout() throws SocketException {
            return base.getSoTimeout();
        }

        @Override
        public void close() throws IOException {
            base.close();
        }

        @Override
        public boolean isClosed() {
            return base.isClosed();
        }

        @Override
        public boolean isConnected() {
            return base.isConnected();
        }

        @Override
        public InetAddress getInetAddress() {
            return base.getInetAddress();
        }

        @Override
        public InetAddress getLocalAddress() {
            return base.getLocalAddress();
        }

        @Override
        public int getPort() {
            return base.getPort();
        }

        @Override
        public int getLocalPort() {
            return base.getLocalPort();
        }

        @Override
        public void setTcpNoDelay(boolean on) throws SocketException {
            base.setTcpNoDelay(on);
        }

        @Override
        public void shutdownInput() throws IOException {
            base.shutdownInput();
        }

        @Override
        public void shutdownOutput() throws IOException {
            base.shutdownOutput();
        }

        @Override
        public String toString() {
            return "PrefixSocket(" + base + ")";
        }
    }
}
