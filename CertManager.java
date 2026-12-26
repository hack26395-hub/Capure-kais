package com.zaka.shizukumitm;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

public class CertManager {
    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static final char[] PASS = "zaka".toCharArray();

    private final File dir;
    private PrivateKey caKey;
    private X509Certificate caCert;
    private final Map<String, SSLContext> cache = new ConcurrentHashMap<>();

    public CertManager(File dir) throws Exception {
        this.dir = dir;
        if (!dir.exists()) dir.mkdirs();
        loadOrCreateCa();
    }

    private void loadOrCreateCa() throws Exception {
        File ksFile = new File(dir, "ca.p12");
        if (ksFile.exists()) {
            try {
                KeyStore ks = KeyStore.getInstance("PKCS12");
                try (FileInputStream fis = new FileInputStream(ksFile)) {
                    ks.load(fis, PASS);
                }
                caKey = (PrivateKey) ks.getKey("ca", PASS);
                caCert = (X509Certificate) ks.getCertificate("ca");
                if (caKey != null && caCert != null) return;
            } catch (Exception ignored) {
            }
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Name dn = new X500Name("CN=Zaka MITM Root CA, O=Zaka, C=US");
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                dn,
                BigInteger.valueOf(now),
                new Date(now - 86400000L),
                new Date(now + 3650L * 86400000L),
                dn,
                kp.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(signer));
        caKey = kp.getPrivate();
        caCert = cert;

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("ca", caKey, PASS, new Certificate[]{cert});
        try (FileOutputStream fos = new FileOutputStream(ksFile)) {
            ks.store(fos, PASS);
        }
    }

    public X509Certificate getCaCert() {
        return caCert;
    }

    public String caPem() throws Exception {
        String b64 = Base64.getEncoder().encodeToString(caCert.getEncoded());
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        }
        sb.append("-----END CERTIFICATE-----\n");
        return sb.toString();
    }

    /** Android CA store file name = subject_hash_old + ".0" */
    public String androidFileName() throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] d = md.digest(caCert.getSubjectX500Principal().getEncoded());
        return String.format(Locale.US, "%02x%02x%02x%02x.0", d[3], d[2], d[1], d[0]);
    }

    public SSLContext contextFor(String host) throws Exception {
        SSLContext c = cache.get(host);
        if (c != null) return c;

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Name subject = new X500Name("CN=" + host);
        X500Name issuer = X500Name.getInstance(caCert.getSubjectX500Principal().getEncoded());
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuer,
                BigInteger.valueOf(Math.abs(new SecureRandom().nextLong())),
                new Date(now - 86400000L),
                new Date(now + 365L * 86400000L),
                subject,
                kp.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(new KeyPurposeId[]{KeyPurposeId.id_kp_serverAuth}));
        GeneralName gn = isIp(host)
                ? new GeneralName(GeneralName.iPAddress, host)
                : new GeneralName(GeneralName.dNSName, host);
        b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName[]{gn}));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKey);
        X509Certificate leaf = new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(signer));

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("leaf", kp.getPrivate(), PASS, new Certificate[]{leaf, caCert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASS);

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, new SecureRandom());
        cache.put(host, ctx);
        return ctx;
    }

    private static boolean isIp(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.indexOf(':') >= 0) return true;
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String p : parts) {
            try {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }
}
