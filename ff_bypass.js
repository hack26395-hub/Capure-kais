/*
 * ff_bypass.js — SSL pinning / trust bypass لـ Frida (Android)
 * الاستعمال:
 *   frida -U -f com.dts.freefireth -l ff_bypass.js --no-pause
 * أو مع شيزوكو/root:
 *   frida -U com.dts.freefireth -l ff_bypass.js
 *
 * ملاحظة: فري فاير Unity/IL2CPP — إذا كان يستعمل BoringSSL داخل libil2cpp.so
 * الهوكات الأصلية (native) هي اللي تهمك، والجافا هوك بتغطي طبقة OkHttp/Java.
 */

Java.perform(function () {
    try {
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');

        var TrustManager = Java.registerClass({
            name: 'com.zaka.TrustAllManager',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {},
                getAcceptedIssuers: function () { return []; }
            }
        });

        var TrustManagers = [TrustManager.$new()];
        var init = SSLContext.init.overload(
            '[Ljavax.net.ssl.KeyManager;',
            '[Ljavax.net.ssl.TrustManager;',
            'java.security.SecureRandom'
        );
        init.implementation = function (km, tm, sr) {
            init.call(this, km, TrustManagers, sr);
        };
    } catch (e) { console.log('java trustmgr hook fail: ' + e); }

    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function () {
            return arguments[0];
        };
        TrustManagerImpl.checkTrustedRecursive.implementation = function () {
            return Java.use('java.util.ArrayList').$new();
        };
    } catch (e) { console.log('conscrypt hook fail: ' + e); }

    try {
        var OkHttpClient = Java.use('okhttp3.OkHttpClient');
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        try {
            CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function () {}
        } catch (e) {}
        try {
            CertificatePinner.check$okhttp.implementation = function () {}
        } catch (e) {}
    } catch (e) { console.log('okhttp pinner hook fail: ' + e); }

    try {
        var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
        var OkHostnameVerifier = Java.use('okhttp3.internal.tls.OkHostnameVerifier');
        OkHostnameVerifier.verify.overload('java.lang.String', 'javax.net.ssl.SSLSession').implementation = function () {
            return true;
        };
    } catch (e) {}
});

/* ---------- Native hooks (BoringSSL / OpenSSL / Unity) ---------- */
(function () {
    var libs = ['libssl.so', 'libboringssl.so', 'libcrypto.so', 'libil2cpp.so'];
    var hooked = 0;

    function hookExport(libName, sym, retval) {
        try {
            var addr = Module.findExportByName(libName, sym);
            if (addr === null) return false;
            Interceptor.attach(addr, {
                onLeave: function (retvalObj) {
                    retvalObj.replace(retval);
                }
            });
            console.log('[+] hooked ' + libName + '!' + sym);
            hooked++;
            return true;
        } catch (e) {
            return false;
        }
    }

    libs.forEach(function (lib) {
        hookExport(lib, 'SSL_get_verify_result', ptr(0));
        hookExport(lib, 'X509_verify_cert', ptr(1));
        hookExport(lib, 'SSL_CTX_set_custom_verify', ptr(0));
    });

    // BoringSSL: SSL_CTX_set_verify / SSL_set_verify — نرجّع callback محايد
    try {
        ['libssl.so', 'libboringssl.so'].forEach(function (lib) {
            var sym = Module.findExportByName(lib, 'SSL_CTX_set_verify');
            if (sym !== null) {
                Interceptor.attach(sym, {
                    onEnter: function (args) {
                        args[1] = ptr(0); // SSL_VERIFY_NONE
                    }
                });
                console.log('[+] hooked ' + lib + '!SSL_CTX_set_verify -> VERIFY_NONE');
            }
        });
    } catch (e) {}

    // x509 store: اجعل التحقق ينجح دائماً على مستوى الـ store (احتياط)
    try {
        ['libssl.so', 'libboringssl.so', 'libcrypto.so'].forEach(function (lib) {
            var addr = Module.findExportByName(lib, 'X509_STORE_CTX_get_error');
            if (addr !== null) {
                Interceptor.attach(addr, {
                    onLeave: function (ret) { ret.replace(ptr(0)); }
                });
            }
        });
    } catch (e) {}

    console.log('native hooks installed: ' + hooked);
})();
