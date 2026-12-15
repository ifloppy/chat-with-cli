package org.chatwithcli.clipboard;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.net.Socket;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509ExtendedKeyManager;

final class ClipboardPair {
    static final String ALIAS = "cwc_clipboard_v1";
    final PrivateKey key;
    final X509Certificate cert;
    final byte[] secret;

    private ClipboardPair(PrivateKey key, X509Certificate cert, byte[] secret) {
        this.key = key;
        this.cert = cert;
        this.secret = secret;
    }

    static synchronized ClipboardPair load(Context context) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                // Android TLS stacks can supply the already hashed handshake.
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
                .setKeySize(256).build());
            generator.generateKeyPair();
        }
        android.content.SharedPreferences prefs = context.getSharedPreferences("clipboard_pair", Context.MODE_PRIVATE);
        String saved = prefs.getString("token", "");
        byte[] secret = new byte[32];
        if (saved.length() == 64) {
            for (int i = 0; i < secret.length; i++) {
                secret[i] = (byte) Integer.parseInt(saved.substring(i * 2, i * 2 + 2), 16);
            }
        } else {
            new SecureRandom().nextBytes(secret);
            if (!prefs.edit().putString("token", hex(secret)).commit()) throw new IllegalStateException();
        }
        return new ClipboardPair((PrivateKey) store.getKey(ALIAS, null),
            (X509Certificate) store.getCertificate(ALIAS), secret);
    }

    static synchronized boolean forget(Context context) {
        return context.getSharedPreferences("clipboard_pair", Context.MODE_PRIVATE).edit().clear().commit();
    }

    String code() throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())) + "." + hex(secret);
    }

    SSLContext tls() throws Exception {
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(new KeyManager[] {new X509ExtendedKeyManager() {
            @Override public String[] getServerAliases(String type, Principal[] issuers) {
                return type.equals("EC") ? new String[] { ALIAS } : null;
            }
            @Override public String chooseServerAlias(String type, Principal[] issuers, Socket socket) {
                return type.equals("EC") ? ALIAS : null;
            }
            @Override public X509Certificate[] getCertificateChain(String alias) {
                return ALIAS.equals(alias) ? new X509Certificate[] { cert } : null;
            }
            @Override public PrivateKey getPrivateKey(String alias) { return ALIAS.equals(alias) ? key : null; }
            @Override public String[] getClientAliases(String type, Principal[] issuers) { return null; }
            @Override public String chooseClientAlias(String[] types, Principal[] issuers, Socket socket) { return null; }
        }}, null, null);
        return ssl;
    }

    private static String hex(byte[] value) {
        char[] result = new char[value.length * 2];
        String chars = "0123456789abcdef";
        for (int i = 0; i < value.length; i++) {
            result[i * 2] = chars.charAt((value[i] & 255) >>> 4);
            result[i * 2 + 1] = chars.charAt(value[i] & 15);
        }
        return new String(result);
    }
}
