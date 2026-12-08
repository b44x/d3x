package com.example.vuln;

public class NetUtil {
    private static final String API_KEY = "sk_live_abcdef1234567890";
    private static final String AWS = "AKIAIOSFODNN7EXAMPLE";

    static class TrustAll implements javax.net.ssl.X509TrustManager {
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) {
        }
    }

    void query(android.database.sqlite.SQLiteDatabase db, String user) {
        db.rawQuery("SELECT * FROM users WHERE name = '" + user + "'", null);
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES");
    }
}
