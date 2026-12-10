package io.github.b44x.leakyvault;

import android.content.Context;

/** Credentials baked into the APK. These are documentation placeholders, not real keys. */
final class Secrets {
    static final String AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
    static final String API_BASE = "http://api.leakyvault.example/v1";
    static final String password = "hunter2-demo";

    private Secrets() {}

    static String sessionToken(Context context) {
        return context.getSharedPreferences("vault", Context.MODE_PRIVATE).getString("token", "demo-token");
    }
}
