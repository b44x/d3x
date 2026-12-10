package io.github.b44x.leakyvault;

import android.app.PendingIntent;
import android.content.Context;

final class Notifications {
    private Notifications() {}

    static void remind(Context context, PendingIntent action) {
        // A real app would post a notification carrying `action`.
    }
}
