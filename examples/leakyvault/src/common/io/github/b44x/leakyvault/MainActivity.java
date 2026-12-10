package io.github.b44x.leakyvault;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

/** Home screen. Logs the session token and hands out a mutable PendingIntent. */
public class MainActivity extends Activity {
    static final String TAG = "LeakyVault";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        view.setText("LeakyVault: an intentionally vulnerable demo app for d3x.");
        setContentView(view);

        String token = Secrets.sessionToken(this);
        Log.d(TAG, "session token=" + token);

        Intent sync = new Intent(this, SyncService.class);
        PendingIntent pending = PendingIntent.getService(this, 0, sync, PendingIntent.FLAG_MUTABLE);
        Notifications.remind(this, pending);
    }
}
