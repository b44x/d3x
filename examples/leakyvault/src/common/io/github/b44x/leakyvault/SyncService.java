package io.github.b44x.leakyvault;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** Syncs the vault to an endpoint the caller chooses. Guarded only by a "normal" permission. */
public class SyncService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String endpoint = intent.getStringExtra("endpoint");
        new SyncTask(this).execute(endpoint);
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
