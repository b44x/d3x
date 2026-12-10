package io.github.b44x.leakyvault;

import android.content.Context;
import android.os.AsyncTask;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/** Uploads the vault over plain HTTP if asked to, to any URL. */
class SyncTask extends AsyncTask<String, Void, Boolean> {
    private final Context context;

    SyncTask(Context context) {
        this.context = context;
    }

    @Override
    protected Boolean doInBackground(String... endpoints) {
        try {
            URL url = new URL(endpoints[0]);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setDoOutput(true);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(Secrets.sessionToken(context).getBytes("UTF-8"));
            }
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        }
    }
}
