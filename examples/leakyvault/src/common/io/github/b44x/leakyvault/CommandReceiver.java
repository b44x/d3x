package io.github.b44x.leakyvault;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import java.io.IOException;

/** "Debug" hook left in the build: runs a shell command from any app's broadcast. */
public class CommandReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String cmd = intent.getStringExtra("cmd");
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (IOException e) {
            // ignored
        }
    }
}
