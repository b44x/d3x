package io.github.b44x.leakyvault;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/** Starts whatever Intent the caller put in the "next" extra, with this app's identity. */
public class ForwardActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent next = getIntent().getParcelableExtra("next");
        if (next != null) {
            startActivity(next);
        }
        finish();
    }
}
