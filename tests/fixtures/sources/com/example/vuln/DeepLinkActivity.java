package com.example.vuln;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

public class DeepLinkActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent intent = getIntent();
        String target = intent.getStringExtra("redirect_url");
        boolean exit = intent.getBooleanExtra("EXIT", false);
        int count = intent.getIntExtra("count", 0);
        Intent next = (Intent) intent.getParcelableExtra("next_intent");
        Uri data = intent.getData();
        if (data != null) {
            String token = data.getQueryParameter("token");
        }
    }
}
