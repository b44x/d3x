package io.github.b44x.leakyvault;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.WebView;

/** New in 1.1: https://leakyvault.example/promo?banner=... shows a promo banner from any URL. */
public class PromoActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WebView web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        setContentView(web);
        Uri link = getIntent().getData();
        String banner = link.getQueryParameter("banner");
        web.loadUrl(banner);
    }
}
