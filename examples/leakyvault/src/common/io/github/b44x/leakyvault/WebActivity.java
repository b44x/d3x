package io.github.b44x.leakyvault;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** leakyvault://open?url=... opens any page with JavaScript, file access and a bridge to the vault. */
public class WebActivity extends Activity {
    private WebView web;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        web = new WebView(this);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowUniversalAccessFromFileURLs(true);
        web.addJavascriptInterface(new VaultBridge(), "vault");
        setContentView(web);

        Uri data = getIntent().getData();
        if (data != null) {
            String target = data.getQueryParameter("url");
            open(target);
        }
    }

    private void open(String page) {
        web.loadUrl(page);
    }

    final class VaultBridge {
        @JavascriptInterface
        public String token() {
            return Secrets.sessionToken(WebActivity.this);
        }

        @JavascriptInterface
        public void load(String url) {
            web.loadUrl(url);
        }
    }
}
