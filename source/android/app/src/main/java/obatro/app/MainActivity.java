package obatro.app;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

public class MainActivity extends Activity {
    private static final String PANEL = "http://127.0.0.1:8880/";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            Core.start(this);
        } catch (java.io.IOException e) {
            Toast.makeText(this, (Core.english(this) ? "Could not start the core: " : "Çekirdek başlatılamadı: ") + e.getMessage(), Toast.LENGTH_LONG).show();
            return;
        }
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 2);
        }
        final String url = PANEL + "?s=" + Core.secret(this);
        WebView web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.addJavascriptInterface(new Bridge(), "Android");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                return !r.getUrl().toString().startsWith(PANEL); // köprü yalnızca panele açık
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) v.postDelayed(() -> v.loadUrl(url), 500); // çekirdek henüz hazır değil
            }
        });
        setContentView(web);
        web.postDelayed(() -> web.loadUrl(url), 300);
    }

    private void vpn(String action) {
        Intent i = new Intent(this, ObatroService.class).setAction(action);
        if ("stop".equals(action)) startService(i);
        else startForegroundService(i);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request == 1 && result == RESULT_OK) vpn("start");
    }

    private final class Bridge {
        @JavascriptInterface
        public boolean vpnRunning() {
            return ObatroService.running;
        }

        @JavascriptInterface
        public void setLang(String lang) {
            getSharedPreferences("obatro", MODE_PRIVATE).edit().putString("lang", lang).apply();
        }

        @JavascriptInterface
        public void setVpn(boolean on) {
            runOnUiThread(() -> {
                if (!on) {
                    if (ObatroService.running) vpn("stop");
                    return;
                }
                Intent consent = VpnService.prepare(MainActivity.this);
                if (consent != null) startActivityForResult(consent, 1);
                else vpn("start");
            });
        }
    }
}
