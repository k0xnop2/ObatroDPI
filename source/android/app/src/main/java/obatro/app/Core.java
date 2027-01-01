package obatro.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkProperties;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.util.UUID;

/** Go çekirdeğini ayrı süreç olarak çalıştırır. */
final class Core {
    private static Process process;

    static synchronized String secret(Context c) {
        SharedPreferences p = c.getSharedPreferences("obatro", Context.MODE_PRIVATE);
        String s = p.getString("secret", null);
        if (s == null) {
            s = UUID.randomUUID().toString().replace("-", "");
            p.edit().putString("secret", s).commit();
        }
        return s;
    }

    static boolean english(Context c) {
        return "en".equals(c.getSharedPreferences("obatro", Context.MODE_PRIVATE).getString("lang", "tr"));
    }

    static synchronized void start(Context c) throws IOException {
        if (process != null && process.isAlive()) return;
        StringBuilder dns = new StringBuilder();
        ConnectivityManager cm = c.getSystemService(ConnectivityManager.class);
        LinkProperties lp = cm.getLinkProperties(cm.getActiveNetwork());
        if (lp != null) {
            for (InetAddress a : lp.getDnsServers()) dns.append(a.getHostAddress()).append(',');
        }
        ProcessBuilder b = new ProcessBuilder(
                c.getApplicationInfo().nativeLibraryDir + "/libobatro.so", "-no-open");
        b.environment().put("HOME", c.getFilesDir().getAbsolutePath());
        b.environment().put("OBATRO_ANDROID", "1");
        b.environment().put("OBATRO_UI_SECRET", secret(c));
        b.environment().put("OBATRO_DNS", dns.toString());
        b.redirectErrorStream(true);
        b.redirectOutput(new File(c.getCacheDir(), "core.log"));
        process = b.start();
    }
}
