package obatro.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.FileDescriptor;

/**
 * Tam yerel VPN: TUN tanıtıcısı çekirdeğe verilir, tüm TCP ve UDP trafiği oradan geçer.
 * Obatro'nun kendisi VPN dışında bırakılır, böylece trafiği kendine dönmez.
 */
public class ObatroService extends VpnService {
    static volatile boolean running;
    private ParcelFileDescriptor tun;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && "stop".equals(intent.getAction())) {
            shutdown();
            return START_NOT_STICKY;
        }
        boolean en = Core.english(this);
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("vpn", en ? "Connection" : "Bağlantı", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        startForeground(1, new Notification.Builder(this, "vpn")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(en ? "Obatro connected" : "Obatro bağlı")
                .setContentIntent(open)
                .addAction(new Notification.Action.Builder(null, en ? "Disconnect" : "Kes", PendingIntent.getService(this, 1,
                        new Intent(this, ObatroService.class).setAction("stop"), PendingIntent.FLAG_IMMUTABLE)).build())
                .build());
        try {
            Core.start(this);
            if (tun == null) {
                tun = new Builder()
                        .setSession("Obatro")
                        .addAddress("10.111.0.2", 32)
                        .addAddress("fd00:111::2", 128)
                        .addRoute("0.0.0.0", 0)
                        .addRoute("::", 0)
                        .addDnsServer("10.111.0.1")
                        .setMtu(1500)
                        .addDisallowedApplication(getPackageName())
                        .setMetered(false)
                        .establish();
            }
            running = tun != null;
            if (running) send('s', tun.getFileDescriptor());
        } catch (Exception e) {
            Log.e("Obatro", "VPN açılamadı", e);
        }
        if (!running) shutdown();
        return START_NOT_STICKY;
    }

    /** Çekirdeğe komut (ve TUN tanıtıcısını) yollar; çekirdek yeni açıldıysa birkaç kez dener. */
    private void send(char command, FileDescriptor fd) {
        String name = "obatro-tun-" + Core.secret(this);
        new Thread(() -> {
            for (int i = 0; i < 20; i++) {
                try (LocalSocket socket = new LocalSocket()) {
                    socket.connect(new LocalSocketAddress(name));
                    if (fd != null) socket.setFileDescriptorsForSend(new FileDescriptor[]{fd});
                    socket.getOutputStream().write(command);
                    return;
                } catch (java.io.IOException e) {
                    Log.w("Obatro", "çekirdek bekleniyor", e);
                    android.os.SystemClock.sleep(250);
                }
            }
        }).start();
    }

    private void shutdown() {
        if (running) send('q', null); // çekirdekteki kopya kapanmadan VPN kapanmaz
        running = false;
        try {
            if (tun != null) tun.close();
        } catch (java.io.IOException e) {
            Log.w("Obatro", e);
        }
        tun = null;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onRevoke() {
        shutdown();
    }

    @Override
    public void onDestroy() {
        running = false;
        super.onDestroy();
    }
}
