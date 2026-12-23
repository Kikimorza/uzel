package app.uzel;

import android.app.Notification;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public class NetService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        PendingIntent pi = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), 0);
        Notification n = new Notification.Builder(this).setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
                .setContentTitle("Uzel").setContentText("Соединение с сервером активно").setContentIntent(pi)
                .setPriority(Notification.PRIORITY_MIN).setOngoing(true).build();
        startForeground(1, n);
        App.net.start();
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent i) { return null; }
}
