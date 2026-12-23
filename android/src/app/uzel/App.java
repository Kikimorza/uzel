package app.uzel;

import android.app.Application;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;

import java.util.concurrent.CopyOnWriteArrayList;

import app.uzel.core.Messenger;
import app.uzel.core.Net;

public class App extends Application {
    /** Raw list of known good servers; edit in your fork. Filled in at build time. */
    static final String SEEDS = BuildConfig.SEEDS;

    static Messenger m;
    static Net net;
    static final Handler ui = new Handler(Looper.getMainLooper());
    static final CopyOnWriteArrayList<Runnable> observers = new CopyOnWriteArrayList<Runnable>();
    static volatile String openChat = "";

    @Override
    public void onCreate() {
        super.onCreate();
        m = new Messenger(new Vault(this));
        net = new Net(m, 7701, SEEDS.length() == 0 ? null : SEEDS);
        final Context ctx = this;
        m.setListener(new Messenger.Listener() {
            public void changed() {
                ui.post(new Runnable() {
                    public void run() { for (Runnable r : observers) r.run(); }
                });
            }
            public void incoming(String chat, String title, String preview) {
                if (chat.equals(openChat)) return;
                Intent i = new Intent(ctx, ChatActivity.class).putExtra("chat", chat).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                PendingIntent pi = PendingIntent.getActivity(ctx, chat.hashCode(), i, PendingIntent.FLAG_UPDATE_CURRENT);
                Notification n = new Notification.Builder(ctx).setSmallIcon(android.R.drawable.stat_notify_chat)
                        .setContentTitle(title).setContentText(preview).setContentIntent(pi).setAutoCancel(true)
                        .setDefaults(Notification.DEFAULT_ALL).setPriority(Notification.PRIORITY_HIGH)
                        .setVisibility(Notification.VISIBILITY_PRIVATE).build();
                ((NotificationManager) ctx.getSystemService(NOTIFICATION_SERVICE)).notify(chat.hashCode(), n);
            }
            public void outboxReady() { net.kick(); }
        });
    }

    static void startService(Context c) {
        try {
            c.startService(new Intent(c, NetService.class));
        } catch (RuntimeException ignored) {
            // Background start refused by the OS; it starts when the app is opened.
        }
    }
}
