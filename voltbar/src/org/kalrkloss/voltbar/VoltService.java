package org.kalrkloss.voltbar;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.graphics.Typeface;
import android.os.IBinder;
import android.view.Gravity;
import android.view.WindowManager;
import android.widget.TextView;

public class VoltService extends Service {
    private static final String CH = "voltbar";
    private WindowManager wm;
    private TextView tv;
    private NotificationManager nm;
    private int channelCreated = 0;

    private final BroadcastReceiver br = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) {
            int mv = i.getIntExtra("voltage", 0);
            int lvl = i.getIntExtra("level", -1);
            int scale = i.getIntExtra("scale", 100);
            int pct = (scale > 0 && lvl >= 0) ? lvl * 100 / scale : -1;
            String s = String.format("%d.%02dV", mv / 1000, (mv % 1000) / 10);
            if (tv != null) tv.setText(s);
            try { postNotif(pct >= 0 ? s + " " + pct + "%" : s); } catch (Exception e) {}
        }
    };

    private void postNotif(String s) {
        NotificationManager m = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        Notification.Builder b;
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            if (channelCreated == 0) {
                m.createNotificationChannel(new NotificationChannel(CH, "VoltBar", NotificationManager.IMPORTANCE_LOW));
                channelCreated = 1;
            }
            b = new Notification.Builder(this, CH);
        } else {
            b = new Notification.Builder(this);
        }
        Notification n = b.setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle("Battery " + s).setOngoing(true).build();
        m.notify(1, n);
    }

    @Override public void onCreate() {
        super.onCreate();
        wm = (WindowManager) getSystemService(WINDOW_SERVICE);
        tv = new TextView(this);
        tv.setTextSize(11);
        tv.setTextColor(Color.WHITE);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setShadowLayer(2, 1, 1, Color.BLACK);
        tv.setText("--V");
        WindowManager.LayoutParams p = new WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                        | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN
                        | WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
                PixelFormat.TRANSLUCENT);
        p.gravity = Gravity.TOP | Gravity.END;
        p.x = 200;
        p.y = 14;
        try { wm.addView(tv, p); } catch (Exception e) { e.printStackTrace(); }
        IntentFilter f = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
        registerReceiver(br, f);
        postNotif("starting");
        try { startForeground(1, buildNotif("starting")); } catch (Exception e) {}
    }

    private Notification buildNotif(String s) {
        NotificationManager m = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        Notification.Builder b;
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            if (channelCreated == 0) {
                m.createNotificationChannel(new NotificationChannel(CH, "VoltBar", NotificationManager.IMPORTANCE_LOW));
                channelCreated = 1;
            }
            b = new Notification.Builder(this, CH);
        } else {
            b = new Notification.Builder(this);
        }
        return b.setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle("Battery " + s).setOngoing(true).build();
    }

    @Override public void onDestroy() {
        try { unregisterReceiver(br); } catch (Exception e) {}
        try { if (wm != null && tv != null) wm.removeView(tv); } catch (Exception e) {}
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent i) { return null; }
    @Override public int onStartCommand(Intent i, int flags, int id) { return START_STICKY; }
}
