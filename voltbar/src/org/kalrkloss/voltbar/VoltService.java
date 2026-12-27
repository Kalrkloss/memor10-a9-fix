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
import android.os.Handler;
import android.os.IBinder;
import android.view.Gravity;
import android.view.WindowManager;
import android.widget.TextView;

import java.io.FileInputStream;

public class VoltService extends Service {
    private static final String CH = "voltbar";
    private static final String P_IBUS = "/sys/devices/platform/charger/pe20";
    private static final String P_IBAT = "/sys/devices/platform/charger/pe30";

    private WindowManager wm;
    private TextView tv;
    private int channelCreated = 0;
    private int lastMv = 0, lastPct = -1, lastStatus = 0;

    private final Handler handler = new Handler();
    private final Runnable tick = new Runnable() {
        @Override public void run() {
            render();
            handler.postDelayed(this, 2000);
        }
    };

    private static int readInt(String p) {
        FileInputStream in = null;
        try {
            in = new FileInputStream(p);
            byte[] b = new byte[32];
            int n = in.read(b);
            if (n <= 0) return -1;
            String s = new String(b, 0, n).trim();
            return Integer.parseInt(s);
        } catch (Exception e) {
            return -1;
        } finally {
            if (in != null) try { in.close(); } catch (Exception e) {}
        }
    }

    private static String readStr(String p) {
        FileInputStream in = null;
        try {
            in = new FileInputStream(p);
            byte[] b = new byte[256];
            int n = in.read(b);
            if (n <= 0) return null;
            return new String(b, 0, n).trim();
        } catch (Exception e) {
            return null;
        } finally {
            if (in != null) try { in.close(); } catch (Exception e) {}
        }
    }

    private void render() {
        String v = String.format("%d.%02dV", lastMv / 1000, (lastMv % 1000) / 10);
        String raw = readStr(P_IBUS);
        if (raw != null && raw.indexOf('\n') >= 0) {
            String s = v + " " + raw.replace('\n', ' ').trim();
            android.util.Log.i("VoltBar", "S " + s);
            if (tv != null) tv.setText(s);
            try { postNotif(lastPct >= 0 ? s + " " + lastPct + "%" : s); } catch (Exception e) {}
            return;
        }
        int ibus = readInt(P_IBUS);
        int ibat = readInt(P_IBAT);
        int iMa = ibus >= 0 ? ibus * 574 / 1000 : -1;
        int bMa = ibat >= 0 ? ibat * 8 : -1;
        String cur = "";
        if (iMa >= 0 && bMa >= 0) {
            boolean charging = (lastStatus == 2 || lastStatus == 5);
            int sys = charging ? iMa - bMa : bMa;
            if (sys < 0) sys = 0;
            cur = String.format(" I%d S%d B%s%d", iMa, sys, charging ? "+" : "-", bMa);
        }
        String s = v + cur;
        android.util.Log.i("VoltBar", "C " + s);
        if (tv != null) tv.setText(s);
        try { postNotif(lastPct >= 0 ? s + " " + lastPct + "%" : s); } catch (Exception e) {}
    }

    private final BroadcastReceiver br = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) {
            lastMv = i.getIntExtra("voltage", 0);
            int lvl = i.getIntExtra("level", -1);
            int scale = i.getIntExtra("scale", 100);
            lastPct = (scale > 0 && lvl >= 0) ? lvl * 100 / scale : -1;
            lastStatus = i.getIntExtra("status", 0);
            render();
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
        handler.postDelayed(tick, 1000);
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
        handler.removeCallbacks(tick);
        try { unregisterReceiver(br); } catch (Exception e) {}
        try { if (wm != null && tv != null) wm.removeView(tv); } catch (Exception e) {}
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent i) { return null; }
    @Override public int onStartCommand(Intent i, int flags, int id) { return START_STICKY; }
}
