package org.kalrkloss.voltbar;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

public class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c, Intent i) {
        if (Intent.ACTION_BOOT_COMPLETED.equals(i.getAction())) {
            try {
                Intent si = new Intent(c, VoltService.class);
                if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(si);
                else c.startService(si);
            } catch (Exception e) {
                Log.w("VoltBar", "boot start failed", e);
            }
        }
    }
}
