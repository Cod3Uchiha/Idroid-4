// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;

/**
 * Receives PackageInstaller session status callbacks and MY_PACKAGE_REPLACED broadcasts.
 * MY_PACKAGE_REPLACED cleans up leftover update cache files and posts a tap-to-reopen
 * notification when Android interrupts automatic relaunch after replacing the package.
 */
public final class UpdateInstallReceiver extends BroadcastReceiver {
    static final String ACTION_STATUS = "dev.idroid.panel.update.INSTALL_STATUS";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        String action = intent.getAction();
        if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            UpdateService.onPackageReplaced(context);
            return;
        }
        if (!ACTION_STATUS.equals(action)) return;
        int sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1);
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, Integer.MIN_VALUE);
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        Intent confirm = getConfirmIntent(intent);
        UpdateService.onInstallerCallback(context, sessionId, status, message, confirm);
    }

    @SuppressWarnings("deprecation")
    private static Intent getConfirmIntent(Intent intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
        }
        return intent.getParcelableExtra(Intent.EXTRA_INTENT);
    }
}
