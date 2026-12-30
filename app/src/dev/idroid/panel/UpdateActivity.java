// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.format.Formatter;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

/**
 * Translucent modal host for in-app update progress, explicit save-work/guest-shutdown
 * confirmation, unknown-apps permission handoff, and installation outcome/retry dialogs.
 */
public final class UpdateActivity extends Activity implements UpdateService.Listener {
    private Dialogs.Modal dialog;
    private UpdateInstaller.State shownState;
    private ProgressBar progressBar;
    private TextView progressText;
    private boolean permissionPromptShown;

    static void open(Context c) {
        Intent i = new Intent(c, UpdateActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        c.startActivity(i);
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(AppLanguage.wrap(base));
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        UpdateService.addListener(this);
        render();
    }

    @Override
    protected void onResume() {
        super.onResume();
        UpdateService.Snapshot snap = UpdateService.snapshot(this);
        if (snap.state == UpdateInstaller.State.AWAITING_PERMISSION) {
            if (getPackageManager().canRequestPackageInstalls()) {
                UpdateService.beginInstall(this);
            } else {
                UpdateService.markPermissionDenied(this);
            }
        } else {
            render();
        }
    }

    @Override
    protected void onDestroy() {
        UpdateService.removeListener(this);
        dismissDialog();
        super.onDestroy();
    }

    @Override
    public void onUpdateStateChanged() {
        if (isFinishing() || isDestroyed()) return;
        UpdateService.Snapshot snap = UpdateService.snapshot(this);
        if ((snap.state == UpdateInstaller.State.RESOLVING
                || snap.state == UpdateInstaller.State.DOWNLOADING
                || snap.state == UpdateInstaller.State.VERIFYING)
                && shownState == snap.state && dialog != null && progressBar != null && progressText != null) {
            updateProgressViews(snap);
            return;
        }
        render();
    }

    private void render() {
        UpdateService.Snapshot snap = UpdateService.snapshot(this);
        if (snap.state == UpdateInstaller.State.IDLE && snap.release == null) {
            dismissDialog();
            finish();
            return;
        }
        if (snap.state == UpdateInstaller.State.IDLE && snap.release != null) {
            // Cancelled download: close quietly unless we have a verified APK.
            if (UpdateService.hasVerifiedApk(this)) {
                renderReady(snap);
                return;
            }
            dismissDialog();
            finish();
            return;
        }

        shownState = snap.state;
        switch (snap.state) {
            case RESOLVING:
            case DOWNLOADING:
            case VERIFYING:
                renderProgress(snap);
                break;
            case READY:
                permissionPromptShown = false;
                renderReady(snap);
                break;
            case AWAITING_PERMISSION:
                if (!permissionPromptShown) {
                    permissionPromptShown = true;
                    renderPermissionPrompt(snap);
                }
                break;
            case PREPARING_SHUTDOWN:
            case COMMITTED:
            case PENDING_USER_ACTION:
                renderBusy(snap);
                break;
            case FAILED:
                renderFailed(snap);
                break;
            case SUCCEEDED:
                renderSucceeded();
                break;
            default:
                finish();
                break;
        }
    }

    private void renderProgress(UpdateService.Snapshot snap) {
        dismissDialog();
        String ver = snap.release == null ? "" : snap.release.version;
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        LinearLayout.LayoutParams barLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        content.addView(progressBar, barLp);

        progressText = new TextView(this);
        progressText.setTextSize(13f);
        LinearLayout.LayoutParams txtLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        txtLp.topMargin = Math.round(8 * getResources().getDisplayMetrics().density);
        content.addView(progressText, txtLp);

        updateProgressViews(snap);

        Dialogs.Builder b = Dialogs.builder(this)
                .setTitle(getString(R.string.update_downloading_title, ver))
                .setView(content)
                .setCancelable(true)
                .setOnCancelListener(d -> finish())
                .setPositiveButton(R.string.update_hide, (d, w) -> finish());
        if (UpdateInstaller.canCancel(snap.state)) {
            b.setNegativeButton(R.string.update_cancel, (d, w) -> {
                UpdateService.cancelDownload(this);
                finish();
            });
        }
        dialog = b.show();
    }

    private void updateProgressViews(UpdateService.Snapshot snap) {
        if (progressBar == null || progressText == null) return;
        if (snap.state == UpdateInstaller.State.RESOLVING) {
            progressBar.setIndeterminate(true);
            progressText.setText(R.string.update_resolving);
        } else if (snap.state == UpdateInstaller.State.VERIFYING) {
            progressBar.setIndeterminate(true);
            progressText.setText(R.string.update_verifying);
        } else if (snap.total > 0) {
            int pct = (int) Math.min(100L, (snap.done * 100L) / snap.total);
            progressBar.setIndeterminate(false);
            progressBar.setProgress(pct);
            progressText.setText(getString(R.string.update_progress_known,
                    Formatter.formatShortFileSize(this, snap.done),
                    Formatter.formatShortFileSize(this, snap.total),
                    pct));
        } else if (snap.done > 0) {
            progressBar.setIndeterminate(true);
            progressText.setText(getString(R.string.update_progress_unknown,
                    Formatter.formatShortFileSize(this, snap.done)));
        } else {
            progressBar.setIndeterminate(true);
            progressText.setText(R.string.update_progress_starting);
        }
    }

    private void renderReady(UpdateService.Snapshot snap) {
        dismissDialog();
        progressBar = null;
        progressText = null;
        final UpdateCheck.Release r = snap.release;
        String ver = r == null ? "" : r.version;
        Dialogs.Builder b = Dialogs.sheet(this)
                .setTitle(getString(R.string.update_ready_title, ver))
                .setMessage(snap.error != null
                        ? snap.error + "\n\n" + getString(R.string.update_ready_body, UpdateCheck.currentVersion(this))
                        : getString(R.string.update_ready_body, UpdateCheck.currentVersion(this)))
                .setCancelable(true)
                .setOnCancelListener(d -> finish())
                .setPositiveButton(R.string.update_install_reopen, (d, w) -> onInstallClicked())
                .setNegativeButton(R.string.update_later, (d, w) -> finish());
        if (UpdateInstaller.canDelete(snap.state, UpdateService.hasAnyFiles(this))) {
            b.setNeutralButton(R.string.update_delete_download, (d, w) -> {
                UpdateService.deleteDownload(this);
                finish();
            });
        }
        dialog = b.show();
    }

    private void onInstallClicked() {
        if (!getPackageManager().canRequestPackageInstalls()) {
            UpdateService.setAwaitingPermission(this);
            renderPermissionPrompt(UpdateService.snapshot(this));
            return;
        }
        UpdateService.beginInstall(this);
    }

    private void renderPermissionPrompt(UpdateService.Snapshot snap) {
        dismissDialog();
        dialog = Dialogs.builder(this)
                .setTitle(R.string.update_permission_title)
                .setMessage(R.string.update_permission_body)
                .setCancelable(true)
                .setOnCancelListener(d -> {
                    UpdateService.markPermissionDenied(this);
                    finish();
                })
                .setPositiveButton(R.string.update_continue, (d, w) -> {
                    Intent i = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:" + getPackageName()));
                    try {
                        startActivity(i);
                    } catch (RuntimeException e) {
                        UpdateService.markPermissionDenied(this);
                    }
                })
                .setNegativeButton(R.string.update_later, (d, w) -> {
                    UpdateService.markPermissionDenied(this);
                    finish();
                })
                .show();
    }

    private void renderBusy(UpdateService.Snapshot snap) {
        dismissDialog();
        progressBar = null;
        progressText = null;
        String ver = snap.release == null ? "" : snap.release.version;
        ProgressBar spinner = new ProgressBar(this);
        spinner.setIndeterminate(true);
        // No cancel button and non-cancelable once guest shutdown or PackageInstaller commit begins.
        dialog = Dialogs.builder(this)
                .setTitle(R.string.update_preparing_title)
                .setMessage(getString(R.string.update_preparing_body, ver))
                .setView(spinner)
                .setCancelable(false)
                .show();
    }

    private void renderFailed(UpdateService.Snapshot snap) {
        dismissDialog();
        progressBar = null;
        progressText = null;
        final UpdateCheck.Release r = snap.release;
        String message = snap.error != null ? snap.error : getString(R.string.update_failed_invalid);
        Dialogs.Builder b = Dialogs.builder(this)
                .setTitle(R.string.update_failed_title)
                .setMessage(message)
                .setCancelable(true)
                .setOnCancelListener(d -> finish())
                .setNegativeButton(R.string.update_close, (d, w) -> finish());

        boolean canRetry = UpdateInstaller.canRetry(snap.state, r != null || UpdateService.hasVerifiedApk(this));
        if (canRetry) {
            b.setPositiveButton(R.string.update_retry, (d, w) -> {
                if (snap.retryInstalls && UpdateService.hasVerifiedApk(this)) {
                    onInstallClicked();
                } else if (r != null) {
                    UpdateService.startDownload(this, r);
                } else {
                    finish();
                }
            });
            if (snap.canOpenPage && r != null) {
                b.setNeutralButton(R.string.update_page, (d, w) -> {
                    UpdateCheck.open(this, r.page);
                    finish();
                });
            }
        } else if (snap.canOpenPage && r != null) {
            b.setPositiveButton(R.string.update_page, (d, w) -> {
                UpdateCheck.open(this, r.page);
                finish();
            });
        }
        dialog = b.show();
    }

    private void renderSucceeded() {
        dismissDialog();
        dialog = Dialogs.builder(this)
                .setTitle(R.string.update_succeeded_title)
                .setMessage(R.string.update_succeeded_body)
                .setCancelable(false)
                .show();
    }

    private void dismissDialog() {
        Dialogs.Modal d = dialog;
        dialog = null;
        if (d != null && d.isShowing()) {
            try {
                d.dismiss();
            } catch (RuntimeException ignored) { }
        }
    }
}
