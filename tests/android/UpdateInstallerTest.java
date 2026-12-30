// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public class UpdateInstallerTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        // Cancel must be available only while fetching/downloading/verifying,
        // and MUST be disabled once shutdown begins or the session is committed.
        check(UpdateInstaller.canCancel(UpdateInstaller.State.RESOLVING), "cancel resolving");
        check(UpdateInstaller.canCancel(UpdateInstaller.State.DOWNLOADING), "cancel downloading");
        check(UpdateInstaller.canCancel(UpdateInstaller.State.VERIFYING), "cancel verifying");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.IDLE), "no cancel idle");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.READY), "no cancel ready");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.AWAITING_PERMISSION), "no cancel permission");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.PREPARING_SHUTDOWN), "no cancel shutdown");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.COMMITTED), "no cancel committed");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.PENDING_USER_ACTION), "no cancel pending user");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.SUCCEEDED), "no cancel succeeded");
        check(!UpdateInstaller.canCancel(UpdateInstaller.State.FAILED), "no cancel failed");

        // Modal busy states block dismissal/back and file deletion.
        check(UpdateInstaller.isModalBusy(UpdateInstaller.State.PREPARING_SHUTDOWN), "busy shutdown");
        check(UpdateInstaller.isModalBusy(UpdateInstaller.State.COMMITTED), "busy committed");
        check(!UpdateInstaller.isModalBusy(UpdateInstaller.State.DOWNLOADING), "not busy downloading");
        check(!UpdateInstaller.isModalBusy(UpdateInstaller.State.READY), "not busy ready");
        check(!UpdateInstaller.isModalBusy(UpdateInstaller.State.FAILED), "not busy failed");

        // Install eligibility.
        check(UpdateInstaller.canInstall(UpdateInstaller.State.READY, true), "install ready");
        check(UpdateInstaller.canInstall(UpdateInstaller.State.AWAITING_PERMISSION, true), "install after permission");
        check(!UpdateInstaller.canInstall(UpdateInstaller.State.READY, false), "no install without apk");
        check(!UpdateInstaller.canInstall(UpdateInstaller.State.DOWNLOADING, true), "no install downloading");
        check(!UpdateInstaller.canInstall(UpdateInstaller.State.COMMITTED, true), "no install committed");

        // Delete eligibility.
        check(UpdateInstaller.canDelete(UpdateInstaller.State.READY, true), "delete ready");
        check(UpdateInstaller.canDelete(UpdateInstaller.State.FAILED, true), "delete failed");
        check(!UpdateInstaller.canDelete(UpdateInstaller.State.READY, false), "no delete without files");
        check(!UpdateInstaller.canDelete(UpdateInstaller.State.PREPARING_SHUTDOWN, true), "no delete shutdown");
        check(!UpdateInstaller.canDelete(UpdateInstaller.State.COMMITTED, true), "no delete committed");
        check(!UpdateInstaller.canDelete(UpdateInstaller.State.PENDING_USER_ACTION, true), "no delete pending");
        check(!UpdateInstaller.canDelete(UpdateInstaller.State.SUCCEEDED, true), "no delete succeeded");

        // Retry remains available on failures when a release or verified APK exists.
        check(UpdateInstaller.canRetry(UpdateInstaller.State.FAILED, true), "retry failed");
        check(!UpdateInstaller.canRetry(UpdateInstaller.State.FAILED, false), "no retry without target");
        check(!UpdateInstaller.canRetry(UpdateInstaller.State.READY, true), "no retry ready");
        check(!UpdateInstaller.canRetry(UpdateInstaller.State.COMMITTED, true), "no retry committed");

        // PackageInstaller status mapping including STATUS_FAILURE_TIMEOUT (8) and unknown values.
        check(UpdateInstaller.onInstallerStatus(-1, -1, 0) == UpdateInstaller.State.PENDING_USER_ACTION, "pending user");
        check(UpdateInstaller.onInstallerStatus(0, -1, 0) == UpdateInstaller.State.SUCCEEDED, "success");
        for (int s = 1; s <= 8; s++) {
            check(UpdateInstaller.onInstallerStatus(s, -1, 0) == UpdateInstaller.State.FAILED, "failure code " + s);
        }
        check(UpdateInstaller.onInstallerStatus(Integer.MIN_VALUE, -1, 0) == null, "missing status ignored");
        check(UpdateInstaller.onInstallerStatus(-2, -1, 0) == null, "unknown negative ignored");
        check(UpdateInstaller.onInstallerStatus(99, -1, 0) == null, "unknown positive ignored");

        System.out.println("UpdateInstaller OK");
    }
}
