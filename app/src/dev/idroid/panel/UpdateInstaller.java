// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Pure-Java lifecycle state rules for in-app updates. Kept free of Android imports so
 * tests/android/UpdateInstallerTest.java verifies every transition invariant on a host JVM.
 *
 * Key invariants:
 * - Cancel is disabled once guest shutdown begins or a PackageInstaller session is committed.
 * - Retry remains available on download or installation failures whenever a release or cached
 *   APK is still known.
 */
final class UpdateInstaller {
    enum State {
        IDLE,
        RESOLVING,
        DOWNLOADING,
        VERIFYING,
        READY,
        AWAITING_PERMISSION,
        PREPARING_SHUTDOWN,
        COMMITTED,
        PENDING_USER_ACTION,
        SUCCEEDED,
        FAILED
    }

    private UpdateInstaller() { }

    /** True while an active download/metadata fetch can be safely cancelled. */
    static boolean canCancel(State state) {
        return state == State.RESOLVING || state == State.DOWNLOADING || state == State.VERIFYING;
    }

    /** True when the UI must block Back/dismissal because shutdown or install commit is active. */
    static boolean isModalBusy(State state) {
        return state == State.PREPARING_SHUTDOWN || state == State.COMMITTED;
    }

    /** True when the user can start or resume installation of a verified staged APK. */
    static boolean canInstall(State state, boolean hasVerifiedApk) {
        return hasVerifiedApk && (state == State.READY || state == State.AWAITING_PERMISSION);
    }

    /** True when the user can delete a staged or partial download safely. */
    static boolean canDelete(State state, boolean hasFiles) {
        return hasFiles && !isModalBusy(state) && state != State.PENDING_USER_ACTION && state != State.SUCCEEDED;
    }

    /** True when a failure state should offer Try again. */
    static boolean canRetry(State state, boolean hasReleaseOrApk) {
        return state == State.FAILED && hasReleaseOrApk;
    }

    /**
     * Maps a PackageInstaller status callback into the next state. Returns null for unknown
     * status values (e.g. OEM-specific intermediate callbacks) so state is left untouched.
     */
    static State onInstallerStatus(int status, int statusPendingUserAction, int statusSuccess) {
        if (status == statusPendingUserAction) return State.PENDING_USER_ACTION;
        if (status == statusSuccess) return State.SUCCEEDED;
        if (status >= 1 && status <= 8) return State.FAILED;
        return null;
    }
}
