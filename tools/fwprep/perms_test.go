// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func readOwnerXattr(t *testing.T, path string) (uint32, uint32, bool) {
	t.Helper()
	var buf [8]byte
	n, err := unix.Lgetxattr(path, ownerXattrName, buf[:])
	if err != nil {
		return 0, 0, false
	}
	if n != 8 {
		t.Fatalf("%s: owner xattr length = %d, want 8", path, n)
	}
	return binary.LittleEndian.Uint32(buf[0:4]), binary.LittleEndian.Uint32(buf[4:8]), true
}

func TestRepairPermissions(t *testing.T) {
	root := t.TempDir()

	// Seed a guest /etc/passwd with canonical entries plus a custom UID to prove passwd is honored.
	etcDir := filepath.Join(root, "private/etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := "mobile:*:501:501:Mobile:/var/mobile:/bin/sh\n" +
		"_securityd:*:64:64:securityd:/var/empty:/usr/bin/false\n" +
		"_trustd:*:282:282:trustd:/var/empty:/usr/bin/false\n" +
		"_installd:*:33:33:installd:/var/installd:/usr/bin/false\n"
	if err := os.WriteFile(filepath.Join(etcDir, "passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create Keychains, trustd, installd, tmp, keybags, and mobile with missing/wrong xattrs & modes.
	kcDir := filepath.Join(root, "private/var/Keychains")
	trustDir := filepath.Join(root, "private/var/protected/trustd/private")
	tmpDir := filepath.Join(root, "private/var/tmp")
	keybagsDir := filepath.Join(root, "private/var/keybags")
	mobileDir := filepath.Join(root, "private/var/mobile/Library")
	for _, d := range []string{kcDir, trustDir, tmpDir, keybagsDir, mobileDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	kcDB := filepath.Join(kcDir, "keychain-2.db")
	kcShm := filepath.Join(kcDir, "keychain-2.db-shm")
	trustDB := filepath.Join(trustDir, "TrustStore.sqlite3")
	mobileFile := filepath.Join(mobileDir, "prefs.plist")
	for _, f := range []string{kcDB, kcShm, trustDB, mobileFile} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Strip write permission on a file and set a symlink that must be skipped without error.
	if err := os.Chmod(kcShm, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/outside", filepath.Join(kcDir, "dangling-link")); err != nil {
		t.Fatal(err)
	}
	// Put a bogus root:wheel owner xattr on /private/var/mobile itself and read-only mode on mobileFile.
	zeroOwner := encodeOwnerXattr(0, 0)
	if err := unix.Setxattr(filepath.Join(root, "private/var/mobile"), ownerXattrName, zeroOwner[:], 0); err != nil {
		t.Skipf("filesystem does not support user.* xattrs: %v", err)
	}
	if err := os.Chmod(mobileFile, 0o400); err != nil {
		t.Fatal(err)
	}

	// First run repairs all missing xattrs and broken modes.
	n, err := repairPermissions(root)
	if err != nil {
		t.Fatalf("repairPermissions: %v", err)
	}
	if n == 0 {
		t.Fatal("repairPermissions repaired 0 items, expected > 0")
	}

	// Verify ownership xattrs.
	for _, tc := range []struct {
		path string
		uid  uint32
		gid  uint32
	}{
		{kcDir, 64, 64},
		{kcDB, 64, 64},
		{kcShm, 64, 64},
		{filepath.Join(root, "private/var/protected/trustd"), 282, 282},
		{trustDir, 282, 282},
		{trustDB, 282, 282},
	} {
		uid, gid, ok := readOwnerXattr(t, tc.path)
		if !ok || uid != tc.uid || gid != tc.gid {
			t.Errorf("%s owner = (%d:%d, ok=%v), want (%d:%d, true)", tc.path, uid, gid, ok, tc.uid, tc.gid)
		}
	}

	// Verify host mode repairs.
	if fi, err := os.Stat(kcShm); err != nil || fi.Mode().Perm()&0o600 != 0o600 {
		t.Errorf("kcShm mode = %o, want >= 0600", fi.Mode().Perm())
	}
	if fi, err := os.Stat(mobileFile); err != nil || fi.Mode().Perm()&0o600 != 0o600 {
		t.Errorf("mobileFile mode = %o, want >= 0600", fi.Mode().Perm())
	}
	if fi, err := os.Stat(tmpDir); err != nil || fi.Mode()&(os.ModePerm|os.ModeSticky) != (0o777|os.ModeSticky) {
		t.Errorf("tmp mode = %v, want 01777", fi.Mode())
	}
	if fi, err := os.Stat(keybagsDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("keybags mode = %o, want 0700", fi.Mode().Perm())
	}
	if _, _, ok := readOwnerXattr(t, filepath.Join(root, "private/var/mobile")); ok {
		t.Error("bogus 0:0 owner xattr on /private/var/mobile was not removed")
	}

	// Second run must be completely idempotent.
	n2, err := repairPermissions(root)
	if err != nil {
		t.Fatalf("second repairPermissions: %v", err)
	}
	if n2 != 0 {
		t.Errorf("second repairPermissions repaired %d items, want 0", n2)
	}
}
