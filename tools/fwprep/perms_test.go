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
	var buf [16]byte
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

	etcDir := filepath.Join(root, "private/etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	passwd := "mobile:*:501:501:Mobile:/var/mobile:/bin/sh\n" +
		"_securityd:*:64:64:securityd:/var/empty:/usr/bin/false\n" +
		"_trustd:*:282:282:trustd:/var/empty:/usr/bin/false\n"
	if err := os.WriteFile(filepath.Join(etcDir, "passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}

	kcDir := filepath.Join(root, "private/var/Keychains")
	kcAnalytics := filepath.Join(kcDir, "Analytics")
	trustDir := filepath.Join(root, "private/var/protected/trustd")
	trustPriv := filepath.Join(trustDir, "private")
	tmpDir := filepath.Join(root, "private/var/tmp")
	keybagsDir := filepath.Join(root, "private/var/keybags")
	for _, d := range []string{kcDir, kcAnalytics, trustDir, trustPriv, tmpDir, keybagsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Probe xattr support on this temp filesystem.
	probe := filepath.Join(kcDir, ".probe")
	if err := os.WriteFile(probe, []byte("p"), 0o600); err != nil {
		t.Fatal(err)
	}
	z := encodeOwnerXattr(64, 64)
	if err := unix.Setxattr(probe, ownerXattrName, z[:], unix.XATTR_CREATE); err != nil {
		t.Skipf("filesystem does not support user.* xattrs: %v", err)
	}
	os.Remove(probe)

	// Verified Keychain & trustd files with missing user.idroid.owner.
	kcDB := filepath.Join(kcDir, "keychain-2.db")
	kcWal := filepath.Join(kcDir, "keychain-2.db-wal")
	kcShm := filepath.Join(kcDir, "keychain-2.db-shm")
	kcLocal := filepath.Join(kcAnalytics, "localkeychain.db")
	trustValid := filepath.Join(trustDir, "valid.sqlite3")
	trustStore := filepath.Join(trustPriv, "TrustStore.sqlite3")
	for _, f := range []string{kcDB, kcWal, kcShm, kcLocal, trustValid, trustStore} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Healthy unrelated root-owned file in Keychains must stay untouched (no owner xattr added).
	unrelated := filepath.Join(kcDir, "unrelated-root.dat")
	if err := os.WriteFile(unrelated, []byte("r"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Existing explicit non-default owner must be preserved (never overwritten).
	mixedFile := filepath.Join(trustPriv, "CTExceptions.plist")
	if err := os.WriteFile(mixedFile, []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherOwner := encodeOwnerXattr(501, 501)
	if err := unix.Setxattr(mixedFile, ownerXattrName, otherOwner[:], 0); err != nil {
		t.Fatal(err)
	}

	// 3. Malformed owner xattr must be preserved (not overwritten).
	malformedFile := filepath.Join(trustPriv, "CARevocation.plist")
	if err := os.WriteFile(malformedFile, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(malformedFile, ownerXattrName, []byte{1, 2, 3, 4}, 0); err != nil {
		t.Fatal(err)
	}

	// 4. File with a guest mode override (user.idroid.mode) must be skipped/preserved.
	modeOverrideFile := filepath.Join(trustDir, "pinningrules.sqlite3")
	if err := os.WriteFile(modeOverrideFile, []byte("mo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(modeOverrideFile, modeXattrName, []byte{0x80, 0x01}, 0); err != nil {
		t.Fatal(err)
	}

	// 5. Hard-linked target file (nlink > 1) must be skipped.
	hardlinkTarget := filepath.Join(trustPriv, "ocspcache.sqlite3")
	if err := os.WriteFile(hardlinkTarget, []byte("hl"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardlinkTarget, filepath.Join(trustPriv, "ocspcache.hardlink")); err != nil {
		t.Logf("hardlink unsupported on test fs: %v", err)
	}

	// 6. Symlink target must be skipped without error or following outside root.
	outside := filepath.Join(t.TempDir(), "outside.sqlite3")
	if err := os.WriteFile(outside, []byte("out"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(trustPriv, "TransparentConnectionPins.plist")); err != nil {
		t.Fatal(err)
	}

	// First run repairs missing xattrs on verified targets + tmp/keybags modes.
	n, err := repairPermissions(root)
	if err != nil {
		t.Fatalf("repairPermissions: %v", err)
	}
	if n == 0 {
		t.Fatal("repairPermissions repaired 0 items, expected > 0")
	}

	// Verified targets got exact canonical ownership.
	for _, tc := range []struct {
		path string
		uid  uint32
		gid  uint32
	}{
		{kcDB, 64, 64},
		{kcWal, 64, 64},
		{kcShm, 64, 64},
		{kcAnalytics, 64, 64},
		{kcLocal, 64, 64},
		{trustDir, 282, 282},
		{trustValid, 282, 282},
		{trustPriv, 282, 282},
		{trustStore, 282, 282},
	} {
		uid, gid, ok := readOwnerXattr(t, tc.path)
		if !ok || uid != tc.uid || gid != tc.gid {
			t.Errorf("%s owner = (%d:%d, ok=%v), want (%d:%d, true)", tc.path, uid, gid, ok, tc.uid, tc.gid)
		}
	}

	// Preservation invariants:
	// - private/var/Keychains dir itself stays without owner xattr (root-owned on firmware).
	if _, _, ok := readOwnerXattr(t, kcDir); ok {
		t.Error("private/var/Keychains dir should not have owner xattr added")
	}
	// - Healthy root-owned unrelated file untouched.
	if _, _, ok := readOwnerXattr(t, unrelated); ok {
		t.Error("unrelated root-owned file should not have owner xattr added")
	}
	// - Conflicting existing owner preserved.
	if uid, gid, ok := readOwnerXattr(t, mixedFile); !ok || uid != 501 || gid != 501 {
		t.Errorf("existing owner overwritten: got (%d:%d, ok=%v), want (501:501, true)", uid, gid, ok)
	}
	// - Malformed owner xattr preserved untouched.
	var malBuf [16]byte
	if mn, merr := unix.Lgetxattr(malformedFile, ownerXattrName, malBuf[:]); merr != nil || mn != 4 {
		t.Errorf("malformed owner xattr changed: n=%d err=%v, want n=4", mn, merr)
	}
	// - File with guest mode override skipped.
	if _, _, ok := readOwnerXattr(t, modeOverrideFile); ok {
		t.Error("file with user.idroid.mode override should be skipped")
	}
	// - Hard-linked file skipped (when hard links succeeded).
	if fi, err := os.Stat(filepath.Join(trustPriv, "ocspcache.hardlink")); err == nil && fi != nil {
		if _, _, ok := readOwnerXattr(t, hardlinkTarget); ok {
			t.Error("hard-linked file should be skipped")
		}
	}
	// - Symlink outside root untouched.
	if _, _, ok := readOwnerXattr(t, outside); ok {
		t.Error("symlink target outside root was modified")
	}
	// - Standard directory modes fixed.
	if fi, err := os.Stat(tmpDir); err != nil || fi.Mode()&(os.ModePerm|os.ModeSticky) != (0o777|os.ModeSticky) {
		t.Errorf("tmp mode = %v, want 01777", fi.Mode())
	}
	if fi, err := os.Stat(keybagsDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("keybags mode = %o, want 0700", fi.Mode().Perm())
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
