// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const ownerXattrName = "user.idroid.owner"

type ownerSpec struct {
	rel  string
	user string
	uid  uint32
	gid  uint32
}

// Embedded Darwin service directories under /private/var whose files are owned by non-root
// system users. ikernel stores non-root guest ownership in the user.idroid.owner xattr; if
// those xattrs are lost (e.g. after a backup/restore or copy that strips xattrs), files fall
// back to root:wheel and mode-0600 databases such as Keychain and trustd fail with EACCES.
var embeddedServiceOwnerTrees = []ownerSpec{
	{"private/var/Keychains", "_securityd", 64, 64},
	{"private/var/protected/trustd", "_trustd", 282, 282},
	{"private/var/installd", "_installd", 33, 33},
	{"private/var/networkd", "_networkd", 24, 24},
	{"private/var/wireless", "_wireless", 25, 25},
	{"private/var/db/analyticsd", "_analyticsd", 263, 263},
	{"private/var/db/fpsd", "_fpsd", 265, 265},
	{"private/var/db/diagnostics", "_logd", 272, 272},
	{"private/var/db/uuidtext", "_logd", 272, 272},
	{"private/var/db/com.apple.countryd", "mobile", 501, 501},
}

func repairPermsCmd(args []string) error {
	fsFlags := flag.NewFlagSet("repair-perms", flag.ExitOnError)
	root := fsFlags.String("root", "", "guest root directory")
	fsFlags.Parse(args)
	if *root == "" {
		return errors.New("repair-perms: -root is required")
	}
	repaired, err := repairPermissions(*root)
	if err != nil {
		return err
	}
	fmt.Printf("repaired %d\n", repaired)
	return nil
}

type uidgid struct {
	uid uint32
	gid uint32
}

// readPasswdOwners parses <root>/etc/passwd (or private/etc/passwd) to resolve canonical
// guest UID/GID pairs, falling back to the built-in defaults when absent.
func readPasswdOwners(root string) map[string]uidgid {
	out := map[string]uidgid{}
	for _, rel := range []string{"private/etc/passwd", "etc/passwd"} {
		f, err := os.Open(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Split(line, ":")
			if len(fields) < 4 {
				continue
			}
			uid, err1 := strconv.ParseInt(fields[2], 10, 32)
			gid, err2 := strconv.ParseInt(fields[3], 10, 32)
			if err1 != nil || err2 != nil || uid < 0 || gid < 0 {
				continue
			}
			out[fields[0]] = uidgid{uint32(uid), uint32(gid)}
		}
		f.Close()
		if len(out) > 0 {
			return out
		}
	}
	return out
}

func encodeOwnerXattr(uid, gid uint32) [8]byte {
	var b [8]byte
	binary.LittleEndian.PutUint32(b[0:4], uid)
	binary.LittleEndian.PutUint32(b[4:8], gid)
	return b
}

// ensureHostAccessible makes sure the host Android app UID can read/write regular files and
// traverse/write directories (matching kernel/darwin.cpp set_guest_mode).
func ensureHostAccessible(path string, mode fs.FileMode) (bool, error) {
	perm := mode.Perm()
	want := perm | 0o600
	if mode.IsDir() {
		want = perm | 0o700
	}
	if perm == want {
		return false, nil
	}
	if err := os.Chmod(path, want); err != nil {
		return false, err
	}
	return true, nil
}

// ensureOwnerXattr sets user.idroid.owner to uid:gid if it is absent or mismatched.
func ensureOwnerXattr(path string, uid, gid uint32) (bool, error) {
	want := encodeOwnerXattr(uid, gid)
	var cur [8]byte
	n, err := unix.Lgetxattr(path, ownerXattrName, cur[:])
	if err == nil && n == len(want) && cur == want {
		return false, nil
	}
	if err := unix.Setxattr(path, ownerXattrName, want[:], 0); err != nil {
		return false, err
	}
	return true, nil
}

// repairPermissions restores guest ownership xattrs on known embedded Darwin service trees,
// fixes standard /private/var directory modes, and ensures host read/write/traverse bits so
// daemons (notably securityd/Keychain and trustd) and mobile user data remain accessible.
func repairPermissions(root string) (int, error) {
	st, err := os.Stat(root)
	if err != nil {
		return 0, fmt.Errorf("repair-perms: %w", err)
	}
	if !st.IsDir() {
		return 0, fmt.Errorf("repair-perms: %s is not a directory", root)
	}

	passwd := readPasswdOwners(root)
	repaired := 0
	var errs []error

	for _, spec := range embeddedServiceOwnerTrees {
		dir := filepath.Join(root, spec.rel)
		info, err := os.Lstat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			continue
		}
		uid, gid := spec.uid, spec.gid
		if pw, ok := passwd[spec.user]; ok {
			uid, gid = pw.uid, pw.gid
		}
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				// A directory missing owner traverse bits fails to read until chmodded.
				if os.IsPermission(walkErr) {
					if fi, lerr := os.Lstat(p); lerr == nil && fi.IsDir() {
						if changed, cerr := ensureHostAccessible(p, fi.Mode()); cerr == nil && changed {
							repaired++
						}
					}
				}
				errs = append(errs, walkErr)
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				errs = append(errs, err)
				return nil
			}
			mode := fi.Mode()
			if !mode.IsDir() && !mode.IsRegular() {
				return nil
			}
			changed := false
			if c, err := ensureHostAccessible(p, mode); err != nil {
				errs = append(errs, fmt.Errorf("%s: chmod: %w", p, err))
				return nil
			} else if c {
				changed = true
			}
			if c, err := ensureOwnerXattr(p, uid, gid); err != nil {
				errs = append(errs, fmt.Errorf("%s: setxattr: %w", p, err))
				return nil
			} else if c {
				changed = true
			}
			if changed {
				repaired++
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
	}

	// Standard /private/var directory modes expected by iOS services (matching data.go).
	for _, dm := range []struct {
		rel  string
		mode fs.FileMode
	}{
		{"private/var/tmp", 0o777 | os.ModeSticky},
		{"private/var/keybags", 0o700},
	} {
		p := filepath.Join(root, dm.rel)
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		if fi.Mode()&(fs.ModePerm|os.ModeSticky) != dm.mode {
			if err := os.Chmod(p, dm.mode); err != nil {
				errs = append(errs, fmt.Errorf("%s: chmod: %w", p, err))
			} else {
				repaired++
			}
		}
	}

	// Ensure /private/var/mobile itself does not carry a bogus root (0:0) owner xattr and
	// that files under it retain host read/write/traverse bits.
	mobileDir := filepath.Join(root, "private/var/mobile")
	if fi, err := os.Lstat(mobileDir); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() {
		var cur [8]byte
		if n, xerr := unix.Lgetxattr(mobileDir, ownerXattrName, cur[:]); xerr == nil && n == 8 {
			if binary.LittleEndian.Uint32(cur[0:4]) == 0 && binary.LittleEndian.Uint32(cur[4:8]) == 0 {
				if rerr := unix.Removexattr(mobileDir, ownerXattrName); rerr == nil {
					repaired++
				} else {
					errs = append(errs, fmt.Errorf("%s: removexattr: %w", mobileDir, rerr))
				}
			}
		}
		_ = filepath.WalkDir(mobileDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				errs = append(errs, walkErr)
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				errs = append(errs, err)
				return nil
			}
			mode := info.Mode()
			if !mode.IsDir() && !mode.IsRegular() {
				return nil
			}
			if c, err := ensureHostAccessible(p, mode); err != nil {
				errs = append(errs, fmt.Errorf("%s: chmod: %w", p, err))
			} else if c {
				repaired++
			}
			return nil
		})
	}

	return repaired, errors.Join(errs...)
}
