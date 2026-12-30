// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// An arm64e_x1 cache (an iPhone Duo's) is built for Armv9.5, and has some 690,000 of CSSC's
// scalar CTZ, ABS and minimum and maximum (UMAX, SMIN...) in its code: operator new's first
// instruction is a UMAX. A host without CSSC traps on each, and ikernel does it in software
// (kernel/isa_compat.cpp), some microseconds every time: far too slow for code that runs that
// often. None has a plain form of one instruction. So each becomes a branch to a few plain
// instructions that do the same and branch back: an island, in the cache's unused address
// space (the gaps between its mappings), which a branch reaches from anywhere in its 128 MB.
// The islands are a file of their own beside the cache, with a header and mappings as a
// subcache's: ikernel maps it with the others, and the guest's dyld, which reads its subcaches
// from the main file, never knows it.
//
// A minimum or maximum, and ABS, compare: their islands set the flags. Where the code that follows
// sets them again, or calls or returns, before anything may read them (flagsDead), that is all;
// elsewhere the island keeps them in a register saved on the stack meanwhile. CTZ is RBIT and CLZ,
// CNT counts in a vector register it saves likewise.
const (
	islandFile        = "dyld_shared_cache_arm64e_x1.idroid-islands"
	islandPendingFile = "idroid-islands.pending"
	islandPendingMagic = "ISLP"
	islandPendingVer   = 1
)

const (
	islandAlign   = 0x4000     // the cache's page
	islandReach   = 127 << 20  // a branch's reach, with a margin
	islandMaxSize = 12 * 4     // the longest island
	cmpShifted    = 0x6B00001F // SUBS ZR, Rn, Rm (CMP), | sf
	cselBase      = 0x1A800000 // CSEL Rd, Rn, Rm, cond, | sf
	csnegBase     = 0x5A800400 // CSNEG Rd, Rn, Rm, cond, | sf
	subsImm       = 0x7100001F // SUBS ZR, Rn, #imm12 (CMP), | sf
	addsImm       = 0x3100001F // ADDS ZR, Rn, #imm12 (CMN), | sf
	movzBase      = 0x52800000 // MOVZ Rd, #imm16, | sf
	movnBase      = 0x12800000 // MOVN Rd, #imm16, | sf
	rbitBase      = 0x5AC00000 // RBIT Rd, Rn, | sf
	clzBase       = 0x5AC01000 // CLZ Rd, Rn, | sf
	condGT        = 0xC
	condHI        = 0x8
	condLT        = 0xB
	condLO        = 0x3
	condGE        = 0xA
	condHS        = 0x2
	condLE        = 0xD
	condLS        = 0x9
	condPL        = 0x5
)

// csscKind is what CSSC instruction w is: "ctz", "cnt", "abs", "minmax" (registers), "minmaxi"
// (immediate), or "".
func csscKind(w uint32) string {
	switch {
	case w&0x7FFFFC00 == 0x5AC01800:
		return "ctz"
	case w&0x7FFFFC00 == 0x5AC01C00:
		return "cnt"
	case w&0x7FFFFC00 == 0x5AC02000:
		return "abs"
	case w&0x7FE0F000 == 0x1AC06000:
		return "minmax"
	case w&0x7FF00000 == 0x11C00000:
		return "minmaxi"
	}
	return ""
}

// flagRole says what w does with NZCV: 'r' reads them (or may), 'w' sets them without reading,
// 'c' is a call or a return (after which no code reads them: AAPCS64 keeps none across), 'b' an
// unconditional branch to a label, 'z' a compare-and-branch or test-and-branch (two ways on),
// 'u' an indirect branch or what is not looked into (SVE, SME, system instructions), 0 none.
func flagRole(w uint32) byte {
	switch {
	case w&0xFFFFF01F == 0xD503201F, w&0xFFFFF01F == 0xD503301F, w&0xFFF00000 == 0xD5300000 && w&0xFFFFFFE0 != 0xD53B4200:
		return 0 // hints (NOP, PACIBSP...), barriers, MRS of anything but NZCV
	case w&0xFF000010 == 0x54000000, w&0xFF000010 == 0x54000010: // B.cond, BC.cond
		return 'r'
	case w&0x1FE00000 == 0x1A800000: // CSEL, CSINC, CSINV, CSNEG
		return 'r'
	case w&0x3FE00000 == 0x3A400000: // CCMN, CCMP
		return 'r'
	case w&0x1FE0FC00 == 0x1A000000: // ADC, ADCS, SBC, SBCS
		return 'r'
	case w&0x5F200C00 == 0x1E200C00, w&0x5F200C00 == 0x1E200400: // FCSEL, FCCMP{E}
		return 'r'
	case w&0xFFFFFFE0 == 0xD53B4200: // MRS Xt, NZCV
		return 'r'
	case w&0xFFE07C10 == 0xBA000400, w&0xBFFFBC1F == 0x3A00080D: // RMIF, SETF8/16
		return 'r'
	case w&0xFFFFF0FF == 0xD500401F: // CFINV, XAFLAG, AXFLAG
		return 'r'
	case w&0xFFFFFFE0 == 0xD51B4200: // MSR NZCV, Xt
		return 'w'
	case w&0x1F800000 == 0x11000000 && w&(1<<29) != 0: // ADDS, SUBS (immediate)
		return 'w'
	case w&0x1F000000 == 0x0B000000 && w&(1<<29) != 0: // ADDS, SUBS (shifted, extended register)
		return 'w'
	case w&0x7F800000 == 0x72000000, w&0x7F000000 == 0x6A000000: // ANDS (immediate), ANDS, BICS
		return 'w'
	case w&0xFF20FC07 == 0x1E202000: // FCMP, FCMPE
		return 'w'
	case w&0xFC000000 == 0x94000000: // BL
		return 'c'
	case w&0xFFFFFC1F == 0xD63F0000, w&0xFEFFF800 == 0xD63F0800: // BLR, BLRAA, BLRAB{Z}
		return 'c'
	case w&0xFFFFFC1F == 0xD65F0000, w == 0xD65F0BFF, w == 0xD65F0FFF: // RET, RETAA, RETAB
		return 'c'
	case w&0xFC000000 == 0x14000000:
		return 'b'
	case w&0x7E000000 == 0x34000000, w&0x7E000000 == 0x36000000: // CB{N}Z, TB{N}Z
		return 'z'
	case w&0xFE000000 == 0xD6000000: // BR, BRAA and the rest of the branches by register
		return 'u'
	case w&0x1E000000 == 0x04000000 || w&0x9E000000 == 0x80000000: // SVE, SME
		return 'u'
	case w&0xFFC00000 == 0xD5000000 || w&0xFF800000 == 0xD5000000: // system (MSR, SYS...)
		return 'u'
	}
	return 0
}

// flagsDead says whether, on every way on from off (a word's offset in b, in [start, end)),
// NZCV are set again, or a call or return comes, before anything may read them.
func flagsDead(b []byte, off, start, end uint64, budget *int) bool {
	for {
		if *budget <= 0 || off < start || off >= end || end-off < 4 {
			return false
		}
		*budget--
		w := le.Uint32(b[off:])
		switch flagRole(w) {
		case 'r', 'u':
			return false
		case 'w', 'c':
			return true
		case 'b':
			off = uint64(int64(off) + int64(int32(w<<6)>>6)*4) // imm26
			continue
		case 'z':
			var to uint64
			if w&0x7E000000 == 0x34000000 {
				to = uint64(int64(off) + int64(int32(w<<8)>>13)*4) // imm19
			} else {
				to = uint64(int64(off) + int64(int32(w<<13)>>18)*4) // imm14
			}
			if !flagsDead(b, to, start, end, budget) {
				return false
			}
		}
		off += 4
	}
}

// islandCode is the plain code for CSSC instruction w at pc, its island at at, which ends in a
// branch back to pc+4. dead says whether the flags are free after it: where they are not, the
// island keeps them in a register it saves below the stack's red zone (Darwin's 128 bytes), as
// CNT keeps the vector register it counts in. A result into ZR is no island: nop says so (the
// word becomes a NOP). nil for what is no CSSC instruction.
func islandCode(w uint32, pc, at uint64, dead bool) (code []uint32, nop bool) {
	sf := w & (1 << 31)
	rd, rn, rm := w&0x1F, (w>>5)&0x1F, (w>>16)&0x1F
	kind := csscKind(w)
	if kind == "" {
		return nil, false
	}
	if rd == 31 {
		return nil, true
	}
	var body []uint32 // ends where the island goes back; a branch to len(body) is one there
	flags := false    // the body sets the flags
	switch kind {
	case "ctz":
		body = []uint32{sf | rbitBase | rn<<5 | rd, sf | clzBase | rd<<5 | rd}
	case "cnt":
		fmovIn := uint32(0x1E27001F) // FMOV S31, Wn
		if sf != 0 {
			fmovIn = 0x9E67001F // FMOV D31, Xn
		}
		body = []uint32{islandSubSP, 0x3D8003FF, fmovIn | rn<<5, 0x0E205BFF, 0x0E31BBFF, 0x1E2603E0 | rd,
			0x3DC003FF, islandAddSP} // STR Q31; CNT V31.8B; ADDV B31; FMOV Wd, S31; LDR Q31
	case "abs":
		flags = true
		body = []uint32{sf | subsImm | rn<<5, sf | csnegBase | rn<<16 | condPL<<12 | rn<<5 | rd}
	case "minmax":
		flags = true
		cond := []uint32{condGT, condHI, condLT, condLO}[(w>>10)&3]
		body = []uint32{sf | cmpShifted | rm<<16 | rn<<5, sf | cselBase | rm<<16 | cond<<12 | rn<<5 | rd}
	case "minmaxi":
		flags = true
		opc := (w >> 18) & 3
		imm8 := (w >> 10) & 0xFF
		v := int64(imm8)
		if opc&1 == 0 { // SMAX, SMIN: signed
			v = int64(int8(imm8))
		}
		mov := sf | movzBase | uint32(v)<<5 | rd
		if v < 0 {
			mov = sf | movnBase | uint32(^v)&0xFFFF<<5 | rd
		}
		if rd != rn {
			cond := []uint32{condGT, condHI, condLT, condLO}[opc]
			body = []uint32{mov, sf | cmpShifted | rd<<16 | rn<<5, sf | cselBase | rd<<16 | cond<<12 | rn<<5 | rd}
			break
		}
		// Rd is Rn: it stays where it is the answer already (a W one written again, for its
		// upper half), else it is the immediate.
		cmp := sf | subsImm | uint32(v)<<10 | rn<<5
		if v < 0 {
			cmp = sf | addsImm | uint32(-v)<<10 | rn<<5
		}
		keep := []uint32{condGE, condHS, condLE, condLS}[opc]
		if sf == 0 {
			body = []uint32{cmp, 0x54000060 | keep, mov, 0x14000002, 0x2A0003E0 | rn<<16 | rd} // B.keep +12; B +8
		} else {
			body = []uint32{cmp, 0x54000040 | keep, mov} // B.keep +8
		}
	}
	if flags && !dead {
		// Any register but the instruction's own holds the flags meanwhile.
		t := uint32(9)
		for t == rd || t == rn || t == rm {
			t++
		}
		code = []uint32{islandSubSP, 0xF90003E0 | t, 0xD53B4200 | t} // STR Xt, [SP]; MRS Xt, NZCV
		code = append(code, body...)
		code = append(code, 0xD51B4200|t, 0xF94003E0|t, islandAddSP) // MSR NZCV, Xt; LDR Xt, [SP]
	} else {
		code = append(code, body...)
	}
	back := at + uint64(len(code))*4
	return append(code, branch(back, pc+4)), false
}

const (
	islandSubSP = 0xD10243FF // SUB SP, SP, #144: below the red zone, 16 bytes of the island's
	islandAddSP = 0x910243FF // ADD SP, SP, #144
)

type islandGap struct{ lo, hi, next uint64 }

type islandPatch struct {
	off  uint64
	orig uint32
	word uint32
}

type fileIslandPatches struct {
	name    string
	uuid    [16]byte
	patches []islandPatch
}

type islandPending struct {
	mainUUID [16]byte
	files    []fileIslandPatches
}

// Injectable hooks for failure-and-retry tests of island persistence, directory sync,
// and branch replacement.
var (
	islandWriteFile = writeFileAtomic
	islandSyncDir   = syncDir
	islandApplyFile = applyIslandFile
)

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func readCacheUUID(path string) ([16]byte, error) {
	var uuid [16]byte
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return uuid, err
	}
	defer f.Close()
	var hdr [0x68]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return uuid, err
	}
	if !strings.HasPrefix(string(hdr[:7]), "dyld_v1") {
		return uuid, fmt.Errorf("%s: not a dyld shared cache", filepath.Base(path))
	}
	copy(uuid[:], hdr[0x58:0x68])
	return uuid, nil
}

func encodeIslandPending(pending islandPending) []byte {
	n := 28
	for _, f := range pending.files {
		n += 24 + len(f.name) + len(f.patches)*16
	}
	out := make([]byte, 0, n)
	out = append(out, islandPendingMagic...)
	out = le.AppendUint32(out, islandPendingVer)
	out = append(out, pending.mainUUID[:]...)
	out = le.AppendUint32(out, uint32(len(pending.files)))
	for _, f := range pending.files {
		out = le.AppendUint32(out, uint32(len(f.name)))
		out = append(out, f.name...)
		out = append(out, f.uuid[:]...)
		out = le.AppendUint32(out, uint32(len(f.patches)))
		for _, p := range f.patches {
			out = le.AppendUint64(out, p.off)
			out = le.AppendUint32(out, p.orig)
			out = le.AppendUint32(out, p.word)
		}
	}
	return out
}

func readIslandPending(path string) (islandPending, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return islandPending{}, err
	}
	if len(b) < 28 || string(b[:4]) != islandPendingMagic || le.Uint32(b[4:]) != islandPendingVer {
		return islandPending{}, errors.New("corrupt pending island patch journal")
	}
	var pending islandPending
	copy(pending.mainUUID[:], b[8:24])
	nfiles := le.Uint32(b[24:])
	pos := 28
	// Each file entry needs at least 4 (nameLen) + 1 (name) + 16 (uuid) + 4 (npatches) bytes.
	if uint64(nfiles) > uint64(len(b)-pos)/25 {
		return islandPending{}, errors.New("truncated pending island patch journal")
	}
	pending.files = make([]fileIslandPatches, 0, nfiles)
	for i := uint32(0); i < nfiles; i++ {
		if len(b)-pos < 4 {
			return islandPending{}, errors.New("truncated pending island patch journal")
		}
		nameLen := int(le.Uint32(b[pos:]))
		pos += 4
		if nameLen <= 0 || len(b)-pos < nameLen+20 {
			return islandPending{}, errors.New("truncated pending island patch journal")
		}
		name := string(b[pos : pos+nameLen])
		pos += nameLen
		if !isCacheFamilyFile(name, "dyld_shared_cache_arm64e_x1") {
			return islandPending{}, fmt.Errorf("invalid cache file %q in pending island journal", name)
		}
		var fileUUID [16]byte
		copy(fileUUID[:], b[pos:pos+16])
		pos += 16
		npatches := int(le.Uint32(b[pos:]))
		pos += 4
		if npatches < 0 || npatches > (len(b)-pos)/16 {
			return islandPending{}, errors.New("truncated pending island patch journal")
		}
		patches := make([]islandPatch, npatches)
		for j := 0; j < npatches; j++ {
			patches[j] = islandPatch{
				off:  le.Uint64(b[pos:]),
				orig: le.Uint32(b[pos+8:]),
				word: le.Uint32(b[pos+12:]),
			}
			pos += 16
		}
		pending.files = append(pending.files, fileIslandPatches{name: name, uuid: fileUUID, patches: patches})
	}
	if pos != len(b) {
		return islandPending{}, errors.New("trailing bytes in pending island patch journal")
	}
	return pending, nil
}

// validateIslandPendingUUIDs checks that the main cache UUID and every affected file's
// UUID match the pending journal without modifying any cache file.
func validateIslandPendingUUIDs(dir, mainPath string, pending islandPending) error {
	gotMain, err := readCacheUUID(mainPath)
	if err != nil {
		return fmt.Errorf("stale %s: cannot verify %s: %w", islandPendingFile, filepath.Base(mainPath), err)
	}
	if gotMain != pending.mainUUID {
		return fmt.Errorf("stale %s: %s UUID %x does not match pending journal %x",
			islandPendingFile, filepath.Base(mainPath), gotMain, pending.mainUUID)
	}
	for _, f := range pending.files {
		gotFile, err := readCacheUUID(filepath.Join(dir, f.name))
		if err != nil {
			return fmt.Errorf("stale %s: cannot verify %s: %w", islandPendingFile, f.name, err)
		}
		if gotFile != f.uuid {
			return fmt.Errorf("stale %s: %s UUID %x does not match pending journal %x",
				islandPendingFile, f.name, gotFile, f.uuid)
		}
	}
	return nil
}

// checkIslandPendingUUIDs rejects stale or corrupt island recovery state before
// prepareCache or patchCache mutates any cache file (in particular, before non-idempotent
// slide-v5 rebasing runs on replacement files).
func checkIslandPendingUUIDs(dir string) error {
	main := mainCacheFile(dir)
	if !strings.HasSuffix(main, "_x1") {
		return nil
	}
	islandPath := filepath.Join(dir, islandFile)
	pendingPath := filepath.Join(dir, islandPendingFile)
	if !fileExists(islandPath) || !fileExists(pendingPath) {
		return nil
	}
	pending, err := readIslandPending(pendingPath)
	if err != nil {
		return fmt.Errorf("%s: %w", islandPendingFile, err)
	}
	return validateIslandPendingUUIDs(dir, main, pending)
}

// validateIslandPending checks that the main cache UUID, every affected cache file's UUID,
// and every recorded patch site match the pending journal before any replay write occurs.
func validateIslandPending(dir, mainPath string, pending islandPending) error {
	if err := validateIslandPendingUUIDs(dir, mainPath, pending); err != nil {
		return err
	}
	for _, f := range pending.files {
		p := filepath.Join(dir, f.name)
		checked := false
		err := mapFileReadOnly(p, func(b []byte) error {
			checked = true
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return fmt.Errorf("stale %s: %s is not a dyld shared cache", islandPendingFile, f.name)
			}
			if !bytes.Equal(b[0x58:0x68], f.uuid[:]) {
				return fmt.Errorf("stale %s: %s UUID %x does not match pending journal %x",
					islandPendingFile, f.name, b[0x58:0x68], f.uuid)
			}
			for _, patch := range f.patches {
				if patch.off > uint64(len(b)) || uint64(len(b))-patch.off < 4 {
					return fmt.Errorf("stale %s: %s patch offset %#x out of range",
						islandPendingFile, f.name, patch.off)
				}
				have := le.Uint32(b[patch.off:])
				if have != patch.orig && have != patch.word {
					return fmt.Errorf("stale %s: %s+%#x has %#08x, expected %#08x or %#08x",
						islandPendingFile, f.name, patch.off, have, patch.orig, patch.word)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !checked {
			return fmt.Errorf("stale %s: %s is too small to be a dyld shared cache", islandPendingFile, f.name)
		}
	}
	return nil
}

func applyIslandFile(path string, patches []islandPatch) error {
	applied := false
	err := mapFile(path, func(b []byte) error {
		applied = true
		for _, p := range patches {
			if p.off > uint64(len(b)) || uint64(len(b))-p.off < 4 {
				return fmt.Errorf("patch offset %#x out of range", p.off)
			}
			le.PutUint32(b[p.off:], p.word)
		}
		return unix.Msync(b, unix.MS_SYNC)
	})
	if err != nil {
		return err
	}
	if !applied {
		return fmt.Errorf("file is too small to be a dyld shared cache")
	}
	return nil
}

func applyIslandPlan(dir string, plan []fileIslandPatches) error {
	for _, f := range plan {
		if err := islandApplyFile(filepath.Join(dir, f.name), f.patches); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	return nil
}

// islandCSSC puts CSSC's islands in the cache in dir, an arm64e_x1 one, where its file of
// islands is not there yet (cloneCache removes it with the files it replaces). Only instruction
// sections are looked at, and not corecrypto's.
//
// Islands are durably published before any cache instruction is replaced with a branch:
//  1. Scan cache files read-only and collect every replacement, UUID, and island body.
//  2. Persist the pending replacement journal (with cache UUIDs and original words) and sync dir,
//     then persist the complete islands file and sync dir again.
//  3. Apply the branches/NOPs to the cache files and msync them, then remove the pending journal
//     and sync dir.
//
// If step 2 fails, no cache file has been modified. If step 3 is interrupted, both the islands
// file and the pending journal remain durably on disk so the next run validates the cache UUIDs
// and replays the remaining replacements.
func islandCSSC(dir string) error {
	main := mainCacheFile(dir)
	if !strings.HasSuffix(main, "_x1") {
		return nil
	}
	islandPath := filepath.Join(dir, islandFile)
	pendingPath := filepath.Join(dir, islandPendingFile)
	if fileExists(islandPath) {
		if !fileExists(pendingPath) {
			return nil
		}
		pending, err := readIslandPending(pendingPath)
		if err != nil {
			return fmt.Errorf("%s: %w", islandPendingFile, err)
		}
		if err := validateIslandPending(dir, main, pending); err != nil {
			return err
		}
		if err := islandSyncDir(dir); err != nil {
			return err
		}
		if err := applyIslandPlan(dir, pending.files); err != nil {
			return err
		}
		if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return islandSyncDir(dir)
	}
	if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	mainBase := filepath.Base(main)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e_x1*"))
	if err != nil {
		return err
	}
	sort.Strings(all)
	var files []string
	var maps []mapping
	var mainUUID [16]byte
	mainSeen := false
	fileUUIDs := map[string][16]byte{}
	var base, regionEnd, dynLo, dynHi uint64
	for _, p := range all {
		if !isCacheFamilyFile(filepath.Base(p), mainBase) {
			continue
		}
		// Mapped read-only: only the header and its mapping table are looked at here, and a
		// subcache is some gigabytes.
		err := mapFileReadOnly(p, func(b []byte) error {
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return nil
			}
			m, err := plainMappings(b)
			if err != nil {
				return err
			}
			var u [16]byte
			copy(u[:], b[0x58:0x68])
			if p == main {
				if len(m) == 0 {
					return fmt.Errorf("%s: empty mapping table", filepath.Base(p))
				}
				mainSeen = true
				mainUUID = u
				base = m[0].addr
				regionEnd = base + le.Uint64(b[0xE8:])
				dynLo, dynHi = base+le.Uint64(b[0x1F0:]), base+le.Uint64(b[0x1F0:])+le.Uint64(b[0x1F8:])
			}
			fileUUIDs[p] = u
			maps = append(maps, m...)
			files = append(files, p)
			return nil
		})
		if err != nil {
			return err
		}
	}
	if !mainSeen {
		return nil
	}
	sort.Slice(maps, func(i, j int) bool { return maps[i].addr < maps[j].addr })
	var gaps []*islandGap
	for i := 0; i+1 < len(maps); i++ {
		lo := (maps[i].addr + maps[i].size + islandAlign - 1) &^ (islandAlign - 1)
		hi := maps[i+1].addr &^ (islandAlign - 1)
		if hi > regionEnd {
			hi = regionEnd
		}
		if lo < dynHi && dynLo < hi { // the dynamic region ikernel makes
			if dynLo-lo > hi-dynHi {
				hi = dynLo &^ (islandAlign - 1)
			} else {
				lo = (dynHi + islandAlign - 1) &^ (islandAlign - 1)
			}
		}
		if hi > lo+islandAlign {
			gaps = append(gaps, &islandGap{lo, hi, lo})
		}
	}
	place := func(pc uint64) *islandGap {
		var best *islandGap
		var bestDist uint64
		for _, g := range gaps {
			if g.next+islandMaxSize > g.hi {
				continue
			}
			d := g.next - pc
			if pc > g.next {
				d = pc - g.next
			}
			if d < islandReach && (best == nil || d < bestDist) {
				best, bestDist = g, d
			}
		}
		return best
	}
	words := map[*islandGap][]uint32{}
	var plan []fileIslandPatches
	made, left, nops := 0, 0, 0
	for _, p := range files {
		var patches []islandPatch
		err := mapFileReadOnly(p, func(b []byte) error {
			plain, err := plainMappings(b)
			if err != nil {
				return err
			}
			for _, m := range plain {
				if m.initp&4 == 0 {
					continue
				}
				eachCodeSection(b, m, func(from, size uint64) {
					for off := from; off+4 <= from+size; off += 4 {
						w := le.Uint32(b[off:])
						if csscKind(w) == "" {
							continue
						}
						pc := m.addr + off - m.foff
						budget := 64
						dead := flagsDead(b, off+4, from, from+size, &budget)
						g := place(pc)
						if g == nil {
							left++
							continue
						}
						code, nop := islandCode(w, pc, g.next, dead)
						if nop {
							patches = append(patches, islandPatch{off: off, orig: w, word: insnNop})
							nops++
							continue
						}
						if code == nil {
							left++
							continue
						}
						words[g] = append(words[g], code...)
						patches = append(patches, islandPatch{off: off, orig: w, word: branch(pc, g.next)})
						g.next += uint64(len(code)) * 4
						made++
					}
				})
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		if len(patches) > 0 {
			plan = append(plan, fileIslandPatches{name: filepath.Base(p), uuid: fileUUIDs[p], patches: patches})
		}
	}
	// The file: a header of 0x4000 bytes (magic, mapping table at 0x200), then each used gap's
	// islands, page by page, mapped read-only and executable.
	type seg struct{ addr, size, foff uint64 }
	var segs []seg
	foff := uint64(islandAlign)
	for _, g := range gaps {
		if g.next == g.lo {
			continue
		}
		size := (g.next - g.lo + islandAlign - 1) &^ (islandAlign - 1)
		segs = append(segs, seg{g.lo, size, foff})
		foff += size
	}
	out := make([]byte, foff)
	copy(out, "dyld_v1 idroid-islands")
	le.PutUint32(out[0x10:], 0x200)
	le.PutUint32(out[0x14:], uint32(len(segs)))
	si := 0
	for _, g := range gaps {
		if g.next == g.lo {
			continue
		}
		s := segs[si]
		e := out[0x200+si*32:]
		le.PutUint64(e, s.addr)
		le.PutUint64(e[8:], s.size)
		le.PutUint64(e[16:], s.foff)
		le.PutUint32(e[24:], 5) // max: r-x
		le.PutUint32(e[28:], 5) // init: r-x
		for i, w := range words[g] {
			le.PutUint32(out[s.foff+uint64(i)*4:], w)
		}
		si++
	}
	if len(plan) > 0 {
		pending := islandPending{mainUUID: mainUUID, files: plan}
		if err := islandWriteFile(pendingPath, encodeIslandPending(pending)); err != nil {
			return err
		}
		if err := islandSyncDir(dir); err != nil {
			_ = os.Remove(pendingPath)
			return err
		}
	}
	if err := islandWriteFile(islandPath, out); err != nil {
		if len(plan) > 0 {
			_ = os.Remove(pendingPath)
		}
		return err
	}
	if err := islandSyncDir(dir); err != nil {
		return err
	}
	if len(plan) > 0 {
		if err := applyIslandPlan(dir, plan); err != nil {
			return err
		}
		if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := islandSyncDir(dir); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "fwprep: CSSC: %d islands, %d NOPs, %d left to ikernel (%d KB in %d gaps)\n",
		made, nops, left, (foff-islandAlign)>>10, len(segs))
	return nil
}

// eachCodeSection calls fn with the file offset and size of each instruction section of the
// images whose header is in the executable mapping m, as rewriteCode looks at them (not
// corecrypto's, which checks itself).
func eachCodeSection(b []byte, m mapping, fn func(from, size uint64)) {
	end := m.foff + m.size
	for h := m.foff; h+32 <= end; h += 0x1000 {
		if le.Uint32(b[h:]) != machMagic64 || le.Uint32(b[h+4:]) != cpuTypeArm64 {
			continue
		}
		ncmds, cmdsEnd := le.Uint32(b[h+16:]), h+32+uint64(le.Uint32(b[h+20:]))
		if cmdsEnd > end {
			continue
		}
		var cmds [][3]uint64
		for i, lc := uint32(0), h+32; i < ncmds && lc+8 <= cmdsEnd; i++ {
			cmd, size := le.Uint32(b[lc:]), uint64(le.Uint32(b[lc+4:]))
			if size < 8 || lc+size > cmdsEnd {
				break
			}
			cmds = append(cmds, [3]uint64{lc, uint64(cmd), size})
			lc += size
		}
		if codeKeep[installName(b, cmds)] {
			continue
		}
		for _, c := range cmds {
			lc, size := c[0], c[2]
			if c[1] != lcSegment64 || size < 72 {
				continue
			}
			nsects := uint64(le.Uint32(b[lc+64:]))
			for s := lc + 72; s+80 <= lc+size && nsects > 0; s, nsects = s+80, nsects-1 {
				addr, ssize, flags := le.Uint64(b[s+32:]), le.Uint64(b[s+40:]), le.Uint32(b[s+64:])
				if flags&(sectInstrPure|sectInstrSome) == 0 || addr < m.addr || addr+ssize > m.addr+m.size {
					continue
				}
				fn(m.foff+addr-m.addr, ssize)
			}
		}
	}
}
