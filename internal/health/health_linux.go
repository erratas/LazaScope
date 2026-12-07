//go:build linux

package health

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"lazascope/internal/model"
)

// Collect reads the health of this PC from what Linux keeps in /proc and
// /sys: how full the disks are, when it started, the memory controller's
// error counters and the crash records the kernel saved. The system
// journal (crashes, power loss, disk errors over time) is not read yet,
// and the look says so.
func Collect() (model.Condition, []model.Gap) {
	c := model.Condition{Days: Days, Drives: drives()}
	var gaps []model.Gap
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(raw)); len(f) > 0 {
			if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
				c.Started = time.Now().Add(-time.Duration(secs * float64(time.Second)))
			}
		}
	}
	c.Hardware = memoryErrors()
	c.Crashes = kernelCrashes()
	gaps = append(gaps, model.Gap{Area: model.Health, What: "The system journal (crashes, power loss and disk errors over the last 90 days) is not read yet on Linux."})
	return c, gaps
}

// realFS are the file systems that live on a disk; the rest (proc, tmpfs,
// snap squashfs images, overlay layers) are not where space runs out.
var realFS = map[string]bool{"ext4": true, "ext3": true, "ext2": true, "btrfs": true, "xfs": true, "f2fs": true, "zfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true}

// drives lists each mounted disk once, by where it is mounted.
func drives() []model.Drive {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var found []model.Drive
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) < 3 || !realFS[fields[2]] || seen[fields[0]] {
			continue
		}
		mount := strings.ReplaceAll(fields[1], `\040`, " ")
		if strings.HasPrefix(mount, "/snap/") || strings.HasPrefix(mount, "/boot/efi") {
			continue
		}
		var st syscall.Statfs_t
		if syscall.Statfs(mount, &st) != nil || st.Blocks == 0 {
			continue
		}
		seen[fields[0]] = true
		found = append(found, model.Drive{Letter: mount, Size: st.Blocks * uint64(st.Bsize), Free: st.Bavail * uint64(st.Bsize)})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Letter < found[j].Letter })
	return found
}

// memoryErrors reads the error counters of the memory controllers (EDAC).
// They count since boot; a corrected error is a warning, an uncorrected
// one is a fault.
func memoryErrors() []model.Fault {
	var faults []model.Fault
	controllers, _ := filepath.Glob("/sys/devices/system/edac/mc/mc*")
	for _, mc := range controllers {
		for _, kind := range []struct {
			file  string
			fatal bool
			words string
		}{{"ue_count", true, "uncorrected"}, {"ce_count", false, "corrected"}} {
			raw, err := os.ReadFile(filepath.Join(mc, kind.file))
			if err != nil {
				continue
			}
			n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
			if n == 0 {
				continue
			}
			faults = append(faults, model.Fault{When: time.Now(), Fatal: kind.fatal, Part: "the memory", Where: filepath.Base(mc),
				Words: strconv.Itoa(n) + " " + kind.words + " memory errors since the PC started, counted by memory controller " + filepath.Base(mc) + "."})
		}
	}
	return faults
}

// kernelCrashes lists the crash records the kernel kept in pstore (kept
// across a restart after a kernel panic) and in /var/crash (kdump).
func kernelCrashes() []model.Crash {
	var crashes []model.Crash
	for _, pattern := range []string{"/sys/fs/pstore/dmesg-*", "/var/lib/systemd/pstore/*/dmesg*", "/var/crash/*/dmesg*"} {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if info, err := os.Stat(f); err == nil {
				crashes = append(crashes, model.Crash{When: info.ModTime(), Name: "kernel panic (record " + filepath.Base(f) + ")"})
			}
		}
	}
	sort.Slice(crashes, func(i, j int) bool { return crashes[i].When.After(crashes[j].When) })
	return crashes
}
