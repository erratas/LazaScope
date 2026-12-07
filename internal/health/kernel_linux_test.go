//go:build linux

package health

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazascope/internal/model"
)

func TestKernelLog(t *testing.T) {
	dir := t.TempDir()
	LogRoot = dir
	defer func() { LogRoot = "/var/log" }()
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The newest log, in the ISO form rsyslog writes now.
	put("kern.log", strings.Join([]string{
		"2026-12-04T07:41:26.257182+01:00 venus kernel: Linux version 7.0.0-44-generic (buildd@x) #44",
		"2026-12-04T09:41:28.187573+01:00 venus kernel: Out of memory: Killed process 253644 (whisper-cli) total-vm:12136200kB",
		"2026-12-05T09:05:41.467405+01:00 venus kernel: amdgpu 0000:c4:00.0: GPU reset begin!. Source:  3",
		"2026-12-05T09:05:42.000000+01:00 venus kernel: blk_update_request: I/O error, dev loop3, sector 8",
		"2026-12-05T09:05:43.000000+01:00 venus kernel: I/O error, dev nvme0n1, sector 1234 op 0x0:(READ)",
		"2026-12-05T09:05:44.000000+01:00 venus kernel: drkonqi[1]: segfault at 0 ip 0 error 4 in libQt6Core.so",
		"2026-12-05T09:05:45.000000+01:00 venus systemd[1]: not a kernel line: GPU reset begin",
	}, "\n")+"\n")
	put("kern.log.1", "2026-12-04T06:14:38.333767+01:00 venus kernel: Linux version 7.0.0-44-generic (buildd@x) #44\n")
	// An older rotation, compressed, in the older form without a year.
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write([]byte("Nov 29 08:06:26 venus kernel: [    0.000000] Linux version 7.0.0-43-generic (buildd@x) #43\nNov 29 08:10:00 venus kernel: [  250.1] mce: [Hardware Error]: Machine check events logged\n"))
	w.Close()
	put("kern.log.2.gz", z.String())
	os.Chtimes(filepath.Join(dir, "kern.log.2.gz"), time.Date(2026, 11, 29, 9, 0, 0, 0, time.Local), time.Date(2026, 11, 29, 9, 0, 0, 0, time.Local))

	// The system log: a proper shutdown before the 06:14 start, nothing of
	// the kind before the 07:41 one.
	var sys strings.Builder
	for i := 0; i < 3000; i++ {
		sys.WriteString(time.Date(2026, 12, 4, 5, 0, i, 0, time.FixedZone("", 3600)).Format(time.RFC3339Nano) + " venus app[9]: working away on something ordinary\n")
	}
	sys.WriteString("2026-12-04T05:53:19.402780+01:00 venus systemd[1]: Stopped target multi-user.target - Multi-User System.\n")
	sys.WriteString("2026-12-04T06:14:38.334125+01:00 venus rsyslogd: [origin software=\"rsyslogd\"] start\n")
	for i := 0; i < 3000; i++ {
		sys.WriteString(time.Date(2026, 12, 4, 6, 20, i, 0, time.FixedZone("", 3600)).Format(time.RFC3339Nano) + " venus app[9]: still working\n")
	}
	sys.WriteString("2026-12-04T07:41:26.257471+01:00 venus rsyslogd: [origin software=\"rsyslogd\"] start\n")
	put("syslog", sys.String())

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.Local)
	boots, events, counts, read, gaps := KernelLog(now)
	if !read || len(gaps) != 0 {
		t.Fatalf("read %v gaps %v", read, gaps)
	}
	if len(boots) != 3 || boots[0].Kernel != "7.0.0-44-generic" || boots[2].Kernel != "7.0.0-43-generic" || boots[2].When.Month() != time.November {
		t.Fatalf("starts, newest first: %+v", boots)
	}
	if boots[0].CleanBefore != model.No || boots[1].CleanBefore != model.Yes || boots[2].CleanBefore != model.NotKnown {
		t.Errorf("clean shutdowns: %v %v %v", boots[0].CleanBefore, boots[1].CleanBefore, boots[2].CleanBefore)
	}
	want := map[string]int{"out of memory": 1, "graphics reset": 1, "disk error": 1, "hardware error": 1}
	for kind, n := range want {
		if counts[kind] != n {
			t.Errorf("%s: %d, want %d (all: %v)", kind, counts[kind], n, counts)
		}
	}
	if len(counts) != len(want) || len(events) != 4 {
		t.Errorf("unexpected events: %v", events)
	}
	for _, e := range events {
		if e.Kind == "out of memory" && !strings.Contains(e.Text, "whisper-cli (process 253644)") {
			t.Errorf("out-of-memory words: %q", e.Text)
		}
	}

	// A log no one may read is said, not passed over.
	if os.Getuid() != 0 {
		os.Chmod(filepath.Join(dir, "kern.log"), 0)
		os.Chmod(filepath.Join(dir, "kern.log.1"), 0)
		os.Chmod(filepath.Join(dir, "kern.log.2.gz"), 0)
		if _, _, _, read, gaps := KernelLog(now); read || len(gaps) != 1 {
			t.Errorf("unreadable log: read %v gaps %v", read, gaps)
		}
	}
	os.RemoveAll(dir)
	os.MkdirAll(dir, 0o755)
	if _, _, _, read, gaps := KernelLog(now); read || len(gaps) != 1 {
		t.Errorf("missing log: read %v gaps %v", read, gaps)
	}
}
