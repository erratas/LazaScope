//go:build linux

package health

import (
	"bufio"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"lazascope/internal/model"
)

// LogRoot is where the logs are; tests point it at a made-up folder.
var LogRoot = "/var/log"

// kinds are the kernel messages that matter for the PC's health. The test
// is a plain substring of the message, so a 40 MB log reads in a moment.
var kinds = []struct {
	kind  string
	has   []string
	skip  []string // messages that look alike but are harmless
	words func(msg string) string
}{
	{kind: "disk error", has: []string{"I/O error, dev ", "Buffer I/O error on dev", "EXT4-fs error", "BTRFS error", "critical medium error", "Medium Error", "failed command: READ", "failed command: WRITE"}, skip: []string{"dev loop", "dev sr", "on dev loop", "on dev sr"}},
	{kind: "hardware error", has: []string{"[Hardware Error]", "Machine check events logged", "severity=Uncorrected"}},
	{kind: "out of memory", has: []string{"Out of memory: Killed process"}, words: func(msg string) string {
		_, rest, _ := strings.Cut(msg, "Killed process ")
		pid, rest, _ := strings.Cut(rest, " ")
		name := strings.Trim(strings.Fields(rest + " ?")[0], "()")
		return "Memory ran out; the kernel stopped " + name + " (process " + pid + ") to free it."
	}},
	{kind: "graphics reset", has: []string{"GPU reset begin", "GPU HANG", "NVRM: Xid", "ring gfx timeout", "ring sdma0 timeout"}},
	{kind: "kernel fault", has: []string{"kernel BUG at", "BUG: unable to handle", "BUG: kernel NULL pointer", "Oops: ", "general protection fault", "Kernel panic", "soft lockup", "hard LOCKUP", " blocked for more than "}},
}

// perKind keeps the newest events of each kind; a failing disk can log
// thousands of lines, and the count says how many there were in all.
const perKind = 200

// KernelLog reads the kernel log (kern.log and its rotated copies) for the
// last Days days: every start of the PC, and the messages about disks,
// hardware, memory, graphics and kernel faults. It then reads the system
// log just before each start to tell a clean shutdown from a crash or a
// power cut.
func KernelLog(now time.Time) (boots []model.Boot, events []model.KernelEvent, counts map[string]int, read bool, gaps []model.Gap) {
	files := logFiles("kern.log")
	if len(files) == 0 {
		gaps = append(gaps, model.Gap{Area: model.Health, What: "This PC keeps no kernel log file (/var/log/kern.log), so starts, crashes and hardware errors over time could not be read. The systemd journal itself is not read."})
		return
	}
	since := now.AddDate(0, 0, -Days)
	counts = map[string]int{}
	byKind := map[string][]model.KernelEvent{}
	opened := 0
	for _, f := range files {
		err := eachLine(f, func(when time.Time, msg string) {
			if when.Before(since) {
				return
			}
			if after, ok := strings.CutPrefix(msg, "Linux version "); ok {
				boots = append(boots, model.Boot{When: when, Kernel: strings.Fields(after + " ?")[0], CleanBefore: model.NotKnown})
				return
			}
			kind, words := classify(msg)
			if kind == "" {
				return
			}
			counts[kind]++
			byKind[kind] = append(byKind[kind], model.KernelEvent{When: when, Kind: kind, Text: words})
		})
		if err == nil {
			opened++
		}
	}
	if opened == 0 {
		gaps = append(gaps, model.Gap{Area: model.Health, What: "The kernel log (/var/log/kern.log) can only be read by root and members of the adm group, so starts, crashes and hardware errors over time could not be read."})
		return
	}
	read = true
	for _, list := range byKind {
		sort.Slice(list, func(i, j int) bool { return list[i].When.After(list[j].When) })
		if len(list) > perKind {
			list = list[:perKind]
		}
		events = append(events, list...)
	}
	sort.Slice(events, func(i, j int) bool { return events[i].When.After(events[j].When) })
	sort.Slice(boots, func(i, j int) bool { return boots[i].When.After(boots[j].When) })
	boots = dedupeBoots(boots)
	gaps = append(gaps, shutdowns(boots)...)
	return
}

func classify(msg string) (kind, words string) {
	for _, k := range kinds {
		for _, has := range k.has {
			if !strings.Contains(msg, has) {
				continue
			}
			for _, skip := range k.skip {
				if strings.Contains(msg, skip) {
					return "", ""
				}
			}
			if k.words != nil {
				return k.kind, k.words(msg)
			}
			if len(msg) > 200 {
				msg = msg[:200] + "..."
			}
			return k.kind, msg
		}
	}
	return "", ""
}

// dedupeBoots drops a start seen twice, as when a rotated log overlaps.
func dedupeBoots(boots []model.Boot) []model.Boot {
	var out []model.Boot
	for _, b := range boots {
		if len(out) > 0 && out[len(out)-1].When.Sub(b.When).Abs() < time.Minute {
			continue
		}
		out = append(out, b)
	}
	return out
}

// cleanMarks are what systemd and rsyslog write while the PC shuts down
// properly. A start with none of them in the last lines before it came
// after a crash, a freeze, a forced power-off or a power cut.
var cleanMarks = []string{"systemd[1]: Stopped target multi-user.target", "systemd[1]: Reached target shutdown.target", "systemd[1]: Shutting down.", "exiting on signal 15"}

// tailWindow is how much of the system log before a start is searched.
const tailWindow = 512 << 10

// shutdowns sets CleanBefore on each start but the oldest, from the system
// log. Only the plain files are searched: a .gz file cannot be read from
// the middle, and the system log is often hundreds of megabytes.
func shutdowns(boots []model.Boot) []model.Gap {
	var logs []*os.File
	for _, name := range []string{"syslog.1", "syslog"} {
		f, err := os.Open(filepath.Join(LogRoot, name))
		if err != nil {
			if !os.IsNotExist(err) {
				return []model.Gap{{Area: model.Health, What: "The system log (/var/log/syslog) can only be read by root and members of the adm group, so it is not known whether the PC was shut down properly before each start."}}
			}
			continue
		}
		defer f.Close()
		logs = append(logs, f)
	}
	for i := range boots {
		if i == len(boots)-1 {
			break // nothing older to tell how the PC stopped before it
		}
		for _, f := range logs {
			if clean, found := cleanBefore(f, boots[i+1].When, boots[i].When); found {
				boots[i].CleanBefore = model.Say(clean)
				break
			}
		}
	}
	return nil
}

// cleanBefore finds the start time in a time-ordered log by halving, then
// reads the lines between the previous start and this one, at most the
// last tailWindow of them. found is false when the log does not cover the
// start.
func cleanBefore(f *os.File, previous, start time.Time) (clean, found bool) {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false, false
	}
	first, ok := timeAt(f, 0)
	if !ok || !first.Before(start) {
		return false, false
	}
	if last, ok := lastTime(f, info.Size()); !ok || last.Before(start.Add(-time.Second)) {
		return false, false // the log ends before the start
	}
	hi := offsetOf(f, info.Size(), start.Add(-time.Second))
	from := max(offsetOf(f, info.Size(), previous.Add(time.Second)), hi-tailWindow)
	buf := make([]byte, max(0, hi-from))
	n, _ := f.ReadAt(buf, from)
	tail := string(buf[:n])
	for _, mark := range cleanMarks {
		if strings.Contains(tail, mark) {
			return true, true
		}
	}
	return false, true
}

// offsetOf finds, by halving, a place in the log near the first line at
// or after when; it errs a little early, never late.
func offsetOf(f *os.File, size int64, when time.Time) int64 {
	lo, hi := int64(0), size
	for hi-lo > 4096 {
		mid := (lo + hi) / 2
		if t, ok := timeAt(f, mid); ok && t.Before(when) {
			lo = mid
		} else {
			hi = mid
		}
	}
	// Step to the exact line within the last few kilobytes.
	buf := make([]byte, hi-lo+8192)
	n, _ := f.ReadAt(buf, lo)
	pos := lo
	for _, line := range strings.SplitAfter(string(buf[:n]), "\n") {
		if t, _, ok := parseLine(line, time.Now()); ok && !t.Before(when) {
			return pos
		}
		pos += int64(len(line))
	}
	return min(pos, size)
}

// lastTime reads the time of the last whole line of the log.
func lastTime(f *os.File, size int64) (time.Time, bool) {
	from := max(0, size-8192)
	buf := make([]byte, size-from)
	n, _ := f.ReadAt(buf, from)
	lines := strings.Split(strings.TrimRight(string(buf[:n]), "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t, _, ok := parseLine(lines[i], time.Now()); ok {
			return t, true
		}
	}
	return time.Time{}, false
}

// timeAt reads the time of the first whole line at or after offset.
func timeAt(f *os.File, offset int64) (time.Time, bool) {
	buf := make([]byte, 8192)
	n, _ := f.ReadAt(buf, offset)
	text := string(buf[:n])
	if offset > 0 {
		_, after, ok := strings.Cut(text, "\n")
		if !ok {
			return time.Time{}, false
		}
		text = after
	}
	line, _, _ := strings.Cut(text, "\n")
	when, _, ok := parseLine(line, time.Now())
	return when, ok
}

// logFiles lists name, name.1, name.2.gz and so on, newest first.
func logFiles(name string) []string {
	matches, _ := filepath.Glob(filepath.Join(LogRoot, name+"*"))
	sort.Slice(matches, func(i, j int) bool { return rotation(matches[i]) < rotation(matches[j]) })
	return matches
}

func rotation(path string) int {
	parts := strings.Split(filepath.Base(path), ".")
	for _, p := range parts[1:] {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return 0
}

// eachLine calls see with the time and kernel message of every kernel line.
func eachLine(path string, see func(when time.Time, msg string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	}
	year := time.Now()
	if info, err := f.Stat(); err == nil {
		year = info.ModTime()
	}
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 64<<10), 1<<20)
	for scan.Scan() {
		when, rest, ok := parseLine(scan.Text(), year)
		if !ok {
			continue
		}
		_, msg, ok := strings.Cut(rest, "kernel: ")
		if !ok {
			continue
		}
		if len(msg) > 0 && msg[0] == '[' { // the older "[ 12.345678] " time since start
			if _, after, ok := strings.Cut(msg, "] "); ok {
				msg = after
			}
		}
		see(when, msg)
	}
	return scan.Err()
}

// parseLine reads the time at the head of a syslog line, in either the
// ISO form rsyslog now writes ("2026-12-06T00:00:11.770313+01:00 host ...")
// or the older one ("Dec  6 00:00:11 host ..."), which has no year: it is
// taken from the file, a month later than the file's being last year's.
func parseLine(line string, file time.Time) (time.Time, string, bool) {
	if head, rest, ok := strings.Cut(line, " "); ok && len(head) >= 19 && head[4] == '-' {
		if t, err := time.Parse(time.RFC3339Nano, head); err == nil {
			return t, rest, true
		}
	}
	if len(line) > 16 && line[3] == ' ' && line[15] == ' ' {
		if t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local); err == nil {
			t = t.AddDate(file.Year(), 0, 0)
			if t.After(file.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t, line[16:], true
		}
	}
	return time.Time{}, "", false
}
