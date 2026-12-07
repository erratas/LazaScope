//go:build linux

// Package procs lists the programs running on this PC: where each one is on
// disk, the command that started it, what started it, whose it is and when
// it began. On Linux all of it is read from /proc, which needs no root
// except for where other accounts' programs are on disk.
package procs

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lazascope/internal/model"
)

// Collect lists the running programs. What could not be read is returned
// as a gap, never guessed.
func Collect() ([]model.Process, []model.Gap) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, []model.Gap{{Area: model.RunningNow, What: "The list of running programs could not be read from /proc: " + err.Error() + "."}}
	}
	boot := bootTime()
	tick := float64(100) // USER_HZ; 100 on every common Linux
	names := map[uint32]string{}
	var list []model.Process
	hidden := 0
	for _, e := range entries {
		n, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		p, ok := Read(uint32(n), boot, tick, names)
		if !ok {
			continue // ended while being read
		}
		if p.File.Path == "" && p.Command != "" {
			hidden++
		}
		list = append(list, p)
	}
	byPID := map[uint32]bool{}
	for _, p := range list {
		byPID[p.PID] = true
	}
	for i := range list {
		if list[i].Parent != 0 && !byPID[list[i].Parent] {
			list[i].ParentGone = true
		}
	}
	var gaps []model.Gap
	if hidden > 0 && os.Geteuid() != 0 {
		gaps = append(gaps, model.Gap{Area: model.RunningNow, What: fmt.Sprintf("Where %d programs of other accounts are on disk needs root to read.", hidden)})
	}
	return list, gaps
}

// Read reads one program from /proc. ok is false when it has ended.
func Read(pid uint32, boot time.Time, tick float64, names map[uint32]string) (p model.Process, ok bool) {
	dir := "/proc/" + strconv.Itoa(int(pid))
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return p, false
	}
	p.PID = pid
	// stat is "pid (name) state ppid ... starttime ...": the name may hold
	// spaces and brackets, so the fields are taken after the last ')'.
	close := bytes.LastIndexByte(stat, ')')
	open := bytes.IndexByte(stat, '(')
	if close < 0 || open < 0 || open > close {
		return p, false
	}
	p.Name = string(stat[open+1 : close])
	fields := strings.Fields(string(stat[close+1:]))
	if len(fields) > 19 {
		ppid, _ := strconv.ParseUint(fields[1], 10, 32)
		p.Parent = uint32(ppid)
		if ticks, err := strconv.ParseFloat(fields[19], 64); err == nil && !boot.IsZero() {
			p.Started = boot.Add(time.Duration(ticks / tick * float64(time.Second)))
		}
	}
	if raw, err := os.ReadFile(dir + "/cmdline"); err == nil {
		p.Command = strings.TrimSpace(strings.ReplaceAll(string(bytes.TrimRight(raw, "\x00")), "\x00", " "))
	}
	if exe, err := os.Readlink(dir + "/exe"); err == nil {
		p.File = model.File{Path: exe}
		if info, err := os.Stat(exe); err == nil {
			p.File.Exists, p.File.Size, p.File.Modified = true, info.Size(), info.ModTime()
			p.File.Program = elf(exe)
		}
		if base := filepath.Base(strings.TrimSuffix(exe, " (deleted)")); p.Name != "" && strings.HasPrefix(base, p.Name) {
			p.Name = base // stat cuts names at 15 characters
		}
	}
	p.User = owner(dir)
	if p.Command == "" {
		p.Command = "[" + p.Name + "]" // a kernel thread has no command line
	}
	if names != nil {
		names[pid] = p.Name
	}
	return p, true
}

// owner names the account a program runs as, from the real user id in status.
func owner(dir string) string {
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) == 0 {
				return ""
			}
			if u, err := user.LookupId(f[0]); err == nil {
				return u.Username
			}
			return "user " + f[0]
		}
	}
	return ""
}

// elf reports whether a file is a Linux program (it starts with the ELF mark).
func elf(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 4)
	n, _ := f.Read(head)
	return n == 4 && string(head) == "\x7fELF"
}

// bootTime is when Linux started, from btime in /proc/stat.
func bootTime() time.Time {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// BootTime is when Linux started.
func BootTime() time.Time { return bootTime() }
