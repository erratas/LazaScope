//go:build linux

package scan

import (
	"fmt"
	"os"
	"sync"
	"time"

	"lazascope/internal/health"
	"lazascope/internal/model"
	"lazascope/internal/netconn"
	"lazascope/internal/pcinfo"
	"lazascope/internal/pkgs"
	"lazascope/internal/procs"
	"lazascope/internal/protect"
	"lazascope/internal/rules"
	"lazascope/internal/startup"
)

// notYet is what the Linux look does not read yet, area by area. Each is
// shown as something that could not be read, so a missing area never
// passes for a clean one.
var notYet = []model.Gap{
	{Area: model.Accounts, What: "Accounts and remote access (sudo rights, SSH, remote desktop, sign-in history) are not read yet on Linux."},
}

// Run takes a look at this PC. It only reads. note, when given, is told
// what is being done, for a status line.
func Run(parts Parts, note func(stage string)) *model.Snapshot {
	if note == nil {
		note = func(string) {}
	}
	began := time.Now()
	s := &model.Snapshot{Taken: began, Folders: pcinfo.Folders(), Elevated: pcinfo.Elevated(), OS: "linux"}
	s.Computer, s.User, s.Windows = pcinfo.Describe()

	note("Reading what is running, what is connected and how the PC is holding up...")
	var gaps [3][]model.Gap
	var work sync.WaitGroup
	if parts.Processes || parts.Connections {
		work.Go(func() {
			guard(model.RunningNow, "What is running", &gaps[0], func() { s.Processes, gaps[0] = procs.Collect() })
		})
	}
	if parts.Connections {
		work.Go(func() {
			guard(model.Connections, "The network connections", &gaps[1], func() { s.Connections, gaps[1] = netconn.Collect() })
		})
	}
	if parts.Health {
		work.Go(func() {
			guard(model.Health, "The health of the PC", &gaps[2], func() { s.Condition, gaps[2] = health.Collect() })
		})
	}
	work.Wait()
	for _, found := range gaps {
		s.Gaps = append(s.Gaps, found...)
	}
	s.Gaps = append(s.Gaps, notYet...)

	s.Linux = &model.Linux{}
	if parts.Startup {
		guard(model.StartsWithWindows, "What starts by itself", &s.Gaps, func() {
			var gaps []model.Gap
			s.Linux.Startup, s.Linux.Preload, gaps = startup.Linux()
			s.Gaps = append(s.Gaps, gaps...)
		})
	}

	if parts.Guard {
		running := map[string]bool{}
		for _, p := range s.Processes {
			running[p.Name] = true
		}
		guard(model.Protection, "The state of the protections", &s.Gaps, func() {
			var gaps []model.Gap
			s.Linux.Protection, gaps = protect.Linux(running)
			s.Gaps = append(s.Gaps, gaps...)
		})
	}

	note("Checking which package each program came from...")
	var paths []string
	for _, p := range s.Processes {
		paths = append(paths, p.File.Path)
	}
	for _, st := range s.Linux.Startup {
		paths = append(paths, st.Program.Path, st.Source)
	}
	owners := pkgs.Identify(paths)
	for i := range s.Processes {
		s.Processes[i].File.Package = owners[s.Processes[i].File.Path]
	}
	for i := range s.Linux.Startup {
		st := &s.Linux.Startup[i]
		st.From = owners[st.Source]
		st.System = st.From.Source == "apt"
		if st.Program.Path != "" {
			st.Program.Package = owners[st.Program.Path]
			if info, err := os.Stat(st.Program.Path); err == nil {
				st.Program.Exists, st.Program.Size, st.Program.Modified = true, info.Size(), info.ModTime()
			}
		}
	}

	byPID := map[uint32]*model.Process{}
	for i := range s.Processes {
		p := &s.Processes[i]
		p.Self = int(p.PID) == os.Getpid()
		byPID[p.PID] = p
	}
	for i := range s.Connections {
		c := &s.Connections[i]
		if p := byPID[c.PID]; p != nil {
			c.Process, c.File = p.Name, p.File
		} else if c.PID == 0 {
			c.Process = "" // another account's program; named only with root
		} else {
			c.Process = fmt.Sprintf("A program that has closed (%d)", c.PID)
		}
	}
	if !parts.Processes {
		s.Processes = nil // they were only gathered to name the connections
	}
	s.Took = time.Since(began)
	return s
}

// Judge runs the Linux rules over a look.
func Judge(s *model.Snapshot) []rules.Finding { return rules.Check(s) }
