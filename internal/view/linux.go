package view

import (
	"strconv"
	"strings"

	"lazascope/internal/model"
	"lazascope/internal/pkgs"
	"lazascope/internal/rules"
)

// A look at a Linux PC is laid out on the same pages as a Windows look,
// with words that are true of Linux. Areas the Linux look does not read
// yet show no topics at all, only what could not be read, so an empty
// area never reads as a clean one.

// linux rewrites the pages of a Linux look.
func (b *builder) linux(book *Book) {
	s := b.s
	book.Summary = linuxSummary(s)
	book.Protection = b.unread("Protection", "How this PC is protected",
		"The settings that keep unwanted software out and limit what it can do: the firewall, AppArmor, disk encryption, automatic security updates and any antivirus.", model.Protection)
	book.Startup = b.linuxStartup()
	book.Accounts = b.unread("Accounts", "Who can get in",
		"Who may use root (sudo), whether SSH and remote desktop are open, and who signed in lately.", model.Accounts)
	book.Running.Intro = "Every running program, set under the program that started it, with the package it came from: apt (checked against the checksum apt recorded), the Snap Store, or none. Names in square brackets are kernel threads, part of Linux itself."
	kernel := map[string]bool{}
	maker := map[string]string{}
	for _, p := range s.Processes {
		kernel[rules.ProcessRef(p.PID)] = kernelThread(p)
		if p.File.Path != "" {
			maker[rules.ProcessRef(p.PID)] = pkgs.Describe(p.File.Package)
		}
	}
	for i := range book.Running.Rows {
		row := &book.Running.Rows[i]
		if len(row.Cells) > 4 && row.Cells[4] == "Part of Windows itself" {
			if kernel[row.Ref] {
				row.Cells[4] = "Kernel thread"
			} else {
				row.Cells[4] = "Not known without root"
			}
		}
		if m, ok := maker[row.Ref]; ok && len(row.Cells) > 4 {
			row.Cells[4] = m
		}
		if kernel[row.Ref] {
			row.Detail = linuxLines(row.Detail)
		} else {
			row.Detail = dropLine(linuxLines(row.Detail), "This is a part of Windows that runs without a program file of its own.")
		}
	}
	book.Connections.Intro = "Each connection a program has open, and each port a program is waiting on for others to connect. A port is a numbered door on the PC. Programs of other accounts are named only when LazaScope runs as root. LazaScope looks no names up, so addresses stay numbers."
	for i := range book.Connections.Rows {
		book.Connections.Rows[i].Detail = linuxLines(book.Connections.Rows[i].Detail)
	}
	book.Health = b.linuxHealth()
	for i := range book.Worth.Rows {
		book.Worth.Rows[i].Detail = linuxLines(book.Worth.Rows[i].Detail)
	}
}

// linuxWords are the lines of the shared pages that say "Windows" where a
// Linux look needs other words.
var linuxWords = map[string]string{
	"Windows itself": "Linux itself",
	"This is a part of Windows that runs without a program file of its own.": "This is a kernel thread: part of Linux itself, with no program file of its own.",
}

// kernelThread reports whether a program is a thread of the kernel: it has
// no command line, which procs writes as the name in square brackets.
func kernelThread(p model.Process) bool {
	return strings.HasPrefix(p.Command, "[") && strings.HasSuffix(p.Command, "]")
}

func dropLine(lines []Line, text string) []Line {
	kept := lines[:0]
	for _, l := range lines {
		if l.Text != text {
			kept = append(kept, l)
		}
	}
	return kept
}

func linuxLines(lines []Line) []Line {
	for i := range lines {
		if words, ok := linuxWords[lines[i].Text]; ok {
			lines[i].Text = words
		}
		if label, value, ok := strings.Cut(lines[i].Text, ": "); ok {
			if words, ok := linuxWords[value]; ok {
				lines[i].Text = label + ": " + words
			}
		}
	}
	return lines
}

func linuxSummary(s *model.Snapshot) string {
	rights := "without root, so some details could not be read"
	if s.Elevated {
		rights = "as root"
	}
	text := strings.TrimSpace(s.Computer)
	if s.Windows != "" {
		text += ", " + s.Windows
	}
	if !s.Taken.IsZero() {
		text += ". Looked at on " + s.Taken.Format("2 January 2006") + " at " + s.Taken.Format("15:04")
	}
	if s.User != "" && !s.Elevated {
		text += " as " + s.User
	}
	return strings.TrimLeft(text+", "+rights+".", ", ")
}

// unread is the page of an area the Linux look does not read yet.
func (b *builder) unread(name, title, intro string, area model.Area) Page {
	return Page{Name: name, Title: title, Intro: intro + " LazaScope does not read this on Linux yet.",
		Columns: []Column{{"Check", 124}, {"What", 250}, {"How it stands", 0}}, Unseen: b.unseen(area)}
}

// linuxHealth lays out what Linux keeps about the hardware: disks, uptime,
// the memory controller's error counters and saved kernel crash records.
func (b *builder) linuxHealth() Page {
	s, c := b.s, b.s.Condition
	page := Page{
		Name: "Health", Title: "How this PC is holding up",
		Intro:   "How full the disks are, how long Linux has been running, and what the hardware and the kernel recorded: memory errors counted since the PC started, and kernel crashes saved across a restart.",
		Columns: []Column{{"Check", 124}, {"What", 250}, {"How it stands", 0}},
		Unseen:  b.unseen(model.Health),
	}
	add := func(what, stands string, level Level, why string, ref string) {
		if ref != "" {
			level = max(level, b.worst(ref))
		}
		page.Rows = append(page.Rows, Row{Level: level, Ref: ref,
			Cells:  []string{mark(level, false, false, false), what, stands},
			Detail: b.said([]Line{{Heading, what}, {Text, why}, {Heading, "How it stands"}, {Text, stands}}, ref)})
	}
	for _, d := range c.Drives {
		stands := rules.Size(d.Free) + " free of " + rules.Size(d.Size)
		if d.Size > 0 {
			stands += " (" + strconv.FormatUint(d.Free*100/d.Size, 10) + "% free)"
		}
		add("Disk "+d.Letter, stands, Fine, "Linux and its programs need free room for updates, logs and the files they are working on.", "drive:"+d.Letter)
	}
	if !c.Started.IsZero() {
		add("Running since", c.Started.Format("2 January 2006 at 15:04")+" ("+ago(int(s.Taken.Sub(c.Started).Hours()/24))+")", Fine,
			"When Linux last started. Kernel security updates take effect only after a restart.", "")
	}
	memory := "No memory errors counted since the PC started"
	level := Fine
	for _, f := range c.Hardware {
		memory, level = f.Words, Look
		if f.Fatal {
			level = First
			break
		}
	}
	add("Memory errors", memory, level, "Memory controllers that check for errors count every one they see, including those they corrected on the spot. A healthy PC counts none. Many home PCs have no such counter; then nothing is counted.", "")
	crashes := "No kernel crash records kept"
	level = Fine
	if n := len(c.Crashes); n > 0 {
		crashes, level = count(n, "kernel crash record", "kernel crash records")+", the latest from "+c.Crashes[0].When.Format("2 January 2006 at 15:04"), Look
	}
	add("Kernel crashes", crashes, level, "When the kernel stops itself because carrying on could damage data (a kernel panic), it can save a record that survives the restart, in /sys/fs/pstore or /var/crash.", "")
	return page
}

// linuxFacts is the line under each light of the overview, for a Linux look.
func linuxFacts(s *model.Snapshot, area model.Area) string {
	switch area {
	case model.RunningNow:
		if len(s.Processes) == 0 {
			return ""
		}
		threads := 0
		for _, p := range s.Processes {
			if kernelThread(p) {
				threads++
			}
		}
		return count(len(s.Processes), "program is", "programs are") + " running, " + count(threads, "of them a kernel thread", "of them kernel threads") + "."
	case model.Health:
		for _, d := range s.Condition.Drives {
			if d.Letter == "/" {
				text := "/ has " + rules.Size(d.Free) + " free"
				if !s.Condition.Started.IsZero() {
					days := int(s.Taken.Sub(s.Condition.Started).Hours() / 24)
					text += ". Running for " + count(days, "day", "days") + " since the last start"
					if days == 0 {
						text = "/ has " + rules.Size(d.Free) + " free. Started today"
					}
				}
				return text + "."
			}
		}
		return ""
	case model.StartsWithWindows:
		if s.Linux == nil || len(s.Linux.Startup) == 0 {
			return ""
		}
		on, hand := 0, 0
		for _, st := range s.Linux.Startup {
			if st.Enabled {
				on++
				if !st.System && st.Kind != "shell profile" {
					hand++
				}
			}
		}
		return count(on, "thing starts", "things start") + " by itself. " + count(hand, "was", "were") + " added by hand, not by a package."
	case model.Protection, model.Accounts:
		return "Not read yet on Linux."
	}
	return ""
}

// linuxArea names the six areas for a Linux look.
func linuxArea(area model.Area) string {
	if area == model.StartsWithWindows {
		return "Starts by itself"
	}
	return area.String()
}

// linuxStartup lists what Linux starts by itself, packaged entries apart
// from those added by hand.
func (b *builder) linuxStartup() Page {
	page := Page{
		Name: "Start-up", Title: "What starts by itself",
		Intro:   "Everything Linux starts without being asked: systemd services and timers (the system's and each person's), cron jobs, desktop autostart entries, shell start-up files, kernel modules and udev rules. Entries installed by a package say which one; the rest were added by hand or by an installer.",
		Columns: []Column{{"Check", 112}, {"What", 130}, {"Name", 230}, {"Runs as", 110}, {"Command", 0}, {"Came from", 200}},
		Unseen:  b.unseen(model.StartsWithWindows),
	}
	if b.s.Linux == nil {
		return page
	}
	for _, lib := range b.s.Linux.Preload {
		ref := "preload:" + lib
		level := max(Look, b.worst(ref))
		page.Rows = append(page.Rows, Row{Level: level, Ref: ref, Cells: []string{mark(level, false, false, false), "Preloaded library", lib, "every program", "loaded into every program first", "/etc/ld.so.preload"},
			Detail: b.said([]Line{{Heading, lib}, {Text, "Named in /etc/ld.so.preload: loaded into every program on this PC before anything else."}}, ref)})
	}
	for _, st := range b.s.Linux.Startup {
		ref := rules.StartRef(st)
		level := b.worst(ref)
		came := "Added by hand"
		if st.From.Source != "" {
			came = "Package " + st.From.Name
		}
		cmd := st.Command
		if st.Kind == "shell profile" && cmd == "" {
			cmd = "(nothing that downloads or starts programs)"
		}
		row := Row{Level: level, Ref: ref, Off: !st.Enabled, Windows: st.System, Path: st.Program.Path,
			Cells: []string{mark(level, false, false, !st.Enabled), st.Kind, st.Name, st.User, firstLine(cmd), came}}
		lines := b.said([]Line{{Heading, st.Name}}, ref)
		lines = append(lines, Line{Heading, "Details"})
		lines = fact(lines, "What", st.Kind)
		lines = fact(lines, "Set up in", st.Source)
		lines = fact(lines, "Runs as", st.User)
		lines = fact(lines, "Switched on", map[bool]string{true: "Yes", false: "No"}[st.Enabled])
		lines = fact(lines, "Set-up file came from", came)
		if st.Command != "" {
			lines = append(lines, Line{Text, "Command:"}, Line{Command, st.Command})
		}
		if st.Program.Path != "" {
			lines = fact(lines, "Program", st.Program.Path)
			if !st.Program.Exists {
				lines = append(lines, Line{Aside, "This program is not on disk, so the entry does nothing until it comes back."})
			} else {
				lines = fact(lines, "Program came from", pkgs.Describe(st.Program.Package))
			}
		}
		row.Detail = lines
		page.Rows = append(page.Rows, row)
	}
	return page
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}
