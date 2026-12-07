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
	book.Protection = b.linuxProtection()
	book.Startup = b.linuxStartup()
	book.Accounts = b.linuxAccounts()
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
		Intro:   "How full the disks are, how long Linux has been running, and what the hardware and the kernel recorded: memory errors counted since the PC started, kernel crashes saved across a restart, and from the kernel log, every start and the disk, hardware, memory and graphics trouble of the last weeks.",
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
	b.linuxKernelRows(&page)
	return page
}

// kernelRows are the kinds of kernel message the Health page lists.
var kernelRows = []struct{ kind, name, why string }{
	{"disk error", "Disk errors", "Times the kernel could not read or write a disk. A healthy disk logs none."},
	{"hardware error", "Hardware errors", "Errors the processor, memory or a PCIe device reported to the kernel."},
	{"out of memory", "Memory ran out", "Times memory and swap were full and the kernel stopped a program to free memory."},
	{"graphics reset", "Graphics resets", "Times the graphics chip stopped responding and the driver had to reset it."},
	{"kernel fault", "Kernel faults", "Faults inside the kernel or a driver: bugs, lock-ups and tasks stuck for minutes."},
}

// linuxKernelRows adds what the kernel log says over time to the Health page.
func (b *builder) linuxKernelRows(page *Page) {
	l := b.s.Linux
	if l == nil {
		return
	}
	row := func(what, stands string, level Level, why, ref string, more []Line) {
		if ref != "" {
			level = max(level, b.worst(ref))
		}
		lines := b.said([]Line{{Heading, what}, {Text, why}, {Heading, "How it stands"}, {Text, stands}}, ref)
		page.Rows = append(page.Rows, Row{Level: level, Ref: ref, Cells: []string{mark(level, false, false, false), what, stands}, Detail: append(lines, more...)})
	}
	if !l.KernelRead {
		row("Kernel log", "Could not be read", Unknown, "The kernel log keeps the PC's starts and its disk, hardware, memory and graphics trouble over the last weeks.", "", nil)
		return
	}
	starts := "No start in the kernel log"
	var lines []Line
	sudden := 0
	if n := len(l.Boots); n > 0 {
		starts = count(n, "start", "starts") + " since " + l.Boots[n-1].When.Format("2 January")
		lines = append(lines, Line{Heading, "Each start, newest first"})
		for _, boot := range l.Boots {
			how := map[model.Answer]string{model.Yes: "after a proper shutdown", model.No: "after a sudden stop (crash, freeze, power button or power cut)", model.NotKnown: "not known how the PC stopped before"}[boot.CleanBefore]
			if boot.CleanBefore == model.No {
				sudden++
			}
			lines = append(lines, Line{Text, boot.When.Format("2 Jan 2006 15:04") + ", Linux " + boot.Kernel + ", " + how})
		}
		starts += ", " + count(sudden, "after a sudden stop", "after sudden stops")
	}
	row("Starts and shutdowns", starts, Fine, "Each time Linux started, and whether the PC was shut down properly before it. A start with no shutdown before it means a crash, a freeze or lost power.", "linux:stops", lines)
	for _, k := range kernelRows {
		n := l.KernelCounts[k.kind]
		stands, level := "None logged", Fine
		var lines []Line
		if n > 0 {
			stands, level = count(n, "time", "times"), Look
			first := true
			for _, e := range l.Kernel {
				if e.Kind != k.kind {
					continue
				}
				if first {
					stands += ", the latest on " + e.When.Format("2 January at 15:04")
					lines = append(lines, Line{Heading, "The latest lines"})
					first = false
				}
				if len(lines) <= 10 {
					lines = append(lines, Line{Excerpt, e.When.Format("2 Jan 15:04:05") + "  " + e.Text})
				}
			}
		}
		row(k.name, stands, level, k.why, "linux:kernel:"+k.kind, lines)
	}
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
	case model.Protection:
		if s.Linux == nil {
			return ""
		}
		p := s.Linux.Protection
		fw := "Firewall " + strings.ToLower(answerWords(p.FirewallOn, "on", "off"))
		if p.FirewallOn == model.No && p.Firewall == "" {
			fw = "No firewall"
		}
		return fw + ". AppArmor " + strings.ToLower(answerWords(p.AppArmor, "on", "off")) + ". Automatic updates " + strings.ToLower(answerWords(p.AutoUpdates, "on", "off")) + "."
	case model.Accounts:
		if s.Linux == nil {
			return ""
		}
		a := s.Linux.Accounts
		text := count(len(a.Admins), "account", "accounts") + " may use sudo. SSH "
		tool, outside := sshListens(a)
		switch {
		case !a.SSHRunning:
			text += "off"
		case outside:
			text += "open to other computers"
		case tool.PortsUnknown:
			text += "on, reach not known without root"
		default:
			text += "on, this PC only"
		}
		remote := 0
		for _, t := range a.Remote {
			if t.Name != "sshd" && len(t.Ports) > 0 {
				remote++
			}
		}
		return text + ". " + count(remote, "other remote-access program waits", "other remote-access programs wait") + " for connections."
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

// topics is a page of checks, each a row with its reason, as the Windows
// Protection and Accounts pages are.
type topics struct {
	b    *builder
	page *Page
}

func (t topics) add(what, stands string, good model.Answer, why, ref string, more ...Line) {
	// A finding about the topic sets its mark; without one, a good answer is
	// OK, a bad one is good to know, and one that could not be read says so.
	level := map[model.Answer]Level{model.Yes: Fine, model.No: Info, model.NotKnown: Unknown}[good]
	if ref != "" {
		if worst := t.b.worst(ref); worst > Plain {
			level = worst
		}
	}
	lines := t.b.said([]Line{{Heading, what}, {Text, why}, {Heading, "How it stands"}, {Text, stands}}, ref)
	t.page.Rows = append(t.page.Rows, Row{Level: level, Ref: ref, Cells: []string{mark(level, false, false, false), what, stands}, Detail: append(lines, more...)})
}

func answerWords(a model.Answer, yes, no string) string {
	switch a {
	case model.Yes:
		return yes
	case model.No:
		return no
	}
	return "Could not be read"
}

func (b *builder) linuxProtection() Page {
	page := Page{
		Name: "Protection", Title: "How this PC is protected",
		Intro:   "The settings that keep unwanted software out and limit what it can do. These are facts read from Linux's own files; nothing was tested by attacking the PC.",
		Columns: []Column{{"Check", 124}, {"What", 250}, {"How it stands", 0}},
		Unseen:  b.unseen(model.Protection),
	}
	if b.s.Linux == nil {
		return page
	}
	p, t := b.s.Linux.Protection, topics{b, &page}
	fw := answerWords(p.FirewallOn, "On ("+p.Firewall+")", "Off")
	if p.FirewallOn == model.No && p.Firewall == "" {
		fw = "None set up"
	}
	if p.FirewallNote != "" {
		fw += ". " + p.FirewallNote
	}
	t.add("Firewall", fw, p.FirewallOn, "The firewall decides which connections other computers may open to this one. On Ubuntu it is usually ufw.", "linux:firewall")
	aa := answerWords(p.AppArmor, "On", "Off")
	if p.AppArmorFiles > 0 {
		aa += ", " + count(p.AppArmorFiles, "profile", "profiles") + " in /etc/apparmor.d"
	}
	t.add("AppArmor", aa, p.AppArmor, "AppArmor limits what each program may touch, so a program that is broken into cannot reach the rest of the system.", "linux:apparmor")
	t.add("Automatic security updates", answerWords(p.AutoUpdates, "On (unattended-upgrades)", "Off"), p.AutoUpdates, "Security holes are fixed every week. With this on, fixes install by themselves.", "linux:updates")
	check := "Not known"
	checked := model.NotKnown
	if !p.LastUpdateCheck.IsZero() {
		days := int(b.s.Taken.Sub(p.LastUpdateCheck).Hours() / 24)
		check, checked = "Last successful check "+ago(days), model.Say(days < 14)
		if !p.LastUpgrade.IsZero() {
			check += "; last install or upgrade " + ago(int(b.s.Taken.Sub(p.LastUpgrade).Hours()/24))
		}
	}
	t.add("Update check", check, checked, "apt can only install fixes it knows about; this is when it last refreshed that list.", "linux:updates-check")
	reboot := "No restart waiting"
	if p.RebootNeeded {
		reboot = "A restart is needed to finish updates"
		if len(p.RebootFor) > 0 {
			reboot += " (" + strings.Join(p.RebootFor, ", ") + ")"
		}
	}
	t.add("Restart after updates", reboot, model.Say(!p.RebootNeeded), "Kernel and core library fixes only take effect after a restart.", "linux:reboot")
	t.add("Disk encryption", answerWords(p.SystemEncrypted, "The system disk is encrypted (LUKS)", "The system disk ("+p.SystemDevice+") is not encrypted"), p.SystemEncrypted, "Encryption keeps the disk unreadable to anyone who takes it, or the PC, away.", "linux:encryption")
	t.add("Secure Boot", answerWords(p.SecureBoot, "On", "Off"), p.SecureBoot, "Secure Boot lets the PC start only software signed by its maker, Microsoft or the Linux distribution, which blocks malware that loads before Linux does.", "")
	av := "None installed. On a Linux desktop this is usual; ClamAV is the common choice for scanning files."
	avOK := model.Yes
	if p.Antivirus != "" {
		av = p.Antivirus + ", " + answerWords(p.AntivirusOn, "running", "installed but not running")
		if !p.SignaturesDate.IsZero() {
			av += ", signatures from " + ago(int(b.s.Taken.Sub(p.SignaturesDate).Hours()/24))
		}
		avOK = p.AntivirusOn
	}
	t.add("Antivirus", av, avOK, "An antivirus checks files against what it knows to be harmful.", "")
	return page
}

func listOr(names []string, none string) string {
	if len(names) == 0 {
		return none
	}
	return strings.Join(names, ", ")
}

func (b *builder) linuxAccounts() Page {
	page := Page{
		Name: "Accounts", Title: "Who can get in",
		Intro:   "Who may act as root, whether SSH and remote-access programs let other computers in, and who signed in lately. Read from Linux's own files and sign-in records.",
		Columns: []Column{{"Check", 124}, {"What", 250}, {"How it stands", 0}},
		Unseen:  b.unseen(model.Accounts),
	}
	if b.s.Linux == nil {
		return page
	}
	a, t := b.s.Linux.Accounts, topics{b, &page}
	when := func(l model.Login) string { return l.When.Format("2 Jan 15:04") }

	t.add("Root accounts", listOr(a.Root, "None found")+" (user id 0)", model.Say(len(a.Root) == 1 && a.Root[0] == "root"),
		"The account with user id 0 has every right on the PC. There should be exactly one: root.", "linux:root")
	t.add("Administrators", listOr(a.Admins, "Nobody")+" may use sudo", model.Yes,
		"Members of the sudo group can become root by typing their own password.", "")

	nopass := 0
	var rules []Line
	for _, r := range a.SudoRules {
		if r.NoPassword {
			nopass++
		}
		rules = append(rules, Line{Excerpt, r.File + ": " + r.Line})
	}
	sudo := count(len(a.SudoRules), "rule", "rules")
	if nopass > 0 {
		sudo += ", " + count(nopass, "runs", "run") + " without a password"
	}
	if len(a.SudoUnread) > 0 {
		sudo += ". Only root can read " + strings.Join(a.SudoUnread, ", ")
	}
	t.add("Sudo rules", sudo, model.Say(nopass == 0), "Sudo rules say who may run what as root, and whether they must type a password first.", "linux:sudo", append([]Line{{Heading, "The rules"}}, rules...)...)

	ssh, sshOK := "Not running", model.Yes
	if a.SSHRunning {
		tool, _ := sshListens(a)
		ssh = "Running, " + reachWords(tool)
		ssh += ". Password sign-in " + answerWords(a.SSHPassword, "allowed", "off (keys only)")
		ssh += ". Root sign-in: " + orNot(a.SSHRoot)
		sshOK = model.Say(a.SSHPassword != model.Yes && a.SSHRoot != "yes")
	}
	var keys []Line
	for _, k := range a.SSHKeys {
		if k.Readable {
			keys = append(keys, Line{Text, k.User + ": " + count(k.Keys, "key", "keys") + " allowed to sign in"})
		} else {
			keys = append(keys, Line{Text, k.User + ": the list of allowed keys can only be read as root"})
		}
	}
	if len(keys) > 0 {
		keys = append([]Line{{Heading, "Keys that may sign in (authorized_keys)"}}, keys...)
	}
	t.add("SSH server", ssh, sshOK, "SSH lets people sign in to a terminal on this PC from elsewhere.", "linux:ssh", keys...)

	for _, tool := range a.Remote {
		if tool.Name == "sshd" {
			continue
		}
		stands, ok := "Running, "+reachWords(tool), model.Yes
		if len(tool.Ports) > 0 {
			ok = model.No
		} else if tool.PortsUnknown {
			ok = model.NotKnown
		}
		t.add(tool.Name, stands, ok, tool.What+".", "linux:remote:"+tool.Name)
	}

	logins, loginsOK := "Could not be read", model.NotKnown
	var recent []Line
	if a.LoginsRead {
		logins, loginsOK = "No sign-ins recorded", model.Yes
		if len(a.Logins) > 0 {
			l := a.Logins[0]
			logins = "Last: " + l.User + " on " + when(l)
			if l.From != "" {
				logins += " from " + l.From
			}
			recent = append(recent, Line{Heading, "Latest sign-ins"})
			for i, l := range a.Logins {
				if i == 10 {
					break
				}
				recent = append(recent, Line{Excerpt, when(l) + "  " + l.User + "  " + l.Terminal + "  " + l.From})
			}
		}
	}
	t.add("Sign-ins", logins, loginsOK, "Successful sign-ins, from /var/log/wtmp: on the screen, in a terminal and over SSH or remote desktop.", "", recent...)

	failed, failedOK := "Only root can read this record (/var/log/btmp)", model.NotKnown
	if a.FailedRead {
		failed, failedOK = count(a.Failed, "failed attempt", "failed attempts")+" in the record", model.Yes
	}
	t.add("Failed sign-ins", failed, failedOK, "Failed attempts to sign in. Many in a short time usually means someone is guessing passwords.", "linux:logins")
	return page
}

// reachWords says where a remote tool can be reached from, and how sure
// that is.
func reachWords(t model.RemoteTool) string {
	var words string
	switch {
	case len(t.Ports) > 0:
		words = "reachable from other computers on port " + joinInts(t.Ports)
		if t.Guessed {
			words += " (its usual port; it belongs to another account, so only root can confirm the socket is its own)"
		}
	case t.PortsUnknown:
		words = "belongs to another account, so whether other computers can reach it can only be read as root"
	default:
		words = "not waiting for connections from other computers"
	}
	if t.ShortLived > 0 {
		words += "; also " + count(t.ShortLived, "short-lived UDP socket", "short-lived UDP sockets") + " it uses to send"
	}
	return words
}

func sshListens(a model.LinuxAccounts) (model.RemoteTool, bool) {
	for _, t := range a.Remote {
		if t.Name == "sshd" {
			return t, len(t.Ports) > 0
		}
	}
	return model.RemoteTool{}, false
}

func joinInts(list []int) string {
	var words []string
	for _, n := range list {
		words = append(words, strconv.Itoa(n))
	}
	return strings.Join(words, ", ")
}

func orNot(s string) string {
	if s == "" {
		return "not set"
	}
	return s
}
