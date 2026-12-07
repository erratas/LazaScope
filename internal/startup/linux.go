package startup

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"lazascope/internal/model"
)

// LinuxRoot is where the system's files are; tests point it at a made-up tree.
var LinuxRoot = "/"

// unitDirs are where systemd looks for system units, most important first.
var unitDirs = []string{"etc/systemd/system", "run/systemd/system", "usr/local/lib/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"}

func at(rel string) string { return filepath.Join(LinuxRoot, rel) }

// Linux lists what a Linux PC starts by itself: enabled systemd services
// and timers (the system's and each person's), cron jobs, desktop autostart
// entries, shell start-up files, kernel modules loaded at start, udev rules
// that run programs, and /etc/ld.so.preload. It only reads files.
func Linux() ([]model.LinuxStart, []string, []model.Gap) {
	var list []model.LinuxStart
	var gaps []model.Gap
	list = append(list, systemUnits()...)
	readable, closed := homes()
	if len(closed) > 0 {
		gaps = append(gaps, model.Gap{Area: model.StartsWithWindows, What: "What starts by itself for the people of these home folders can only be read as root or by them: " + strings.Join(closed, ", ") + "."})
	}
	for _, home := range readable {
		list = append(list, userUnits(home.name, home.dir)...)
		list = append(list, autostart(home.dir+"/.config/autostart", home.name, false)...)
		for _, rc := range []string{".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".xprofile", ".xsessionrc"} {
			if p := home.dir + "/" + rc; exists(p) {
				list = append(list, model.LinuxStart{Kind: "shell profile", Name: "~" + home.name + "/" + rc, Source: p, Command: risky(p), User: home.name, Enabled: true})
			}
		}
	}
	list = append(list, autostart(at("etc/xdg/autostart"), "each person who signs in", true)...)
	cron, unread := cronJobs()
	list = append(list, cron...)
	if unread != "" {
		gaps = append(gaps, model.Gap{Area: model.StartsWithWindows, What: unread})
	}
	for _, p := range append([]string{at("etc/profile"), at("etc/bash.bashrc"), at("etc/rc.local")}, glob("etc/profile.d/*")...) {
		if exists(p) {
			list = append(list, model.LinuxStart{Kind: "shell profile", Name: strings.TrimPrefix(p, strings.TrimSuffix(LinuxRoot, "/")), Source: p, Command: risky(p), User: "each person who signs in", Enabled: true})
		}
	}
	for _, p := range append([]string{at("etc/modules")}, glob("etc/modules-load.d/*.conf")...) {
		for _, line := range lines(p) {
			list = append(list, model.LinuxStart{Kind: "kernel module", Name: line, Source: p, Command: "load the kernel module " + line, User: "root", Enabled: true})
		}
	}
	for _, p := range glob("etc/udev/rules.d/*.rules") {
		for _, line := range lines(p) {
			if i := strings.Index(line, "RUN+="); i >= 0 {
				cmd := strings.Trim(strings.SplitN(line[i+5:], ",", 2)[0], `" `)
				rule := model.LinuxStart{Kind: "udev rule", Name: filepath.Base(p), Source: p, Command: cmd, Program: model.File{Path: firstProgram(cmd)}, User: "root", Enabled: true}
				if name, ok := strings.CutPrefix(rule.Name, "70-snap."); ok {
					rule.From = snapPackage(strings.TrimSuffix(name, ".rules")) // snapd writes these for each snap
				}
				list = append(list, rule)
			}
		}
	}
	preload := lines(at("etc/ld.so.preload"))
	sort.SliceStable(list, func(i, j int) bool { return list[i].Kind < list[j].Kind })
	var hidden []string
	for _, st := range list {
		if st.Unread {
			hidden = append(hidden, st.Name)
		}
	}
	if len(hidden) > 0 {
		gaps = append(gaps, model.Gap{Area: model.StartsWithWindows, What: "What these start-up files run can only be read as root: " + strings.Join(hidden, ", ") + "."})
	}
	return list, preload, gaps
}

type home struct{ name, dir string }

// homes lists the home folders of people and of root that LazaScope may
// read, and names those it may not: their start-up files are unseen.
func homes() (readable []home, unread []string) {
	seen := map[string]bool{}
	for _, line := range lines(at("etc/passwd")) {
		f := strings.Split(line, ":")
		if len(f) < 7 || seen[f[5]] || !(strings.HasPrefix(f[5], "/home/") || f[2] == "0" && f[5] == "/root") {
			continue
		}
		seen[f[5]] = true
		dir := filepath.Join(LinuxRoot, f[5])
		if _, err := os.ReadDir(dir); err == nil {
			readable = append(readable, home{f[0], dir})
		} else if !os.IsNotExist(err) {
			unread = append(unread, f[5])
		}
	}
	return readable, unread
}

// systemUnits lists the enabled system units, and the units someone added
// to /etc/systemd/system by hand even when they are switched off.
func systemUnits() []model.LinuxStart {
	enabled := wanted(at("etc/systemd/system"))
	var list []model.LinuxStart
	done := map[string]bool{}
	add := func(name string, on bool) {
		if done[name] || !(strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".timer")) {
			return
		}
		done[name] = true
		file := findUnit(name)
		if file == "" {
			return
		}
		list = append(list, unit(name, file, "", on))
	}
	for name := range enabled {
		add(name, true)
	}
	entries, _ := os.ReadDir(at("etc/systemd/system"))
	for _, e := range entries {
		if e.Type().IsRegular() {
			add(e.Name(), enabled[e.Name()])
		}
	}
	return list
}

// wanted collects the units enabled under a folder: the links in its
// *.wants and *.requires folders.
func wanted(dir string) map[string]bool {
	out := map[string]bool{}
	for _, pattern := range []string{"*.wants", "*.requires"} {
		folders, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, f := range folders {
			entries, _ := os.ReadDir(f)
			for _, e := range entries {
				out[e.Name()] = true
			}
		}
	}
	return out
}

func findUnit(name string) string {
	for _, d := range unitDirs {
		p := at(d + "/" + name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			if target, err := filepath.EvalSymlinks(p); err == nil {
				if info, err := os.Stat(target); err == nil && info.Size() == 0 {
					return "" // masked
				}
				return target
			}
		}
	}
	return ""
}

func userUnits(name, dir string) []model.LinuxStart {
	base := dir + "/.config/systemd/user"
	enabled := wanted(base)
	var list []model.LinuxStart
	entries, _ := os.ReadDir(base)
	for _, e := range entries {
		n := e.Name()
		if !(strings.HasSuffix(n, ".service") || strings.HasSuffix(n, ".timer")) || e.IsDir() {
			continue
		}
		s := unit(n, filepath.Join(base, n), name, enabled[n])
		s.Kind = "user " + strings.TrimPrefix(s.Kind, "systemd ")
		list = append(list, s)
	}
	return list
}

// unit reads a unit file: what it runs and as whom.
func unit(name, file, owner string, on bool) model.LinuxStart {
	s := model.LinuxStart{Kind: "systemd service", Name: name, Source: file, Enabled: on, User: "root"}
	if strings.HasSuffix(name, ".timer") {
		s.Kind = "systemd timer"
	}
	if owner != "" {
		s.User = owner
	}
	if f, err := os.Open(file); err != nil {
		s.Unread = !os.IsNotExist(err)
	} else {
		f.Close()
	}
	snappy := false
	for _, line := range lines(file) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ExecStart":
			if s.Command == "" {
				s.Command = strings.TrimSpace(value)
			}
		case "X-Snappy":
			snappy = strings.TrimSpace(value) == "yes"
		case "User":
			if owner == "" {
				s.User = strings.TrimSpace(value)
			}
		case "DynamicUser":
			if strings.TrimSpace(value) == "yes" && owner == "" {
				s.User = "a temporary account"
			}
		case "Unit":
			if s.Kind == "systemd timer" {
				s.Command = "starts " + strings.TrimSpace(value)
			}
		}
	}
	if s.Kind == "systemd timer" && s.Command == "" {
		s.Command = "starts " + strings.TrimSuffix(name, ".timer") + ".service"
	}
	if s.Kind != "systemd timer" {
		s.Program = model.File{Path: firstProgram(strings.TrimLeft(s.Command, "@-+!:"))}
	}
	if after, ok := strings.CutPrefix(name, "snap."); ok && snappy {
		snap, _, _ := strings.Cut(after, ".")
		s.From = snapPackage(snap)
	}
	return s
}

// snapPackage is the snap a file snapd wrote belongs to: snapd writes a
// unit "snap.<snap>.<app>.service" (or .timer) for each service of a snap,
// and a udev rule "70-snap.<snap>.rules". It counts as the snap's own while
// that snap is installed. A snap installed from a file rather than the
// Snap Store has a revision starting with x, and the store never checked it.
func snapPackage(name string) model.Package {
	rev, err := os.Readlink(at("snap/" + name + "/current"))
	if err != nil {
		return model.Package{} // the snap is gone; the file was left behind
	}
	if strings.HasPrefix(rev, "x") {
		return model.Package{Source: "local snap", Name: name}
	}
	return model.Package{Source: "snap", Name: name, Checked: true}
}

// autostart lists the .desktop entries (and anything else) in an autostart folder.
func autostart(dir, who string, system bool) []model.LinuxStart {
	var list []model.LinuxStart
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		s := model.LinuxStart{Kind: "autostart entry", Name: e.Name(), Source: p, User: who, Enabled: true}
		if strings.HasSuffix(e.Name(), ".desktop") {
			for _, line := range lines(p) {
				key, value, _ := strings.Cut(line, "=")
				switch key {
				case "Exec":
					if s.Command == "" {
						s.Command = value
					}
				case "Name":
					if s.Name == e.Name() {
						s.Name = value
					}
				case "Hidden":
					if value == "true" {
						s.Enabled = false
					}
				case "X-GNOME-Autostart-enabled", "X-KDE-autostart-enabled":
					if value == "false" {
						s.Enabled = false
					}
				}
			}
		} else {
			s.Command = p
		}
		s.Program = model.File{Path: firstProgram(s.Command)}
		list = append(list, s)
	}
	return list
}

// cronJobs reads /etc/crontab, /etc/cron.d and the cron.daily-style
// folders, and each person's crontab where it may be read.
func cronJobs() ([]model.LinuxStart, string) {
	var list []model.LinuxStart
	system := func(p string) {
		for _, line := range lines(p) {
			f := strings.Fields(line)
			if len(f) < 7 || strings.Contains(f[0], "=") {
				continue
			}
			cmd := strings.Join(f[6:], " ")
			list = append(list, model.LinuxStart{Kind: "cron job", Name: strings.Join(f[:5], " "), Source: p, Command: cmd, User: f[5], Enabled: true, Program: model.File{Path: firstProgram(cmd)}})
		}
	}
	system(at("etc/crontab"))
	for _, p := range glob("etc/cron.d/*") {
		system(p)
	}
	for _, when := range []string{"hourly", "daily", "weekly", "monthly"} {
		for _, p := range glob("etc/cron." + when + "/*") {
			if filepath.Base(p) == ".placeholder" {
				continue
			}
			list = append(list, model.LinuxStart{Kind: "cron job", Name: when + ": " + filepath.Base(p), Source: p, Command: p, User: "root", Enabled: true, Program: model.File{Path: p}})
		}
	}
	spool := at("var/spool/cron/crontabs")
	entries, err := os.ReadDir(spool)
	if err != nil {
		return list, "Each person's own cron jobs (in /var/spool/cron/crontabs) can only be read as root."
	}
	for _, e := range entries {
		for _, line := range lines(filepath.Join(spool, e.Name())) {
			f := strings.Fields(line)
			if len(f) < 6 || strings.Contains(f[0], "=") {
				continue
			}
			cmd := strings.Join(f[5:], " ")
			list = append(list, model.LinuxStart{Kind: "cron job", Name: strings.Join(f[:5], " "), Source: filepath.Join(spool, e.Name()), Command: cmd, User: e.Name(), Enabled: true, Program: model.File{Path: firstProgram(cmd)}})
		}
	}
	return list, ""
}

// firstProgram is the program a command line starts, found on PATH when it
// is named without a folder.
func firstProgram(cmd string) string {
	f := strings.Fields(strings.TrimSpace(cmd))
	for len(f) > 0 && (strings.Contains(f[0], "=") || f[0] == "env" || f[0] == "exec" || f[0] == "nice" || f[0] == "sudo") {
		f = f[1:]
	}
	if len(f) == 0 {
		return ""
	}
	prog := strings.Trim(f[0], `"'`)
	switch prog {
	case "test", "[", "[[", "if", "!":
		// A guard such as "test -x /usr/bin/x && /usr/bin/x" checks before
		// it runs; the program is the last real file the line names.
		last := ""
		for _, w := range f[1:] {
			w = strings.Trim(w, `"';`)
			if info, err := os.Stat(at(strings.TrimPrefix(w, "/"))); strings.HasPrefix(w, "/") && err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				last = w
			}
		}
		return last
	}
	if strings.HasPrefix(prog, "/") {
		return prog
	}
	if strings.ContainsAny(prog, "$`|;&(") {
		return ""
	}
	for _, dir := range []string{"usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin"} {
		p := at(dir + "/" + prog)
		if exists(p) {
			return "/" + dir + "/" + prog
		}
	}
	return ""
}

// risky picks the lines of a shell start-up file worth showing: those that
// download, decode or start something, rather than set the prompt.
func risky(p string) string {
	var keep []string
	for _, line := range lines(p) {
		l := strings.ToLower(line)
		if strings.Contains(l, "curl ") || strings.Contains(l, "wget ") || strings.Contains(l, "base64") || strings.Contains(l, "/dev/tcp/") || strings.Contains(l, "nohup ") || strings.Contains(l, "ld_preload") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

// lines returns a file's lines without comments and blank lines.
func lines(p string) []string {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 64*1024), 1024*1024)
	for scan.Scan() {
		l := strings.TrimSpace(scan.Text())
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, ";") {
			out = append(out, l)
		}
	}
	return out
}

func glob(rel string) []string {
	m, _ := filepath.Glob(at(rel))
	return m
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
