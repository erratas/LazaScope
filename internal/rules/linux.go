package rules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"lazascope/internal/model"
)

// The rules for a look at a Linux PC. The Windows rules read things Linux
// does not have (signatures, the registry, Defender), so a Linux look is
// judged by these instead. Same standard: each says why it matters and
// what to do, and "worth a look" means unusual, not harmful.

// LinuxAll returns every rule that judges a look at a Linux PC.
func LinuxAll() []Rule {
	all := append(append(append([]Rule(nil), linuxRules...), linuxAccountRules...), linuxHealthRules...)
	for i := range all {
		all[i].Attack = Named(all[i].ID)
	}
	return all
}

const seeLinuxProcess = "You can see it in System Monitor (KSysGuard / Plasma System Monitor), or in a terminal with: ps -o pid,user,args -p "

// aboutLinuxProcess gathers the evidence that goes with a running program on Linux.
func aboutLinuxProcess(s *model.Snapshot, p model.Process) []Fact {
	facts := []Fact{{"Program", p.Name + " (process " + strconv.Itoa(int(p.PID)) + ")"}}
	add := func(label, value string) {
		if value != "" {
			facts = append(facts, Fact{label, value})
		}
	}
	add("File", p.File.Path)
	if p.File.Path != "" {
		add("Came from", packageWords(p.File.Package))
	}
	add("Command", p.Command)
	add("Runs as", p.User)
	if !p.Started.IsZero() {
		add("Running since", p.Started.Format("2 January 2006 at 15:04"))
	}
	return facts
}

// packageWords says where a file came from, as the Maker column does.
func packageWords(p model.Package) string {
	switch p.Source {
	case "apt":
		switch {
		case p.Changed:
			return "apt package " + p.Name + ", but changed since it was installed"
		case p.Checked:
			return "apt package " + p.Name + ", matching its checksum"
		}
		return "apt package " + p.Name
	case "snap":
		return "the Snap Store, snap " + p.Name
	case "local snap":
		return "the snap " + p.Name + ", installed from a file"
	}
	return "No package"
}

// StartRef names a start-up entry of a Linux look.
func StartRef(st model.LinuxStart) string {
	return "linuxstart:" + st.Kind + ":" + st.Source + ":" + st.Name
}

func linuxStarts(s *model.Snapshot) []model.LinuxStart {
	if s.Linux == nil {
		return nil
	}
	return s.Linux.Startup
}

func aboutStart(st model.LinuxStart) []Fact {
	facts := []Fact{{"What", st.Kind}, {"Name", st.Name}, {"Set up in", st.Source}, {"Runs as", st.User}}
	if st.Command != "" {
		facts = append(facts, Fact{"Command", st.Command})
	}
	if st.Program.Path != "" {
		facts = append(facts, Fact{"Program", st.Program.Path}, Fact{"Program came from", packageWords(st.Program.Package)})
	}
	if !st.Enabled {
		facts = append(facts, Fact{"Switched on", "No"})
	}
	return facts
}

// downloadAndRun reports whether a command fetches something from the
// network, or decodes hidden text, and hands it straight to a shell.
func downloadAndRun(cmd string) bool {
	c := strings.ToLower(cmd)
	fetch := strings.Contains(c, "curl ") || strings.Contains(c, "wget ") || strings.Contains(c, "base64 -d") || strings.Contains(c, "base64 --decode")
	run := strings.Contains(c, "| sh") || strings.Contains(c, "|sh") || strings.Contains(c, "| bash") || strings.Contains(c, "|bash") || strings.Contains(c, "| python") || strings.Contains(c, "eval ")
	return (fetch && run) || strings.Contains(c, "/dev/tcp/")
}

const seeStartLinux = "List what starts with: systemctl list-unit-files --state=enabled (and systemctl --user ... for a person's own), crontab -l, and the folders ~/.config/autostart and /etc/xdg/autostart. "

// tempFolders are the places anyone may write to, which Linux empties or
// keeps in memory. Installed software does not run from them.
var tempFolders = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

func inTemp(path string) bool {
	for _, folder := range tempFolders {
		if strings.HasPrefix(path, folder) {
			return true
		}
	}
	return false
}

var linuxRules = []Rule{
	{
		ID: "linux-running-deleted", Area: model.RunningNow, Severity: Medium,
		Title: "A running program's file was deleted while it runs",
		Why:   "Linux lets a program keep running after its file is deleted. Updates do this every day: the new version is installed and the old one runs on until a restart. Unwanted programs do it on purpose, to leave nothing on disk to find.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, p := range once(s.Processes) {
				if !strings.HasSuffix(p.File.Path, " (deleted)") {
					continue
				}
				r.at(ProcessRef(p.PID))
				f := r.find(p.Name,
					"The file this program was started from is no longer on disk. After a system update this is normal until the program or the PC is restarted.",
					"If an update ran recently, restart the program or the PC and check that it is gone from this list. If no update ran, find out what started it. "+seeLinuxProcess+strconv.Itoa(int(p.PID)),
					aboutLinuxProcess(s, p)...)
				if inTemp(p.File.Path) {
					f.Severity = High
					f.Reason = "The file this program was started from was in a temporary folder and has been deleted while it runs. Updates never do that; it is a way to leave no file behind."
				}
				found = append(found, f)
			}
			return
		},
	},
	{
		ID: "linux-running-temp", Area: model.RunningNow, Severity: High,
		Title: "A program runs from a temporary folder",
		Why:   "Anyone on the PC may write to /tmp, /var/tmp and /dev/shm, and installed software never runs from there. Attacks often drop a program there and start it.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, p := range once(s.Processes) {
				if !inTemp(p.File.Path) || strings.HasSuffix(p.File.Path, " (deleted)") {
					continue
				}
				r.at(ProcessRef(p.PID))
				found = append(found, r.find(p.Name,
					"This program runs from "+p.File.Path+", a folder anyone may write to. Software from the package manager never runs from there; an installer or a build you started yourself sometimes does.",
					"If you did not start this yourself, find out what did. "+seeLinuxProcess+strconv.Itoa(int(p.PID)),
					aboutLinuxProcess(s, p)...))
			}
			return
		},
	},
	{
		ID: "linux-root-from-home", Area: model.RunningNow, Severity: Medium,
		Title: "A program runs as root from someone's home folder",
		Why:   "Root may do anything on the PC. Programs that run as root normally come from the system's own folders, which only root may change. One that runs from a home folder can be replaced by that user, or by anything running as that user.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, p := range once(s.Processes) {
				if p.User != "root" || !strings.HasPrefix(p.File.Path, "/home/") {
					continue
				}
				r.at(ProcessRef(p.PID))
				found = append(found, r.find(p.Name,
					"This program has full rights over the PC but its file lies in a home folder, where that user (and anything running as that user) can change it.",
					"If you started it with sudo on purpose, this is expected. Otherwise find out what started it. "+seeLinuxProcess+strconv.Itoa(int(p.PID)),
					aboutLinuxProcess(s, p)...))
			}
			return
		},
	},
	{
		ID: "linux-running-changed", Area: model.RunningNow, Severity: High,
		Title: "A running program no longer matches the package it came from",
		Why:   "apt records a checksum of every file a package installs. A program file that no longer matches was changed after it was installed: by hand, by a badly made patch, or by something hiding inside it.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, p := range once(s.Processes) {
				if !p.File.Package.Changed {
					continue
				}
				r.at(ProcessRef(p.PID))
				found = append(found, r.find(p.Name,
					"This program comes from the package "+p.File.Package.Name+", but its file differs from the one the package installed.",
					"Reinstall the package (sudo apt install --reinstall "+p.File.Package.Name+") and check the file again with: sudo dpkg --verify "+p.File.Package.Name,
					append(aboutLinuxProcess(s, p), Fact{"Package", p.File.Package.Name})...))
			}
			return
		},
	},
	{
		ID: "linux-running-local-snap", Area: model.RunningNow, Severity: Medium,
		Title: "A program runs from a snap installed without the Snap Store's signature",
		Why:   "Snaps from the Snap Store are signed by the store. A snap installed from a file with --dangerous skips that check, so nothing vouches for where it came from.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, p := range once(s.Processes) {
				if p.File.Package.Source != "local snap" {
					continue
				}
				r.at(ProcessRef(p.PID))
				found = append(found, r.find(p.Name,
					"It runs from the snap "+p.File.Package.Name+", which was installed from a file rather than from the Snap Store.",
					"If you built or downloaded this snap yourself on purpose, this is expected. Otherwise remove it (sudo snap remove "+p.File.Package.Name+") and install it from the store.",
					append(aboutLinuxProcess(s, p), Fact{"Snap", p.File.Package.Name})...))
			}
			return
		},
	},
	{
		ID: "linux-root-not-packaged", Area: model.RunningNow, Severity: Low,
		Title: "A program runs as root but did not come from a package",
		Why:   "Programs from apt or the Snap Store are checked when they are installed and kept up to date. One that runs as root from anywhere else was put there by hand, so only you know whether it should be there and whether it gets updates.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, p := range once(s.Processes) {
				if p.User != "root" || !p.File.Exists || p.File.Package.Source != "" || strings.HasPrefix(p.File.Path, "/home/") || inTemp(p.File.Path) {
					continue
				}
				r.at(ProcessRef(p.PID))
				found = append(found, r.find(p.Name,
					p.File.Path+" runs with full rights over the PC and belongs to no apt package or snap.",
					"If you installed it yourself (for example under /opt or /usr/local), keep it updated by hand. If you do not know it, find out what started it. "+seeLinuxProcess+strconv.Itoa(int(p.PID)),
					aboutLinuxProcess(s, p)...))
			}
			return
		},
	},
	{
		ID: "linux-preload", Area: model.StartsWithWindows, Severity: High,
		Title: "Every program loads an extra library first (/etc/ld.so.preload)",
		Why:   "A library named in /etc/ld.so.preload is loaded into every program that starts, before anything else. Hardly any normal system uses it, and it is a classic way for a rootkit to hide files and programs from everything else, including this look.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil {
				return
			}
			for _, lib := range s.Linux.Preload {
				r.at("preload:" + lib)
				found = append(found, r.find(lib,
					lib+" is loaded into every program on this PC before anything else runs.",
					"If you did not add it on purpose (some debugging and sandbox tools do), treat the PC as possibly compromised: check where the library came from with dpkg -S "+lib+" and get help before you rely on anything this PC shows.",
					Fact{"Library", lib}, Fact{"Set up in", "/etc/ld.so.preload"}))
			}
			return
		},
	},
	{
		ID: "linux-startup-download", Area: model.StartsWithWindows, Severity: High,
		Title: "Something that starts by itself downloads code and runs it",
		Why:   "A start-up command that fetches a script from the internet, or decodes hidden text, and hands it straight to a shell runs whatever that address serves today. Attackers use it to stay on a PC and change what they run at will.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, st := range linuxStarts(s) {
				if !downloadAndRun(st.Command) {
					continue
				}
				r.at(StartRef(st))
				found = append(found, r.find(st.Name,
					"Each time it runs, it fetches or decodes code and runs it at once: "+st.Command,
					"If you did not set this up, remove it from "+st.Source+" and find out how it got there. "+seeStartLinux,
					aboutStart(st)...))
			}
			return
		},
	},
	{
		ID: "linux-startup-temp", Area: model.StartsWithWindows, Severity: High,
		Title: "Something that starts by itself runs a program from a temporary folder",
		Why:   "Anyone on the PC may write to /tmp, /var/tmp and /dev/shm, and installed software never starts from there. A start-up entry pointing there is a common way to keep unwanted software running.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, st := range linuxStarts(s) {
				if !inTemp(st.Program.Path) {
					continue
				}
				r.at(StartRef(st))
				found = append(found, r.find(st.Name,
					"It runs "+st.Program.Path+", in a folder anyone may write to.",
					"If you did not set this up, switch it off and remove it ("+st.Source+"). "+seeStartLinux,
					aboutStart(st)...))
			}
			return
		},
	},
	{
		ID: "linux-startup-changed", Area: model.StartsWithWindows, Severity: High,
		Title: "Something that starts by itself runs a program changed since its package installed it",
		Why:   "apt records a checksum of every file a package installs. A start-up program that no longer matches was changed after it was installed.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, st := range linuxStarts(s) {
				if !st.Program.Package.Changed {
					continue
				}
				r.at(StartRef(st))
				found = append(found, r.find(st.Name,
					st.Program.Path+" comes from the package "+st.Program.Package.Name+" but differs from the file it installed.",
					"Reinstall it (sudo apt install --reinstall "+st.Program.Package.Name+") and check with: sudo dpkg --verify "+st.Program.Package.Name,
					aboutStart(st)...))
			}
			return
		},
	},
	{
		ID: "linux-startup-root-home", Area: model.StartsWithWindows, Severity: Medium,
		Title: "Something that starts as root runs a program from a home folder",
		Why:   "A program that root starts must only be changeable by root. One that lies in a person's home folder can be replaced by that person, or by anything that runs as them, and would then run with full rights at the next start.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, st := range linuxStarts(s) {
				if st.User != "root" || !st.Enabled || !strings.HasPrefix(st.Program.Path, "/home/") {
					continue
				}
				r.at(StartRef(st))
				found = append(found, r.find(st.Name,
					"It starts as root and runs "+st.Program.Path+", which the owner of that home folder can change.",
					"Move the program somewhere only root can write (such as /usr/local/bin or /opt, owned by root), or let it run as the person instead of root (User= in the unit).",
					aboutStart(st)...))
			}
			return
		},
	},
	{
		ID: "linux-startup-handmade", Area: model.StartsWithWindows, Severity: Low,
		Title: "Something was set up by hand to start as root",
		Why:   "Services and cron jobs installed by packages come with the system. One added by hand runs with full rights at every start, so it is worth knowing each one and who added it.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, st := range linuxStarts(s) {
				if st.System || !st.Enabled || st.User != "root" || (st.Kind != "systemd service" && st.Kind != "cron job") {
					continue
				}
				if downloadAndRun(st.Command) || inTemp(st.Program.Path) || strings.HasPrefix(st.Program.Path, "/home/") {
					continue // a sharper rule already speaks about it
				}
				r.at(StartRef(st))
				runs := "It runs " + orNone(st.Command) + " as root."
				if st.Unread {
					runs = "Its file can only be read as root, so what it runs, and as which account, is not known."
				}
				found = append(found, r.find(st.Name,
					st.Kind+" set up in "+st.Source+", which no package installed. "+runs,
					"If you or a tool you trust set it up, this is expected. "+seeStartLinux,
					aboutStart(st)...))
			}
			return
		},
	},
	{
		ID: "linux-firewall-off", Area: model.Protection, Severity: Medium,
		Title: "No firewall is switched on",
		Why:   "A firewall decides which connections other computers may open to this one. Without one, every program that waits on the network can be reached by anyone who can reach the PC.",
		Topic: "firewall",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || s.Linux.Protection.FirewallOn != model.No {
				return
			}
			p := s.Linux.Protection
			r.at("linux:firewall")
			what := "No firewall (ufw, firewalld or nftables) is set up."
			if p.Firewall != "" {
				what = p.Firewall + " is installed but switched off."
			}
			found = append(found, r.find("Firewall", what,
				"Switch on ufw, which blocks incoming connections unless you allow them: sudo ufw enable (allow what you need first, for example sudo ufw allow ssh).",
				Fact{"Firewall", orWord(p.Firewall, "none")}))
			return
		},
	},
	{
		ID: "linux-apparmor-off", Area: model.Protection, Severity: Medium,
		Title: "AppArmor is switched off",
		Why:   "AppArmor limits what each program may touch, so a program that is broken into cannot reach the rest of the system. Ubuntu relies on it and switches it on by default.",
		Topic: "apparmor",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || s.Linux.Protection.AppArmor != model.No {
				return
			}
			r.at("linux:apparmor")
			found = append(found, r.find("AppArmor", "The kernel reports AppArmor as off.",
				"Check that the kernel is not started with apparmor=0 (in /etc/default/grub), then: sudo systemctl enable --now apparmor"))
			return
		},
	},
	{
		ID: "linux-updates-off", Area: model.Protection, Severity: Medium,
		Title: "Security updates are not installed automatically",
		Why:   "Security holes in Linux and its programs are fixed every week. With automatic updates off, each fix waits until someone installs it by hand.",
		Topic: "updates",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || s.Linux.Protection.AutoUpdates != model.No {
				return
			}
			r.at("linux:updates")
			found = append(found, r.find("Automatic updates", "unattended-upgrades is missing or switched off.",
				"Switch it on: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"))
			return
		},
	},
	{
		ID: "linux-updates-stale", Area: model.Protection, Severity: Medium,
		Title: "The list of updates has not been refreshed for two weeks",
		Why:   "apt can only install fixes it knows about. When it has not checked for updates in a long time, known holes stay open however updates are set.",
		Topic: "updates",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || s.Linux.Protection.LastUpdateCheck.IsZero() {
				return
			}
			days := int(s.Taken.Sub(s.Linux.Protection.LastUpdateCheck).Hours() / 24)
			if days < 14 {
				return
			}
			r.at("linux:updates-check")
			found = append(found, r.find("Update check", "apt last checked for updates "+strconv.Itoa(days)+" days ago.",
				"Run: sudo apt update && sudo apt upgrade. If it fails, the error says why the automatic check stopped (often a broken source in /etc/apt/sources.list.d)."))
			return
		},
	},
	{
		ID: "linux-reboot-needed", Area: model.Protection, Severity: Low,
		Title: "Updates are waiting for a restart",
		Why:   "Fixes to the kernel and to core libraries only take effect after a restart. Until then the old, vulnerable versions keep running.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || !s.Linux.Protection.RebootNeeded {
				return
			}
			r.at("linux:reboot")
			found = append(found, r.find("Restart needed", "Linux says a restart is needed to finish updates.",
				"Restart the PC when it suits you.", Fact{"For", strings.Join(s.Linux.Protection.RebootFor, ", ")}))
			return
		},
	},
	{
		ID: "linux-disk-unencrypted", Area: model.Protection, Severity: Low,
		Title: "The system disk is not encrypted",
		Why:   "Without disk encryption, anyone who takes the disk, or the whole PC, can read everything on it from another computer. Encryption matters most for laptops and anything that leaves the house.",
		Topic: "encryption",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || s.Linux.Protection.SystemEncrypted != model.No {
				return
			}
			r.at("linux:encryption")
			found = append(found, r.find("Disk encryption", s.Linux.Protection.SystemDevice+", which holds the system, is not encrypted.",
				"Linux can only encrypt the system disk when it is installed (choose \"Encrypt the new installation\"). For data, an encrypted home folder or an encrypted second disk works without reinstalling.",
				Fact{"System disk", s.Linux.Protection.SystemDevice}))
			return
		},
	},
	{
		ID: "linux-listens-network", Area: model.Connections, Severity: Low,
		Title: "A program waits for connections from other computers",
		Why:   "A program that waits on the network can be reached by others on the same network, or from the internet if the router lets them in. Each one is a door; it is worth knowing which are open.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			// One finding per program, with all its ports: a server waiting
			// on IPv4 and IPv6, or on many ports, is still one door to look at.
			type door struct {
				name, path string
				ports      []string
				short      int // UDP sockets on short-lived ports
				reach      model.Reach
			}
			var order []string
			doors := map[string]*door{}
			seen := map[string]bool{}
			for _, c := range s.Connections {
				if !c.Listening || c.Reach == model.ThisPC {
					continue
				}
				key := c.File.Path
				if c.Process == "" {
					key = "" // programs of other accounts are named only with root
				}
				d := doors[key]
				if d == nil {
					d = &door{name: c.Process, path: c.File.Path}
					doors[key] = d
					order = append(order, key)
				}
				port := c.Protocol + " " + strconv.Itoa(c.LocalPort)
				if c.ShortLivedUDP() {
					if !seen[key+"|"+port] {
						seen[key+"|"+port] = true
						d.short++
					}
					continue
				}
				if !seen[key+"|"+port] {
					seen[key+"|"+port] = true
					d.ports = append(d.ports, port)
				}
				d.reach = max(d.reach, c.Reach)
			}
			for _, key := range order {
				d := doors[key]
				if len(d.ports) == 0 {
					continue // only sockets for sending: no door
				}
				sort.Strings(d.ports)
				ports := strings.Join(d.ports, ", ")
				if d.short > 0 {
					ports += " (and " + count(d.short, "short-lived UDP socket", "short-lived UDP sockets") + " for sending)"
				}
				reach := map[model.Reach]string{model.LocalNetwork: "other devices on the local network", model.Internet: "computers on the internet"}[d.reach]
				r.at(ListenRef(d.path))
				if key == "" {
					found = append(found, r.find("Programs of other accounts",
						fmt.Sprintf("Programs of other accounts (often root's services) wait on %s, so %s can reach them, as far as the firewall lets them. LazaScope can name them only when it runs as root.", count(len(d.ports), "port", "ports"), reach),
						"See which programs they are with: sudo ss -tulpn. Close what you do not use from other computers, or block it with the firewall.",
						Fact{"Ports", ports}))
					continue
				}
				first := strings.Fields(d.ports[0])
				found = append(found, r.find(d.name,
					fmt.Sprintf("%s waits for connections on %s, so %s can reach it, as far as the firewall lets them.", d.name, ports, reach),
					"If you do not use this from other computers, set the program to listen on 127.0.0.1 only, or block the port with the firewall (for example sudo ufw deny "+first[len(first)-1]+").",
					Fact{"Program", d.name}, Fact{"File", d.path}, Fact{"Ports", ports}))
			}
			return
		},
	},
	{
		ID: "linux-disk-full", Area: model.Health, Severity: Medium,
		Title: "A disk is almost full",
		Why:   "When the system disk fills up, updates fail, programs lose what they were saving, and the desktop can refuse to start. Linux keeps a little room for root, so ordinary programs run out first.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			for _, d := range s.Condition.Drives {
				if d.Size == 0 || d.Free*10 >= d.Size {
					continue
				}
				r.at("drive:" + d.Letter)
				f := r.find(d.Letter,
					fmt.Sprintf("%s has %s free of %s (%d%%).", d.Letter, Size(d.Free), Size(d.Size), d.Free*100/d.Size),
					"Find what is large with: sudo du -xh --max-depth=2 "+d.Letter+" | sort -h | tail. Old snaps, journal logs (sudo journalctl --vacuum-size=500M), caches and downloaded models are usual suspects.",
					Fact{"Mounted at", d.Letter}, Fact{"Free", Size(d.Free)}, Fact{"Size", Size(d.Size)})
				if d.Free*20 < d.Size {
					f.Severity = High
				}
				found = append(found, f)
			}
			return
		},
	},
}

func orNone(cmd string) string {
	if cmd == "" {
		return "no command it names"
	}
	return cmd
}

func orWord(value, none string) string {
	if value == "" {
		return none
	}
	return value
}
