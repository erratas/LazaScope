package rules

import (
	"fmt"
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
	all := append([]Rule(nil), linuxRules...)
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
	add("Command", p.Command)
	add("Runs as", p.User)
	if !p.Started.IsZero() {
		add("Running since", p.Started.Format("2 January 2006 at 15:04"))
	}
	return facts
}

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
		ID: "linux-listens-network", Area: model.Connections, Severity: Low,
		Title: "A program waits for connections from other computers",
		Why:   "A program that waits on the network can be reached by others on the same network, or from the internet if the router lets them in. Each one is a door; it is worth knowing which are open.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			seen := map[string]bool{}
			for _, c := range s.Connections {
				if !c.Listening || c.Reach == model.ThisPC {
					continue
				}
				key := c.Protocol + strconv.Itoa(c.LocalPort) + c.Process
				if seen[key] {
					continue
				}
				seen[key] = true
				who := c.Process
				if who == "" {
					who = "A program LazaScope may not name without root"
				}
				r.at("listen:" + key)
				found = append(found, r.find(fmt.Sprintf("%s on %s port %d", who, c.Protocol, c.LocalPort),
					fmt.Sprintf("It waits for connections on %s, so %s can reach it, as far as the firewall lets them.", c.Local, map[model.Reach]string{model.LocalNetwork: "other devices on the local network", model.Internet: "computers on the internet"}[c.Reach]),
					"If you do not use this from other computers, close it in the program's settings, or block the port with the firewall (sudo ufw deny "+strconv.Itoa(c.LocalPort)+").",
					Fact{"Program", who}, Fact{"Listens on", c.Local}, Fact{"Protocol", c.Protocol}))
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
