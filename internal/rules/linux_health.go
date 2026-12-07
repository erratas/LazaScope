package rules

import (
	"strconv"
	"strings"

	"lazascope/internal/model"
)

// kernelTrouble is one kind of kernel message a rule speaks about.
type kernelTrouble struct {
	id, kind, title, why, advice string
	severity                     Severity
}

var kernelTroubles = []kernelTrouble{
	{"linux-disk-errors", "disk error", "A disk reported read or write errors", "When the kernel cannot read or write a disk, data on it may be damaged and the disk may be failing. Errors on a disk get worse, not better.",
		"Back up what matters on that disk now. Then check its health: sudo smartctl -a /dev/<disk> (package smartmontools). Loose cables and USB drives pulled out while in use cause errors too.", High},
	{"linux-hardware-errors", "hardware error", "The hardware reported errors", "The processor, memory or a PCIe device told the kernel something went wrong. Now and then can be chance; repeated errors point to failing or overheating hardware.",
		"Note when they happen. Test the memory (memtest86+ from the boot menu), check temperatures, and see whether the errors name one device.", Medium},
	{"linux-out-of-memory", "out of memory", "Memory ran out and Linux stopped programs", "When memory and swap are full, the kernel stops the program it judges biggest so the PC does not freeze. Whatever that program was doing is lost.",
		"See which programs were stopped (below). Run fewer large programs at once, give large models less memory, or add swap or RAM.", Medium},
	{"linux-graphics-resets", "graphics reset", "The graphics chip stopped and had to be reset", "The graphics driver found the graphics chip no longer responding and reset it. Everything in its memory is lost, so programs using it (the desktop, games, AI models running on it) may crash or show garbage.",
		"Install pending updates (new kernels and firmware fix many of these). If it keeps happening under one workload, that workload is likely the trigger: lower its memory use or settings.", Medium},
	{"linux-kernel-faults", "kernel fault", "The kernel hit an internal fault", "A fault inside the kernel or a driver (a bug, a lock-up, a task stuck for minutes). The PC may carry on, but parts of it can be left not working until a restart.",
		"Install pending updates and restart. If the same fault keeps coming back, it names the driver involved; report it with the lines below.", Medium},
}

// devices names the disks a set of disk-error lines are about.
func devices(events []model.KernelEvent) string {
	seen := map[string]bool{}
	var list []string
	for _, e := range events {
		for _, marker := range []string{"dev ", "on dev "} {
			if _, rest, ok := strings.Cut(e.Text, marker); ok {
				dev := strings.Trim(strings.Fields(rest + " ?")[0], ",:()")
				if dev != "?" && !seen[dev] {
					seen[dev] = true
					list = append(list, dev)
				}
				break
			}
		}
	}
	return strings.Join(list, ", ")
}

func kernelRules() []Rule {
	var out []Rule
	for _, k := range kernelTroubles {
		out = append(out, Rule{
			ID: k.id, Area: model.Health, Severity: k.severity, Title: k.title, Why: k.why,
			check: func(s *model.Snapshot, r *Rule) (found []Finding) {
				if s.Linux == nil || s.Linux.KernelCounts[k.kind] == 0 {
					return
				}
				var mine []model.KernelEvent
				for _, e := range s.Linux.Kernel {
					if e.Kind == k.kind {
						mine = append(mine, e)
					}
				}
				n := s.Linux.KernelCounts[k.kind]
				what := count(n, "time", "times") + " in the kernel log"
				facts := []Fact{{"How often", strconv.Itoa(n)}}
				if len(mine) > 0 {
					what += ", the latest on " + mine[0].When.Format("2 January at 15:04")
					facts = append(facts, Fact{"Latest", mine[0].Text}, Fact{"First kept", mine[len(mine)-1].When.Format("2 January 2006 at 15:04")})
				}
				switch k.kind {
				case "disk error":
					facts = append(facts, Fact{"Disks", devices(mine)})
				case "out of memory":
					seen := map[string]bool{}
					var names []string
					for _, e := range mine {
						_, rest, _ := strings.Cut(e.Text, "stopped ")
						name, _, _ := strings.Cut(rest, " (")
						if name != "" && !seen[name] && len(names) < 10 {
							seen[name] = true
							names = append(names, name)
						}
					}
					facts = append(facts, Fact{"Programs stopped", strings.Join(names, ", ")})
				}
				r.at("linux:kernel:" + k.kind)
				found = append(found, r.find("Kernel log", what+".", k.advice, facts...))
				return
			},
		})
	}
	return out
}

var linuxHealthRules = append(kernelRules(), Rule{
	ID: "linux-sudden-stops", Area: model.Health, Severity: Low,
	Title: "The PC stopped without shutting down",
	Why:   "A start with no proper shutdown before it means the PC froze, crashed, was switched off at the button, or lost power. Open files may not have been saved.",
	check: func(s *model.Snapshot, r *Rule) (found []Finding) {
		if s.Linux == nil {
			return
		}
		var when []string
		for _, b := range s.Linux.Boots {
			if b.CleanBefore == model.No {
				when = append(when, b.When.Format("2 January at 15:04"))
			}
		}
		if len(when) == 0 {
			return
		}
		r.at("linux:stops")
		f := r.find("Starts", count(len(when), "start came", "starts came")+" after the PC stopped without shutting down: "+strings.Join(when, "; ")+".",
			"If you did not hold the power button or lose power, look in the kernel log for what happened just before (graphics resets and memory running out are common causes on this kind of PC).",
			Fact{"Starts after a sudden stop", strings.Join(when, "; ")})
		if len(when) >= 3 {
			f.Severity = Medium
		}
		found = append(found, f)
		return
	},
})
