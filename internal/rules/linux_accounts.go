package rules

import (
	"strconv"
	"strings"

	"lazascope/internal/model"
)

// listensOutside reports whether a remote tool waits for connections that
// can come from other computers.
func listensOutside(a model.LinuxAccounts, name string) (model.RemoteTool, bool) {
	for _, t := range a.Remote {
		if t.Name == name {
			return t, len(t.Ports) > 0
		}
	}
	return model.RemoteTool{}, false
}

// guessFact says when a tool's ports are its usual ones rather than seen.
func guessFact(t model.RemoteTool) Fact {
	if !t.Guessed {
		return Fact{}
	}
	return Fact{"How the port is known", "It is the program's usual port. The program belongs to another account, so only root can confirm the socket is its own."}
}

func ports(list []int) string {
	var words []string
	for _, p := range list {
		words = append(words, strconv.Itoa(p))
	}
	return strings.Join(words, ", ")
}

// linuxAccountRules are about who can get into a Linux PC.
var linuxAccountRules = []Rule{
	{
		ID: "linux-extra-root", Area: model.Accounts, Severity: High,
		Title: "A second account has full root power",
		Why:   "Linux gives every right to the account with user id 0, which is root. An extra account with id 0 is a second, hidden key to the whole PC, and adding one is an old way to keep a way back in.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil {
				return
			}
			for _, name := range s.Linux.Accounts.Root {
				if name == "root" {
					continue
				}
				r.at("linux:root")
				found = append(found, r.find(name,
					"The account "+name+" has user id 0, so it is root under another name.",
					"Unless you made this account on purpose, remove it (sudo userdel "+name+") and find out who added it: look at /var/log/auth.log around the time /etc/passwd changed.",
					Fact{"Account", name}, Fact{"User id", "0"}))
			}
			return
		},
	},
	{
		ID: "linux-ssh-password", Area: model.Accounts, Severity: Medium,
		Title: "SSH lets people sign in with a password",
		Why:   "Computers on the internet try common passwords against SSH all day. With password sign-in on, one weak or reused password is enough to get in; with keys only, guessing is useless.",
		Topic: "ssh",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil {
				return
			}
			a := s.Linux.Accounts
			t, outside := listensOutside(a, "sshd")
			if !a.SSHRunning || !outside || a.SSHPassword != model.Yes {
				return
			}
			r.at("linux:ssh")
			found = append(found, r.find("SSH server",
				"The SSH server runs, can be reached from other computers (port "+ports(t.Ports)+"), and accepts passwords.",
				"Sign in with a key instead: copy your key with ssh-copy-id, check that it works, then set PasswordAuthentication no in a file in /etc/ssh/sshd_config.d/ and restart ssh.",
				Fact{"Ports", ports(t.Ports)}, Fact{"PasswordAuthentication", "yes"}, guessFact(t)))
			return
		},
	},
	{
		ID: "linux-ssh-root", Area: model.Accounts, Severity: Medium,
		Title: "SSH lets root sign in with a password",
		Why:   "Every attacker knows the account name root. Letting it sign in over SSH with a password leaves only the password between them and the whole PC.",
		Topic: "ssh",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil {
				return
			}
			a := s.Linux.Accounts
			if _, outside := listensOutside(a, "sshd"); !a.SSHRunning || !outside || a.SSHRoot != "yes" {
				return
			}
			r.at("linux:ssh")
			found = append(found, r.find("SSH server",
				"PermitRootLogin is set to yes.",
				"Set PermitRootLogin no (or prohibit-password, to allow keys only) in a file in /etc/ssh/sshd_config.d/ and restart ssh. Use your own account and sudo instead.",
				Fact{"PermitRootLogin", a.SSHRoot}))
			return
		},
	},
	{
		ID: "linux-sudo-nopassword", Area: model.Accounts, Severity: Low,
		Title: "A sudo rule runs commands as root without a password",
		Why:   "A NOPASSWD rule lets any program running as that account use root without asking. For one fixed command that is often fine; for every command it means anything you run can take over the PC silently.",
		Topic: "sudo",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil {
				return
			}
			for _, rule := range s.Linux.Accounts.SudoRules {
				if !rule.NoPassword {
					continue
				}
				r.at("linux:sudo")
				f := r.find(rule.File, "This rule gives root without a password: "+rule.Line,
					"Check that the rule names only the commands that need it, by their full path. Edit it with sudo visudo -f "+rule.File+".",
					Fact{"File", rule.File}, Fact{"Rule", rule.Line})
				_, commands, _ := strings.Cut(rule.Line, "NOPASSWD:")
				if strings.TrimSpace(commands) == "ALL" {
					f.Severity = Medium
					f.Reason = "This rule lets the account run every command as root without a password: " + rule.Line
				}
				found = append(found, f)
			}
			return
		},
	},
	{
		ID: "linux-remote-tool", Area: model.Accounts, Severity: Low,
		Title: "A remote-access program waits for connections",
		Why:   "Remote-access programs let someone use the PC from elsewhere. That is what they are for, so they are fine when you set them up; one you did not set up is a way in for someone else.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil {
				return
			}
			for _, t := range s.Linux.Accounts.Remote {
				if t.Name == "sshd" || len(t.Ports) == 0 {
					continue
				}
				r.at("linux:remote:" + t.Name)
				found = append(found, r.find(t.Name,
					t.What+" runs and waits for connections from other computers on port "+ports(t.Ports)+".",
					"If you use it, make sure only you can sign in (a strong password or keys, and ideally only through your private network). If you do not, stop it and switch it off: sudo systemctl disable --now <its service>.",
					Fact{"Program", t.Name}, Fact{"What it is", t.What}, Fact{"Ports", ports(t.Ports)}, guessFact(t)))
			}
			return
		},
	},
	{
		ID: "linux-failed-logins", Area: model.Accounts, Severity: Medium,
		Title: "Many failed sign-in attempts",
		Why:   "A run of failed sign-ins usually means someone is guessing passwords, most often against SSH from the internet.",
		check: func(s *model.Snapshot, r *Rule) (found []Finding) {
			if s.Linux == nil || !s.Linux.Accounts.FailedRead {
				return
			}
			recent := 0
			for _, l := range s.Linux.Accounts.FailedRecent {
				if s.Taken.Sub(l.When).Hours() < 24*7 {
					recent++
				}
			}
			if recent < 10 {
				return
			}
			r.at("linux:logins")
			found = append(found, r.find("Sign-ins",
				"At least "+strconv.Itoa(recent)+" failed sign-ins in the last week ("+strconv.Itoa(s.Linux.Accounts.Failed)+" in the record).",
				"See where they come from with sudo lastb. If they come over SSH, switch SSH to keys only, or let only your private network reach it.",
				Fact{"Failed in the record", strconv.Itoa(s.Linux.Accounts.Failed)}))
			return
		},
	},
}
