package model

import "time"

// Linux is what a look at a Linux PC reads beyond the shared lists.
type Linux struct {
	Startup      []LinuxStart
	Preload      []string // the lines of /etc/ld.so.preload, which every program loads first
	Protection   LinuxProtection
	Accounts     LinuxAccounts
	Boots        []Boot         // starts of the PC, newest first, from the kernel log
	Kernel       []KernelEvent  // what the kernel logged about disks, hardware, memory and graphics, newest first; the newest of each kind
	KernelCounts map[string]int // how many of each kind were logged in all
	KernelRead   bool           // the kernel log could be read
}

// LinuxStart is one thing Linux starts without being asked.
type LinuxStart struct {
	Kind    string // "systemd service", "systemd timer", "user service", "cron job", "autostart entry", "shell profile", "kernel module", "udev rule"
	Name    string
	Source  string // the file that sets it up
	Command string
	Program File   // the program the command runs, when it names one
	User    string // the account it runs as
	Enabled bool
	System  bool    // its file was installed by a package, not added by hand
	From    Package // the package its file came from
	Unread  bool    // its file can only be read as root, so what it runs is not known
}

// LinuxProtection is how a Linux PC is protected.
type LinuxProtection struct {
	Firewall        string // "ufw", "nftables", "firewalld" or ""
	FirewallOn      Answer
	FirewallNote    string
	AppArmor        Answer
	AppArmorFiles   int // profiles in /etc/apparmor.d
	SystemEncrypted Answer
	SystemDevice    string
	AutoUpdates     Answer
	LastUpdateCheck time.Time
	LastUpgrade     time.Time // the last time apt installed or upgraded anything
	RebootNeeded    bool
	RebootFor       []string // the packages that asked for it
	Antivirus       string   // "" when none is installed
	AntivirusOn     Answer
	SignaturesDate  time.Time
	SecureBoot      Answer
}

// LinuxAccounts is who can get into a Linux PC.
type LinuxAccounts struct {
	Admins       []string // members of sudo, admin and wheel
	Root         []string // every account with user id 0
	People       []string // accounts with a login shell and an ordinary user id
	SudoRules    []SudoRule
	SudoUnread   []string // sudoers files only root may read
	SSHRunning   bool
	SSHPassword  Answer // password sign-in allowed
	SSHRoot      string // the PermitRootLogin setting, as written
	SSHKeys      []AuthorizedKeys
	Remote       []RemoteTool
	Logins       []Login // newest first
	LoginsRead   bool
	FailedRead   bool // the record of failed sign-ins could be read
	Failed       int  // failed sign-ins in that record
	FailedRecent []Login
}

// SudoRule is a line of a sudoers file that lets someone become root.
type SudoRule struct {
	File, Line string
	NoPassword bool
}

// AuthorizedKeys is a user's list of SSH keys that may sign in as them.
type AuthorizedKeys struct {
	User     string
	Keys     int
	Readable bool
}

// RemoteTool is a program that lets someone use or reach the PC from elsewhere.
type RemoteTool struct {
	Name, What string
	Running    bool
	Ports      []int
	// Guessed: the program belongs to another account, so its ports were
	// taken from sockets on its usual port that no visible program owns.
	Guessed bool
	// PortsUnknown: it belongs to another account and nothing waits on its
	// usual port that LazaScope can see; only root could tell.
	PortsUnknown bool
	ShortLived   int // UDP sockets on short-lived ports, which programs open to send, not to be reached
}

// ShortLivedUDP reports whether a waiting UDP socket is on a port from
// Linux's short-lived range (32768-60999 by default). Programs open those
// to send queries, such as for printers and phones on the network; they
// are not doors anyone is meant to knock on.
func (c Connection) ShortLivedUDP() bool {
	return c.Protocol == "UDP" && c.LocalPort >= 32768 && c.LocalPort <= 60999
}

// Login is one sign-in from the login records.
type Login struct {
	When       time.Time
	User, From string
	Terminal   string
}

// Boot is one start of the PC and whether the one before it ended cleanly.
type Boot struct {
	When        time.Time
	Kernel      string
	CleanBefore Answer // the PC was shut down properly before this start
}

// KernelEvent is something the kernel logged that matters for the PC's health.
type KernelEvent struct {
	When time.Time
	Kind string // "disk error", "hardware error", "out of memory", "graphics reset", "kernel fault"
	Text string
}
