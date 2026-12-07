//go:build linux

package netconn

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"

	"lazascope/internal/model"
)

// Linux keeps its connection tables as text in /proc/net. Each socket has
// an inode number; the program holding it is found by the socket links
// under /proc/<pid>/fd, which only root may read for other accounts.

// state turns a TCP state number from /proc/net/tcp into words, as on Windows.
func state(hexState string) (words string, listening bool) {
	switch hexState {
	case "0A":
		return "Waiting for connections", true
	case "01":
		return "Connected", false
	case "02", "03":
		return "Connecting", false
	}
	return "Closing", false
}

// address turns a /proc/net address and port, such as 0100007F:1F90, into
// text and a number. The address is stored in the machine's byte order, one
// 32-bit word at a time.
func address(field string) (string, int) {
	host, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return "", 0
	}
	port, _ := strconv.ParseUint(portHex, 16, 16)
	raw, err := hex.DecodeString(host)
	if err != nil {
		return "", int(port)
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		word := binary.LittleEndian.Uint32(raw[i:])
		binary.BigEndian.PutUint32(raw[i:], word)
	}
	switch len(raw) {
	case 4:
		return netip.AddrFrom4([4]byte(raw)).String(), int(port)
	case 16:
		return netip.AddrFrom16([16]byte(raw)).Unmap().String(), int(port)
	}
	return "", int(port)
}

// owners maps each socket inode to the program holding it.
func owners() (map[string]uint32, int) {
	found := map[string]uint32{}
	denied := 0
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		fds, err := os.ReadDir("/proc/" + e.Name() + "/fd")
		if err != nil {
			denied++
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink("/proc/" + e.Name() + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(link, "socket:["); ok {
				found[strings.TrimSuffix(inode, "]")] = uint32(pid)
			}
		}
	}
	return found, denied
}

// Collect lists the connections and the waiting ports. The process names
// and files are filled in afterwards, from the list of running programs.
func Collect() ([]model.Connection, []model.Gap) {
	held, denied := owners()
	var list []model.Connection
	read := 0
	for _, table := range []struct{ file, protocol string }{
		{"/proc/net/tcp", "TCP"}, {"/proc/net/tcp6", "TCP"}, {"/proc/net/udp", "UDP"}, {"/proc/net/udp6", "UDP"},
	} {
		f, err := os.Open(table.file)
		if err != nil {
			continue
		}
		read++
		scan := bufio.NewScanner(f)
		scan.Scan() // the heading
		for scan.Scan() {
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
			fields := strings.Fields(scan.Text())
			if len(fields) < 10 {
				continue
			}
			c := model.Connection{Protocol: table.protocol, PID: held[fields[9]]}
			c.Local, c.LocalPort = address(fields[1])
			if table.protocol == "UDP" {
				remote, _ := address(fields[2])
				if remote != "0.0.0.0" && remote != "::" && fields[3] == "01" {
					// a UDP socket fixed to one far end: a connection in all but name
					c.Remote, c.RemotePort = address(fields[2])
					c.State, c.Reach = "Connected", Reach(c.Remote)
				} else {
					c.State, c.Listening, c.Reach = "Open to receive", true, Listens(c.Local)
				}
			} else {
				c.State, c.Listening = state(fields[3])
				if c.Listening {
					c.Reach = Listens(c.Local)
				} else {
					c.Remote, c.RemotePort = address(fields[2])
					c.Reach = Reach(c.Remote)
				}
			}
			list = append(list, c)
		}
		f.Close()
	}
	var gaps []model.Gap
	if read < 4 {
		gaps = append(gaps, model.Gap{Area: model.Connections, What: "Part of the table of network connections could not be read from /proc/net."})
	}
	unowned := 0
	for _, c := range list {
		if c.PID == 0 {
			unowned++
		}
	}
	if unowned > 0 && denied > 0 && os.Geteuid() != 0 {
		gaps = append(gaps, model.Gap{Area: model.Connections, What: strconv.Itoa(unowned) + " connections and ports belong to programs of other accounts, which only root may name."})
	}
	// Connections out to the internet first, then the waiting ports.
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Listening != b.Listening {
			return !a.Listening
		}
		return a.Reach > b.Reach
	})
	return list, gaps
}
