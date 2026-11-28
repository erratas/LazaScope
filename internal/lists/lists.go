// Package lists holds what LazaScope knows by name: the file names of
// mining programs, the folders where wallets keep their files, the numbers
// of the real wallet extensions, the words that attackers' commands and
// scripts use, the remote-control programs, the 2,048 recovery words, and
// the made-up pieces of the --demo PC.
//
// A program that looks for these things has to carry them, and a file that
// carries them looks, to an antivirus program that judges a file by the
// text in it, like the things themselves. Version 1.0.1 was reported as a
// coin miner and as a password stealer for that reason alone. So the lists
// are kept out of the programs' readable text.
//
// Nothing is hidden by this, and nothing is scrambled:
//
//   - Each list is a text file in the plain folder, written to be read and
//     changed by hand.
//   - packed.bin holds those same files pressed together with zlib, the
//     method ZIP files use. It has no key and no password.
//   - The programs carry packed.bin and open it the first time a list is
//     asked for.
//   - A test fails if packed.bin and the plain folder ever differ, the tool
//     in tools/lists packs and unpacks, and "lazascope-cli lists" prints
//     what a built program carries.
//
// LazaScope's own code is never packed: every Windows function it calls
// can still be read from the programs as before.
//
// # How a list is written
//
// A list is read line by line. A line that starts with # is a note for the
// reader, and an empty line means nothing. Every other line is one entry,
// with the spaces at its ends taken off. An entry that has to begin or end
// with a space is written between double quotes, which are taken off:
// "iex " ends with a space. Nothing between the quotes has a meaning of
// its own, so a backslash there is a backslash.
//
// In a list of rows, the parts of a row stand between upright bars:
// Exodus | appdata | Exodus\exodus.wallet. In a list with groups, a line
// that starts with "= " names a group, and the entries up to the next such
// line are its own. In a list of named values, each line is a name, a
// colon and the value. A part of a row, an entry of a group and a named
// value can be written between double quotes too.
package lists

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed packed.bin
var packed []byte

// files opens packed.bin, once.
var files = sync.OnceValue(func() map[string]string {
	out, err := Unpack(packed)
	if err != nil {
		panic("lazascope: its packed lists cannot be read: " + err.Error())
	}
	return out
})

// Text returns a list as it is written, notes and all. It stops the program
// if there is no list of that name: a test reads every use, so a built
// program never asks for one that is missing.
func Text(name string) string {
	text, ok := files()[name]
	if !ok {
		panic("lazascope: there is no list named " + name)
	}
	return text
}

// Names returns the names of the lists, in the order of the alphabet.
func Names() []string {
	var names []string
	for name := range files() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

var (
	read    sync.Mutex
	written = map[string][]string{} // each list's lines as written, without its notes and empty lines
	lines   = map[string][]string{} // each list's entries
)

// writtenLines returns the lines of a list as they are written, with the
// spaces at their ends taken off, and without the notes and the empty
// lines. The caller holds the lock.
func writtenLines(name string) []string {
	if have, ok := written[name]; ok {
		return have
	}
	out := meaningful(Text(name))
	written[name] = out
	return out
}

// asWritten returns the lines of a list as they are written. The same
// slice is handed to every caller, so it is for reading only.
func asWritten(name string) []string {
	read.Lock()
	defer read.Unlock()
	return writtenLines(name)
}

// meaningful returns the lines of a text that are not notes and not empty,
// with the spaces at their ends taken off.
func meaningful(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// Lines returns the entries of a list. The same slice is handed to every
// caller, so it is for reading only.
func Lines(name string) []string {
	read.Lock()
	defer read.Unlock()
	if have, ok := lines[name]; ok {
		return have
	}
	var entries []string
	for _, line := range writtenLines(name) {
		entries = append(entries, Unquote(line))
	}
	lines[name] = entries
	return entries
}

// Entries returns the entries in a list's text: its lines, without the
// notes and the empty ones.
func Entries(text string) []string {
	var out []string
	for _, line := range meaningful(text) {
		out = append(out, Unquote(line))
	}
	return out
}

// Unquote takes the double quotes off an entry that is written between
// them, and leaves any other as it is. What stands between the quotes is
// taken as it is written: no letter there has a meaning of its own.
func Unquote(entry string) string {
	if quoted(entry) {
		return entry[1 : len(entry)-1]
	}
	return entry
}

// quoted reports whether an entry is written between double quotes.
func quoted(entry string) bool {
	return len(entry) >= 2 && entry[0] == '"' && entry[len(entry)-1] == '"'
}

// Quote writes an entry so that it is read back the same: between double
// quotes when it begins or ends with a space, or would otherwise be read
// as a note, as a group's name or as an entry between quotes. An entry
// cannot hold a line break.
func Quote(entry string) string {
	if entry == "" || entry != strings.TrimSpace(entry) || strings.HasPrefix(entry, "#") || strings.HasPrefix(entry, "=") || quoted(entry) {
		return `"` + entry + `"`
	}
	return entry
}

// Set returns the entries of a list as a set, for looking a name up.
func Set(name string) map[string]bool {
	out := map[string]bool{}
	for _, entry := range Lines(name) {
		out[entry] = true
	}
	return out
}

// Rows returns the entries of a list of rows, each cut into its parts at
// the upright bars, with the spaces around each part taken off. Every row
// has to have that many parts: a list written wrongly stops the program,
// and the tests, with words that say which row. A part cannot hold an
// upright bar.
func Rows(name string, parts int) [][]string {
	var out [][]string
	for _, line := range asWritten(name) {
		row := strings.Split(line, "|")
		if len(row) != parts {
			panic("lazascope: a row of the list " + name + " should have " + strconv.Itoa(parts) + " parts: " + line)
		}
		for i, part := range row {
			row[i] = Unquote(strings.TrimSpace(part))
		}
		out = append(out, row)
	}
	return out
}

// Items returns the names written on one line with commas between them.
func Items(line string) []string {
	var out []string
	for _, item := range strings.Split(line, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// Group is a named run of entries inside a list.
type Group struct {
	Name    string
	Entries []string
}

// Groups returns the groups of a list, in the order they are written. An
// entry before the first group's name belongs to a group with no name. An
// entry that itself begins with "= " is written between double quotes.
func Groups(name string) []Group {
	var out []Group
	for _, line := range asWritten(name) {
		if rest, ok := strings.CutPrefix(line, "= "); ok {
			out = append(out, Group{Name: strings.TrimSpace(rest)})
			continue
		}
		if len(out) == 0 {
			out = append(out, Group{})
		}
		out[len(out)-1].Entries = append(out[len(out)-1].Entries, Unquote(line))
	}
	return out
}

// Pair is one entry of a list of named values, written as "name: value".
type Pair struct{ Name, Value string }

// Pairs returns the entries of a list of named values, in the order they
// are written. A value that begins or ends with a space is written between
// double quotes.
func Pairs(name string) []Pair {
	var out []Pair
	for _, line := range asWritten(name) {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, `"`) {
			panic("lazascope: the list " + name + " has an entry with no name: " + line)
		}
		out = append(out, Pair{strings.TrimSpace(key), Unquote(strings.TrimSpace(value))})
	}
	return out
}

// Named returns the entries of a list of named values, by name.
func Named(name string) map[string]string {
	out := map[string]string{}
	for _, pair := range Pairs(name) {
		out[pair.Name] = pair.Value
	}
	return out
}

// mark begins every packed file, so that one can be told from anything else.
const mark = "LZL1"

// most is the most that a packed file may unpack to: all its lists and
// their names together.
const most = 16 << 20

// Pack presses lists together into the form the programs carry: the mark,
// then a zlib stream of each list's name and text, in the order of the
// alphabet. The same lists always pack to the same bytes with the same
// version of Go.
func Pack(lists map[string]string) ([]byte, error) {
	var names []string
	for name := range lists {
		if name == "" {
			return nil, errors.New("a list has no name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var out bytes.Buffer
	out.WriteString(mark)
	press, err := zlib.NewWriterLevel(&out, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	var size [binary.MaxVarintLen64]byte
	for _, name := range names {
		for _, part := range []string{name, lists[name]} {
			press.Write(size[:binary.PutUvarint(size[:], uint64(len(part)))])
			io.WriteString(press, part)
		}
	}
	if err := press.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Unpack opens what Pack made.
func Unpack(data []byte) (map[string]string, error) {
	if len(data) < len(mark) || string(data[:len(mark)]) != mark {
		return nil, errors.New("it does not begin with the mark of LazaScope's packed lists")
	}
	open, err := zlib.NewReader(bytes.NewReader(data[len(mark):]))
	if err != nil {
		return nil, err
	}
	defer open.Close()
	plain, err := io.ReadAll(io.LimitReader(open, most+1))
	if err != nil {
		return nil, err
	}
	if len(plain) > most {
		return nil, errors.New("it is larger than any set of lists")
	}
	out := map[string]string{}
	next := func() (string, error) {
		size, n := binary.Uvarint(plain)
		if n <= 0 || size > uint64(len(plain)-n) {
			return "", errors.New("it is cut short")
		}
		text := string(plain[n : n+int(size)])
		plain = plain[n+int(size):]
		return text, nil
	}
	for len(plain) > 0 {
		name, err := next()
		if err != nil {
			return nil, err
		}
		text, err := next()
		if err != nil {
			return nil, err
		}
		if _, twice := out[name]; twice || name == "" {
			return nil, errors.New("a list's name is missing or comes twice")
		}
		out[name] = text
	}
	return out, nil
}
