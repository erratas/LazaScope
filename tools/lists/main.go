// Command lists packs, unpacks and checks LazaScope's lists. The lists are
// written as text files in internal/lists/plain, and the programs carry
// them packed, as internal/lists says.
//
//	go run ./tools/lists pack
//	    writes internal/lists/packed.bin from the files in internal/lists/plain
//
//	go run ./tools/lists show [packed file [list]]
//	    prints the lists in a packed file, or one of them
//	    (internal/lists/packed.bin unless another file is named)
//
//	go run ./tools/lists pack-one <packed file> <list>
//	    packs what it is handed on its input as a single list. The tests'
//	    example commands are kept this way, with no readable copy on the
//	    disk: Microsoft Defender removes a readable file of them.
//
//	go run ./tools/lists scan <program>...
//	    fails if a piece of a list, of seven letters or more, can be read
//	    in a built program and is not named in tools/lists/allowed.txt
//
// Run it from the top of the repository.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"

	"lazascope/internal/lists"
)

const (
	plainFolder = "internal/lists/plain"
	packedFile  = "internal/lists/packed.bin"
	allowedFile = "tools/lists/allowed.txt"
)

func main() {
	if len(os.Args) < 2 {
		fail("say what to do: pack, show, pack-one or scan")
	}
	var err error
	switch command, rest := os.Args[1], os.Args[2:]; command {
	case "pack":
		err = pack()
	case "show":
		err = show(rest)
	case "pack-one":
		err = packOne(rest)
	case "scan":
		err = scan(rest)
	default:
		fail("there is no command " + command)
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(why string) {
	fmt.Fprintln(os.Stderr, "lists:", why)
	os.Exit(1)
}

// plain reads the lists as they are written: every .txt file in the plain
// folder, named without its ending.
func plain() (map[string]string, error) {
	paths, err := filepath.Glob(filepath.Join(plainFolder, "*.txt"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no lists found in %s; run this from the top of the repository", plainFolder)
	}
	out := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(filepath.Base(path), ".txt")] = string(data)
	}
	return out, nil
}

func pack() error {
	files, err := plain()
	if err != nil {
		return err
	}
	data, err := lists.Pack(files)
	if err != nil {
		return err
	}
	if err := os.WriteFile(packedFile, data, 0o644); err != nil {
		return err
	}
	size := 0
	for _, text := range files {
		size += len(text)
	}
	fmt.Printf("Packed %d lists (%d bytes) into %s (%d bytes).\n", len(files), size, packedFile, len(data))
	return nil
}

func show(args []string) error {
	file := packedFile
	if len(args) > 0 {
		file = args[0]
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	files, err := lists.Unpack(data)
	if err != nil {
		return fmt.Errorf("%s: %v", file, err)
	}
	if len(args) > 1 {
		text, ok := files[args[1]]
		if !ok {
			return fmt.Errorf("%s holds no list named %s", file, args[1])
		}
		fmt.Print(text)
		return nil
	}
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("===== %s =====\n%s", name, files[name])
		if !strings.HasSuffix(files[name], "\n") {
			fmt.Println()
		}
	}
	return nil
}

func packOne(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("pack-one takes the packed file to write and the list's name")
	}
	text, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(text)) == 0 {
		return fmt.Errorf("nothing came in to pack")
	}
	data, err := lists.Pack(map[string]string{args[1]: strings.ReplaceAll(string(text), "\r\n", "\n")})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(args[0]), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(args[0], data, 0o644); err != nil {
		return err
	}
	fmt.Printf("Packed %d bytes as the list %s into %s (%d bytes).\n", len(text), args[1], args[0], len(data))
	return nil
}

// shortest is the shortest piece of a list that scan looks for. A shorter
// one, such as a word of five letters, turns up in a program by chance, so
// scan cannot speak for it either way.
const shortest = 7

// wordsOnly names the lists whose entries are ordinary words: only a run
// of their lines says that the list is in a program.
var wordsOnly = map[string]bool{"recovery-words": true}

// ownNames names the lists whose groups are named in LazaScope's own
// words: a sentence that the program shows, or a name that its code asks
// for. In every other list a group's name is part of what the list holds,
// such as the name of a remote-control program.
var ownNames = map[string]bool{"script-signs": true, "command-signs": true}

// pieces returns what of a list's text must not be readable in a program:
// each entry, each part of a row, each name written between commas, each
// named value, each group's name that is not LazaScope's own words, and
// each run of three lines, joined as a file or a program would hold them.
// Pieces shorter than shortest are left out.
func pieces(name, text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(piece string) {
		piece = strings.ToLower(strings.TrimSpace(piece))
		if len(piece) >= shortest && !seen[piece] {
			seen[piece] = true
			out = append(out, piece)
		}
	}
	var written []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			written = append(written, line)
		}
	}
	for i := 0; i+3 <= len(written); i++ {
		for _, between := range []string{"\n", "\r\n", " "} {
			add(strings.Join(written[i:i+3], between))
		}
	}
	if wordsOnly[name] {
		return out
	}
	for _, line := range written {
		if group, ok := strings.CutPrefix(line, "= "); ok {
			if !ownNames[name] {
				add(group)
			}
			continue
		}
		// The whole line, and what follows its first colon: lists.Pairs cuts
		// a named value there.
		whole := []string{line}
		if _, value, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, `"`) {
			whole = append(whole, strings.TrimSpace(value))
		}
		for _, one := range whole {
			add(lists.Unquote(one))
			for _, part := range strings.Split(one, "|") {
				part = lists.Unquote(strings.TrimSpace(part))
				add(part)
				for _, item := range strings.Split(part, ",") {
					add(lists.Unquote(strings.TrimSpace(item)))
				}
			}
		}
	}
	return out
}

// allowed reads the pieces that may be read in a program all the same,
// because LazaScope's own words or Windows' own names hold them too. Each
// line is a piece, then a tab or two spaces, then the reason.
func allowed() (map[string]bool, error) {
	data, err := os.ReadFile(allowedFile)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		piece := line
		if cut := strings.Index(line, "\t"); cut >= 0 {
			piece = line[:cut]
		} else if cut := strings.Index(line, "  "); cut >= 0 {
			piece = line[:cut]
		}
		out[strings.ToLower(strings.TrimSpace(piece))] = true
	}
	return out, nil
}

// wide writes text two bytes to a letter, as Windows keeps it.
func wide(text string) []byte {
	units := utf16.Encode([]rune(text))
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func scan(programs []string) error {
	if len(programs) == 0 {
		return fmt.Errorf("scan takes the programs to look in")
	}
	files, err := plain()
	if err != nil {
		return err
	}
	let, err := allowed()
	if err != nil {
		return err
	}
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	found, looked := 0, 0
	used := map[string]bool{}
	for _, program := range programs {
		data, err := os.ReadFile(program)
		if err != nil {
			return err
		}
		lower := bytes.ToLower(data)
		for _, name := range names {
			for _, piece := range pieces(name, files[name]) {
				looked++
				if !bytes.Contains(lower, []byte(piece)) && !bytes.Contains(lower, wide(piece)) {
					continue
				}
				if let[piece] {
					used[piece] = true
					continue
				}
				found++
				fmt.Printf("%s: %q from the list %s can be read in it\n", filepath.Base(program), piece, name)
			}
		}
	}
	for piece := range let {
		if !used[piece] {
			fmt.Printf("note: %q is in %s but was read in no program; the line can go\n", piece, allowedFile)
		}
	}
	if found > 0 {
		return fmt.Errorf("%d pieces of the lists can be read in the programs. Each has to come from the packed lists, or be named in %s with the reason", found, allowedFile)
	}
	fmt.Printf("Looked for %d pieces of %d lists in %d programs: none can be read, apart from the %d named in %s.\n", looked, len(names), len(programs), len(used), allowedFile)
	return nil
}
