package lists

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// plain reads the lists as they are written in the plain folder.
func plain(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("plain", "*.txt"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("the plain folder holds no lists (%v)", err)
	}
	out := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(path), ".txt")] = string(data)
	}
	return out
}

// What the programs carry is what the plain folder says, to the byte: no
// list is missing from packed.bin, none is there that is not written out,
// and none differs. After changing a list, run "go run ./tools/lists pack".
func TestPackedHoldsThePlainLists(t *testing.T) {
	written, carried := plain(t), files()
	for name, text := range written {
		have, ok := carried[name]
		switch {
		case !ok:
			t.Errorf("the list %s is written in the plain folder and missing from packed.bin: run go run ./tools/lists pack", name)
		case have != text:
			t.Errorf("the list %s differs between the plain folder and packed.bin: run go run ./tools/lists pack", name)
		}
	}
	for name := range carried {
		if _, ok := written[name]; !ok {
			t.Errorf("packed.bin holds a list %s that is not written in the plain folder", name)
		}
	}
	var names []string
	for name := range written {
		names = append(names, name)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(Names(), names) {
		t.Errorf("Names gives %v, the plain folder holds %v", Names(), names)
	}
}

// A list is written to be read: it begins with a note that says what it is
// for, it uses plain line endings and no tabs, and no line ends in a space
// that nobody could see. The recovery words are kept as published instead.
func TestListsAreWrittenToBeRead(t *testing.T) {
	for name, text := range plain(t) {
		if strings.Contains(text, "\r") {
			t.Errorf("%s has Windows line endings", name)
		}
		if !strings.HasSuffix(text, "\n") {
			t.Errorf("%s does not end with a line ending", name)
		}
		if name == "recovery-words" {
			continue
		}
		if !strings.HasPrefix(text, "# ") {
			t.Errorf("%s does not begin with a note that says what it is for", name)
		}
		for i, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "\t") {
				t.Errorf("%s line %d holds a tab", name, i+1)
			}
			if line != strings.TrimRight(line, " ") {
				t.Errorf("%s line %d ends with a space; an entry that ends with one is written in double quotes", name, i+1)
			}
		}
		if len(Lines(name)) == 0 {
			t.Errorf("%s has no entries", name)
		}
	}
}

// Every list the code asks for is there, and every list is asked for: a
// name typed wrongly would stop the program the first time it was used.
func TestEveryUseNamesAList(t *testing.T) {
	use := regexp.MustCompile(`\blists\.(?:Text|Lines|Set|Rows|Groups|Pairs|Named)\("([^"]+)"`)
	used := map[string]string{}
	for _, root := range []string{filepath.Join("..", "..", "internal"), filepath.Join("..", "..", "cmd")} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			code, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, found := range use.FindAllStringSubmatch(string(code), -1) {
				used[found[1]] = path
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(used) == 0 {
		t.Fatal("no use of a list was found in the code")
	}
	written := plain(t)
	for name, path := range used {
		if _, ok := written[name]; !ok {
			t.Errorf("%s asks for the list %s, which is not in the plain folder", path, name)
		}
	}
	for name := range written {
		if _, ok := used[name]; !ok {
			t.Errorf("the list %s is in the plain folder and no code asks for it", name)
		}
	}
}

func TestEntries(t *testing.T) {
	text := "# a note\n\nplain\n  spaced out  \n\"ends with a space \"\n\" both \"\n|bar\n= Group one\nunder it\n\"#not a note\"\nends\"\n\"\\currentversion\\run \"\n\"c:\\temp \"\n"
	want := []string{"plain", "spaced out", "ends with a space ", " both ", "|bar", "= Group one", "under it", "#not a note", `ends"`, `\currentversion\run `, `c:\temp `}
	if got := Entries(text); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	// Quote writes an entry so that it is read back the same. Nothing between
	// the quotes has a meaning of its own: a backslash stays a backslash, and
	// a quote mark inside stays a quote mark.
	for _, entry := range []string{"plain", "ends with a space ", " begins with one", "#note", "= group", `"quoted"`, `iex"`, `del "`, `back\slash`, `back\slash `, ` \n is two letters `, `a "b" c`, ` "inner" `, "|iex", "tab\there"} {
		if got := Entries(Quote(entry) + "\n"); len(got) != 1 || got[0] != entry {
			t.Errorf("%q is written as %s and read back as %q", entry, Quote(entry), got)
		}
	}
}

func TestPackAndUnpack(t *testing.T) {
	lists := map[string]string{"one": "first\nsecond\n", "two": "", "three words": strings.Repeat("the same line\n", 500)}
	data, err := Pack(lists)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Pack(lists)
	if string(again) != string(data) {
		t.Error("the same lists packed twice give different bytes")
	}
	if len(data) >= 500*len("the same line\n") {
		t.Errorf("packing did not press the lists together: %d bytes", len(data))
	}
	back, err := Unpack(data)
	if err != nil || !reflect.DeepEqual(back, lists) {
		t.Errorf("unpacked %v (%v), want %v", back, err, lists)
	}
	// What is not a set of lists is refused, with words and without a crash.
	for what, bad := range map[string][]byte{
		"nothing":        nil,
		"another file":   []byte("MZ this is some other file"),
		"the mark alone": []byte(mark),
		"cut short":      data[:len(data)/2],
		"damaged":        append(append([]byte{}, data[:len(data)-4]...), 1, 2, 3, 4),
	} {
		if _, err := Unpack(bad); err == nil {
			t.Errorf("%s was accepted as a set of lists", what)
		}
	}
	if _, err := Pack(map[string]string{"": "x"}); err == nil {
		t.Error("a list with no name was packed")
	}
}

func TestRowsGroupsAndPairs(t *testing.T) {
	read.Lock()
	written["test-rows"] = meaningful("a | b | c\n one|two words| \" three \"\n\" first \" | middle | \" last \"\n\"x\\y \" | \"\" | z\n")
	written["test-groups"] = meaningful("loose\n= First\nx\n\" y \"\n\"= not a group\"\n= Second\n")
	written["test-pairs"] = meaningful("name: value\nwith colons: a:b:c\nspaced: \" kept \"\npath: \"\\run \"\n")
	written["test-bad"] = meaningful("only | two\n")
	written["test-quoted"] = meaningful("\"name: value\"\n")
	read.Unlock()
	// A part between quotes keeps its spaces, also when the first and the
	// last part of a row are both written so.
	if got, want := Rows("test-rows", 3), [][]string{{"a", "b", "c"}, {"one", "two words", " three "}, {" first ", "middle", " last "}, {`x\y `, "", "z"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("rows: got %q, want %q", got, want)
	}
	// An entry between quotes is an entry, whatever it begins with.
	if got, want := Groups("test-groups"), []Group{{"", []string{"loose"}}, {"First", []string{"x", " y ", "= not a group"}}, {"Second", nil}}; !reflect.DeepEqual(got, want) {
		t.Errorf("groups: got %q, want %q", got, want)
	}
	if got, want := Pairs("test-pairs"), []Pair{{"name", "value"}, {"with colons", "a:b:c"}, {"spaced", " kept "}, {"path", `\run `}}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs: got %q, want %q", got, want)
	}
	if got, want := Lines("test-groups"), []string{"loose", "= First", "x", " y ", "= not a group", "= Second"}; !reflect.DeepEqual(got, want) {
		t.Errorf("lines: got %q, want %q", got, want)
	}
	if got := Named("test-pairs")["with colons"]; got != "a:b:c" {
		t.Errorf("named: got %q", got)
	}
	if got, want := Items(" a, b c ,, d "), []string{"a", "b c", "d"}; !reflect.DeepEqual(got, want) {
		t.Errorf("items: got %q, want %q", got, want)
	}
	for what, wrong := range map[string]func(){
		"a row with too few parts": func() { Rows("test-bad", 3) },
		"an entry with no name":    func() { Pairs("test-groups") },
		"a name between quotes":    func() { Pairs("test-quoted") },
		"a list that is not there": func() { Text("no such list") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was accepted", what)
				}
			}()
			wrong()
		}()
	}
}
