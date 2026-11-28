//go:build windows

package main

import (
	"fmt"
	"slices"
	"strings"

	"lazascope/internal/lists"
)

// knownLists prints the lists LazaScope works from: their names and what
// each is for, or the lists that are named, as they are written. A built
// program carries its lists packed (see internal/lists), and this prints
// what this very program carries, so that anyone can read it.
func knownLists(names []string) error {
	all := lists.Names()
	if len(names) == 0 {
		fmt.Printf("LazaScope works from %d lists of names and words. They are packed inside the program,\nso that an antivirus does not take the lists for the things they describe.\nTo read one as it is written: lazascope-cli lists <name>\n\n", len(all))
		for _, name := range all {
			fmt.Printf("  %-24s %s\n", name, about(name))
		}
		return nil
	}
	for _, name := range names {
		if !slices.Contains(all, name) {
			return fmt.Errorf("there is no list named %q. Run \"lazascope-cli lists\" for the names", name)
		}
	}
	for i, name := range names {
		if len(names) > 1 {
			if i > 0 {
				fmt.Println()
			}
			fmt.Printf("===== %s =====\n", name)
		}
		text := lists.Text(name)
		fmt.Print(text)
		if !strings.HasSuffix(text, "\n") {
			fmt.Println()
		}
	}
	return nil
}

// about says what a list is for: the first sentence of the note it begins
// with, and how many lines it has besides its notes.
func about(name string) string {
	var note []string
	for _, line := range strings.Split(lists.Text(name), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#") {
			break
		}
		note = append(note, strings.TrimSpace(strings.TrimPrefix(line, "#")))
	}
	said := strings.Join(note, " ")
	if end := strings.Index(said, ". "); end >= 0 {
		said = said[:end+1]
	}
	if said == "" {
		// The recovery words are kept as published, with no note of their own.
		said = "The words that recovery phrases are made of: BIP 39's English list."
	}
	if n := len(lists.Lines(name)); n != 1 {
		return fmt.Sprintf("%s (%d lines)", said, n)
	}
	return said + " (1 line)"
}
