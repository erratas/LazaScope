package detect

import (
	"strconv"
	"strings"
	"sync"

	"lazascope/internal/lists"
)

// word is a piece of a command line that a detection looks for, by name.
// What each piece says is written in the list watch-words
// (internal/lists/plain/watch-words.txt), under the same names and in the
// same order as here. A test holds the two together.
type word int

const (
	// A tool of Windows' own was used to download something
	urlcache word = iota
	verifyctl
	transferSwitch
	addFileSwitch

	// certutil was used to decode a file
	decodeDash
	decodeSlash

	// mshta, regsvr32 or rundll32 was told to run a script
	javascriptScheme
	vbscriptScheme
	scriptletLibrary
	fromSwitch
	runHTMLApplication

	// A command deleted Windows' backup copies or recovery
	deleteWord
	shadows
	resizeShadowStorage
	shadowCopy
	catalog
	systemStateBackup
	backup
	recoveryEnabled
	no
	ignoreAllFailures
	shadowCopyClass
	removeDash

	// A command made an account, or made one an administrator
	addSwitch
	userWord
	localGroupWord

	// A command set up a scheduled task
	createSwitch

	// A command added a program to the registry's Run list
	addWord
	newItemProperty
	runKey

	// A command switched off part of Defender, or told it to skip a place
	addPreference
	exclusion
	setPreference
	disableDash
	defenderService
	stop
	disabled

	// A command copied the memory of the part of Windows that holds passwords
	lsass
	procdump
	minidump
	comsvcs

	// wmic was used to start a program
	process
	call
	create

	words // how many there are
)

// texts holds what each piece says, read from the list once.
var texts = sync.OnceValue(func() []string {
	pairs := lists.Pairs("watch-words")
	if len(pairs) != int(words) {
		panic("lazascope: the list watch-words has " + strconv.Itoa(len(pairs)) + " pieces, and the detections name " + strconv.Itoa(int(words)))
	}
	out := make([]string, len(pairs))
	for i, pair := range pairs {
		out[i] = pair.Value
	}
	return out
})

// text returns what a piece says.
func (w word) text() string { return texts()[w] }

// has reports whether a command line carries a piece. The command line is
// in small letters, with a space at each end.
func has(command string, w word) bool { return strings.Contains(command, w.text()) }
