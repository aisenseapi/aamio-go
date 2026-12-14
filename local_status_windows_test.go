package aamio

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The system's own steady clock, asked without the reader's code: the
// performance counter over its frequency.
func statusSystemSteady(t *testing.T) int64 {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	var frequency, ticks int64
	if ok, _, err := kernel.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&frequency))); ok == 0 || frequency <= 0 {
		t.Fatal(err)
	}
	if ok, _, err := kernel.NewProc("QueryPerformanceCounter").Call(uintptr(unsafe.Pointer(&ticks))); ok == 0 {
		t.Fatal(err)
	}
	return ticks / frequency
}

// A home on this machine is read however it is spelled, and a home spelled
// as a network path is refused before anything is opened (a review of 14
// December 2026). \\?\C:\home, which many programs hand on, used to be
// unreadable, and \??\UNC\host\share\home used to be read over the network.
func TestLocalStatusHomeSpellings(t *testing.T) {
	home, err := filepath.Abs(statusHome(t))
	if err != nil {
		t.Fatal(err)
	}
	slashes := filepath.ToSlash(home)
	for _, local := range []string{
		home, slashes, `\\?\` + home, `\??\` + home, `\\.\` + home, `//?/` + slashes,
		strings.Replace(slashes, ":/", "://", 1), home + `\`, strings.ToUpper(home),
	} {
		if statusForeignHome(local) {
			t.Errorf("%s is a home on this machine", local)
		}
		if got := ReadLocalStatus(local); got["state"] != "stopped" {
			t.Errorf("%s: %v", local, got)
		}
	}
	for _, local := range []string{`C:`, `C:\`, `c:\home`, `home`, `.\home`, `\home`, `\\?\C:`, `\\?\c:\home`,
		`\\?\Volume{12345678-1234-1234-1234-123456789abc}\home`} {
		if statusForeignHome(local) {
			t.Errorf("%s is spelled as a home on this machine", local)
		}
	}
	// 127.0.0.1 and a share that is not there: were one of these let through,
	// it would be asked for on this machine and answer as a missing path.
	for _, foreign := range []string{
		`\\127.0.0.1\aamio-no-such-share\home`, `//127.0.0.1/aamio-no-such-share/home`, `\/127.0.0.1\aamio-no-such-share\home`,
		`\\?\UNC\127.0.0.1\aamio-no-such-share\home`, `\\?\unc\127.0.0.1\aamio-no-such-share\home`,
		`\\.\UNC\127.0.0.1\aamio-no-such-share\home`, `\??\UNC\127.0.0.1\aamio-no-such-share\home`,
		`//?/UNC/127.0.0.1/aamio-no-such-share/home`, `\\?\GLOBALROOT\Device\Mup\127.0.0.1\aamio-no-such-share\home`,
		`\\.\pipe\aamio-no-such-pipe`, `\\?\pipe\aamio-no-such-pipe`, `\??\pipe\aamio-no-such-pipe`,
		`\\.\NUL`, `\??\NUL`, `\\.\PhysicalDrive0`, `\\?\C`, `\\?\CC:\home`,
	} {
		if !statusForeignHome(foreign) {
			t.Errorf("%s is not a home on this machine", foreign)
		}
		if got := ReadLocalStatus(foreign); got["reason"] != "unreadable" || len(got) != 2 {
			t.Errorf("%s: %v", foreign, got)
		}
	}
	// An address is no path, and nothing is fetched for one.
	if got := ReadLocalStatus("https://example.invalid"); got["state"] != "unknown" || len(got) != 2 {
		t.Fatal(got)
	}
}

// What counts as a regular file, by the attributes of what was opened: a
// file kept by a sync client carries a reparse point and is a regular file,
// a link is not, and neither is a directory.
func TestLocalStatusRegularAttributes(t *testing.T) {
	const cloud, deduplicated, linuxLink = 0x9000601A, 0x80000013, 0xA000001D
	for _, c := range []struct {
		attributes, tag uint32
		regular         bool
	}{
		{windows.FILE_ATTRIBUTE_ARCHIVE, 0, true},
		{windows.FILE_ATTRIBUTE_NORMAL, 0, true},
		{windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_REPARSE_POINT, cloud, true},
		{windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_REPARSE_POINT, deduplicated, true},
		{windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_REPARSE_POINT, windows.IO_REPARSE_TAG_SYMLINK, false},
		{windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_REPARSE_POINT, linuxLink, false},
		{windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_REPARSE_POINT, windows.IO_REPARSE_TAG_MOUNT_POINT, false},
		{windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_REPARSE_POINT, cloud, false},
		{windows.FILE_ATTRIBUTE_DIRECTORY, 0, false},
	} {
		if statusRegularAttributes(c.attributes, c.tag) != c.regular {
			t.Errorf("attributes %#x with tag %#x: regular must be %v", c.attributes, c.tag, c.regular)
		}
	}
}
