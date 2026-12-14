package aamio

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	statusKernel    = windows.NewLazySystemDLL("kernel32.dll")
	statusFrequency = statusKernel.NewProc("QueryPerformanceFrequency")
	statusCounter   = statusKernel.NewProc("QueryPerformanceCounter")
)

// The steady clock the contract names for Windows: whole seconds of
// QueryPerformanceCounter over its frequency, one counter for the whole
// system. Python's time.monotonic is this counter from Python 3.13.
func statusSteadySeconds() int64 {
	read := func(proc *windows.LazyProc) int64 {
		if proc.Find() != nil {
			return -1
		}
		var value int64
		if ok, _, _ := proc.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
			return -1
		}
		return value
	}
	frequency := read(statusFrequency)
	ticks := read(statusCounter)
	if frequency <= 0 || ticks < 0 {
		return -1
	}
	return ticks / frequency
}

// statusForeignHome tells a home that is spelled as a network path, or as a
// device that is no disk, from its spelling alone. A drive letter that is
// mapped to a share looks like any other and is not told apart here.
func statusForeignHome(home string) bool {
	path := strings.ReplaceAll(home, "/", `\`)
	for _, prefix := range []string{`\\?\`, `\\.\`, `\??\`} {
		if rest, found := strings.CutPrefix(path, prefix); found {
			// Under these, a drive letter and a volume by its GUID are disks
			// of this machine. UNC\host\share is a network path spelled the
			// long way, and pipe\, NUL and the rest are no homes.
			letter := len(rest) >= 2 && rest[1] == ':' && (len(rest) == 2 || rest[2] == '\\') &&
				(rest[0]|0x20) >= 'a' && (rest[0]|0x20) <= 'z'
			volume := len(rest) >= 7 && strings.EqualFold(rest[:7], "Volume{")
			return !letter && !volume
		}
	}
	return strings.HasPrefix(path, `\\`)
}

var errStatusNotAFile = errors.New("local-status.json is not a regular file")

// openStatusSnapshot opens the name itself, never what a link at the name
// points to, and answers only for a regular file on a disk.
func openStatusSnapshot(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Every share mode, so that this handle never refuses another program's
	// open. It does not let the owner replace the snapshot: while any handle
	// to the file is open, Windows refuses a replace of its name, with
	// FILE_SHARE_DELETE as without (a review of 14 December 2026 measured it;
	// the comment here used to say the opposite). The owner tries again a
	// moment later or leaves the old snapshot to expire, so a reader holds the
	// file for one short read and comes back no more often than every two
	// seconds.
	const sharing = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	for attempt := 0; ; attempt++ {
		handle, err := windows.CreateFile(name, windows.GENERIC_READ, sharing, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			if !statusRegularHandle(handle) {
				windows.CloseHandle(handle)
				return nil, errStatusNotAFile
			}
			return os.NewFile(uintptr(handle), path), nil
		}
		if attempt >= 4 || (err != windows.ERROR_SHARING_VIOLATION && err != windows.ERROR_LOCK_VIOLATION) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// statusRegularHandle asks the open handle what it is. A pipe and a device
// are no files on a disk, and the attributes say the rest.
func statusRegularHandle(handle windows.Handle) bool {
	if kind, err := windows.GetFileType(handle); err != nil || kind != windows.FILE_TYPE_DISK {
		return false
	}
	var info struct{ attributes, tag uint32 } // FILE_ATTRIBUTE_TAG_INFO
	if windows.GetFileInformationByHandleEx(handle, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))) != nil {
		return false
	}
	return statusRegularAttributes(info.attributes, info.tag)
}

// A directory is no file. A reparse point that stands for another name, a
// symbolic link or a junction, is a link and is not read. Any other reparse
// point is a file kept by a sync client or the like, and a regular file here.
func statusRegularAttributes(attributes, tag uint32) bool {
	const nameSurrogate = 0x20000000
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return false
	}
	return attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 || tag&nameSurrogate == 0
}

// statusMissing: the name is not there, or a directory on the way to it is
// not, which is also what Windows says of a home that is itself a file.
func statusMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, windows.ERROR_DIRECTORY)
}
