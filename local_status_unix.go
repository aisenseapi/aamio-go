//go:build unix

package aamio

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// No spelling of a path names another machine here: //home is /home.
func statusForeignHome(string) bool { return false }

var errStatusNotAFile = errors.New("local-status.json is not a regular file")

// openStatusSnapshot answers only for a regular file. What is at the name is
// looked at first, so that a device or a pipe is never opened at all.
func openStatusSnapshot(path string) (*os.File, error) {
	entry, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, errStatusNotAFile
	}
	return openStatusChecked(path)
}

// openStatusChecked follows no link and waits for no pipe, should the name
// have changed since it was looked at, and answers for what it opened.
func openStatusChecked(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errStatusNotAFile
	}
	return f, nil
}

// statusMissing: the name is not there, or a directory on the way to it is
// not. A home that is itself a file is the second (a review of 14 December
// 2026): it used to read as unreadable here and as no snapshot on Windows.
func statusMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// Preserve an explicit home's spelling. The OS must resolve a link, a missing
// component or a file before it can traverse a following "..".
func statusSnapshotPath(home string) string {
	return home + "/local-status.json"
}
