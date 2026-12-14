//go:build !windows && !unix

package aamio

import (
	"errors"
	"io/fs"
	"os"
)

func statusForeignHome(string) bool { return false }

var errStatusNotAFile = errors.New("local-status.json is not a regular file")

// Where the system has neither a no-follow nor a no-wait open, the name is
// looked at before the open and what was opened after it.
func openStatusSnapshot(path string) (*os.File, error) {
	entry, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, errStatusNotAFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errStatusNotAFile
	}
	return f, nil
}

func statusMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}
