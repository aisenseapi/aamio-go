//go:build unix

package aamio

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A home is a path, and every spelling of a path that the system takes is
// read (a review of 14 December 2026): //home is /home, and a directory may
// have "://" in its name. Both used to be refused as if they were addresses.
func TestLocalStatusHomeSpellings(t *testing.T) {
	home, err := filepath.Abs(statusHome(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, spelled := range []string{home, "/" + home, "//" + home, home + "/", home + "//."} {
		if got := ReadLocalStatus(spelled); got["state"] != "stopped" {
			t.Errorf("%s: %v", spelled, got)
		}
	}
	odd := filepath.Join(t.TempDir(), "odd:")
	if err := os.MkdirAll(filepath.Join(odd, "home"), 0700); err != nil {
		t.Skipf("no directory can be named with a colon here: %v", err)
	}
	if err := os.WriteFile(filepath.Join(odd, "home", "local-status.json"), statusFixture("stopped", 1800000000, 87000), 0600); err != nil {
		t.Fatal(err)
	}
	if got := ReadLocalStatus(odd + "//home"); got["state"] != "stopped" {
		t.Fatal(got)
	}
	// An address is no path: nothing is there by that name, and nothing is fetched.
	if got := ReadLocalStatus("https://example.invalid"); got["reason"] != "no_snapshot" || len(got) != 2 {
		t.Fatal(got)
	}
}

// A pipe at the name is unreadable, and the reader does not wait for
// someone to write to it.
func TestLocalStatusPipeAtTheName(t *testing.T) {
	home := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(home, "local-status.json"), 0600); err != nil {
		t.Skipf("no pipe can be made in %s: %v", home, err)
	}
	answer := make(chan map[string]any, 1)
	go func() { answer <- ReadLocalStatus(home) }()
	select {
	case got := <-answer:
		if got["state"] != "unknown" || got["reason"] != "unreadable" || len(got) != 2 {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		// Open the other end so that the reader's goroutine can end.
		if w, err := os.OpenFile(filepath.Join(home, "local-status.json"), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("the reader waits on a pipe")
	}
}

// The open itself follows no link and waits for no pipe: for the moment
// between looking at the name and opening it, when the name may have changed.
func TestLocalStatusOpenAfterTheNameChanged(t *testing.T) {
	real := statusHome(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(real, "local-status.json"), link); err != nil {
		t.Skipf("no symbolic link can be made here: %v", err)
	}
	if f, err := openStatusChecked(link); err == nil {
		f.Close()
		t.Fatal("a link was followed")
	} else if statusMissing(err) {
		t.Fatalf("a link reads as missing: %v", err)
	}
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Skipf("no pipe can be made here: %v", err)
	}
	opened := make(chan error, 1)
	go func() {
		f, err := openStatusChecked(pipe)
		if err == nil {
			f.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		if err != errStatusNotAFile {
			t.Fatalf("a pipe opened as a snapshot: %v", err)
		}
	case <-time.After(5 * time.Second):
		if w, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("the open waits on a pipe")
	}
}
