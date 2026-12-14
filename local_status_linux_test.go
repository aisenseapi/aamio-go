package aamio

import (
	"syscall"
	"testing"
	"unsafe"
)

// The system's own steady clock, asked without the reader's code:
// clock_gettime(CLOCK_MONOTONIC), as a bare system call.
func statusSystemSteady(t *testing.T) int64 {
	const clockMonotonic = 1
	var ts syscall.Timespec
	if _, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0); errno != 0 {
		t.Fatal(errno)
	}
	return int64(ts.Sec)
}
