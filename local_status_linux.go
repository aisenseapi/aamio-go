package aamio

import "golang.org/x/sys/unix"

// The steady clock the contract names for Linux: whole seconds of
// CLOCK_MONOTONIC, which is also Python's time.monotonic there.
func statusSteadySeconds() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return -1
	}
	return int64(ts.Sec)
}
