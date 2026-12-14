//go:build !windows && !linux

package aamio

// The contract names a steady clock for Windows and for Linux only. Here a
// running owner reads as clock_changed unless the host hands its clock to
// ReadLocalStatusAt.
func statusSteadySeconds() int64 { return -1 }
