//go:build !windows && !linux

package aamio

import "testing"

// No steady clock is named for this system, so there is none to compare with.
func statusSystemSteady(*testing.T) int64 { return -1 }
