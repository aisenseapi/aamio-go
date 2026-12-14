//go:build !unix

package aamio

import "path/filepath"

func statusSnapshotPath(home string) string {
	return filepath.Join(home, "local-status.json")
}
