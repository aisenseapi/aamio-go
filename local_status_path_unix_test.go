//go:build unix

package aamio

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalStatusResolvesComponentsBeforeParent(t *testing.T) {
	home := statusHome(t)
	for _, component := range []string{"missing", "local-status.json"} {
		if got := ReadLocalStatus(home + "/" + component + "/.."); got["reason"] != "no_snapshot" {
			t.Errorf("home/%s/..: %v", component, got)
		}
	}
	other := t.TempDir()
	sub := filepath.Join(other, "subdir")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "local-status.json"), statusFixture("stopped", 1800000001, 87000), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(home, "alias")); err != nil {
		t.Skipf("cannot create link: %v", err)
	}
	if got := ReadLocalStatus(home + "/alias/.."); got["state"] != "stopped" || got["observed_at"] != int64(1800000001) {
		t.Errorf("link/.. read a different home: %v", got)
	}
}
