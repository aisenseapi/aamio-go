package aamio

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The corpus gives some clocks with a fraction. The reader takes whole
// seconds, and the contract says which: the floor.
func statusWholeSeconds(t *testing.T, n json.Number) int64 {
	if whole, err := n.Int64(); err == nil {
		return whole
	}
	fraction, err := n.Float64()
	if err != nil {
		t.Fatal(err)
	}
	return int64(math.Floor(fraction))
}

func TestLocalStatusVectors(t *testing.T) {
	var corpus struct {
		Format string
		Reader []struct {
			ID       string
			Wall     json.Number `json:"wall_s"`
			Steady   json.Number `json:"steady_s"`
			Missing  bool
			Input    *string `json:"input_utf8"`
			Hex      *string `json:"input_hex"`
			PadTo    int     `json:"pad_to_bytes"`
			Expected string  `json:"expected_utf8"`
		}
	}
	data, err := os.ReadFile(filepath.Join("testdata", "local_status_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Format != "aamio-local-status-vectors/1" || len(corpus.Reader) != 168 {
		t.Fatal("unexpected local-status vector format or count")
	}
	seen := map[string]bool{}
	ran := 0
	for _, c := range corpus.Reader {
		if c.ID == "" || seen[c.ID] {
			t.Fatal("missing or repeated vector ID")
		}
		seen[c.ID] = true
		ran++
		t.Run(c.ID, func(t *testing.T) {
			home := t.TempDir()
			var input []byte
			switch {
			case c.Hex != nil && c.Input == nil && !c.Missing:
				decoded, err := hex.DecodeString(*c.Hex)
				if err != nil {
					t.Fatal(err)
				}
				input = decoded
			case c.Input != nil && c.Hex == nil && !c.Missing:
				input = []byte(*c.Input)
			case c.Missing && c.Hex == nil && c.Input == nil:
			default:
				t.Fatal("expected one vector input")
			}
			if c.PadTo != 0 {
				if c.PadTo <= len(input) {
					t.Fatal("invalid padding")
				}
				input = append(input, bytes.Repeat([]byte(" "), c.PadTo-len(input))...)
			}
			if !c.Missing {
				if err := os.WriteFile(filepath.Join(home, "local-status.json"), input, 0600); err != nil {
					t.Fatal(err)
				}
			}
			actual, err := json.Marshal(ReadLocalStatusAt(home, statusWholeSeconds(t, c.Wall), statusWholeSeconds(t, c.Steady)))
			if err != nil {
				t.Fatal(err)
			}
			// Canonicalize key order without round-tripping through float64.
			var expected map[string]any
			d := json.NewDecoder(strings.NewReader(c.Expected))
			d.UseNumber()
			if err := d.Decode(&expected); err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(expected)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, want) {
				t.Errorf("got %s, want %s", actual, want)
			}
		})
	}
	if ran != 168 {
		t.Fatalf("%d of the 168 reader cases ran", ran)
	}
}

// statusFixture is a whole version 1 snapshot, as an owner would leave it.
func statusFixture(owner string, observed, steady int64) []byte {
	return []byte(fmt.Sprintf(`{"version":1,"generation":"f00d10c0de451234","sequence":1,"observed_at":%d,"steady_s":%d,`+
		`"valid_for_s":30,"owner":%q,"listeners":{"board":"off","lan":"off"},"presence":"off",`+
		`"pokes":null,"outbox":null,"transports":null,"carry":null,"wake":null}`, observed, steady, owner))
}

// statusHome makes a home with a stopped owner's snapshot in it.
func statusHome(t *testing.T) string {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "local-status.json"), statusFixture("stopped", 1800000000, 87000), 0600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestLocalStatusFiles(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "unopened")
	if got := ReadLocalStatus(home); got["reason"] != "no_snapshot" {
		t.Fatal(got)
	}
	if _, err := os.Stat(home); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("home must remain absent")
	}
	if got := ReadLocalStatus(""); got["reason"] != "unreadable" {
		t.Fatal(got)
	}
	if err := os.Mkdir(filepath.Join(parent, "local-status.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := ReadLocalStatus(parent); got["reason"] != "unreadable" {
		t.Fatal(got)
	}
}

// What is missing and what is unreadable, as the contract tells them apart
// (a review of 14 December 2026). A home that is itself a file has no
// directory on the way to the name: no snapshot, on every system. It used to
// be unreadable on Linux and no snapshot on Windows.
func TestLocalStatusHomeThatIsAFile(t *testing.T) {
	home := statusHome(t)
	file := filepath.Join(home, "local-status.json")
	got := ReadLocalStatus(file)
	if got["state"] != "unknown" || got["reason"] != "no_snapshot" || len(got) != 2 {
		t.Fatal(got)
	}
	if after := ReadLocalStatus(home); after["state"] != "stopped" {
		t.Fatal(after)
	}
}

// A link at the name is not followed, wherever it points: to a good
// snapshot, to nothing, or to a directory.
func TestLocalStatusLinkAtTheName(t *testing.T) {
	real := statusHome(t)
	for name, target := range map[string]string{
		"to a snapshot":  filepath.Join(real, "local-status.json"),
		"to nothing":     filepath.Join(real, "not-there"),
		"to a directory": real,
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if err := os.Symlink(target, filepath.Join(home, "local-status.json")); err != nil {
				t.Skipf("no symbolic link can be made here: %v", err)
			}
			got := ReadLocalStatus(home)
			if got["state"] != "unknown" || got["reason"] != "unreadable" || len(got) != 2 {
				t.Fatal(got)
			}
		})
	}
	// A home that is reached through a link is a home like any other.
	linked := filepath.Join(t.TempDir(), "linked-home")
	if err := os.Symlink(real, linked); err != nil {
		t.Skipf("no symbolic link can be made here: %v", err)
	}
	if got := ReadLocalStatus(linked); got["state"] != "stopped" {
		t.Fatal(got)
	}
}

func TestLocalStatusClocks(t *testing.T) {
	steady := statusSteadySeconds()
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		if steady < 0 {
			t.Fatal("missing native monotonic clock")
		}
	} else if steady != -1 {
		t.Fatal("unsupported clock must be unavailable")
	}
	// A known, mismatched origin must suppress current counters. A valid
	// stopped snapshot remains meaningful even without any clock.
	home := t.TempDir()
	body := map[string]any{
		"version": 1, "generation": "f00d10c0de451234", "sequence": 1, "valid_for_s": 30,
		"observed_at": time.Now().Unix(), "steady_s": max(0, steady),
		"listeners": map[string]string{"board": "off", "lan": "off"}, "presence": "off",
		"pokes": nil, "outbox": nil, "transports": nil, "wake": nil, "carry": nil,
	}
	path := filepath.Join(home, "local-status.json")
	for _, owner := range []string{"running", "stopped"} {
		body["owner"] = owner
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		missing := ReadLocalStatusAt(home, -1, -1)
		actual := ReadLocalStatus(home)
		if owner == "running" {
			if missing["reason"] != "clock_changed" || len(missing) != 5 {
				t.Fatal(missing)
			}
			if steady < 0 && actual["reason"] != "clock_changed" {
				t.Fatal(actual)
			}
			if steady >= 0 && actual["state"] != "current" {
				t.Fatal(actual)
			}
		} else if missing["state"] != "stopped" || actual["state"] != "stopped" {
			t.Fatal(missing, actual)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, after) {
			t.Fatal("snapshot changed")
		}
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 1 {
		t.Fatal("unexpected files in home")
	}
}

// The steady clock is the one the contract names for this system: not this
// process's own, not the wall clock, and not absent. The test above writes
// and reads with the same function and passes with any of the three (a
// review of 14 December 2026), so this one asks the system itself, and a
// Python where there is one, since Python is what an owner runs on.
func TestLocalStatusSteadyClockIsTheNamedOne(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		if statusSteadySeconds() != -1 {
			t.Fatal("no steady clock is named for this system")
		}
		return
	}
	before := statusSystemSteady(t)
	reader := statusSteadySeconds()
	after := statusSystemSteady(t)
	if reader < before || reader > after {
		t.Fatalf("the reader's steady clock says %d where the system's says %d to %d", reader, before, after)
	}
	// And with that clock a running owner's snapshot is current, by the real clocks.
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "local-status.json"), statusFixture("running", time.Now().Unix(), after), 0600); err != nil {
		t.Fatal(err)
	}
	if got := ReadLocalStatus(home); got["state"] != "current" {
		t.Fatal(got)
	}

	t.Run("python", func(t *testing.T) {
		named := map[string]string{"windows": "QueryPerformanceCounter", "linux": "CLOCK_MONOTONIC"}[runtime.GOOS]
		script := "import time; print(time.get_clock_info('monotonic').implementation); print(int(time.monotonic()))"
		why := "no Python on the path to compare with"
		for _, name := range []string{"python3", "python"} {
			python, err := exec.LookPath(name)
			if err != nil {
				continue
			}
			before := statusSteadySeconds()
			out, err := exec.Command(python, "-c", script).Output()
			after := statusSteadySeconds()
			lines := strings.Fields(string(out))
			if err != nil || len(lines) != 2 {
				why = fmt.Sprintf("%s did not answer (%v)", python, err)
				continue
			}
			if !strings.Contains(lines[0], named) {
				why = fmt.Sprintf("the monotonic clock of %s is %s, not the named %s", python, lines[0], named)
				continue
			}
			owner, err := strconv.ParseInt(lines[1], 10, 64)
			if err != nil || owner < before || owner > after {
				t.Fatalf("a Python owner would write %s where this reader's clock says %d to %d", lines[1], before, after)
			}
			return
		}
		t.Skip(why)
	})
}
