package aamio

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

// ReadLocalStatus reads one local-status.json from an explicit local home.
// It neither starts a client nor takes the owner's lock. Only state "current"
// carries counters. All observations are unsigned and grant no authority.
func ReadLocalStatus(home string) map[string]any {
	return readLocalStatus(home, func() (int64, int64) {
		return time.Now().Unix(), statusSteadySeconds()
	})
}

// ReadLocalStatusAt accepts Unix and system monotonic seconds for readers
// that share the writer's clock origin. Pass -1 for an unavailable clock.
func ReadLocalStatusAt(home string, wall, steady int64) map[string]any {
	return readLocalStatus(home, func() (int64, int64) { return wall, steady })
}

const statusLimit = 4096

func readLocalStatus(home string, now func() (int64, int64)) map[string]any {
	unreadable := map[string]any{"state": "unknown", "reason": "unreadable"}
	// A home spelled as a network path, or as a device that is no disk, is refused
	// here, before anything is opened: the reader never goes to the network for it.
	// Any other spelling is a local path and the system's to judge. A test for "//"
	// and "://" used to stand here, and refused homes that are there: \\?\C:\home
	// on Windows, //home and a directory named with "://" on Linux, while
	// \??\UNC\host\share went through (a review of 14 December 2026).
	if home == "" || statusForeignHome(home) {
		return unreadable
	}
	// openStatusSnapshot answers for what it opened, not for the name: a regular
	// file, with no link followed and no pipe waited for. A name that is not
	// there is no snapshot, and so is a home that is itself a file.
	f, err := openStatusSnapshot(filepath.Join(home, "local-status.json"))
	if err != nil {
		if statusMissing(err) {
			return map[string]any{"state": "unknown", "reason": "no_snapshot"}
		}
		return unreadable
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, statusLimit+1))
	if err != nil || len(data) > statusLimit || !utf8.Valid(data) {
		return unreadable
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, ok := statusValue(dec, 0)
	snapshot, object := root.(map[string]any)
	if !ok || !object || !validSnapshot(snapshot) {
		return unreadable
	}
	if _, err := dec.Token(); err != io.EOF {
		return unreadable
	}

	header := map[string]any{
		"generation":  snapshot["generation"],
		"sequence":    snapshot["sequence"],
		"observed_at": snapshot["observed_at"],
	}
	if snapshot["owner"] == "stopped" {
		header["state"] = "stopped"
		return header
	}
	wall, steady := now()
	observed, recorded := snapshot["observed_at"].(int64), snapshot["steady_s"].(int64)
	header["state"] = "unknown"
	header["reason"] = "clock_changed"
	if wall < observed || steady < recorded {
		return header
	}
	wallAge, steadyAge := wall-observed, steady-recorded
	if skew := wallAge - steadyAge; skew < -2 || skew > 2 {
		return header
	}
	if wallAge >= 30 || steadyAge >= 30 {
		header["reason"] = "stale"
		return header
	}
	snapshot["state"] = "current"
	return snapshot
}

// Ordinary map decoding silently accepts duplicate keys. Decode at most
// three object levels, comparing keys after unescaping and preserving int64.
func statusValue(d *json.Decoder, depth int) (any, bool) {
	token, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch v := token.(type) {
	case nil, string:
		return v, true
	case json.Number:
		// A count has no minus sign: -0 is no more a count than -1, though it
		// parses as zero (a review of 14 December 2026).
		n, err := v.Int64()
		return n, err == nil && n >= 0 && v[0] != '-'
	case json.Delim:
		if v != '{' || depth >= 3 {
			return nil, false
		}
		obj := make(map[string]any)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, false
			}
			if _, duplicate := obj[name]; duplicate {
				return nil, false
			}
			value, ok := statusValue(d, depth+1)
			if !ok {
				return nil, false
			}
			obj[name] = value
		}
		end, err := d.Token()
		return obj, err == nil && end == json.Delim('}')
	default:
		return nil, false
	}
}

var statusGeneration = regexp.MustCompile("^[0-9a-f]{16}$")

func statusChoice(value any, options ...string) bool {
	s, ok := value.(string)
	return ok && slices.Contains(options, s)
}

func validSnapshot(m map[string]any) bool {
	generation, _ := m["generation"].(string)
	if !statusGeneration.MatchString(generation) || m["valid_for_s"] != int64(30) ||
		!statusChoice(m["owner"], "running", "stopped") ||
		!statusChoice(m["presence"], "off", "published", "failed", "unknown") {
		return false
	}
	for _, key := range []string{"sequence", "observed_at", "steady_s"} {
		if n, ok := m[key].(int64); !ok || n > (1<<53)-1 {
			return false
		}
	}
	listeners, _ := m["listeners"].(map[string]any)
	if len(listeners) != 2 || !statusChoice(listeners["board"], "off", "listening", "retrying") ||
		!statusChoice(listeners["lan"], "off", "requested") {
		return false
	}
	for group, fields := range map[string][2]string{
		"pokes":      {"live", "unanswered"},
		"outbox":     {"pending", "unknown"},
		"transports": {"up", "down"},
		"carry":      {"awaiting_receipt", "unknown"},
		"wake":       {"active", "uncertain"},
	} {
		v, present := m[group]
		if !present {
			return false
		}
		if v == nil || v == "error" {
			continue
		}
		counters, _ := v.(map[string]any)
		if len(counters) != 2 {
			return false
		}
		for _, field := range fields {
			if n, ok := counters[field].(int64); !ok || n > (1<<53)-1 {
				return false
			}
		}
	}
	// Every required key is now present except version and v2 sends.
	if m["version"] == int64(1) {
		return len(m) == 14
	}
	sends, _ := m["sends"].(map[string]any)
	if m["version"] != int64(2) || len(m) != 15 || len(sends) == 0 {
		return false
	}
	for medium, value := range sends {
		if !statusChoice(medium, "lan", "tcp", "serial", "bt", "ble", "sim-radio", "earshot", "qrcast", "other") {
			return false
		}
		counters, _ := value.(map[string]any)
		if len(counters) != 6 {
			return false
		}
		for _, field := range []string{"confirmed", "queued", "handed_over", "unknown", "bytes", "confirmed_ms"} {
			if _, ok := counters[field].(int64); !ok {
				return false
			}
		}
	}
	return true
}
