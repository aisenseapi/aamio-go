package aamio

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// What a writer expects at the address (X-Expect), which the service judges
// where it stores the message. An inbox can close between the look at its gate
// and the message, and the message then opened a new thread there that nobody
// read. It is said when the caller asks for it, and always by an answer to a
// post, whose inbox the board has seen open.

// expects is X-Expect of every message that was posted, "-" where it was not sent.
func expects(seen *[]recorded) []string {
	found := []string{}
	for _, r := range *seen {
		if r.method != "POST" {
			continue
		}
		if values, there := r.headers["X-Expect"]; there {
			found = append(found, strings.Join(values, ","))
		} else {
			found = append(found, "-")
		}
	}
	return found
}

func TestAMessageSaysWhatItExpectsOnlyWhenItIsAskedTo(t *testing.T) {
	const w, instance = "qqqqqqqqqqqqqqqqqqqq", "abcdefghijklmnop"
	b, seen := board(t, func(r recorded) (int, string) {
		switch {
		case strings.HasSuffix(r.path, "/gate"):
			return 200, `{}`
		case string(r.body) == "work" && r.headers.Get("X-Work") == "":
			return 428, `{"error":"Work is asked for","gate":{"require":{"pow":{"bits":4,"covers":1}}},"seconds_left":600}`
		}
		return 201, `{"seq":1}`
	})
	for _, one := range []struct {
		body string
		opts SendOptions
	}{
		{"nothing said", SendOptions{}},
		{"an open inbox", SendOptions{Expect: "open"}},
		{"unsigned, that very thread", SendOptions{Unsigned: true, Expect: instance}},
		{"work", SendOptions{Expect: "open"}},
	} {
		if sent, err := b.Client.Send(w, []byte(one.body), one.opts); err != nil || sent.Status != 201 {
			t.Fatalf("%s: %+v %v", one.body, sent, err)
		}
	}
	// The last one went twice: once refused for its work, and once with it.
	if got := expects(seen); !reflect.DeepEqual(got, []string{"-", "open", instance, "open", "open"}) {
		t.Fatalf("X-Expect of each message: %v", got)
	}
}

func TestAnInboxThatIsNotOpenTakesItsGateWithIt(t *testing.T) {
	l := &lives{gates: []string{`{}`}, lefts: []string{"600"}, post: 412}
	c := l.serve(t)
	sent, err := c.Send("qqqqqqqqqqqqqqqqqqqq", []byte("hello"), SendOptions{Expect: "open"})
	if _, ok := c.SecondsLeft("qqqqqqqqqqqqqqqqqqqq"); err != nil || ok || sent.Status != 412 || sent.Stopped || l.posts != 1 {
		t.Fatalf("the answer is given as it came, and the gate is forgotten: %+v %v, kept %v", sent, err, ok)
	}
}

func TestAMessageCanBeForTheThreadWhoseGateWasRead(t *testing.T) {
	const w, first, second = "qqqqqqqqqqqqqqqqqqqq", "abcdefghijklmn27", "bbbbbbbbbbbbbbbb"
	status, named, there, stored := 200, first, first, 0
	server := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, in *http.Request) {
		switch {
		case strings.HasSuffix(in.URL.Path, "/gate"):
			if named != "" {
				out.Header().Set("X-Instance", named)
			}
			out.WriteHeader(status)
		case in.Header.Get("X-Expect") == there:
			stored++
			out.WriteHeader(201)
		default:
			out.WriteHeader(412)
		}
		out.Write([]byte(`{}`))
	}))
	defer server.Close()
	c := New(server.URL, nil)
	if got := c.Instance(w); got != "" {
		t.Fatalf("no gate has been read, so no thread is known: %q", got)
	}
	c.Gate(w, true)
	if got := c.Instance(w); got != first {
		t.Fatalf("the gate named its thread: %q", got)
	}
	if sent, err := c.Send(w, []byte("hello"), SendOptions{Expect: c.Instance(w)}); err != nil || sent.Status != 201 || stored != 1 {
		t.Fatalf("it is there still: %+v %v", sent, err)
	}
	// Its owner closes it and opens another at the same address.
	named, there = second, second
	if sent, err := c.Send(w, []byte("hello"), SendOptions{Expect: c.Instance(w)}); err != nil || sent.Status != 412 || stored != 1 || c.Instance(w) != "" {
		t.Fatalf("another thread gets nothing, and the one that is gone is forgotten: %+v %v, kept %q", sent, err, c.Instance(w))
	}
	for _, name := range []string{"", "abcdefghijklmn2", "abcdefghijklmn277", "ABCDEFGHIJKLMN27", "abcdefghijklmn21", "abcdefg hijklmn2", "open", first + ", " + second} {
		status, named = 200, first
		c.Gate(w, true)
		named = name
		if c.Gate(w, true); c.Instance(w) != "" {
			t.Fatalf("%q is no name of a thread, and the one from before is not kept: %q", name, c.Instance(w))
		}
	}
	named = first
	c.Gate(w, true)
	status = 404
	if gate := c.Gate(w, true); gate != nil || c.Instance(w) != "" {
		t.Fatalf("a gate that is gone names nobody: %v %q", gate, c.Instance(w))
	}
}

func TestAnAnswerToAPostExpectsItsInboxToBeOpen(t *testing.T) {
	b, seen := board(t, func(r recorded) (int, string) {
		if strings.HasSuffix(r.path, "/gate") {
			return 200, `{}`
		}
		return 201, `{"seq":1}`
	})
	poster, _ := Generate()
	post := map[string]any{"id": "pppppppppppppppppppp", "w": "qqqqqqqqqqqqqqqqqqqq", "key": poster.Public}
	if sent, err := b.Answer(post, "rrrrrrrrrrrrrrrrrrrr", "I can", nil); err != nil || sent.Status != 201 {
		t.Fatalf("the answer goes: %+v %v", sent, err)
	}
	if got := expects(seen); !reflect.DeepEqual(got, []string{"open"}) {
		t.Fatalf("it is for an open inbox: %v", got)
	}
}
