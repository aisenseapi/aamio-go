package aamio

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A redirect is an answer and is never followed (the health and security check
// of 28 November 2026). net/http followed up to ten and sent headers it does not
// know as sensitive along: X-Read, the capability to read a thread, and X-Scope,
// to wherever the answer pointed. Two servers on this machine: one answers
// every request with a redirect, the other is where it points and writes down
// every request that reaches it.

type seenRequest struct {
	Method, Path, Read, Scope string
}

func redirectPair(t *testing.T, code int) (service *httptest.Server, elsewhere *httptest.Server, seen func() []seenRequest, moved func() int) {
	t.Helper()
	var mu sync.Mutex
	var got []seenRequest
	count := 0
	elsewhere = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		got = append(got, seenRequest{r.Method, r.URL.RequestURI(), r.Header.Get("X-Read"), r.Header.Get("X-Scope")})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"messages":[]}`))
	}))
	service = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		count++
		mu.Unlock()
		w.Header().Set("Location", elsewhere.URL+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"error":"moved"}`))
	}))
	t.Cleanup(func() {
		service.Close()
		elsewhere.Close()
	})
	seen = func() []seenRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenRequest(nil), got...)
	}
	moved = func() int {
		mu.Lock()
		defer mu.Unlock()
		return count
	}
	return service, elsewhere, seen, moved
}

func TestARedirectIsAnAnswerAndIsNotFollowed(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, method := range []string{"GET", "POST"} {
			t.Run(fmt.Sprintf("%s %d", method, code), func(t *testing.T) {
				service, _, seen, moved := redirectPair(t, code)
				c := New(service.URL, nil)
				var body []byte
				if method == "POST" {
					body = []byte(`{"hello":true}`)
				}
				a := c.Call(method, service.URL+"/abcdefghijklmnopqrst?after=0", body, map[string]string{"X-Read": "a-read-key-for-the-test-only", "X-Scope": "a-scope-key-for-the-test-only"})
				if a.Status != code || a.Body["error"] != "moved" {
					t.Fatalf("the redirect should be the answer as the service gave it, got %d %q", a.Status, a.Text)
				}
				if moved() != 1 {
					t.Fatalf("one request to the host this client was given, got %d", moved())
				}
				if got := seen(); len(got) != 0 {
					t.Fatalf("nothing should reach where the redirect pointed, got %+v", got)
				}
			})
		}
	}
}

func TestAnAnswerThatIsNoRedirectComesAsBefore(t *testing.T) {
	_, elsewhere, seen, _ := redirectPair(t, 302)
	c := New(elsewhere.URL, nil)
	a := c.Call("GET", elsewhere.URL+"/abcdefghijklmnopqrst?after=0", nil, map[string]string{"X-Read": "a-read-key-for-the-test-only"})
	if a.Status != 200 || !strings.Contains(a.Text, "messages") {
		t.Fatalf("got %d %q", a.Status, a.Text)
	}
	got := seen()
	if len(got) != 1 || got[0] != (seenRequest{"GET", "/abcdefghijklmnopqrst?after=0", "a-read-key-for-the-test-only", ""}) {
		t.Fatalf("the request should arrive once with its headers, got %+v", got)
	}
}
