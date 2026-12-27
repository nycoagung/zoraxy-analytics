package main

import (
	"fmt"
	"testing"
	"time"
)

// A host with two tags that both have this plugin: Zoraxy offers each of its
// requests to the plugin once per tag, one call after the other, and the calls
// are the same byte for byte (only X-Zoraxy-RequestID, made anew for each call,
// differs). They are one request.

func call(t *testing.T, p *Pipeline, body []byte, after time.Duration) *sniffed {
	t.Helper()
	s, err := decodeSniff(body)
	if err != nil {
		t.Fatal(err)
	}
	s.at = s.at.Add(after)
	p.OnSniff(s)
	return s
}

func all(st *Store) []Event {
	ev, _ := st.Since(0, 100, nil)
	return ev
}

func TestHostWithTwoTagsIsCountedOnce(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	for i := 0; i < 3; i++ { // the same visitor asks for the same page three times on one connection
		body := sniffJSON("198.51.100.1:4711", "198.51.100.1", "a.example", "/feed", map[string]string{"Accept-Language": "de"})
		call(t, p, body, 0)
		call(t, p, body, 4*time.Millisecond)
		p.OnLogLine(parseLogLine(logLine(time.Now(), "GET /feed 200"), time.Local), "/feed")
	}
	p.Sweep(time.Now().Add(pendingWaitLogged + time.Minute))
	ev := all(st)
	if len(ev) != 3 {
		t.Fatalf("3 requests were stored as %d", len(ev))
	}
	for _, e := range ev {
		if e.Src != "both" || e.Lang != "de" || e.Status != 200 {
			t.Errorf("stored without its other half: %+v", e)
		}
	}
	if c := p.Counters(); c["unlogged"] != uint64(0) || c["pending"] != 0 || c["copies"] != uint64(3) {
		t.Errorf("counters: %v", c)
	}
}

func TestTagsOnAHostWithoutLogLines(t *testing.T) {
	for name, end := range map[string]func(*Pipeline){
		"sweep":    func(p *Pipeline) { p.Sweep(time.Now().Add(pendingWait + time.Minute)) },
		"shutdown": func(p *Pipeline) { p.SweepUnlogged() },
	} {
		p, st := newTestPipe(t)
		body := sniffJSON("198.51.100.1:4711", "198.51.100.1", "quiet.example", "/", nil)
		for i := 0; i < 3; i++ { // three tags
			call(t, p, body, time.Duration(i)*time.Millisecond)
		}
		end(p)
		if ev := all(st); len(ev) != 1 || ev[0].Class != "unlogged" {
			t.Errorf("%s: one request was stored as %d", name, len(ev))
		}
		st.Close()
	}
}

// The oldest waiting request gives way when the table is full. A copy must not
// be recorded then either.
func TestCopyGivesWayUnrecorded(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	body := sniffJSON("198.51.100.1:4711", "198.51.100.1", "quiet.example", "/first", nil)
	call(t, p, body, 0)
	call(t, p, body, time.Millisecond)
	for i := 0; i < pendingMax; i++ {
		p.OnSniff(&sniffed{at: time.Now(), host: "quiet.example", method: "GET", path: fmt.Sprintf("/%d", i), zip: "198.51.100.2"})
	}
	if ev := all(st); len(ev) != 1 || ev[0].Path != "/first" {
		t.Fatalf("%d events, want the first request once", len(ev))
	}
	if c := p.Counters(); c["evicted"] != uint64(1) || c["pending"] != pendingMax {
		t.Errorf("counters: %v", c)
	}
}

// Equal requests that are requests of their own must all be counted, and each
// must keep what its headers say (here: who the visitor behind the proxy is).
func TestEqualRequestsAreNotCopies(t *testing.T) {
	hdr := map[string]string{"X-Forwarded-For": "203.0.113.9"}
	one := sniffJSON("192.0.2.1:4711", "192.0.2.1", "a.example", "/poll", hdr)

	// two at the same time on one HTTP/2 connection: every log line is a request
	p, st := newTestPipe(t)
	p.trusted = parsePrefixes([]string{"192.0.2.0/24"})
	call(t, p, one, 0)
	call(t, p, one, 2*time.Millisecond)
	for i := 0; i < 2; i++ {
		e := parseLogLine(logLine(time.Now(), "GET /poll 200"), time.Local)
		e.IP = "192.0.2.1"
		p.OnLogLine(e, "/poll")
	}
	ev := all(st)
	if len(ev) != 2 || ev[0].IP != "203.0.113.9" || ev[1].IP != "203.0.113.9" {
		t.Errorf("two requests at once: %+v", ev)
	}
	st.Close()

	// without log lines: later on the same connection, another connection, another cookie
	for name, second := range map[string]struct {
		body  []byte
		after time.Duration
	}{
		"later":              {one, 200 * time.Millisecond},
		"another connection": {sniffJSON("192.0.2.1:4712", "192.0.2.1", "a.example", "/poll", hdr), time.Millisecond},
		"another cookie":     {sniffJSON("192.0.2.1:4711", "192.0.2.1", "a.example", "/poll", map[string]string{"X-Forwarded-For": "203.0.113.9", "Cookie": "b=2"}), time.Millisecond},
	} {
		p, st := newTestPipe(t)
		call(t, p, one, 0)
		call(t, p, second.body, second.after)
		p.Sweep(time.Now().Add(pendingWait + time.Minute))
		if ev := all(st); len(ev) != 2 {
			t.Errorf("%s: 2 requests were stored as %d", name, len(ev))
		}
		st.Close()
	}
}

// Two equal requests at once and one of another visitor behind the same proxy
// address: the second line of the first visitor is not given the other's request.
func TestCopyBeforeAnotherVisitorsRequest(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	first := sniffJSON("198.51.100.1:4711", "198.51.100.1", "a.example", "/", map[string]string{"User-Agent": "first/1.0", "Accept-Language": "de"})
	call(t, p, first, 0)
	call(t, p, first, time.Millisecond)
	call(t, p, sniffJSON("198.51.100.1:4712", "198.51.100.1", "a.example", "/", map[string]string{"User-Agent": "second/1.0", "Accept-Language": "fr"}), 0)
	for _, ua := range []string{"first/1.0", "first/1.0", "second/1.0"} {
		e := parseLogLine(logLine(time.Now(), "GET / 200"), time.Local)
		e.UA = ua
		p.OnLogLine(e, "/")
	}
	got := ""
	for _, e := range all(st) {
		got += e.Lang + " "
	}
	if got != "de de fr " {
		t.Fatalf("the lines were given the requests %q", got)
	}
}

// A program that asks again and again on one connection, on a host without
// log lines: each of its requests has its own copies.
func TestRepeatedRequestsOfAHostWithoutLogLines(t *testing.T) {
	for _, tags := range []int{2, 3} {
		p, st := newTestPipe(t)
		body := sniffJSON("198.51.100.1:4711", "198.51.100.1", "quiet.example", "/poll", nil)
		for i := 0; i < 5; i++ {
			for k := 0; k < tags; k++ {
				call(t, p, body, time.Duration(i)*5*time.Second+time.Duration(k)*2*time.Millisecond)
			}
		}
		p.Sweep(time.Now().Add(pendingWait + time.Minute))
		if n := len(all(st)); n != 5 {
			t.Errorf("%d tags: 5 requests were stored as %d", tags, n)
		}
		if c := p.Counters(); c["copies"] != uint64(5*(tags-1)) || c["pending"] != 0 {
			t.Errorf("%d tags: counters %v", tags, c)
		}
		st.Close()
	}
}
