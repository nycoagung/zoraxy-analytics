package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"
)

// Events files written by older releases hold some values in another form
// than this build writes them: a byte that was not UTF-8 as the six
// characters \ufffd, where this build writes the character itself. A
// filter on such a value must still find those lines.
func TestFilterFindsLinesOfOlderReleases(t *testing.T) {
	st := openStore(t, t.TempDir())
	day := savedTestDay()
	lines := `{"t":` + strconv.FormatInt(day+1000, 10) + `,"h":"a.example","ip":"198.51.100.1","m":"GET","p":"/x\ufffdy","s":200,"br":"caf\u00e9"}` + "\n" +
		`{"t":` + strconv.FormatInt(day+2000, 10) + `,"h":"a.example","ip":"198.51.100.1","m":"GET","p":"\u002fplain","s":200}` + "\n"
	if err := os.WriteFile(st.path(dayOf(day)), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.floor = time.Now().UnixMilli()
	st.mu.Unlock()
	for d, v := range map[string]string{"path": "/x\ufffdy", "br": "café", "host": "a.example", "status": "200"} {
		f := &Filter{Eq: map[string]string{d: v}}
		n := 0
		st.scanFiles(context.Background(), st.scans, day, day+dayMs, f, func(*Event) bool { n++; return true })
		if want := map[string]int{"path": 1, "br": 1, "host": 2, "status": 2}[d]; n != want {
			t.Errorf("%s=%q: %d lines found, want %d (needles %q)", d, v, n, want, f.needles())
		}
	}
	// Only a value that any encoder writes the same way is looked for in the line.
	for v, want := range map[string]int{"a.example": 1, "/a/b-c_d.e~f?": 1, "café": 0, "a\ufffdb": 0, `a"b`: 0, `a\b`: 0, "a<b": 0, "a&b": 0, "a\tb": 0, "a\u2028b": 0, "\x7f": 0} {
		if n := len((&Filter{Eq: map[string]string{"path": v}}).needles()); n != want {
			t.Errorf("path %q: %d needles, want %d", v, n, want)
		}
	}
	for v, want := range map[string]int{"200": 1, "0": 1, "+200": 0, "2e2": 0, "200,": 0, "": 0} {
		if n := len((&Filter{Eq: map[string]string{"status": v}}).needles()); n != want {
			t.Errorf("status %q: %d needles, want %d", v, n, want)
		}
	}
}

// A range of IPv4 addresses written the IPv6 way must match IPv4 requests,
// like a single address written that way does.
func TestMappedIPv4Prefix(t *testing.T) {
	for entry, ip := range map[string]string{
		"::ffff:10.0.0.0/104": "10.200.3.4", "::ffff:10.0.0.1/128": "10.0.0.1", "::ffff:10.0.0.1": "10.0.0.1",
		"::ffff:192.168.0.0/112": "192.168.77.1", "10.0.0.0/8": "::ffff:10.1.2.3",
	} {
		if badAddress("ignore_ips", []string{entry}) != "" || !inPrefixes(parsePrefixes([]string{entry}), ip) {
			t.Errorf("%s does not match %s", entry, ip)
		}
	}
	if inPrefixes(parsePrefixes([]string{"::ffff:10.0.0.0/104"}), "11.0.0.1") {
		t.Error("the range matches an address outside it")
	}
	if p, ok := parsePrefix("::ffff:0:0/96"); !ok || p != netip.MustParsePrefix("0.0.0.0/0") {
		t.Errorf("all of IPv4 the IPv6 way: %v", p)
	}
	if p, ok := parsePrefix("2001:db8::/32"); !ok || p != netip.MustParsePrefix("2001:db8::/32") {
		t.Errorf("an IPv6 range: %v", p)
	}
}

// A saved file whose compressed data is damaged after the totals, or that
// holds more than a day can, is not used.
func TestSavedFileDamageAfterTheTotals(t *testing.T) {
	dir := t.TempDir()
	day := savedTestDay()
	st := openStore(t, dir)
	for i := 0; i < 100; i++ {
		st.Add(savedEvent(day, i))
	}
	hoursOf(st, day)
	good, err := os.ReadFile(st.savedPath(dayOf(day)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSaved(bytes.NewReader(good), dayOf(day)); err != nil {
		t.Fatal(err)
	}
	for what, b := range map[string][]byte{
		"wrong checksum": append(append([]byte(nil), good[:len(good)-8]...), 1, 2, 3, 4, 5, 6, 7, 8),
		"no checksum":    good[:len(good)-8],
	} {
		if _, err := decodeSaved(bytes.NewReader(b), dayOf(day)); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	zr, _ := gzip.NewReader(bytes.NewReader(good))
	var plain bytes.Buffer
	plain.ReadFrom(zr)
	var big bytes.Buffer
	zw := gzip.NewWriter(&big)
	zw.Write(plain.Bytes())
	zw.Write(bytes.Repeat([]byte{' '}, maxSavedBytes))
	zw.Close()
	if _, err := decodeSaved(bytes.NewReader(big.Bytes()), dayOf(day)); err == nil {
		t.Error("more than a day can hold: accepted")
	}
}

// A view that takes long to build must not lose the days it built first.
func TestIdleDaysStayDuringAQuery(t *testing.T) {
	st := openStore(t, t.TempDir())
	day := savedTestDay()
	st.Add(savedEvent(day, 0))
	hoursOf(st, day)
	now := time.Now().UnixMilli()
	st.mu.Lock()
	st.querying++
	st.mu.Unlock()
	st.evictIdle(now + 10*idleMs)
	st.mu.Lock()
	kept := st.loaded[dayOf(day)]
	st.querying--
	st.mu.Unlock()
	st.evictIdle(now + 10*idleMs)
	st.mu.Lock()
	gone := !st.loaded[dayOf(day)]
	st.mu.Unlock()
	if !kept || !gone {
		t.Fatalf("kept during the query: %v, dropped after: %v", kept, gone)
	}
	st.mu.Lock()
	st.floor = now
	st.mu.Unlock()
	st.Query(context.Background(), day, day+dayMs, hourMs, 0, nil)
	st.mu.Lock()
	q := st.querying
	st.mu.Unlock()
	if q != 0 {
		t.Fatalf("%d queries still counted as running", q)
	}
}
