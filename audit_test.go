package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// sniffLines is a sniff call whose headers may have several lines each.
func sniffLines(remote, host, uri string, hdr map[string][]string) []byte {
	b, _ := json.Marshal(sniffPayload{Method: "GET", Header: hdr, RemoteAddr: remote, ClientIP: cleanIP(remote), Host: host,
		RequestURI: uri, Proto: "HTTP/1.1"})
	return b
}

// The visitor writes the start of X-Forwarded-For, as long as they like and
// in a line of their own if they like. The proxy's entry at the end counts.
func TestForwardedForIsReadFromItsEnd(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := NewPipeline(Config{StoreQuery: true, TrustedProxies: []string{"10.0.0.0/8"}}, &GeoDB{}, nil, st)
	n := 0
	via := func(hdr map[string][]string) Event {
		t.Helper()
		n++
		uri := fmt.Sprintf("/%d", n)
		s, err := decodeSniff(sniffLines("10.0.0.2:4711", "a.example", uri, hdr))
		if err != nil {
			t.Fatal(err)
		}
		p.OnSniff(s)
		line := time.Now().Format("[2006-01-02 15:04:05.000000]") + " [router:host-http] [origin:a.example] [client: 10.0.0.2] [useragent: ] GET " + uri + " 200"
		p.OnLogLine(parseLogLine(line, time.Local), uri)
		e := lastEvent(st)
		if e.Path != uri || e.Src != "both" {
			t.Fatalf("%s was not joined: %+v", uri, e)
		}
		return e
	}
	long := strings.Repeat("198.51.100.66, ", 1200) // more than 8 KiB of the visitor's own entries
	for name, hdr := range map[string]map[string][]string{
		"a long list":         {"X-Forwarded-For": {long + "203.0.113.9"}},
		"an exact fit":        {"X-Forwarded-For": {long[:8192-len(", 198.51.100.66")] + ", 198.51.100.66, 203.0.113.9"}},
		"a line of its own":   {"X-Forwarded-For": {"198.51.100.66", "203.0.113.9"}},
		"long lines":          {"X-Forwarded-For": {long + "198.51.100.66", long + "198.51.100.66", "203.0.113.9"}},
		"another spelling":    {"x-forwarded-for": {"198.51.100.66, 203.0.113.9"}},
		"two spellings":       {"x-forwarded-for": {"198.51.100.66"}, "X-Forwarded-For": {"203.0.113.9"}},
		"with the port":       {"X-Forwarded-For": {"198.51.100.66, 203.0.113.9:51000"}},
		"through two proxies": {"X-Forwarded-For": {"198.51.100.66, 203.0.113.9, 10.0.0.7"}},
	} {
		if e := via(hdr); e.IP != "203.0.113.9" || e.Via != "proxy" || e.Peer != "10.0.0.2" {
			t.Errorf("%s: client %q via %q peer %q", name, e.IP, e.Via, e.Peer)
		}
	}
	// what is left of an entry that was cut must not be read as an address:
	// the 256 bytes kept here begin inside the first entry, one digit in
	cutAt := "192.0.2.4" + strings.Repeat(", 10.0.0.3", 20) + strings.Repeat(", 10.0.0.133", 4)
	if len(cutAt) != maxHops+1 {
		t.Fatalf("the list is %d bytes, want %d", len(cutAt), maxHops+1)
	}
	if e := via(map[string][]string{"X-Forwarded-For": {cutAt}}); e.IP != "10.0.0.2" || e.Via != viaHidden {
		t.Errorf("a cut entry: client %q via %q", e.IP, e.Via)
	}
	// a proxy that does not say who the visitor is: its own address, marked
	hidden := p.Counters()["hidden_client"].(uint64)
	for name, hdr := range map[string]map[string][]string{
		"no header":  {},
		"unreadable": {"X-Forwarded-For": {"203.0.113.9, unknown"}},
	} {
		if e := via(hdr); e.IP != "10.0.0.2" || e.Via != viaHidden || e.CC != "" {
			t.Errorf("%s: client %q via %q country %q", name, e.IP, e.Via, e.CC)
		}
	}
	if got := p.Counters()["hidden_client"].(uint64) - hidden; got != 2 {
		t.Errorf("%d requests counted as hidden, want 2", got)
	}
	// CF-Visitor is Cloudflare's header: from another proxy it says nothing
	if e := via(map[string][]string{"X-Forwarded-For": {"203.0.113.9"}, "Cf-Visitor": {`{"scheme":"https"}`}}); e.Sch != "" || e.Port != 0 {
		t.Errorf("Cf-Visitor from a proxy that is not Cloudflare: scheme %q port %d", e.Sch, e.Port)
	}
	if e := via(map[string][]string{"X-Forwarded-For": {"203.0.113.9"}, "X-Forwarded-Proto": {"https"}}); e.Sch != "https" || e.Port != 443 {
		t.Errorf("X-Forwarded-Proto: scheme %q port %d", e.Sch, e.Port)
	}
}

// Equal requests of two visitors behind one proxy address end in the other
// order than they began: each line takes the request with its user agent.
func TestJoinPrefersTheLinesUserAgent(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	for _, ua := range []string{"first/1.0", "second/1.0"} {
		s, _ := decodeSniff(sniffJSON("198.51.100.7:4711", "198.51.100.7", "a.example", "/", map[string]string{
			"User-Agent": ua, "Accept-Language": map[string]string{"first/1.0": "de", "second/1.0": "fr"}[ua]}))
		p.OnSniff(s)
	}
	line := func(ua string) *Event {
		return parseLogLine(time.Now().Format("[2006-01-02 15:04:05.000000]")+" [router:host-http] [origin:a.example] [client: 198.51.100.7] [useragent: "+ua+"] GET / 200", time.Local)
	}
	p.OnLogLine(line("second/1.0"), "/")
	if e := lastEvent(st); e.Lang != "fr" || e.Src != "both" {
		t.Fatalf("the second visitor's line: %+v", e)
	}
	p.OnLogLine(line("first/1.0"), "/")
	if e := lastEvent(st); e.Lang != "de" || e.Src != "both" {
		t.Fatalf("the first visitor's line: %+v", e)
	}
	// no request with that user agent is waiting: the oldest one that fits
	s, _ := decodeSniff(sniffJSON("198.51.100.7:4711", "198.51.100.7", "a.example", "/", map[string]string{"User-Agent": "third/1.0", "Accept-Language": "it"}))
	p.OnSniff(s)
	p.OnLogLine(line("rewritten on the way"), "/")
	if e := lastEvent(st); e.Lang != "it" || e.Src != "both" {
		t.Fatalf("a line with another user agent: %+v", e)
	}
}

// Made-up host names must not keep a real host out of the table of hosts
// that write log lines: its long requests would be recorded twice.
func TestLogHostTableGivesWay(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	now := time.Now().UnixMilli()
	p.mu.Lock()
	for i := 0; i < maxLogHosts+500; i++ {
		p.noteLog(fmt.Sprintf("made-up-%d.example", i), now-int64(maxLogHosts+500-i))
	}
	p.noteLog("real.example", now)
	n, real, newest, oldest := len(p.hostLogAt), p.logs("real.example"), p.logs(fmt.Sprintf("made-up-%d.example", maxLogHosts+499)), p.logs("made-up-0.example")
	p.mu.Unlock()
	if n > maxLogHosts || !real || !newest || oldest {
		t.Fatalf("%d hosts, the real one known: %v, the newest: %v, the oldest: %v", n, real, newest, oldest)
	}
}

// A stop must not lose the requests still waiting on a host that writes no
// log lines; those of a host that does are left to their line.
func TestShutdownRecordsWaitingRequests(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	p.OnLogLine(parseLogLine(logLine(time.Now(), "GET /earlier 200"), time.Local), "/earlier") // a.example writes log lines
	for host, uri := range map[string]string{"a.example": "/still-open", "quiet.example": "/waiting"} {
		s, _ := decodeSniff(sniffJSON("198.51.100.1:4711", "198.51.100.1", host, uri, nil))
		p.OnSniff(s)
	}
	p.SweepUnlogged()
	ev, _ := st.Since(0, 10, nil)
	if len(ev) != 2 || ev[1].Host != "quiet.example" || ev[1].Path != "/waiting" || ev[1].Class != "unlogged" {
		t.Fatalf("stored at the stop: %+v", ev)
	}
	if c := p.Counters(); c["pending"] != 1 || c["unlogged"] != uint64(1) {
		t.Fatalf("counters: %v", c)
	}
}

// Zoraxy sends the request headers as JSON, where "<" takes six bytes: a
// megabyte of them must still be read, and a call that is not read is counted.
func TestLongSniffIsRead(t *testing.T) {
	a, _ := testApp(t)
	h := a.routes()
	post := func(body []byte) {
		r := httptest.NewRequest("POST", sniffPath+"/x", bytes.NewReader(body))
		r.Header.Set("X-Zoraxy-RequestID", "1")
		r.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	post(sniffLines("198.51.100.1:4711", "a.example", "/long", map[string][]string{"X-Padding": {strings.Repeat("<", 1<<20)}, "Accept-Language": {"nl"}}))
	if c := a.pipe.Counters(); c["sniffs"] != uint64(1) || c["bad_sniffs"] != uint64(0) {
		t.Fatalf("a megabyte of headers: %v", c)
	}
	post(append([]byte(`{"method":"`), bytes.Repeat([]byte("G"), maxSniff)...))
	post([]byte(`{"method":`))
	if c := a.pipe.Counters(); c["sniffs"] != uint64(1) || c["bad_sniffs"] != uint64(2) {
		t.Fatalf("calls that cannot be read: %v", c)
	}
}

// A page of another site, open in a browser on the proxy host, cannot read an
// answer; it must not be able to keep the plugin counting either.
func TestOtherSitesPageRefused(t *testing.T) {
	a, _ := testApp(t)
	h := a.routes()
	for _, c := range []struct {
		path, site string
		want       int
	}{
		{"/api/status", "", 200}, {"/api/status", "same-origin", 200}, {"/api/status", "none", 200},
		{"/api/status", "cross-site", 403}, {"/api/summary", "same-site", 403}, {"/api/export.csv?range=30d", "cross-site", 403},
		{"/api/export.csv?range=30m", "same-origin", 200},
		{"/", "cross-site", 200}, // a link to the dashboard from elsewhere still opens it
	} {
		r := httptest.NewRequest("GET", uiPath+c.path, nil)
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s from %q: %d, want %d", c.path, c.site, w.Code, c.want)
		}
	}
}

// An ignore_hosts entry that can match no request would leave its host
// recorded and say so nowhere.
func TestIgnoreHostsAreChecked(t *testing.T) {
	load := func(hosts string) Config {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"ignore_hosts": [`+hosts+`]}`), 0o600)
		return loadConfig(dir)
	}
	for _, good := range []string{`"a.example"`, `" A.Example ", "b.example."`, `"192.0.2.1", "[2001:db8::1]", "2001:db8::1"`, `""`, ``} {
		if c := load(good); c.Err != "" {
			t.Errorf("%s: %s", good, c.Err)
		}
	}
	for _, bad := range []string{`"a.example:8443"`, `"https://a.example"`, `"*.example"`, `"a.example/path"`, `"a.example b.example"`, `"192.0.2.0/24"`} {
		if c := load(bad); !strings.Contains(c.Err, "ignore_hosts") {
			t.Errorf("%s was accepted (%q)", bad, c.Err)
		}
	}
	// an address is matched as a request's host is recorded: without brackets
	st, err := NewStore(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := NewPipeline(Config{IgnoreHosts: []string{"[2001:DB8::1]"}}, &GeoDB{}, nil, st)
	line := time.Now().Format("[2006-01-02 15:04:05.000000]") + " [router:host-http] [origin:[2001:db8::1]:8443] [client: 198.51.100.1] [useragent: x] GET / 200"
	p.OnLogLine(parseLogLine(line, time.Local), "/")
	if c := p.Counters(); c["ignored"] != uint64(1) {
		t.Fatalf("an address as host: %v", c)
	}
}

// When the clocks go back, one hour of the day comes twice and the log does
// not say which of the two a line is from. Read in order they still are.
func TestTheHourThatComesTwice(t *testing.T) {
	for _, c := range []struct {
		zone, file string
		lines      []string
		want       []string // UTC
	}{
		{"Australia/Sydney", "zr_2026-4.log", // 03:00 becomes 02:00 on 5 April
			[]string{"2026-04-05 01:50:00", "2026-04-05 02:10:00", "2026-04-05 02:50:00", "2026-04-05 02:10:00", "2026-04-05 02:50:00", "2026-04-05 03:05:00"},
			[]string{"04-04 14:50", "04-04 15:10", "04-04 15:50", "04-04 16:10", "04-04 16:50", "04-04 17:05"}},
		{"America/New_York", "zr_2026-11.log", // 02:00 becomes 01:00 on 1 November
			[]string{"2026-11-01 00:50:00", "2026-11-01 01:10:00", "2026-11-01 01:50:00", "2026-11-01 01:10:00", "2026-11-01 01:50:00", "2026-11-01 02:05:00"},
			[]string{"11-01 04:50", "11-01 05:10", "11-01 05:50", "11-01 06:10", "11-01 06:50", "11-01 07:05"}},
		{"Europe/London", "zr_2026-10.log", // 02:00 becomes 01:00 on 25 October
			[]string{"2026-10-25 00:59:59", "2026-10-25 01:00:00", "2026-10-25 01:59:59", "2026-10-25 01:00:00", "2026-10-25 01:59:58", "2026-10-25 02:00:00"},
			[]string{"10-24 23:59", "10-25 00:00", "10-25 00:59", "10-25 01:00", "10-25 01:59", "10-25 02:00"}},
		{"Australia/Sydney", "zr_2026-10.log", // 02:00 becomes 03:00 on 4 October: no hour comes twice
			[]string{"2026-10-04 01:59:00", "2026-10-04 03:01:00", "2026-10-04 03:59:00"},
			[]string{"10-03 15:59", "10-03 16:01", "10-03 16:59"}},
		{"UTC", "zr_2026-4.log",
			[]string{"2026-04-05 02:10:00", "2026-04-05 02:50:00", "2026-04-05 02:10:00"},
			[]string{"04-05 02:10", "04-05 02:50", "04-05 02:10"}},
	} {
		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Skipf("no time zone data here: %v", err)
		}
		dir := t.TempDir()
		logDir := filepath.Join(dir, "log")
		os.MkdirAll(logDir, 0o755)
		var text string
		for _, l := range c.lines {
			text += "[" + l + ".000000] [router:host-http] [origin:a.example] [client: 198.51.100.2] [useragent: x] GET / 200\n"
		}
		os.WriteFile(filepath.Join(logDir, c.file), []byte(text), 0o644)
		var got []string
		tl := NewTailer(Config{LogDir: logDir, LogPrefix: "zr", DataDir: dir, RetentionDays: 36500, Backfill: true},
			func(e *Event, _ string) { got = append(got, time.UnixMilli(e.T).UTC().Format("01-02 15:04")) })
		tl.loc = loc
		for tl.Poll(1000) {
		}
		if strings.Join(got, ", ") != strings.Join(c.want, ", ") {
			t.Errorf("%s:\n got %v\nwant %v", c.zone, got, c.want)
		}
	}
}

// A line that was only just written is from the hour that is now, also when
// nothing was logged in the first of the two.
func TestTheHourThatComesTwiceLive(t *testing.T) {
	loc, err := time.LoadLocation("Australia/Sydney")
	if err != nil {
		t.Skipf("no time zone data here: %v", err)
	}
	tl := &Tailer{loc: loc}
	second := time.Date(2026, 4, 4, 16, 10, 0, 0, time.UTC).UnixMilli() // 02:10 for the second time
	first := second - hourMs
	if got := tl.lineTime(second); got != first { // long past, nothing before it: the first of the two
		t.Fatalf("an old line: %s", time.UnixMilli(got).UTC())
	}
	tl = &Tailer{loc: loc, lastT: first + 30*60000}
	if got := tl.lineTime(first); got != second {
		t.Fatalf("after a line from 02:40 the first time: %s", time.UnixMilli(got).UTC())
	}
}

// Files in the data folder that this plugin did not write, or not whole.
func TestDamagedOwnFiles(t *testing.T) {
	day := dayOf(time.Now().UnixMilli())
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	json.NewEncoder(zw).Encode(map[string]any{"v": savedVersion, "day": day, "caps": capsSig, "size": 10})
	zw.Close()
	if sv, err := decodeSaved(bytes.NewReader(buf.Bytes()), day); err == nil {
		t.Fatalf("saved totals without hours were accepted: %+v", sv)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"file":"zr_2026-12.log","offset":100,"head":"00","head_len":1000000000000}`), 0o600)
	if tl := NewTailer(Config{LogDir: dir, DataDir: dir, LogPrefix: "zr"}, func(*Event, string) {}); !tl.lost || tl.st.HeadLen != 0 {
		t.Fatalf("a position with an impossible head was accepted: %+v", tl.st)
	}
}

// Past its cap a card counts the rest under "(other)". Which values those
// are must not depend on the order a map happens to give them in.
func TestMergeKeepsTheSameRows(t *testing.T) {
	hour := newAgg()
	for i := 0; i < dims["method"]; i++ {
		hour.Dims["method"][fmt.Sprintf("M%02d", i)] = 100 + i
	}
	var first string
	for try := 0; try < 20; try++ {
		sum := newAgg()
		sum.Dims["method"]["KEPT"] = 1
		sum.Merge(hour)
		m := sum.Dims["method"]
		if len(m) != dims["method"]+1 || m[otherLabel] != 100 || m["KEPT"] != 1 || m["M01"] != 101 {
			t.Fatalf("%d rows, (other) %d", len(m), m[otherLabel]) // the smallest one gave way
		}
		if s := fmt.Sprint(m); try == 0 {
			first = s
		} else if s != first {
			t.Fatal("the rows differ from one merge to the next")
		}
	}
}

// Two views of different old periods take each other's days out of memory.
// Each must still count all of its own.
func TestOldPeriodsSideBySide(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	st := openStore(t, dir)
	const days = 90
	start := time.Now().UnixMilli()/dayMs*dayMs - (days+2)*dayMs
	for d := int64(0); d < days; d++ {
		for h := int64(0); h < 24; h += 6 {
			st.Add(&Event{T: start + d*dayMs + h*hourMs + 1000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
		}
	}
	st.Close()
	st = openStore(t, dir) // the ring now holds the last two days only
	defer st.Close()
	var wg sync.WaitGroup
	for _, from := range []int64{start, start + 31*dayMs, start + 59*dayMs} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				r := st.Query(context.Background(), from, from+31*dayMs, dayMs, 0, nil)
				if r.Agg.Total != 31*4 || len(r.Series) != 31 {
					t.Errorf("period from day %d: %d requests in %d bars, want %d in 31", (from-start)/dayMs, r.Agg.Total, len(r.Series), 31*4)
					return
				}
			}
		}()
	}
	wg.Wait()
	st.mu.Lock()
	loaded := len(st.loaded)
	st.mu.Unlock()
	if loaded > maxLoadedDays {
		t.Fatalf("%d days left in memory, want at most %d", loaded, maxLoadedDays)
	}
}

// The page repeats some of the server's limits and names. They must agree,
// or a card says "top 200" of a list of another length, a filter does not
// find its row, and a blocked request is drawn as served.
func TestPageKnowsTheServersLimits(t *testing.T) {
	js := ""
	for _, f := range []string{"core.js", "lists.js"} {
		b, err := uiFS.ReadFile("ui/" + f)
		if err != nil {
			t.Fatal(err)
		}
		js += string(b)
	}
	value := func(name string) string {
		m := regexp.MustCompile(`(?m)^const ` + name + ` = ([^;]+);`).FindStringSubmatch(js)
		if m == nil {
			t.Fatalf("the page has no %s", name)
		}
		return m[1]
	}
	for name, want := range map[string]string{
		"MAX_SHIFT": strconv.Itoa(maxShift), "MAX_DAYS": strconv.FormatInt((maxCustom-hourMs)/dayMs, 10),
		"MAP_CITIES": strconv.Itoa(mapCities), "CARD_ROWS": strconv.Itoa(defaultTop), "EXPAND_ROWS": strconv.Itoa(expandTop),
		"MAX_KEY": strconv.Itoa(maxKey), "OTHER": "'" + otherLabel + "'",
	} {
		if got := value(name); got != want {
			t.Errorf("the page has %s = %s, the server %s", name, got, want)
		}
	}
	var page, server []string
	for _, c := range strings.Split(strings.Trim(value("BLOCKED"), "[]"), ",") {
		page = append(page, strings.Trim(strings.TrimSpace(c), "'"))
	}
	for c := range blockedClasses {
		server = append(server, c)
	}
	sort.Strings(page)
	sort.Strings(server)
	if strings.Join(page, " ") != strings.Join(server, " ") {
		t.Errorf("blocked classes: the page has %v, the server %v", page, server)
	}
}
