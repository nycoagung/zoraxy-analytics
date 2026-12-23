package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func logLine(ts time.Time, rest string) string {
	return ts.Format("[2006-01-02 15:04:05.000000]") + ` [router:host] [origin:a.example] [client: 198.51.100.1] [useragent: x] ` + rest
}

// A visitor must not be able to hide a request by choosing an odd method.
func TestUnusualMethodIsRecorded(t *testing.T) {
	for _, m := range []string{"X1", "M_SEARCH", "get", "PROPFIND", "A.B+C"} {
		e := parseLogLine(logLine(time.Now(), m+" /x 200"), time.Local)
		if e == nil || e.Method != strings.ToUpper(m) || e.Path != "/x" || e.Status != 200 {
			t.Errorf("method %q: %+v", m, e)
		}
	}
}

// A URI whose tail imitates a request is marked as uncertain.
func TestForgedTailIsOdd(t *testing.T) {
	e := parseLogLine(logLine(time.Now(), "GET /x] POST /evil 200"), time.Local)
	if e == nil || !e.Odd {
		t.Fatalf("want an odd event, got %+v", e)
	}
	if e := parseLogLine(logLine(time.Now(), "GET /plain 200"), time.Local); e == nil || e.Odd {
		t.Fatalf("a plain line must not be odd: %+v", e)
	}
}

func TestHugeLineIsCutNotKept(t *testing.T) {
	e := parseLogLine(logLine(time.Now(), "GET /"+strings.Repeat("a", 1<<20)+" 404"), time.Local)
	if e == nil || e.Status != 404 || len(e.Path) != maxField || e.Odd {
		t.Fatalf("huge line: %+v", e != nil)
	}
}

// Long paths and queries are cut the same way on both sides, so the request
// is joined and counted once.
func TestJoinLongURI(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	uri := "/" + strings.Repeat("p", 600) + "?" + strings.Repeat("q", 600)
	s, err := decodeSniff(sniffJSON("198.51.100.1:5", "198.51.100.1", "a.example", uri, nil))
	if err != nil {
		t.Fatal(err)
	}
	p.OnSniff(s)
	e := parseLogLine(logLine(time.Now(), "GET "+uri+" 200"), time.Local)
	p.OnLogLine(e, e.Path+"?"+e.Query)
	if c := p.Counters(); c["joined"] != uint64(1) || c["pending"] != 0 {
		t.Fatalf("not joined: %v", c)
	}
}

// Filling the table with requests that never get a log line must not stop
// later requests from being joined.
func TestPendingFloodEvictsOldest(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	for i := 0; i < pendingMax+500; i++ {
		s, _ := decodeSniff(sniffJSON("198.51.100.9:5", "198.51.100.9", "a.example", fmt.Sprintf("/junk%d", i), nil))
		p.OnSniff(s)
	}
	s, _ := decodeSniff(sniffJSON("198.51.100.1:5", "198.51.100.1", "a.example", "/real", nil))
	p.OnSniff(s)
	p.OnLogLine(parseLogLine(logLine(time.Now(), "GET /real 200"), time.Local), "/real")
	c := p.Counters()
	if c["joined"] != uint64(1) || c["pending"].(int) > pendingMax || c["evicted"] != uint64(501) {
		t.Fatalf("flood: %v", c)
	}
	if len(p.queue) > 2*pendingMax+2048 {
		t.Fatalf("queue grew to %d", len(p.queue))
	}
	// joined entries leave the queue again
	for i := 0; i < 5*pendingMax; i++ {
		s, _ := decodeSniff(sniffJSON("198.51.100.1:5", "198.51.100.1", "b.example", "/", nil))
		p.OnSniff(s)
		p.OnLogLine(&Event{T: time.Now().UnixMilli(), Host: "b.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200, Src: "log"}, "/")
	}
	if len(p.queue) > 2*pendingMax+2048 {
		t.Fatalf("queue not compacted: %d", len(p.queue))
	}
}

func TestSniffWhitespaceClientIP(t *testing.T) {
	s, _ := decodeSniff(sniffJSON("198.51.100.1:5", "  ", "a.example", "/", nil))
	if s.zip != "198.51.100.1" {
		t.Fatalf("zip %q", s.zip)
	}
}

// Only a call shaped like Zoraxy's is recorded; the answer is always SKIP.
func TestSniffHandlerShape(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	a := &App{pipe: p, store: st, started: time.Now()}
	h := a.routes()
	body := string(sniffJSON("198.51.100.1:5", "198.51.100.1", "a.example", "/", nil))
	post := func(set func(r *http.Request)) {
		t.Helper()
		r := httptest.NewRequest("POST", sniffPath+"/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Zoraxy-RequestID", "1")
		set(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotImplemented || w.Body.String() != "SKIP" {
			t.Fatalf("answer %d %q", w.Code, w.Body.String())
		}
	}
	post(func(r *http.Request) {})
	post(func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
	post(func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	post(func(r *http.Request) { r.Header.Del("X-Zoraxy-RequestID") })
	if c := p.Counters(); c["sniffs"] != uint64(1) {
		t.Fatalf("recorded %v sniffs, want 1", c["sniffs"])
	}
}

func TestAPIHeadersAndMethods(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	a := &App{pipe: p, store: st, started: time.Now(), geo: &GeoDB{}, city: NewCityDB(t.TempDir()), tail: NewTailer(Config{LogDir: t.TempDir(), DataDir: t.TempDir(), LogPrefix: "zr"}, p.OnLogLine)}
	h := a.routes()
	st.Add(&Event{T: time.Now().UnixMilli(), Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/=x", Status: 200})
	get := func(method, path string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := get("GET", uiPath+"/api/summary?range=1h")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"total":1`) {
		t.Fatalf("summary: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	if w := get("GET", uiPath+"/api/summary", "Accept-Encoding", "gzip"); w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("summary not compressed")
	}
	if w := get("POST", uiPath+"/api/summary"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
	for _, path := range []string{"/api/status", "/api/live", "/api/events?range=24h"} {
		if w := get("GET", uiPath+path); w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	w = get("GET", uiPath+"/api/export.csv?range=24h")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "a.example") || !strings.Contains(w.Body.String(), ",/=x,") {
		t.Fatalf("export: %s", w.Body.String())
	}
	// the page's own files may be kept by the browser and are revalidated
	w = get("GET", uiPath+"/app.js")
	etag := w.Header().Get("ETag")
	if w.Code != 200 || etag == "" || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("static: %d %v", w.Code, w.Header())
	}
	if w := get("GET", uiPath+"/app.js", "If-None-Match", etag); w.Code != http.StatusNotModified {
		t.Fatalf("revalidation: %d", w.Code)
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "-2": "'-2", "@x": "'@x", "plain": "plain", "": "",
		// where the list separator is ";", a spreadsheet starts a cell after each one
		"x;=cmd|' /C calc'!A0": "x;'=cmd|' /C calc'!A0", "a=1;b=2": "a=1;b=2", "=1;+2;": "'=1;'+2;", "Mozilla/5.0 (X11; Linux)": "Mozilla/5.0 (X11; Linux)"} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q", in, got)
		}
	}
}

func TestLineTime(t *testing.T) {
	if v, ok := lineTime([]byte(`{"t":1765000000123,"h":"a"}`)); !ok || v != 1765000000123 {
		t.Fatalf("got %d %v", v, ok)
	}
	for _, bad := range []string{``, `{"t":`, `{"t":}`, `{"h":"a","t":1}`, `{"t":12`, `{"t":"1",`} {
		if _, ok := lineTime([]byte(bad)); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Paging back through months must show every day of the period on screen,
// however many days are already in memory.
func TestOlderPeriodsKeepTheirDays(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UnixMilli()
	today := now - now%dayMs
	const days = 95
	for d := int64(0); d < days; d++ {
		st.Add(&Event{T: today - d*dayMs + hourMs, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	}
	st.mu.Lock()
	st.floor = now // nothing may be answered from the ring
	st.mu.Unlock()
	for shift := int64(0); shift < 3; shift++ {
		to := today + dayMs - shift*30*dayMs
		if r := st.Query(context.Background(), to-30*dayMs, to, dayMs, 0, nil); r.Agg.Total != 30 {
			t.Fatalf("period %d back: %d of 30 days", shift, r.Agg.Total)
		}
		st.mu.Lock()
		n := len(st.loaded)
		st.mu.Unlock()
		if n > maxLoadedDays {
			t.Fatalf("%d days kept in memory", n)
		}
	}
}

// A scan that starts at a time mark must find the same events as a full read.
func TestScanFromMark(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UnixMilli()
	if now%dayMs < 10*60000 { // the test needs ten minutes of the same UTC day behind it
		t.Skip("too close to midnight UTC")
	}
	for i := int64(9 * 60); i >= 0; i-- { // one event a second over nine minutes
		st.Add(&Event{T: now - i*1000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	}
	// pretend the events were written when they happened: a mark each minute
	st.mu.Lock()
	st.marks = nil
	lineLen := st.fileSize / (9*60 + 1)
	for m := int64(9); m >= 1; m-- {
		st.marks = append(st.marks, mark{now - m*60000, (9 - m) * 60 * lineLen})
	}
	st.floor = now
	st.mu.Unlock()
	from := now - 3*60000
	if off := st.startOffset(dayOf(now), from); off == 0 || off > 6*60*lineLen {
		t.Fatalf("start offset %d", off)
	}
	f := &Filter{Eq: map[string]string{"host": "a.example"}}
	if r := st.Query(context.Background(), from, now+1, 60000, 0, f); r.Agg.Total != 181 {
		t.Fatalf("scan from a mark found %d, want 181", r.Agg.Total)
	}
	if rec := st.Recent(context.Background(), from, now+1, 10, f); len(rec) != 10 || rec[0].T != now {
		t.Fatalf("recent: %d", len(rec))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := st.Query(ctx, from, now+1, 60000, 0, f); r.Agg.Total != 0 {
		t.Fatal("a cancelled query still scanned")
	}
}

// Lines the disk refused stay buffered and reach the file on the next try.
func TestWriteErrorKeepsLines(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	st.Add(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/1", Status: 200})
	st.mu.Lock()
	good := st.file
	bad, _ := os.Open(st.path(dayOf(now))) // read-only: every write fails
	st.file = bad
	st.mu.Unlock()
	if st.Flush() == nil {
		t.Fatal("flush to a read-only file succeeded")
	}
	st.Add(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/2", Status: 200})
	st.mu.Lock()
	st.file = good
	st.mu.Unlock()
	bad.Close()
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st.Close()
	n := 0
	readWholeDay(st.path(dayOf(now)), func(*Event) { n++ })
	if n != 2 {
		t.Fatalf("%d lines on disk, want 2", n)
	}
}

func TestMMDBLongStringRefused(t *testing.T) {
	// control byte: type 2 (string), size 31 -> 65821 + 3 more size bytes
	b := append([]byte{2<<5 | 31, 0, 0, 0}, make([]byte, 70000)...)
	m := &mmdb{data: b}
	budget := mmdbBudget
	if _, _, err := m.decode(0, 0, &budget); err == nil {
		t.Fatal("a 65 KB string was decoded")
	}
}

func TestVersionParts(t *testing.T) {
	if got := fmt.Sprintf("%d.%d.%d", verPart(0), verPart(1), verPart(2)); got != version {
		t.Fatalf("version parts %s, version %s", got, version)
	}
}

// The database decides the country, also behind Cloudflare; Cloudflare's
// header is used when the database has no answer, or when the setting asks.
func TestCountrySourceBehindCloudflare(t *testing.T) {
	geo := &GeoDB{}
	geo.Load(t.TempDir())
	if geo.Country("1.1.1.1") != "AU" {
		t.Fatal("the embedded country data changed; pick another test address")
	}
	for _, c := range []struct {
		prefer bool
		geo    *GeoDB
		want   string
	}{{false, geo, "AU"}, {true, geo, "FR"}, {false, &GeoDB{}, "FR"}} {
		st, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		p := NewPipeline(Config{CloudflareCountry: c.prefer}, c.geo, nil, st)
		s, _ := decodeSniff(sniffJSON("172.68.1.10:5", "172.68.1.10", "a.example", "/", map[string]string{
			"Cf-Connecting-Ip": "1.1.1.1", "Cf-Ipcountry": "FR", "Cf-Ray": "8f2c1a2b3c4d5e6f-CDG"}))
		p.OnSniff(s)
		p.OnLogLine(&Event{T: time.Now().UnixMilli(), Host: "a.example", IP: "172.68.1.10", Method: "GET", Path: "/", Status: 200, Src: "log"}, "/")
		ev, _ := st.Since(0, 10, nil)
		if len(ev) != 1 || ev[0].IP != "1.1.1.1" || ev[0].CC != c.want || ev[0].Via != "cloudflare" {
			t.Fatalf("prefer=%v: %+v", c.prefer, ev)
		}
		st.Close()
	}
}
