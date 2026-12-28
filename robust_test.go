package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// The patterns the parser used up to 1.4.1. For every line they could read,
// the parser must still give the same answer.
const oldHead = `^(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )?\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\] \[router:([^\]]*)\] \[origin:([^\]]*)\](?: \[client: ?([^\]]*)\])? \[useragent: ?`

var oldStrict = regexp.MustCompile(oldHead + "(.*)\\] ([!#$%&'*+.^_`|~0-9A-Za-z-]{1,40}) (\\S+) (\\d{3})$")

func TestParserAgreesWithOldPatterns(t *testing.T) {
	stamps := []string{"[2026-12-05 10:11:12.123456]", "2026/12/05 10:11:12 [2026-12-05 10:11:12.000001]", "[2026-12-05 10:11:12]"}
	origins := []string{"a.example", "a.example:8443", "", "xn--bcher-kva.example"}
	clients := []string{" [client: 198.51.100.1]", " [client: 2001:db8::1]", "", " [client: ]"}
	agents := []string{"x", "", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0", "a] GET /fake 200", "[brackets] and ] more", "tab\there", "ends with ]"}
	methods := []string{"GET", "post", "M-SEARCH", "PROPFIND"}
	uris := []string{"/", "/a/b?x=1&y=2", "*", "http://other.example/x", "/]", "/a]b?c=[d]"}
	statuses := []string{"200", "404", "000", "521"}
	n := 0
	for _, ts := range stamps {
		for _, o := range origins {
			for _, c := range clients {
				for _, ua := range agents {
					for i, m := range methods {
						uri, st := uris[(n+i)%len(uris)], statuses[(n+i)%len(statuses)]
						n++
						line := ts + " [router:host-http] [origin:" + o + "]" + c + " [useragent: " + ua + "] " + m + " " + uri + " " + st
						old := oldStrict.FindStringSubmatch(line)
						if old == nil {
							t.Fatalf("the old pattern does not read the test line %q", line)
						}
						e := parseLogLine(line, time.UTC)
						if e == nil {
							t.Fatalf("not read: %q", line)
						}
						host, port := splitHostPort(old[3])
						path, query := splitURI(old[7])
						if e.Host != host || e.Port != port || e.IP != cleanIP(old[4]) || e.UA != old[5] ||
							e.Method != strings.ToUpper(old[6]) || e.Path != path || e.Query != query ||
							fmt.Sprintf("%03d", e.Status) != old[8] || e.Class != "host-http" {
							t.Fatalf("differs from the old pattern:\n%q\n%+v", line, e)
						}
					}
				}
			}
		}
	}
	if e := parseLogLine("[2026-12-05 10:11:12.250000] [router:host] [origin:a] [useragent: x] GET / 200", time.UTC); e == nil ||
		e.T != time.Date(2026, 12, 5, 10, 11, 12, 250e6, time.UTC).UnixMilli() {
		t.Fatalf("fraction of a second lost: %+v", e)
	}
}

// Lines a visitor could shape so that the old patterns dropped them.
func TestNoLineIsTooStrange(t *testing.T) {
	head := "[2026-12-05 10:11:12.123456] [router:host-http] "
	for name, line := range map[string]string{
		"bracket in the host": head + "[origin:a]b.example] [client: 198.51.100.1] [useragent: x] GET /p 404",
		"IPv6 host":           head + "[origin:[] [client: 198.51.100.1] [useragent: x] GET /p 404",
		"long method":         head + "[origin:a.example] [client: 198.51.100.1] [useragent: x] " + strings.Repeat("M", 300) + " /p 404",
		"long user agent":     head + "[origin:a.example] [client: 198.51.100.1] [useragent: " + strings.Repeat("u", 1<<20) + "] GET /p 404",
		"long path":           head + "[origin:a.example] [client: 198.51.100.1] [useragent: x] GET /p" + strings.Repeat("a", 1<<20) + " 404",
		"not UTF-8":           head + "[origin:a.example] [client: 198.51.100.1] [useragent: \xff\xfe] GET /p\xff 404",
	} {
		e := parseLogLine(line, time.UTC)
		if e == nil || e.Status != 404 || !strings.HasPrefix(e.Path, "/p") || e.IP != "198.51.100.1" || e.Odd {
			t.Errorf("%s: %+v", name, e != nil)
			continue
		}
		if len(e.Method) > maxMethod || len(e.UA) > maxField || len(e.Path) > maxField {
			t.Errorf("%s: a field is not cut", name)
		}
	}
	for _, line := range []string{
		head + "[origin:a] [useragent: x] GET / 20",
		head + "[origin:a] [useragent: x] GET / 2000",
		head + "[origin:a] [useragent: x] GET / +20",
		head + "[origin:a] [useragent: x] G@T / 200",
		head + "[origin:a] [useragent: x]",
		"[2026-13-45 10:11:12] [router:host] [origin:a] [useragent: x] GET / 200",
	} {
		if e := parseLogLine(line, time.UTC); e != nil {
			t.Errorf("read as a request: %q", line)
		}
	}
}

// A request with bytes that are not UTF-8 must still be joined: Zoraxy sends
// the sniffed copy as JSON, where each such byte has become U+FFFD.
func TestJoinNotUTF8(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	raw := "/p\xff\xfe" + strings.Repeat("\xff", 600)
	asJSON, _ := json.Marshal(raw)
	var sent string
	json.Unmarshal(asJSON, &sent)
	s, err := decodeSniff(sniffJSON("198.51.100.1:5", "198.51.100.1", "a.example", sent, nil))
	if err != nil {
		t.Fatal(err)
	}
	p.OnSniff(s)
	e := parseLogLine(logLine(time.Now(), "GET "+raw+" 200"), time.Local)
	p.OnLogLine(e, e.Path)
	if c := p.Counters(); c["joined"] != uint64(1) {
		t.Fatalf("not joined: %v", c)
	}
	if b, _ := json.Marshal(e.Path); !json.Valid(b) || len(e.Path) > maxField {
		t.Fatalf("path %q", e.Path)
	}
}

func lastEvent(st *Store) Event {
	ev, _ := st.Since(0, 1, nil)
	if len(ev) == 0 {
		return Event{}
	}
	return ev[0]
}

// The client is worked out from the connecting address and the plugin's own
// trusted list; what Zoraxy took from a header is used only to find the line.
func TestClientIPIsNotZoraxysOpinion(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	join := func(remote, zoraxyIP, uri string, hdr map[string]string) Event {
		t.Helper()
		s, err := decodeSniff(sniffJSON(remote, zoraxyIP, "a.example", uri, hdr))
		if err != nil {
			t.Fatal(err)
		}
		p.OnSniff(s)
		line := time.Now().Format("[2006-01-02 15:04:05.000000]") + " [router:host-http] [origin:a.example] [client: " + zoraxyIP + "] [useragent: x] GET " + uri + " 200"
		p.OnLogLine(parseLogLine(line, time.Local), uri)
		e := lastEvent(st)
		if e.Src != "both" || e.Path != uri {
			t.Fatalf("%s was not joined: %+v", uri, e)
		}
		return e
	}
	// through Cloudflare, with a forged X-Real-Ip that Zoraxy believed
	e := join("172.68.1.10:443", "192.0.2.66", "/cf", map[string]string{
		"Cf-Connecting-Ip": "203.0.113.9", "Cf-Ray": "8a1b2c3d4e5f6789-SYD", "X-Real-Ip": "192.0.2.66"})
	if e.IP != "203.0.113.9" || e.Via != "cloudflare" || e.Peer != "172.68.1.10" {
		t.Fatalf("cloudflare: %+v", e)
	}
	// a proxy Zoraxy trusts and the plugin does not: its address, and a hint
	e = join("198.51.100.7:443", "192.0.2.66", "/own", map[string]string{"X-Real-Ip": "192.0.2.66", "X-Forwarded-For": "192.0.2.66"})
	if e.IP != "198.51.100.7" || e.Via != viaUntrusted || e.CC != "" {
		t.Fatalf("untrusted proxy: %+v", e)
	}
	// a direct visitor
	e = join("198.51.100.8:443", "198.51.100.8", "/direct", map[string]string{"X-Forwarded-For": "192.0.2.66"})
	if e.IP != "198.51.100.8" || e.Via != "direct" {
		t.Fatalf("direct: %+v", e)
	}
	if c := p.Counters(); c["untrusted_proxy"] != uint64(1) {
		t.Fatalf("counters: %v", c)
	}
}

func TestTrustedProxyChain(t *testing.T) {
	p := NewPipeline(Config{TrustedProxies: []string{"10.0.0.0/8", "192.0.2.1"}}, &GeoDB{}, nil, nil)
	for xff, want := range map[string]string{
		"203.0.113.9":                          "203.0.113.9",
		"1.1.1.1, 203.0.113.9, 10.0.0.2":       "203.0.113.9",
		"203.0.113.9,192.0.2.1 , 10.1.2.3":     "203.0.113.9",
		"10.0.0.1, 10.0.0.2":                   "10.0.0.1", // a visitor inside a trusted range
		"203.0.113.9:4711, 10.0.0.2":           "203.0.113.9",
		"[2001:db8::9]:4711":                   "2001:db8::9",
		"unknown, 10.0.0.2":                    "",
		"":                                     "",
		"203.0.113.9, junk, 10.0.0.2":          "",
		"::ffff:203.0.113.9":                   "203.0.113.9",
		strings.Repeat("9.9.9.9, ", 2000):      "",
		"cut-off-entry, 203.0.113.9, 10.0.0.2": "203.0.113.9",
	} {
		if got := p.forwardedClient(lastHops(xff)); got != want {
			t.Errorf("X-Forwarded-For %.40q: %q, want %q", xff, got, want)
		}
	}
	for ip, want := range map[string]string{"203.0.113.77": "203.0.113.0/24", "2001:db8:1:2::5": "2001:db8:1::/48",
		"::ffff:203.0.113.77": "203.0.113.0/24", "unknown": "unknown", "": ""} {
		if got := maskIP(ip); got != want {
			t.Errorf("maskIP(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestPrivacySettings(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := NewPipeline(Config{MaskIPs: true, IgnoreHosts: []string{" Hidden.example "}, IgnoreIPs: []string{"198.51.100.0/24"}}, &GeoDB{}, nil, st)
	feed := func(host, ip, uri string) {
		s, _ := decodeSniff(sniffJSON(ip+":5555", ip, host, uri, nil))
		p.OnSniff(s)
		line := time.Now().Format("[2006-01-02 15:04:05.000000]") + " [router:host-http] [origin:" + host + "] [client: " + ip + "] [useragent: x] GET " + uri + " 200"
		p.OnLogLine(parseLogLine(line, time.Local), uri)
	}
	feed("hidden.example", "203.0.113.9", "/a")
	feed("a.example", "198.51.100.20", "/b")
	feed("a.example", "203.0.113.9", "/c?q=cats&token=abc")
	ev, _ := st.Since(0, 10, nil)
	if len(ev) != 1 {
		t.Fatalf("%d events stored, want 1", len(ev))
	}
	if e := ev[0]; e.IP != "203.0.113.0/24" || e.SPort != 0 || e.Query != "" || e.Path != "/c" {
		t.Fatalf("stored: %+v", e)
	}
	if c := p.Counters(); c["ignored"] != uint64(2) {
		t.Fatalf("counters: %v", c)
	}
}

// Zoraxy writes two lines for a request it refuses for the rate limit. They
// are one request.
func TestRateLimitedRequestCountedOnce(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	ts := time.Now().Format("[2006-01-02 15:04:05.000000]")
	refusal := func(uri string) *Event {
		return parseLogLine(ts+" [router:ratelimit] [origin:] [client: 198.51.100.1] [useragent: x] GET "+uri+" 429", time.Local)
	}
	hosted := func(uri string) *Event {
		return parseLogLine(ts+" [router:host] [origin:a.example] [client: 198.51.100.1] [useragent: x] GET "+uri+" 307", time.Local)
	}
	p.OnLogLine(refusal("/1"), "/1")
	p.OnLogLine(hosted("/1"), "/1")
	p.OnLogLine(hosted("/2"), "/2") // the other order
	p.OnLogLine(refusal("/2"), "/2")
	p.OnLogLine(refusal("/3"), "/3") // no partner
	p.OnLogLine(hosted("/4"), "/4")  // no partner
	ev, _ := st.Since(0, 10, nil)
	if len(ev) != 2 {
		t.Fatalf("%d events, want 2 before the wait is over", len(ev))
	}
	for _, e := range ev {
		if e.Host != "a.example" || e.Status != 429 || e.Class != "ratelimit" || e.Outcome() != 3 {
			t.Fatalf("joined event: %+v", e)
		}
	}
	p.SweepHalves(time.Now(), false)
	if ev, _ := st.Since(0, 10, nil); len(ev) != 2 {
		t.Fatal("a line was given up before the wait was over")
	}
	p.SweepHalves(time.Now().Add(2*halfWait), false)
	ev, _ = st.Since(0, 10, nil)
	if len(ev) != 4 || p.nhalves != 0 || len(p.halves) != 0 {
		t.Fatalf("%d events, %d waiting; want 4 and 0", len(ev), p.nhalves)
	}
	sort.Slice(ev, func(i, j int) bool { return ev[i].Path < ev[j].Path })
	if ev[2].Status != 429 || ev[2].Host != "" || ev[3].Status != 307 || ev[3].Host != "a.example" {
		t.Fatalf("lines without a partner: %+v %+v", ev[2], ev[3])
	}
}

// A request that gives way in a full table is still recorded when its host
// writes no log lines.
func TestEvictedUnloggedIsRecorded(t *testing.T) {
	p, st := newTestPipe(t)
	defer st.Close()
	for i := 0; i < pendingMax+7; i++ {
		s, _ := decodeSniff(sniffJSON("198.51.100.9:5", "198.51.100.9", "quiet.example", fmt.Sprintf("/%d", i), nil))
		p.OnSniff(s)
	}
	if c := p.Counters(); c["unlogged"] != uint64(7) || c["evicted"] != uint64(7) || c["pending"] != pendingMax {
		t.Fatalf("counters: %v", c)
	}
	if e := lastEvent(st); e.Class != "unlogged" || e.Host != "quiet.example" || e.Path != "/6" {
		t.Fatalf("recorded: %+v", e)
	}
	p.Sweep(time.Now().Add(2 * pendingWait))
	if c := p.Counters(); c["pending"] != 0 || c["unlogged"] != uint64(pendingMax+7) || len(p.pending) != 0 {
		t.Fatalf("after the sweep: %v", c)
	}
}

func TestMaskQueryStopsAtAmpersand(t *testing.T) {
	for in, want := range map[string]string{
		"token=abc;def&x=1":       "token=***&x=1",
		"a=1;b=2&c=3":             "a=1;b=2&c=3",
		"x=1;password=a;b;c":      "x=1;password=***",
		"sig=a%3Bb&ok=1;code=zzz": "sig=***&ok=1;code=***",
		"":                        "",
		"plain":                   "plain",
	} {
		if got := maskQuery(in); got != want {
			t.Errorf("maskQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

func accessLine(path string) string {
	return time.Now().Format("[2006-01-02 15:04:05.000000]") + ` [router:host-http] [origin:a.example] [client: 198.51.100.2] [useragent: x] GET ` + path + " 200\n"
}

func TestTailerRestart(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	os.MkdirAll(logDir, 0o755)
	cfg := Config{LogDir: logDir, LogPrefix: "zr", DataDir: dir, RetentionDays: 90, Backfill: true}
	var got []string
	run := func() *Tailer {
		tl := NewTailer(cfg, func(e *Event, _ string) { got = append(got, e.Path) })
		for tl.Poll(1000) {
		}
		tl.SaveState()
		return tl
	}
	file := filepath.Join(logDir, "zr_2026-12.log")
	add := func(lines string) {
		fh, _ := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		fh.WriteString(lines)
		fh.Close()
	}
	add(accessLine("/1") + accessLine("/2"))
	run()
	// the same file, longer: only the new line
	add(accessLine("/3"))
	run()
	if strings.Join(got, " ") != "/1 /2 /3" {
		t.Fatalf("after a plain restart: %v", got)
	}
	// while the plugin was down the file was replaced by a longer one
	got = nil
	os.WriteFile(file, []byte(accessLine("/new1")+accessLine("/new2")+accessLine("/new3")+accessLine("/new4")+accessLine("/new5")), 0o644)
	run()
	if strings.Join(got, " ") != "/new1 /new2 /new3 /new4 /new5" {
		t.Fatalf("after the file was replaced: %v", got)
	}
	// a damaged position must not make every request count twice
	got = nil
	os.WriteFile(filepath.Join(dir, "state.json"), []byte("{broken"), 0o600)
	tl := run()
	add(accessLine("/after") + "[2026-12-05 10:00:00.000000] [router:host] [origin:a] something else\n" + "[2026-12-05 10:00:00.000000] [internal] [system:info] hello\n")
	for tl.Poll(1000) {
	}
	if strings.Join(got, " ") != "/after" {
		t.Fatalf("after a damaged state file: %v", got)
	}
	if tl.Unparsed != 1 || tl.Status()["unparsed"] != uint64(1) {
		t.Fatalf("unparsed lines: %d", tl.Unparsed)
	}
}

func dayFile(t *testing.T, st *Store, now int64, content string) string {
	t.Helper()
	path := st.path(dayOf(now))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func stored(now int64, path string) string {
	b, _ := json.Marshal(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: path, Status: 200})
	return string(b) + "\n"
}

// Half a line left by a crash must not swallow the next event, and a line of
// rubbish must not hide what follows it.
func TestDamagedDayFile(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	path := dayFile(t, st, now, stored(now, "/1")+strings.Repeat("x", 3*readBuf)+"\n"+stored(now, "/2")+`{"t":17`)
	st.Add(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/3", Status: 200})
	st.Close()
	var got []string
	readWholeDay(path, func(e *Event) { got = append(got, e.Path) })
	if strings.Join(got, " ") != "/1 /2 /3" {
		t.Fatalf("read back: %v", got)
	}
	// starting inside a line, or exactly on one
	one := int64(len(stored(now, "/1")))
	for off, want := range map[int64]string{0: "/1 /2 /3", 5: "/2 /3", one: "/2 /3", one + 10: "/2 /3"} {
		got = nil
		readDay(context.Background(), path, off, -1, 0, now+1, nil, func(e *Event) { got = append(got, e.Path) })
		if strings.Join(got, " ") != want {
			t.Errorf("from byte %d: %v, want %s", off, got, want)
		}
	}
}

// An event must not be lost because its day file could not be opened.
func TestOpenErrorKeepsLines(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	block := st.path(dayOf(now))
	os.Mkdir(block, 0o700) // a folder where the file should be: it cannot be opened
	st.Add(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/1", Status: 200})
	if st.Flush() == nil || st.Stats()["last_error"] == "" {
		t.Fatal("no error reported while the event is unwritten")
	}
	st.mu.Lock()
	st.floor = now
	st.mu.Unlock()
	to := now - now%hourMs + hourMs
	if r := st.Query(context.Background(), to-24*hourMs, to, hourMs, 0, nil); r.Agg.Total != 1 {
		t.Fatalf("unwritten event missing from the hourly view: %d", r.Agg.Total)
	}
	os.Remove(block)
	st.Add(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/2", Status: 200})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	st.Close()
	n := 0
	readWholeDay(block, func(*Event) { n++ })
	if n != 2 || st.Stats()["last_error"] != "" || st.Stats()["dropped_writes"] != uint64(0) {
		t.Fatalf("%d lines on disk, want 2 (%v)", n, st.Stats())
	}
}

// The request list of a long period reads the end of the file, not all of it.
func TestRecentReadsTheEnd(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UnixMilli()
	base := now - now%dayMs - dayMs // yesterday (UTC), so one file holds them all
	const n = 6000
	for i := int64(0); i < n; i++ {
		st.Add(&Event{T: base + i*1000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: fmt.Sprintf("/%d", i), Status: 200, UA: strings.Repeat("u", 100)})
	}
	st.Flush()
	if fi, _ := os.Stat(st.path(dayOf(base))); fi.Size() < 3*tailChunk {
		t.Fatalf("test file too small: %d", fi.Size())
	}
	st.mu.Lock()
	st.floor = now
	st.mu.Unlock()
	ctx := context.Background()
	rec := st.Recent(ctx, base, base+dayMs, 50, nil)
	if len(rec) != 50 || rec[0].Path != fmt.Sprintf("/%d", n-1) || rec[49].Path != fmt.Sprintf("/%d", n-50) {
		t.Fatalf("recent: %d events, first %s", len(rec), rec[0].Path)
	}
	// a filter that matches only early lines makes it read on
	rec = st.Recent(ctx, base, base+dayMs, 5, &Filter{Eq: map[string]string{"path": "/3"}})
	if len(rec) != 1 || rec[0].Path != "/3" {
		t.Fatalf("filtered: %+v", rec)
	}
	// a period that ends before the end of the file
	rec = st.Recent(ctx, base, base+100*1000, 10, nil)
	if len(rec) != 10 || rec[0].Path != "/99" {
		t.Fatalf("early period: %d events, first %s", len(rec), rec[0].Path)
	}
}

// In a time zone on a half hour, two periods next to each other must not
// both count the hour they share, and the total is the sum of the bars.
func TestHalfHourPeriodsDoNotOverlap(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UnixMilli()
	mid := now - now%dayMs - 10*dayMs + 30*60000 // a day boundary of UTC+5:30-like zones
	for h := int64(-47); h <= 48; h++ {          // an hour belongs to the period it starts in
		st.Add(&Event{T: mid + h*hourMs + 60000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	}
	st.mu.Lock()
	st.floor = now
	st.mu.Unlock()
	ctx := context.Background()
	offset := -30 * int64(60000)
	before := st.Query(ctx, mid-2*dayMs, mid, dayMs, offset, nil)
	after := st.Query(ctx, mid, mid+2*dayMs, dayMs, offset, nil)
	if before.Agg.Total+after.Agg.Total != 96 {
		t.Fatalf("%d + %d requests, want 96 in all", before.Agg.Total, after.Agg.Total)
	}
	for _, r := range []*Result{before, after} {
		sum := 0
		for _, p := range r.Series {
			sum += p[0]
		}
		if sum != r.Agg.Total {
			t.Fatalf("bars add up to %d, total says %d", sum, r.Agg.Total)
		}
	}
	for b := range after.Series {
		if b < mid || b >= mid+2*dayMs {
			t.Fatalf("a bar outside the period: %d", b)
		}
	}
}

func testApp(t *testing.T) (*App, *Store) {
	t.Helper()
	p, st := newTestPipe(t)
	t.Cleanup(st.Close)
	return &App{pipe: p, store: st, started: time.Now(), geo: &GeoDB{}, city: NewCityDB(t.TempDir()), port: 18765,
		cfg:  Config{BanProbes: banN.usual, BanMinutes: banMin.usual, BanHours: banH.usual},
		tail: NewTailer(Config{LogDir: t.TempDir(), DataDir: t.TempDir(), LogPrefix: "zr"}, p.OnLogLine)}, st
}

func TestSummaryExpandAndGzip(t *testing.T) {
	a, st := testApp(t)
	now := time.Now().UnixMilli()
	for i := 0; i < 250; i++ {
		st.Add(&Event{T: now, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: fmt.Sprintf("/%d", i), Status: 200, Br: fmt.Sprintf("b%d", i)})
	}
	h := a.routes()
	get := func(url string) map[string]struct {
		Distinct int
		Top      []kv
	} {
		t.Helper()
		r := httptest.NewRequest("GET", url, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(zr)
		var out struct {
			Total int
			Dims  map[string]struct {
				Distinct int
				Top      []kv
			}
		}
		if err := json.Unmarshal(body, &out); err != nil || out.Total != 250 {
			t.Fatalf("summary: %v %s", err, body)
		}
		return out.Dims
	}
	d := get(uiPath + "/api/summary?range=1h")
	if len(d["path"].Top) != defaultTop || d["path"].Distinct != 250 {
		t.Fatalf("plain: %d rows of %d", len(d["path"].Top), d["path"].Distinct)
	}
	d = get(uiPath + "/api/summary?range=1h&expand=path,nonsense")
	if len(d["path"].Top) != expandTop || len(d["br"].Top) != defaultTop {
		t.Fatalf("expanded: %d path rows, %d client rows", len(d["path"].Top), len(d["br"].Top))
	}
}

// A page on another site that points its own name at this machine must not
// be able to read the dashboard.
func TestForeignHostRefused(t *testing.T) {
	a, _ := testApp(t)
	h := a.routes()
	for host, want := range map[string]int{
		"127.0.0.1:18765": 200, "[::1]:18765": 200, "localhost:18765": 200, // direct
		"192.0.2.10:8000": 200, "zoraxy.example:8000": 200, "zoraxy.example": 200, // through Zoraxy
		"evil.example:18765": 403,
	} {
		for _, path := range []string{"/", "/api/status", "/api/export.csv"} {
			r := httptest.NewRequest("GET", uiPath+path, nil)
			r.Host = host
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("%s%s: %d, want %d", host, path, w.Code, want)
			}
		}
	}
}

func TestFilterValueIsCut(t *testing.T) {
	r := httptest.NewRequest("GET", "/ui/api/summary?f.path="+strings.Repeat("a", 5000)+"&f.nonsense=1&q="+strings.Repeat("B", 5000), nil)
	f := parseFilter(r)
	if len(f.Eq) != 1 || len(f.Eq["path"]) != maxKey || len(f.Q) != 200 || f.Q != strings.ToLower(f.Q) {
		t.Fatalf("filter: %d keys, %d bytes, q %d bytes", len(f.Eq), len(f.Eq["path"]), len(f.Q))
	}
	if got := cut("aaé", 3); got != "aa" { // never half a character
		t.Fatalf("cut: %q", got)
	}
}

// The plugin store reads index.json; Zoraxy asks the binary. Both must say
// the same, and point at this version's files.
func TestIndexMatchesThePlugin(t *testing.T) {
	b, err := os.ReadFile("index.json")
	if err != nil {
		t.Fatal(err)
	}
	var idx []struct {
		PluginIntroSpect json.RawMessage
		DownloadURLs     map[string]string
	}
	if err := json.Unmarshal(b, &idx); err != nil || len(idx) != 1 {
		t.Fatalf("index.json: %v", err)
	}
	var listed introSpect
	if err := json.Unmarshal(idx[0].PluginIntroSpect, &listed); err != nil || listed != *pluginSpec() {
		t.Fatalf("index.json says\n%+v\nthe plugin says\n%+v", listed, *pluginSpec())
	}
	for _, arch := range []string{"linux_amd64", "linux_arm64"} {
		if want := projectURL + "/releases/download/v" + version + "/trafficanalytics_" + arch; idx[0].DownloadURLs[arch] != want {
			t.Errorf("%s: %s, want %s", arch, idx[0].DownloadURLs[arch], want)
		}
	}
}

func TestConfigFile(t *testing.T) {
	load := func(content string) Config {
		dir := t.TempDir()
		if content != "" {
			os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o600)
		}
		return loadConfig(dir)
	}
	if c := load(""); c.Err != "" || c.Warn != "" || c.RetentionDays != 90 || !c.StoreQuery || !c.Backfill || c.MaskIPs {
		t.Fatalf("no file: %+v", c)
	}
	c := load(`{"mask_ips": true, "store_query": false, "retention_days": 0, "log_dir": "logs", "ignore_hosts": ["a.example"]}`)
	if c.Err != "" || c.Warn != "" || !c.MaskIPs || c.StoreQuery || c.RetentionDays != 90 || !filepath.IsAbs(c.LogDir) || len(c.IgnoreHosts) != 1 {
		t.Fatalf("good file: %+v", c)
	}
	if c := load(`{"mask_ips": true,}`); c.Err == "" {
		t.Fatal("a broken file was accepted")
	}
	if c := load(`{"mask_ips": "yes"}`); c.Err == "" {
		t.Fatal("a wrong type was accepted")
	}
	if c := load(`{"mask_ip": true}`); c.Err != "" || !strings.Contains(c.Warn, "mask_ip") {
		t.Fatalf("unknown setting: %+v", c)
	}
	b, err := os.ReadFile("config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if c := load(string(b)); c.Err != "" || c.Warn != "" {
		t.Fatalf("config.example.json: %q %q", c.Err, c.Warn)
	}
}

// With a config.json that cannot be used, nothing is recorded.
func TestBrokenConfigRecordsNothing(t *testing.T) {
	a, _ := testApp(t)
	a.cfg.Err = "broken"
	r := httptest.NewRequest("POST", sniffPath+"/", bytes.NewReader(sniffJSON("198.51.100.1:5", "198.51.100.1", "a.example", "/", nil)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Zoraxy-RequestID", "1")
	w := httptest.NewRecorder()
	a.routes().ServeHTTP(w, r)
	if w.Code != http.StatusNotImplemented || a.pipe.Counters()["sniffs"] != uint64(0) {
		t.Fatalf("answer %d, sniffs %v", w.Code, a.pipe.Counters()["sniffs"])
	}
	w = httptest.NewRecorder()
	a.routes().ServeHTTP(w, httptest.NewRequest("GET", uiPath+"/api/status", nil))
	if !strings.Contains(w.Body.String(), `"error":"broken"`) {
		t.Fatalf("status: %s", w.Body.String())
	}
}

func TestParseConfigure(t *testing.T) {
	if c, err := parseConfigure(`{"port":5123,"runtime_const":{"zoraxy_version":"3.3.2"}}`); err != nil || c.Port != 5123 || c.RuntimeConst.ZoraxyVersion != "3.3.2" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{`{"port":0}`, `{"port":70000}`, `{`, ``} {
		if _, err := parseConfigure(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
