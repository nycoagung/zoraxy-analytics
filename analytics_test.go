package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseLogLine(t *testing.T) {
	loc := time.UTC
	line := `[2026-12-05 10:11:12.123456] [router:host-http] [origin:blog.example.com] [client: 203.0.113.9] [useragent: Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0] GET /a/b?x=1&token=abc 200`
	e := parseLogLine(line, loc)
	if e == nil {
		t.Fatal("line not parsed")
	}
	if e.Host != "blog.example.com" || e.IP != "203.0.113.9" || e.Method != "GET" || e.Path != "/a/b" ||
		e.Query != "x=1&token=abc" || e.Status != 200 || e.Class != "host-http" {
		t.Fatalf("wrong fields: %+v", e)
	}
	if got := time.UnixMilli(e.T).UTC().Format("15:04:05.000"); got != "10:11:12.123" {
		t.Fatalf("time %s", got)
	}
	// older format without the client field, host with port
	e = parseLogLine(`[2026-12-05 10:11:12.000001] [router:blacklist] [origin:example.com:8443] [useragent: curl/8.0] POST /login 403`, loc)
	if e == nil || e.Host != "example.com" || e.Port != 8443 || e.IP != "" || !e.Blocked() || e.Outcome() != 3 {
		t.Fatalf("old format: %+v", e)
	}
	// a user agent that imitates the end of a line must not change method, path or status
	e = parseLogLine(`[2026-12-05 10:11:12.000001] [router:host] [origin:a.example] [client: 198.51.100.7] [useragent: evil] GET /admin 200] GET /real 404`, loc)
	if e == nil || e.Path != "/real" || e.Status != 404 || e.UA != "evil] GET /admin 200" {
		t.Fatalf("spoofed ua: %+v", e)
	}
	for _, bad := range []string{"", "[2026-12-05 10:11:12.000001] [internal] [system:info] started", "garbage"} {
		if parseLogLine(bad, loc) != nil {
			t.Fatalf("parsed %q", bad)
		}
	}
}

func TestMaskQuery(t *testing.T) {
	got := maskQuery("page=2&access_token=SECRET&Password=hunter2&flag&q=cats")
	want := "page=2&access_token=***&Password=***&flag&q=cats"
	if got != want {
		t.Fatalf("got %q", got)
	}
	if got := maskQuery("a=1;state=abc&SAMLResponse=xyz;b"); got != "a=1;state=***&SAMLResponse=***" {
		t.Fatalf("got %q", got)
	}
}

func TestParseUA(t *testing.T) {
	cases := []struct{ ua, dev, os, br string }{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36", "desktop", "Windows", "Chrome"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36 Edg/130.0", "desktop", "Windows", "Edge"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", "mobile", "iOS", "Safari"},
		{"Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36", "mobile", "Android", "Chrome"},
		{"Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Safari/604.1", "tablet", "iOS", "Safari"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:132.0) Gecko/20100101 Firefox/132.0", "desktop", "macOS", "Firefox"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "bot", "Unknown", "Googlebot"},
		{"curl/8.7.1", "bot", "Unknown", "curl"},
		{"", "bot", "Unknown", "(no user agent)"},
		{"WeirdClient/1.0", "unknown", "Unknown", "WeirdClient"},
		// "Microsoft" holds the letters of "CrOS"
		{"Microsoft-WebDAV-MiniRedir/10.0.19045", "unknown", "Windows", "Microsoft-WebDAV-MiniRedir"},
		{"Microsoft Office Excel 2014", "unknown", "Unknown", "Microsoft"},
		{"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "desktop", "ChromeOS", "Chrome"},
		// a television with Android is not a tablet
		{"Mozilla/5.0 (Linux; Android 9; BRAVIA 4K GB ATV3 Build/PTT1.190515.001.S104) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0 Safari/537.36", "tv", "Android", "Chrome"},
		{"Mozilla/5.0 (Linux; Android 7.1.2; AFTMM Build/NS6265; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/70.0.3538.110 Mobile Safari/537.36", "tv", "Android", "Chrome"},
		{"Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36", "tablet", "Android", "Chrome"},
	}
	for _, c := range cases {
		u := parseUA(c.ua)
		if u.Dev != c.dev || u.OS != c.os || u.Br != c.br {
			t.Errorf("%q -> %+v, want %s/%s/%s", c.ua, u, c.dev, c.os, c.br)
		}
	}
}

func TestGeo(t *testing.T) {
	g := &GeoDB{}
	g.Load(t.TempDir())
	if ok, n, _ := g.Ready(); !ok || n < 100000 {
		t.Fatalf("geo not loaded: %v %d", ok, n)
	}
	for ip, want := range map[string]string{"1.0.0.1": "AU", "192.168.1.5": "LAN", "127.0.0.1": "LAN", "::1": "LAN", "fd00::1": "LAN", "nonsense": ""} {
		if got := g.Country(ip); got != want {
			t.Errorf("%s -> %q, want %q", ip, got, want)
		}
	}
	if cc := g.Country("8.8.8.8"); cc != "US" {
		t.Errorf("8.8.8.8 -> %q", cc)
	}
	if cc := g.Country("2001:4860:4860::8888"); cc == "" || cc == "LAN" {
		t.Errorf("v6 lookup -> %q", cc)
	}
}

func newTestPipe(t *testing.T) (*Pipeline, *Store) {
	t.Helper()
	st, err := NewStore(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{StoreQuery: true, RetentionDays: 90, BanSettings: usualBan}
	return NewPipeline(cfg, &GeoDB{}, nil, st), st
}

func sniffJSON(remote, clientIP, host, uri string, hdr map[string]string) []byte {
	h := ""
	for k, v := range hdr {
		if h != "" {
			h += ","
		}
		h += fmt.Sprintf("%q:[%q]", k, v)
	}
	return []byte(fmt.Sprintf(`{"method":"GET","header":{%s},"remote_addr":%q,"client_ip":%q,"host":%q,"request_uri":%q,"proto":"HTTP/2.0"}`,
		h, remote, clientIP, host, uri))
}

func TestJoinCloudflare(t *testing.T) {
	p, st := newTestPipe(t)
	// request through Cloudflare: Zoraxy sees the Cloudflare address
	s, err := decodeSniff(sniffJSON("172.68.1.10:51234", "172.68.1.10", "blog.example.com", "/post?id=1&token=zzz", map[string]string{
		"Cf-Connecting-Ip": "203.0.113.50", "Cf-Ipcountry": "AU", "Cf-Ray": "8f2c1a2b3c4d5e6f-SYD",
		"Cf-Visitor": `{"scheme":"https"}`, "Referer": "https://www.google.com/search?q=secret+words",
		"Accept-Language": "en-AU,en;q=0.9", "User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36",
		"Cookie": "session=do-not-store", "Authorization": "Bearer do-not-store",
	}))
	if err != nil {
		t.Fatal(err)
	}
	p.OnSniff(s)
	e := parseLogLine(time.Now().Format("[2006-01-02 15:04:05.000000]")+` [router:host-http] [origin:blog.example.com] [client: 172.68.1.10] [useragent: Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36] GET /post?id=1&token=zzz 200`, time.Local)
	p.OnLogLine(e, "/post?id=1&token=zzz")
	ev, _ := st.Since(0, 10, nil)
	if len(ev) != 1 {
		t.Fatalf("%d events", len(ev))
	}
	g := ev[0]
	if g.IP != "203.0.113.50" || g.CC != "AU" || g.Via != "cloudflare" || g.Edge != "SYD" || g.Peer != "172.68.1.10" ||
		g.SPort != 51234 || g.Sch != "https" || g.Port != 443 || g.Ref != "www.google.com" || g.RefP != "/search" ||
		g.Lang != "en-au" || g.Proto != "HTTP/2.0" || g.Src != "both" || g.Query != "id=1&token=***" || g.Status != 200 {
		t.Fatalf("joined event wrong: %+v", g)
	}
	st.Flush()
	raw, _ := os.ReadFile(st.path(dayOf(g.T)))
	for _, secret := range []string{"do-not-store", "secret+words", "zzz"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("stored file contains %q: %s", secret, raw)
		}
	}
}

func TestForgedHeadersIgnored(t *testing.T) {
	p, st := newTestPipe(t)
	// direct visitor (not a trusted proxy) sends Cloudflare headers: they must be ignored
	s, _ := decodeSniff(sniffJSON("198.51.100.20:4000", "198.51.100.20", "a.example", "/", map[string]string{
		"Cf-Connecting-Ip": "1.2.3.4", "Cf-Ipcountry": "NZ", "Cf-Ray": "abc-AKL", "X-Forwarded-For": "5.6.7.8", "X-Forwarded-Proto": "https"}))
	p.OnSniff(s)
	e := parseLogLine(time.Now().Format("[2006-01-02 15:04:05.000000]")+` [router:host-http] [origin:a.example] [client: 198.51.100.20] [useragent: x] GET / 200`, time.Local)
	p.OnLogLine(e, "/")
	ev, _ := st.Since(0, 10, nil)
	g := ev[0]
	if g.IP != "198.51.100.20" || g.CC == "NZ" || g.Edge != "" || g.Via != "direct" || g.Sch != "" || g.Peer != "" {
		t.Fatalf("forged headers were believed: %+v", g)
	}
}

func TestLogOnlyAndSweep(t *testing.T) {
	p, st := newTestPipe(t)
	now := time.Now()
	// log line with a Cloudflare address and no sniff: client is hidden
	e := parseLogLine(now.Format("[2006-01-02 15:04:05.000000]")+` [router:blacklist] [origin:a.example] [client: 104.16.0.9] [useragent: x] GET /wp-login.php 403`, time.Local)
	p.OnLogLine(e, "/wp-login.php")
	// a different client's sniff must not attach to another client's log line
	s, _ := decodeSniff(sniffJSON("198.51.100.1:1", "198.51.100.1", "a.example", "/x", nil))
	p.OnSniff(s)
	e2 := parseLogLine(now.Format("[2006-01-02 15:04:05.000000]")+` [router:host] [origin:a.example] [client: 198.51.100.2] [useragent: x] GET /x 200`, time.Local)
	p.OnLogLine(e2, "/x")
	p.Sweep(now.Add(pendingWaitLogged + time.Minute)) // the unmatched sniff becomes an "unlogged" event
	ev, _ := st.Since(0, 10, nil)
	if len(ev) != 3 {
		t.Fatalf("%d events", len(ev))
	}
	if ev[0].Via != "proxy (client hidden)" || ev[0].CC != "" || !ev[0].Blocked() {
		t.Fatalf("hidden client: %+v", ev[0])
	}
	if ev[1].Src != "log" || ev[1].IP != "198.51.100.2" {
		t.Fatalf("cross-client join: %+v", ev[1])
	}
	if ev[2].Src != "sniff" || ev[2].Class != "unlogged" || ev[2].Status != 0 || ev[2].IP != "198.51.100.1" {
		t.Fatalf("sweep: %+v", ev[2])
	}
}

func TestStoreQueryPaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	st, _ := NewStore(dir)
	now := time.Now().UnixMilli()
	if m := now % hourMs; m < 3*60000 {
		// The last hour's events sit at minutes 0, 1 and 2: in the first minutes
		// of an hour they would be later than "now" and fall outside the query.
		now += 3*60000 - m
	}
	base := now - now%hourMs - 49*hourMs
	n := 0
	for h := int64(0); h < 50; h++ { // 3 events per hour over 50 hours
		for i := 0; i < 3; i++ {
			e := &Event{T: base + h*hourMs + int64(i)*60000, Host: "a.example", IP: fmt.Sprintf("203.0.113.%d", i), Method: "GET",
				Path: "/p", Status: []int{200, 404, 500}[i], Dev: "desktop"}
			if h%2 == 0 {
				e.Host = "b.example"
			}
			st.Add(e)
			n++
		}
	}
	check := func(st *Store, label string) {
		t.Helper()
		from := base
		// the ring holds everything: answered from memory
		r := st.Query(context.Background(), from, now+1, hourMs, 0, nil)
		if r.Agg.Total != n || r.Agg.Out != [4]int{n - 100, 50, 50, 0} || len(r.Agg.Dims["ip"]) != 3+(n-150) {
			t.Fatalf("%s ring: total %d out %v", label, r.Agg.Total, r.Agg.Out)
		}
		// force the file paths by pretending the ring is short
		st.mu.Lock()
		st.floor = now
		st.mu.Unlock()
		r = st.Query(context.Background(), from, now+1, hourMs, 0, nil) // hourly aggregates
		if r.Agg.Total != n || len(r.Series) != 50 {
			t.Fatalf("%s hourly: total %d, %d buckets", label, r.Agg.Total, len(r.Series))
		}
		f := &Filter{Eq: map[string]string{"host": "b.example", "status": "404"}}
		r = st.Query(context.Background(), from, now+1, hourMs, 0, f) // filtered file scan
		if r.Agg.Total != 25 {
			t.Fatalf("%s filtered: %d", label, r.Agg.Total)
		}
		r = st.Query(context.Background(), from+24*hourMs, from+26*hourMs, hourMs, 0, nil)
		if r.Agg.Total != 6 {
			t.Fatalf("%s window: %d", label, r.Agg.Total)
		}
		rec := st.Recent(context.Background(), from, now+1, 5, f)
		if len(rec) != 5 || rec[0].T < rec[4].T || rec[0].Host != "b.example" {
			t.Fatalf("%s recent: %+v", label, rec)
		}
		st.mu.Lock()
		st.floor = 0
		st.mu.Unlock()
	}
	check(st, "live")
	// events added after a day was loaded must show up in the hourly aggregates
	st.mu.Lock()
	st.floor = now
	st.mu.Unlock()
	st.Add(&Event{T: now, Host: "c.example", IP: "203.0.113.9", Method: "GET", Path: "/", Status: 200})
	n++
	if r := st.Query(context.Background(), base, now+1, hourMs, 0, nil); r.Agg.Total != n {
		t.Fatalf("after add: %d want %d", r.Agg.Total, n)
	}
	st.Close()
	st2, _ := NewStore(dir) // restart: everything comes back from the files
	check(st2, "reopened")
	st2.Prune(1, time.Now())
	if d := st2.days(); len(d) > 3 {
		t.Fatalf("prune kept %v", d)
	}
}

func TestTailerRotation(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	os.MkdirAll(logDir, 0o755)
	cfg := Config{LogDir: logDir, LogPrefix: "zr", DataDir: dir, RetentionDays: 90, Backfill: true}
	now := time.Now()
	line := func(path string) string {
		return now.Format("[2006-01-02 15:04:05.000000]") + ` [router:host] [origin:a.example] [client: 198.51.100.2] [useragent: x] GET ` + path + " 200\n"
	}
	var got []string
	nt := func() *Tailer { return NewTailer(cfg, func(e *Event, _ string) { got = append(got, e.Path) }) }
	drain := func(tl *Tailer) {
		for tl.Poll(1000) {
		}
	}
	f1 := filepath.Join(logDir, "zr_2026-11.log")
	os.WriteFile(f1, []byte(line("/1")+line("/2")+"[2026-11-01 00:00:00.000000] [internal] [system:info] hello\n"), 0o644)
	tl := nt()
	drain(tl)
	// a partial line is not consumed until it is complete
	fh, _ := os.OpenFile(f1, os.O_APPEND|os.O_WRONLY, 0o644)
	l3 := line("/3")
	fh.WriteString(l3[:20])
	drain(tl)
	fh.WriteString(l3[20:])
	fh.Close()
	drain(tl)
	tl.SaveState()
	// restart resumes at the saved position; then a new month's file appears
	tl = nt()
	os.WriteFile(filepath.Join(logDir, "zr_2026-12.log"), []byte(line("/4")), 0o644)
	drain(tl)
	// size rotation: the file is replaced by a new one with the same name
	f2 := filepath.Join(logDir, "zr_2026-12.log")
	os.Rename(f2, f2+".1")
	os.WriteFile(f2, []byte(line("/5")), 0o644)
	drain(tl)
	// truncation in place
	os.WriteFile(f2, []byte(line("/6")[:0]), 0o644)
	drain(tl)
	fh, _ = os.OpenFile(f2, os.O_APPEND|os.O_WRONLY, 0o644)
	fh.WriteString(line("/6"))
	fh.Close()
	drain(tl)
	want := "[/1 /2 /3 /4 /5 /6]"
	if fmt.Sprint(got) != want {
		t.Fatalf("got %v want %s", got, want)
	}
	// without backfill a first start begins at the end of the newest file
	got = nil
	cfg.Backfill, cfg.DataDir = false, t.TempDir()
	tl = nt()
	drain(tl)
	fh, _ = os.OpenFile(f2, os.O_APPEND|os.O_WRONLY, 0o644)
	fh.WriteString(line("/7"))
	fh.Close()
	drain(tl)
	if fmt.Sprint(got) != "[/7]" {
		t.Fatalf("no-backfill got %v", got)
	}
}

// ---- cases found in code review ----

func TestMonthRolloverPrefix(t *testing.T) {
	// after a month change Zoraxy's logger adds a "2006/01/02 15:04:05 " prefix
	e := parseLogLine(`2027/01/01 00:00:03 [2027-01-01 00:00:03.123456] [router:host-http] [origin:a.example] [client: 198.51.100.7] [useragent: x] GET /p 200`, time.UTC)
	if e == nil || e.Path != "/p" || e.Status != 200 || e.Odd {
		t.Fatalf("prefixed line: %+v", e)
	}
}

func TestURIWithSpaces(t *testing.T) {
	// HTTP/2 allows a space in the path; the line is ambiguous and must be flagged
	e := parseLogLine(`[2026-12-05 10:11:12.000001] [router:host] [origin:a.example] [client: 198.51.100.7] [useragent: Mozilla/5.0] GET /x] POST /admin/delete 200 404`, time.UTC)
	if e == nil || !e.Odd || e.Method != "GET" || e.Path != "/x] POST /admin/delete 200" || e.Status != 404 || e.UA != "Mozilla/5.0" {
		t.Fatalf("ambiguous line: %+v", e)
	}
}

func TestRotationNeverGoesBack(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	os.MkdirAll(logDir, 0o755)
	cfg := Config{LogDir: logDir, LogPrefix: "zr", DataDir: dir, RetentionDays: 90, Backfill: true}
	now := time.Now()
	line := func(path string) string {
		return now.Format("[2006-01-02 15:04:05.000000]") + ` [router:host] [origin:a.example] [client: 198.51.100.2] [useragent: x] GET ` + path + " 200\n"
	}
	var got []string
	tl := NewTailer(cfg, func(e *Event, _ string) { got = append(got, e.Path) })
	drain := func() {
		for tl.Poll(1000) {
		}
	}
	old, cur := filepath.Join(logDir, "zr_2026-11.log"), filepath.Join(logDir, "zr_2026-12.log")
	os.WriteFile(old, []byte(line("/old1")+line("/old2")), 0o644)
	os.WriteFile(cur, []byte(line("/new1")), 0o644)
	drain()
	os.Rename(cur, filepath.Join(logDir, "zr_2026-12.20261205-101010.log")) // Zoraxy renames first...
	drain()
	drain()
	os.WriteFile(cur, []byte(line("/new2")), 0o644) // ...and recreates the file later
	drain()
	if fmt.Sprint(got) != "[/old1 /old2 /new1 /new2]" {
		t.Fatalf("got %v", got)
	}
}

func TestLongRequestCountedOnce(t *testing.T) {
	p, st := newTestPipe(t)
	now := time.Now()
	mk := func(at time.Time, path string) *Event {
		return parseLogLine(at.Format("[2006-01-02 15:04:05.000000]")+` [router:host-http] [origin:a.example] [client: 198.51.100.1] [useragent: x] GET `+path+` 200`, time.Local)
	}
	p.OnLogLine(mk(now, "/first"), "/first") // the host is known to write log lines
	s, _ := decodeSniff(sniffJSON("198.51.100.1:1", "198.51.100.1", "a.example", "/big.iso", nil))
	s.at = now
	p.OnSniff(s)
	p.Sweep(now.Add(20 * time.Minute)) // still downloading: must not be emitted as "unlogged"
	done := now.Add(40 * time.Minute)
	p.OnLogLine(mk(done, "/big.iso"), "/big.iso")
	ev, _ := st.Since(0, 10, nil)
	if len(ev) != 2 || ev[1].Src != "both" || ev[1].Path != "/big.iso" {
		t.Fatalf("long request: %d events %+v", len(ev), ev)
	}
	// a host that never logs is still reported after the short wait
	s2, _ := decodeSniff(sniffJSON("198.51.100.1:1", "198.51.100.1", "quiet.example", "/", nil))
	s2.at = now
	p.OnSniff(s2)
	p.Sweep(now.Add(pendingWait + time.Minute))
	if ev, _ = st.Since(0, 10, nil); len(ev) != 3 || ev[2].Class != "unlogged" {
		t.Fatalf("quiet host: %+v", ev)
	}
}

func TestCloudflareHeadersOnlyFromCloudflare(t *testing.T) {
	st, _ := NewStore(filepath.Join(t.TempDir(), "data"))
	// 10.0.0.5 is a trusted proxy of the user's own, not Cloudflare
	p := NewPipeline(Config{TrustedProxies: []string{"10.0.0.5"}}, &GeoDB{}, nil, st)
	s, _ := decodeSniff(sniffJSON("10.0.0.5:99", "10.0.0.5", "a.example", "/", map[string]string{
		"Cf-Connecting-Ip": "1.2.3.4", "Cf-Ray": "abc-AKL", "Cf-Ipcountry": "NZ", "X-Forwarded-For": "203.0.113.77"}))
	p.OnSniff(s)
	p.OnLogLine(parseLogLine(time.Now().Format("[2006-01-02 15:04:05.000000]")+` [router:host] [origin:a.example] [client: 10.0.0.5] [useragent: x] GET / 200`, time.Local), "/")
	ev, _ := st.Since(0, 10, nil)
	if g := ev[0]; g.IP != "203.0.113.77" || g.CC == "NZ" || g.Edge != "" || g.Via != "proxy" {
		t.Fatalf("CF headers believed from a non-Cloudflare proxy: %+v", g)
	}
}

func TestAggCapsAndLoadDuringAdds(t *testing.T) {
	a := newAgg()
	for i := 0; i < 3000; i++ {
		a.Add(&Event{T: 1, Host: "h", IP: "203.0.113.1", Method: "GET", Path: fmt.Sprintf("/%d/%s", i, string(make([]byte, 400)))})
	}
	if n := len(a.Dims["path"]); n != dims["path"]+1 || a.Dims["path"][otherLabel] != 3000-dims["path"] {
		t.Fatalf("path cap: %d keys", n)
	}
	for k := range a.Dims["path"] {
		if len(k) > maxKey {
			t.Fatalf("key of %d bytes", len(k))
		}
	}
	// events arriving while a day is being built are neither lost nor doubled
	st, _ := NewStore(filepath.Join(t.TempDir(), "data"))
	now := time.Now().UnixMilli()
	for i := 0; i < 500; i++ {
		st.Add(&Event{T: now, Host: "h", IP: "203.0.113.1", Method: "GET", Path: "/"})
	}
	st.mu.Lock()
	st.floor = now + 1 // force the aggregate path
	st.mu.Unlock()
	done := make(chan bool)
	go func() {
		for i := 0; i < 500; i++ {
			st.Add(&Event{T: now, Host: "h", IP: "203.0.113.1", Method: "GET", Path: "/"})
		}
		done <- true
	}()
	from := now - now%hourMs
	st.Query(context.Background(), from, now+1, hourMs, 0, nil)
	<-done
	if r := st.Query(context.Background(), from, now+1, hourMs, 0, nil); r.Agg.Total != 1000 {
		t.Fatalf("total %d, want 1000", r.Agg.Total)
	}
}

func TestParseWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 34, 20, 0, time.UTC)
	get := func(q string) window {
		r, _ := http.NewRequest("GET", "/x?"+q, nil)
		w, _ := parseWindow(r, now)
		return w
	}
	ms := func(y int, mo time.Month, d, h, mi int) int64 {
		return time.Date(y, mo, d, h, mi, 0, 0, time.UTC).UnixMilli()
	}
	if w := get("range=30m"); w.from != ms(2026, 12, 5, 15, 5) || w.to != now.UnixMilli()+1 || w.bucket != 60000 {
		t.Fatalf("30m: %+v", w)
	}
	if w := get("range=24h&tz=330"); w.from != ms(2026, 12, 4, 16, 0) || w.offset != 0 {
		t.Fatalf("24h: %+v", w)
	}
	// month for a viewer at +10:00: ends at their midnight (14:00 UTC), 30 whole days
	if w := get("range=30d&tz=600"); w.from != ms(2026, 11, 6, 14, 0) || w.offset != 600*60000 || w.from%hourMs != 0 {
		t.Fatalf("30d: %+v", w)
	}
	if w := get("range=7d&shift=1"); w.to != ms(2026, 11, 28, 16, 0) || w.from != ms(2026, 11, 21, 16, 0) {
		t.Fatalf("7d shift: %+v", w)
	}
	if w := get("range=bogus&shift=-5&tz=99999"); w.bucket != 60000 || w.offset != 0 {
		t.Fatalf("bad input: %+v", w)
	}
}

func TestCustomWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 34, 20, 0, time.UTC)
	n := now.UnixMilli()
	get := func(q string) (window, string) {
		r, _ := http.NewRequest("GET", "/x?"+q, nil)
		return parseWindow(r, now)
	}
	ms := func(d, h, mi, s int) int64 { return time.Date(2026, 12, d, h, mi, s, 0, time.UTC).UnixMilli() }
	q := func(from, to int64, extra string) string { return fmt.Sprintf("from=%d&to=%d%s", from, to, extra) }
	// a bar of each view, and the bars it is drawn with
	for _, c := range []struct {
		from, to, bucket int64
	}{
		{ms(5, 15, 0, 0), ms(5, 15, 1, 0), 1000},          // a minute: by seconds
		{ms(5, 15, 0, 0), ms(5, 15, 5, 0), 10000},         // five minutes: by 10 seconds
		{ms(5, 14, 0, 0), ms(5, 15, 0, 0), 60000},         // an hour: by minutes
		{ms(5, 0, 0, 0), ms(5, 12, 0, 0), 5 * 60000},      // half a day: by 5 minutes
		{ms(4, 0, 0, 0), ms(5, 0, 0, 0), hourMs},          // a day: by hours
		{ms(4, 0, 0, 0) - 9*dayMs, ms(5, 0, 0, 0), dayMs}, // ten days: by days
	} {
		w, name := get(q(c.from, c.to, "&range=7d&shift=3"))
		if name != "custom" || w.from != c.from || w.to != c.to || w.end != c.to || w.bucket != c.bucket || w.offset != 0 || w.fold != 0 {
			t.Fatalf("%d..%d: %s %+v", c.from, c.to, name, w)
		}
	}
	// up to now: cut at now, ends later
	if w, _ := get(q(ms(5, 15, 34, 0), ms(5, 15, 35, 0), "")); w.to != n+1 || w.end != ms(5, 15, 35, 0) || w.bucket != 1000 {
		t.Fatalf("up to now: %+v", w)
	}
	// today, for a viewer at +10:00: ends now, still by hours
	if w, _ := get(q(ms(5, 14, 0, 0), ms(6, 14, 0, 0), "&tz=600")); w.from != ms(5, 14, 0, 0) || w.to != n+1 || w.bucket != hourMs || w.offset != 0 {
		t.Fatalf("today: %+v", w)
	}
	// two weeks of days at +5:30: the bars start at its midnight, whatever tz says
	if w, _ := get(q(ms(1, 18, 30, 0)-14*dayMs, ms(1, 18, 30, 0), "&tz=-300")); w.from != ms(1, 18, 30, 0)-14*dayMs || w.to != ms(1, 18, 30, 0) || w.bucket != dayMs || w.offset != 330*60000 {
		t.Fatalf("half hour, days: %+v", w)
	}
	// a day of it by hours: UTC hours, so from 00:30 to 00:30
	if w, _ := get(q(ms(1, 18, 30, 0), ms(2, 18, 30, 0), "")); w.from != ms(1, 19, 0, 0) || w.to != ms(2, 19, 0, 0) || w.bucket != hourMs || w.offset != 0 {
		t.Fatalf("half hour, hours: %+v", w)
	}
	// eight days across a clock change: still by hours
	if w, _ := get(q(ms(1, 13, 0, 0)-20*dayMs, ms(1, 14, 0, 0)-12*dayMs, "")); w.bucket != hourMs {
		t.Fatalf("eight days and an hour: %+v", w)
	}
	// ten days across the end of summer time (+11 to +10): 10 days and an hour,
	// the hour added to the last day
	if w, _ := get(q(ms(1, 13, 0, 0)-20*dayMs, ms(1, 14, 0, 0)-10*dayMs, "")); w.bucket != dayMs || w.fold != ms(1, 13, 0, 0)-10*dayMs {
		t.Fatalf("clock change: %+v", w)
	}
	// too long: cut to the last maxCustom of it
	if w, _ := get(q(ms(5, 0, 0, 0)-90*dayMs, ms(5, 0, 0, 0), "")); w.to-w.from != maxCustom || w.to != ms(5, 0, 0, 0) {
		t.Fatalf("too long: %+v", w)
	}
	// still to come: an empty period, not an error, even far ahead
	for _, c := range []struct{ from, to int64 }{
		{n + 60000, n + 120000}, {n + 60000, math.MaxInt64}, {n + 3*hourMs - 1, n + 2*dayMs},
		{n + 40*dayMs, n + 41*dayMs}, {math.MaxInt64 - 1000, math.MaxInt64}, {0, math.MaxInt64},
	} {
		if w, name := get(q(c.from, c.to, "")); name != "custom" || w.to != w.from || w.from < n {
			t.Fatalf("to come %d..%d: %s %+v", c.from, c.to, name, w)
		}
	}
	// nonsense is refused, whatever range says
	for _, bad := range []string{
		q(ms(5, 2, 0, 0), ms(5, 1, 0, 0), ""), q(ms(5, 1, 0, 0), ms(5, 1, 0, 0), ""), q(-5, 1000, ""),
		"from=x&to=y", "from=1000", "to=1000", "from=&to=",
		"from=9223372036854775807&to=-9223372036854775808", "from=9223372036854775807&to=9223372036854775807",
	} {
		if w, name := get(bad + "&range=24h"); name != "" {
			t.Fatalf("%s: %s %+v", bad, name, w)
		}
	}
}

// At +5:30: a day by hours and ten days by days. Without a filter a period is
// counted in whole UTC hours, whether it is read from memory or from the
// hourly aggregates; with one, exactly, from memory or the files. Either way
// every request is in one bar on the period's own steps, and the bars add up
// to the total.
func TestCustomHalfHourPeriods(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UnixMilli()
	from := now - now%dayMs - 15*dayMs - 5*hourMs - 30*60000 // midnight at +5:30
	for m := int64(-120); m < 10*24*60+120; m += 10 {        // every 10 minutes, from 2 hours before to 2 after
		st.Add(&Event{T: from + m*60000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	}
	// in the first half hour: in the exact period, not in its whole hours
	st.Add(&Event{T: from + 5*60000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	host := &Filter{Eq: map[string]string{"host": "a.example"}}
	ctx := context.Background()
	type res struct{ mem, memF *Result }
	cases := []struct {
		name          string
		days          int64
		whole, filter int // requests counted without and with a filter
	}{
		{"day by hours", 1, 144, 144}, // the period itself is whole hours, 00:30 to 00:30
		{"ten days by days", 10, 1440, 1441},
	}
	wins := make([]window, len(cases))
	got := make([]res, len(cases))
	check := func(name string, w window, r *Result, want int) {
		t.Helper()
		sum := 0
		for b, p := range r.Series {
			if b < w.from || b >= w.to || (b-w.from)%w.bucket != 0 {
				t.Fatalf("%s: a bar at %d, not one of the period's", name, b)
			}
			sum += p[0]
		}
		if r.Agg.Total != want || sum != want {
			t.Fatalf("%s: total %d, bars %d, want %d", name, r.Agg.Total, sum, want)
		}
	}
	for i, c := range cases {
		r, _ := http.NewRequest("GET", fmt.Sprintf("/x?from=%d&to=%d", from, from+c.days*dayMs), nil)
		wins[i], _ = parseWindow(r, time.UnixMilli(now))
		w := wins[i]
		got[i].mem = st.Query(ctx, w.from, w.to, w.bucket, w.offset, nil)
		got[i].memF = st.Query(ctx, w.from, w.to, w.bucket, w.offset, host)
		check(c.name+", memory", w, got[i].mem, c.whole)
		check(c.name+", memory, filtered", w, got[i].memF, c.filter)
	}
	st.mu.Lock()
	st.floor = now // as if the ring no longer held those days
	st.mu.Unlock()
	same := func(name string, a, b *Result) {
		t.Helper()
		for k, p := range a.Series {
			if q := b.Series[k]; q == nil || *q != *p {
				t.Fatalf("%s: bar %d is %v one way, %v the other", name, k, *p, q)
			}
		}
	}
	for i, c := range cases {
		w := wins[i]
		agg := st.Query(ctx, w.from, w.to, w.bucket, w.offset, nil)
		files := st.Query(ctx, w.from, w.to, w.bucket, w.offset, host)
		check(c.name+", hourly", w, agg, c.whole)
		check(c.name+", files", w, files, c.filter)
		same(c.name+", unfiltered", got[i].mem, agg)
		same(c.name+", filtered", got[i].memF, files)
	}
}

// A chosen period gets one bar per step from its start, its own total, and
// an export named by its dates.
func TestCustomPeriodSummary(t *testing.T) {
	a, st := testApp(t)
	now := time.Now().UnixMilli()
	from := now - now%60000 - 60000 // the last whole minute
	for i := int64(0); i < 60; i++ {
		st.Add(&Event{T: from + i*1000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	}
	st.Add(&Event{T: from - 1, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	st.Add(&Event{T: from + 60000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	h := a.routes()
	r := httptest.NewRequest("GET", fmt.Sprintf("%s/api/summary?from=%d&to=%d", uiPath, from, from+60000), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out struct {
		Range  string
		Total  int
		Bucket int64
		Series [][5]int64
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err, w.Body.String())
	}
	if out.Range != "custom" || out.Total != 60 || out.Bucket != 1000 || len(out.Series) != 60 || out.Series[0][0] != from {
		t.Fatalf("summary: %s total %d bucket %d, %d bars", out.Range, out.Total, out.Bucket, len(out.Series))
	}
	for _, b := range out.Series {
		if b[1] != 1 {
			t.Fatalf("bar %d has %d requests", b[0], b[1])
		}
	}
	r = httptest.NewRequest("GET", fmt.Sprintf("%s/api/export.csv?from=%d&to=%d", uiPath, from, from+60000), nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	stamp := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("20060102T150405Z") }
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="zoraxy-traffic-`+stamp(from)+"-"+stamp(from+60000)+`.csv"` {
		t.Fatalf("export name: %s", cd)
	}
	if rows := strings.Count(w.Body.String(), "\n"); rows != 61 {
		t.Fatalf("export: %d lines, want a header and 60 rows", rows)
	}
}

// Ten days across the end of summer time: ten bars, the extra hour in the
// last. Final once the period is well over; nonsense is refused.
func TestCustomPeriodClockChange(t *testing.T) {
	a, st := testApp(t)
	now := time.Now().UnixMilli()
	from := now - now%dayMs - 40*dayMs + 13*hourMs // midnight at +11:00
	to := from + 10*dayMs + hourMs                 // midnight at +10:00
	for h := from; h < to; h += hourMs {
		st.Add(&Event{T: h + 60000, Host: "a.example", IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200})
	}
	h := a.routes()
	get := func(url string) (int, []byte) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", uiPath+url, nil))
		return w.Code, w.Body.Bytes()
	}
	var out struct {
		Total  int
		Final  bool
		Series [][5]int64
	}
	code, body := get(fmt.Sprintf("/api/summary?from=%d&to=%d", from, to))
	if err := json.Unmarshal(body, &out); err != nil || code != 200 {
		t.Fatal(code, err, string(body))
	}
	if out.Total != 241 || !out.Final || len(out.Series) != 10 || out.Series[9][0] != from+9*dayMs || out.Series[9][1] != 25 {
		t.Fatalf("total %d, final %v, %d bars, last %v", out.Total, out.Final, len(out.Series), out.Series[len(out.Series)-1])
	}
	// not final while it is going on, nor just after
	for _, q := range []string{fmt.Sprintf("from=%d&to=%d", now-hourMs, now+hourMs), fmt.Sprintf("from=%d&to=%d", now-2*60000, now-60000), "range=24h", "range=30d&shift=0"} {
		code, body = get("/api/summary?" + q)
		if err := json.Unmarshal(body, &out); err != nil || code != 200 || out.Final {
			t.Fatalf("%s: final %v (%d %v)", q, out.Final, code, err)
		}
	}
	// still to come: no bars, as a list
	if code, body = get(fmt.Sprintf("/api/summary?from=%d&to=%d", now+2*hourMs, now+3*hourMs)); code != 200 || !bytes.Contains(body, []byte(`"series":[]`)) {
		t.Fatalf("to come: %d %s", code, body)
	}
	if code, body = get("/api/summary?range=24h&shift=1"); json.Unmarshal(body, &out) != nil || !out.Final {
		t.Fatalf("yesterday is not final: %d %s", code, body)
	}
	for _, url := range []string{"/api/summary?from=x&to=5", "/api/events?from=5", "/api/export.csv?to=5", fmt.Sprintf("/api/summary?from=%d&to=%d", to, from)} {
		if code, _ := get(url); code != http.StatusBadRequest {
			t.Fatalf("%s: %d, want 400", url, code)
		}
	}
}
