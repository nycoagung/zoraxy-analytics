package main

import (
	"context"
	"fmt"
	"net/http"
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
	if got := maskQuery("a=1;state=abc;SAMLResponse=xyz&b"); got != "a=1;state=***;SAMLResponse=***&b" {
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
	cfg := Config{StoreQuery: true, RetentionDays: 90}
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
