package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Fuzz targets for the readers of outside input. Each states what must
// hold for any input at all. `go test` runs them on the seeds below;
// `./build.sh fuzz` lets the fuzzer look for more.

func FuzzParseLogLine(f *testing.F) {
	head := "[2026-12-05 10:11:12.123456] [router:host-http] "
	for _, s := range []string{
		head + "[origin:a.example] [client: 198.51.100.1] [useragent: Mozilla/5.0] GET /p?a=1 200",
		head + "[origin:a.example:8443] [useragent: x] POST / 500",
		"2026/12/05 10:11:12 " + head + "[origin:a.example] [client: 2001:db8::1] [useragent: ] GET / 404",
		head + "[origin:a]b.example] [client: 198.51.100.1] [useragent: x] GET /p 404",
		head + "[origin:a.example] [client: 198.51.100.1] [useragent: x] GET /a b] GET /c 200] GET /d 200",
		head + "[origin:a.example] [client: 198.51.100.1] [useragent: \xff\xfe] GET /p\xff 404",
		"[2026-12-05 10:11:12] [router:ratelimit] [origin:] [client: 198.51.100.1] [useragent: x] GET / 429",
		head + "[origin:a] [useragent: x]",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		e := parseLogLine(line, time.UTC)
		if e == nil {
			return
		}
		for name, v := range map[string]struct {
			s   string
			max int
		}{
			"host": {e.Host, 255}, "ip": {e.IP, 64}, "class": {e.Class, 96}, "method": {e.Method, maxMethod},
			"path": {e.Path, maxField}, "query": {e.Query, maxField}, "ua": {e.UA, maxField},
		} {
			if len(v.s) > v.max {
				t.Fatalf("%s is %d bytes, limit %d", name, len(v.s), v.max)
			}
			if !utf8.ValidString(v.s) {
				t.Fatalf("%s is not UTF-8: %q", name, v.s)
			}
		}
		if e.Status < 0 || e.Status > 999 || e.Path == "" || e.Method == "" || e.Src != "log" {
			t.Fatalf("status %d, path %q, method %q, source %q", e.Status, e.Path, e.Method, e.Src)
		}
		// aggregate keys are bounded, and the later steps take whatever was read
		a := newAgg()
		a.Add(e)
		for d, m := range a.Dims {
			for k := range m {
				if len(k) > maxKey {
					t.Fatalf("%s key of %d bytes", d, len(k))
				}
			}
		}
		_ = maskQuery(e.Query)
		_ = parseUA(e.UA)
	})
}

func FuzzDecodeSniff(f *testing.F) {
	f.Add(sniffJSON("198.51.100.1:5", "198.51.100.1", "a.example", "/p?q=1", map[string]string{
		"User-Agent": "x", "Referer": "https://b.example/x?y=1", "Cf-Connecting-Ip": "203.0.113.9", "Cf-Ray": "8a1b2c3d4e5f-SYD",
		"X-Forwarded-For": "203.0.113.9, 198.51.100.1", "Accept-Language": "en-AU,en;q=0.9", "Cf-Ipcountry": "AU"}))
	f.Add([]byte(`{"method":"get","header":{"user-agent":["x","y"]},"remote_addr":"[2001:db8::1]:443","host":"[::1]:8080","request_uri":"http://x/ y"}`))
	f.Add([]byte(`{"header":{"X-Forwarded-For":[]},"remote_addr":"�","client_ip":" 198.51.100.1 "}`))
	f.Add([]byte(`{`))
	f.Add(sniffJSON("172.68.1.10:5", "172.68.1.10", "a.example", "/%252e%252e/.env?q=${jndi:x}", map[string]string{"Cf-Connecting-Ip": "::ffff:203.0.113.9", "Cf-Ray": "8a1b-SYD", "Sec-Fetch-Dest": "document"}))
	p, st := newFuzzPipe(f)
	p.bans = NewBans(Config{BanSettings: BanSettings{AutoBan: true, BanProbes: 1, BanMinutes: 1, BanHours: 1}, DataDir: f.TempDir()}, p.geo, p.trusted)
	p.bans.Open("3.3.6")
	f.Fuzz(func(t *testing.T, body []byte) {
		s, err := decodeSniff(body)
		if err != nil {
			return
		}
		for name, v := range map[string]struct {
			s   string
			max int
		}{
			"host": {s.host, 255}, "method": {s.method, maxMethod}, "path": {s.path, maxField}, "query": {s.query, maxField},
			"ua": {s.ua, maxField}, "proto": {s.proto, 12}, "peer": {s.peer, 64}, "zip": {s.zip, 64},
			"referer": {s.referer, maxField}, "lang": {s.lang, 64}, "cfIP": {s.cfIP, 64}, "cfCC": {s.cfCC, 8},
			"cfRay": {s.cfRay, 64}, "xff": {s.xff, 256}, "xfProto": {s.xfProto, 16}, "cfVisitor": {s.cfVisitor, 64},
		} {
			if len(v.s) > v.max {
				t.Fatalf("%s is %d bytes, limit %d", name, len(v.s), v.max)
			}
			if !utf8.ValidString(v.s) {
				t.Fatalf("%s is not UTF-8: %q", name, v.s)
			}
		}
		// a ban is of a visitor's address, can be read again, and be lifted
		if p.Refuses(s) {
			l := p.bans.List()
			if len(l.Bans) != 1 || len(l.Bans[0].Why) != 1 || !utf8.ValidString(l.Bans[0].Why[0].Path) {
				t.Fatalf("%+v", l)
			}
			ip := l.Bans[0].IP
			if a, err := netip.ParseAddr(ip); err != nil || neverBanned(a) || inPrefixes(p.cf, ip) || s.byPage {
				t.Fatalf("%s is banned", ip)
			}
			p.bans.Save(true)
			again := NewBans(p.bans.cfg, p.geo, p.trusted)
			if again.Open("3.3.6"); !reflect.DeepEqual(again.List(), p.bans.List()) {
				t.Fatalf("saved %+v, read %+v", p.bans.List(), again.List())
			}
			if !p.bans.Lift(ip) || p.bans.List().N != 0 {
				t.Fatalf("the ban of %q cannot be lifted", ip)
			}
		}
		// the whole way to a stored event, as a request with no log line
		before := st.Written
		p.OnSniff(s)
		p.Sweep(time.Now().Add(pendingWait + time.Minute))
		if st.Written != before+1 {
			t.Fatalf("%d events stored", st.Written-before)
		}
		e := lastEvent(st)
		for name, v := range map[string]string{"host": e.Host, "ip": e.IP, "path": e.Path, "query": e.Query, "ua": e.UA,
			"ref": e.Ref, "refp": e.RefP, "lang": e.Lang, "edge": e.Edge, "peer": e.Peer, "via": e.Via, "cc": e.CC} {
			if len(v) > maxField || !utf8.ValidString(v) {
				t.Fatalf("stored %s: %d bytes, %q", name, len(v), v)
			}
		}
	})
}

// newFuzzPipe is newTestPipe with the fuzzed request's connecting address
// trusted, so that the forwarding headers are read too.
func newFuzzPipe(f *testing.F) (*Pipeline, *Store) {
	f.Helper()
	st, err := NewStore(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	cfg := Config{StoreQuery: true, RetentionDays: 90, TrustedProxies: []string{"0.0.0.0/0", "::/0"}}
	return NewPipeline(cfg, &GeoDB{}, nil, st), st
}

func FuzzMMDB(f *testing.F) {
	city := mmMap("city", "Sydney", "state1", "New South Wales", "country_code", "AU", "latitude", -33.87, "longitude", 151.21)
	f.Add(buildMMDB(map[string][]byte{"1.0.0.0/8": city, "2.2.0.0/16": mmMap("country_code", "NZ")}))
	hostile := []byte{0<<5 | 20, 11 - 7}
	for i := 0; i < 20; i++ {
		hostile = append(hostile, 1<<5, 0)
	}
	f.Add(buildMMDB(map[string][]byte{"1.0.0.0/8": hostile}))
	f.Add([]byte("\xab\xcd\xefMaxMind.com"))
	addrs := []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("2.2.2.2"), netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::")}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := newMMDB(data)
		if err != nil {
			return
		}
		for _, a := range addrs {
			v, err := m.Lookup(a)
			if rec, _ := v.(map[string]any); err == nil && rec != nil {
				l := cityFromRecord(rec)
				if len(l.City) > 60 || len(l.Region) > 60 || (l.CC != "" && len(l.CC) != 2) || l.Lat < -90 || l.Lat > 90 || l.Lon < -180 || l.Lon > 180 {
					t.Fatalf("out of range: %+v", l)
				}
			}
		}
	})
}

func FuzzMaskQuery(f *testing.F) {
	for _, s := range []string{"a=1&token=abc&b=2", "password=a;b&x=1", "%74oken=x", "k", "=&=;=", "a=1;sig=x;y=2&z=3", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		out := maskQuery(q)
		if len(out) > len(q)+3*(strings.Count(q, "=")+1) {
			t.Fatalf("%q grew to %q", q, out)
		}
		if again := maskQuery(out); again != out {
			t.Fatalf("masking twice differs: %q, then %q", out, again)
		}
	})
}

// Whatever a visitor asks for, the reader of probes ends, gives the same
// answer again, and names a pattern that is in the list.
func FuzzFindProbe(f *testing.F) {
	for _, r := range probeRules {
		for _, l := range r.like {
			if ua, ok := strings.CutPrefix(l, "UA: "); ok {
				f.Add("/", "", ua)
				continue
			}
			p, q := splitURI(l)
			f.Add(p, q, "")
		}
	}
	f.Add("/%25252e%25%32%65/%c0%ae/\\..\\", "a=%00&b=%", "\xff")
	f.Fuzz(func(t *testing.T, path, query, ua string) {
		r, inPath := findProbe(path, query, ua)
		if again, in := findProbe(path, query, ua); again != r || in != inPath {
			t.Fatalf("%v, then %v", r, again)
		}
		if r != nil && probeByID[r.id] != r {
			t.Fatalf("a pattern that is not in the list: %+v", r)
		}
		if r == nil && inPath {
			t.Fatal("no probe, but in the path")
		}
		plain, _ := plainForm(path)
		if len(plain) > len(path) {
			t.Fatalf("%q grew to %q", path, plain)
		}
		d := newProbeDay(0)
		for i := int64(1); i < 3; i++ {
			d.add(&Event{T: i, Host: "a.example", IP: "203.0.113.5", Method: "GET", Path: path, Query: query, UA: ua, Status: 200, Src: "both"})
		}
		if (r != nil && r.when == always) != (d.probes == 2) && (r == nil || r.when == always) {
			t.Fatalf("%v, but %d probes were kept", r, d.probes)
		}
	})
}

// A damaged summary is refused, and whatever is taken can be used.
func FuzzSavedProbes(f *testing.F) {
	d := newProbeDay(0)
	for i := int64(1); i < 6; i++ {
		d.add(&Event{T: i, Host: "a.example", IP: "203.0.113.5", Method: "GET", Path: []string{"/.env", "/"}[i%2], Status: 200})
	}
	sv := savedProbes{V: probesVersion, Rules: probeSum, Day: "20200101", Size: 5, IPs: d.ips, CCs: d.ccs, Hosts: d.hosts, Paths: d.paths, Own: d.own, Logs: d.logs}
	for _, it := range d.items {
		sv.Items = append(sv.Items, it.T, it.IP, it.Path, uint32(it.Host), uint32(it.Status), uint32(it.Rule), uint32(it.Flags))
	}
	good, _ := json.Marshal(sv)
	f.Add(good)
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write(body)
		zw.Close()
		sv, err := decodeProbes(&b, "20200101")
		if err != nil {
			return
		}
		d := sv.day(dayStart("20200101"))
		v := newProbeView(probeQuery{from: d.start, to: d.start + dayMs, banRule: banRule{1, 1, hourMs}}, map[string]*hostAnswers{})
		v.addDay(d.snapshot(), d.start)
		if r := v.result(); r.Probes > len(sv.Items)/probeItemLen {
			t.Fatalf("%d probes of %d entries", r.Probes, len(sv.Items)/probeItemLen)
		}
		d.add(&Event{T: d.start + 9, Host: "a.example", IP: "203.0.113.5", Method: "GET", Path: "/.env", Status: 404})
	})
}
