package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Benchmarks of the paths that do the most work, so a change to them can be
// measured: go test -run '^$' -bench . -benchmem

// benchEvent is a request like the ones a busy site gets: a few hosts, many
// paths and addresses.
func benchEvent(i int, t int64) *Event {
	return &Event{
		T: t, Host: fmt.Sprintf("site%d.example", i%7), IP: fmt.Sprintf("203.0.%d.%d", i/250%250, i%250), CC: "AU",
		City: "Sydney", Reg: "New South Wales", Lat: -33.87, Lon: 151.21, Method: "GET",
		Path: fmt.Sprintf("/articles/%d/index.html", i%1500), Status: 200 + i%3*102, Class: "host-http",
		UA:  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
		Dev: "desktop", OS: "Linux", Br: "Chrome", Ref: "news.example", Proto: "HTTP/2.0", Sch: "https", Port: 443,
		Via: "direct", Lang: "en-au", Src: "both",
	}
}

func BenchmarkParseLogLine(b *testing.B) {
	line := `[2026-12-05 10:11:12.123456] [router:host-http] [origin:site1.example] [client: 203.0.113.7] [useragent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36] GET /articles/1234/index.html?page=2 200`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if parseLogLine(line, time.UTC) == nil {
			b.Fatal("not read")
		}
	}
}

func BenchmarkAggAdd(b *testing.B) {
	events := make([]*Event, 4096)
	for i := range events {
		events[i] = benchEvent(i, 1)
	}
	a := newAgg()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Add(events[i%len(events)])
	}
}

// One request from the access log to the store, with a city database absent.
func BenchmarkPipelineLogLine(b *testing.B) {
	st, err := NewStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	p := NewPipeline(Config{StoreQuery: true, RetentionDays: 90}, &GeoDB{}, nil, st)
	now := time.Now().UnixMilli()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e := benchEvent(i, now)
		e.Src = "log"
		p.OnLogLine(e, e.Path)
	}
}

// The Realtime view: a summary of the last 30 minutes, answered from a full ring.
func BenchmarkRingQuery(b *testing.B) {
	st, err := NewStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for i := 0; i < ringSize; i++ {
		st.Add(benchEvent(i, now-int64(ringSize-i)*30)) // spread over the last 25 minutes
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := st.Query(context.Background(), now-30*60000, now+1, 60000, 0, nil); r.Agg.Total != ringSize {
			b.Fatalf("total %d", r.Agg.Total)
		}
		st.Active(now, nil)
	}
}

// What a Day, Week or Month view costs per stored day that is not in memory.
// Counted: the day's events file is read whole and its totals are saved,
// which happens once per day. Saved: the totals are read back, which is what
// every later start does.
func BenchmarkEnsureDay(b *testing.B) {
	for _, saved := range []bool{false, true} {
		name := "Counted"
		if saved {
			name = "Saved"
		}
		b.Run(name, func(b *testing.B) {
			const perDay = 200000
			st, err := NewStore(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer st.Close()
			day := time.Now().UTC().AddDate(0, 0, -3).Truncate(24 * time.Hour).UnixMilli()
			for i := 0; i < perDay; i++ {
				st.Add(benchEvent(i, day+int64(i)*(dayMs/perDay)))
			}
			st.ensureDay(dayOf(day))
			events, _ := os.Stat(st.path(dayOf(day)))
			totals, err := os.Stat(st.savedPath(dayOf(day)))
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(events.Size())
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				st.mu.Lock()
				st.forgetDay(dayOf(day))
				st.mu.Unlock()
				if !saved {
					os.Remove(st.savedPath(dayOf(day)))
				}
				st.ensureDay(dayOf(day))
			}
			b.StopTimer()
			b.ReportMetric(float64(totals.Size())/float64(events.Size())*100, "%-of-events-file")
			st.mu.Lock()
			n := 0
			for h := day; h < day+dayMs; h += hourMs {
				if a := st.hours[h]; a != nil {
					n += a.Total
				}
			}
			st.mu.Unlock()
			if n != perDay {
				b.Fatalf("%d of %d events counted", n, perDay)
			}
		})
	}
}

// A filtered Day view: no hourly totals can answer it, so the files are read.
func BenchmarkFilteredScan(b *testing.B) {
	const perDay = 200000
	st, err := NewStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	day := time.Now().UTC().AddDate(0, 0, -3).Truncate(24 * time.Hour).UnixMilli()
	for i := 0; i < perDay; i++ {
		st.Add(benchEvent(i, day+int64(i)*(dayMs/perDay)))
	}
	st.mu.Lock()
	st.floor = time.Now().UnixMilli() // as after a restart: the ring does not reach back
	st.mu.Unlock()
	f := &Filter{Eq: map[string]string{"host": "site3.example"}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := st.Query(context.Background(), day, day+dayMs, hourMs, 0, f); r.Agg.Total == 0 {
			b.Fatal("nothing found")
		}
	}
}

func BenchmarkParseUA(b *testing.B) {
	uas := []string{
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"curl/8.9.1",
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		parseUA(uas[i%len(uas)])
	}
}

// One city lookup, as done for every request once a city database is loaded.
func BenchmarkCityLookup(b *testing.B) {
	recs := map[string][]byte{}
	for i := 0; i < 200; i++ {
		recs[fmt.Sprintf("%d.0.0.0/8", i+1)] = mmMap("city", fmt.Sprintf("City %d", i), "state1", "Some Region", "country_code", "AU",
			"latitude", -33.87, "longitude", 151.21, "timezone", "Australia/Sydney", "postcode", "2000")
	}
	m, err := newMMDB(buildMMDB(recs))
	if err != nil {
		b.Fatal(err)
	}
	c := &CityDB{v4: m}
	ips := make([]string, 1024)
	for i := range ips {
		ips[i] = fmt.Sprintf("%d.%d.3.4", i%200+1, i%250)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := c.Lookup(ips[i%len(ips)]); !ok {
			b.Fatal("no city")
		}
	}
}

// The worst case around midnight UTC: every request belongs to another day
// than the one before it, so the store changes file each time.
func BenchmarkAddAcrossMidnight(b *testing.B) {
	st, err := NewStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UnixMilli()
	midnight := now - now%dayMs
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st.Add(benchEvent(i, midnight-1000+int64(i%2)*2000))
	}
}

// A Month view of a past month: 31 days of hourly totals added up.
func BenchmarkMonthQuery(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "data")
	st, err := NewStore(dir)
	if err != nil {
		b.Fatal(err)
	}
	start := time.Now().UnixMilli()/dayMs*dayMs - 40*dayMs
	for d := int64(0); d < 31; d++ {
		for h := int64(0); h < 24; h++ {
			for i := int64(0); i < 40; i++ {
				st.Add(benchEvent(int(h*40+i), start+d*dayMs+h*hourMs+i*1000))
			}
		}
	}
	st.Close()
	if st, err = NewStore(dir); err != nil { // the ring now holds the last two days only
		b.Fatal(err)
	}
	defer st.Close()
	query := func() {
		if r := st.Query(context.Background(), start, start+31*dayMs, dayMs, 0, nil); r.Agg.Total != 31*24*40 {
			b.Fatalf("%d requests counted", r.Agg.Total)
		}
	}
	query() // brings the days into memory
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		query()
	}
}

// probeEvent is request i of a site that is being probed: mostly ordinary
// requests, some of them of the addresses that also send probes.
func probeEvent(i int, t int64) *Event {
	e := benchEvent(i, t)
	switch paths := []string{"/.env", "/.git/config", "/wp-login.php", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"}; {
	case i%30 == 0:
		e.IP, e.Path, e.Status = fmt.Sprintf("198.51.100.%d", i/30%40), paths[i/30%len(paths)], 404
	case i%5 == 0:
		e.IP = fmt.Sprintf("198.51.100.%d", i/5%40)
	case i%3 == 0:
		e.Query = "page=2&sort=name%20asc"
	}
	return e
}

// Is this request a probe? Asked for every request of a day that is counted.
func BenchmarkFindProbe(b *testing.B) {
	events := make([]*Event, 4096)
	for i := range events {
		events[i] = probeEvent(i, 1)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		probeOf(events[i%len(events)])
	}
}

// What the Suspicious view costs per stored day that is not in memory, like
// BenchmarkEnsureDay.
func BenchmarkProbesOfDay(b *testing.B) {
	for _, name := range []string{"Counted", "Saved"} {
		b.Run(name, func(b *testing.B) {
			const perDay = 200000
			st, err := NewStore(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer st.Close()
			start := time.Now().UTC().AddDate(0, 0, -3).Truncate(24 * time.Hour).UnixMilli()
			for i := 0; i < perDay; i++ {
				st.Add(probeEvent(i, start+int64(i)*(dayMs/perDay)))
			}
			day := dayOf(start)
			st.probesOf(context.Background(), day, true)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				st.mu.Lock()
				delete(st.probeDays, day)
				st.mu.Unlock()
				if name == "Counted" {
					os.Remove(st.probesPath(day))
				}
				if d := st.probesOf(context.Background(), day, true); len(d.items) < perDay/6 {
					b.Fatalf("%d entries", len(d.items))
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(regularSize(st.probesPath(day)))/1024, "KB-saved")
		})
	}
}

// The Suspicious view over 31 days, as the page asks for it again and again:
// 3,000 probes a day and 7,500 other requests of the same addresses.
func BenchmarkMonthOfProbes(b *testing.B) {
	st, err := NewStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	start := time.Now().UnixMilli()/dayMs*dayMs - 40*dayMs
	const perDay = 10500
	for d := int64(0); d < 31; d++ {
		for i := 0; i < perDay; i++ {
			e := probeEvent(i*5, start+d*dayMs+int64(i)*(dayMs/perDay))
			if i%7 == 0 {
				e.Path, e.Status = "/.env", 404
			}
			st.Add(e)
		}
	}
	q := probeQuery{from: start, to: start + 31*dayMs, limit: 3, window: hourMs, ban: 24 * hourMs}
	st.Probes(context.Background(), q) // brings the days into memory
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := st.Probes(context.Background(), q); r.Probes < 31*2900 || r.Ban.Lost == 0 {
			b.Fatalf("%d probes", r.Probes)
		}
	}
}
