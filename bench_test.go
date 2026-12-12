package main

import (
	"context"
	"fmt"
	"os"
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
