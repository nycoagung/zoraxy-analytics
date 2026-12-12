package main

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Lines are ruled out before they are decoded by looking for the filter's
// values in them. That must never rule out a request the filter matches.
func TestFilterNeedlesNeverHideAMatch(t *testing.T) {
	st := openStore(t, t.TempDir())
	day := savedTestDay()
	long := "/" + strings.Repeat("é", 200) // cut inside, at a character
	odd := []string{`a"b`, `a\b`, "<b>&", "tab\there", " x", `"h":"site1.example"`, "ünï", "p", long, long[:maxKey-1], long[:maxKey-3]}
	var all []*Event
	for i := 0; i < 600; i++ {
		e := benchEvent(i, day+int64(i)*1000)
		v := odd[i%len(odd)]
		switch i % 7 {
		case 0:
			e.Path = v
		case 1:
			e.Host, e.UA = v, `"h":"site1.example"`
		case 2:
			e.Ref, e.Path = v, `/x","h":"site1.example`
		case 3:
			e.Lang, e.Port, e.Status = "", 8443, 40
		case 4:
			e.Port, e.Status, e.Class = 0, 404, "blacklist"
		case 5:
			e.Br, e.Bot, e.Dev = v, v, "bot"
		}
		all = append(all, e)
		st.Add(e)
	}
	st.mu.Lock()
	st.floor = time.Now().UnixMilli() // read the file, not the ring
	st.mu.Unlock()
	filters := 0
	for _, e := range all[:120] {
		for d := range dims {
			f := &Filter{Eq: map[string]string{d: dimValue(e, d)}}
			if d == "host" {
				f.Eq["status"] = dimValue(e, "status") // two at once
			}
			want := 0
			for _, x := range all {
				if f.Match(x) {
					want++
				}
			}
			var got int
			st.scanFiles(context.Background(), st.scans, day, day+dayMs, f, func(*Event) bool { got++; return true })
			if got != want || want == 0 {
				t.Fatalf("filter %q: %d found in the file, %d match (needles %q)", f.Eq, got, want, f.needles())
			}
			filters++
		}
	}
	// and it does rule lines out
	n := (&Filter{Eq: map[string]string{"host": "site1.example", "status": "200", "port": "443", "city": "x", "outcome": "served", "lang": ""}}).needles()
	if len(n) != 3 {
		t.Fatalf("needles: %q", n)
	}
	if hasAll([]byte(`{"t":1,"h":"site2.example","ua":"\"h\":\"site1.example\"","s":200,"port":443}`), n) {
		t.Fatal("a value quoted inside another field was taken for the field")
	}
	if filters == 0 {
		t.Fatal("no filter tried")
	}
}

// The ring is read after the lock is given back, from a copy of its order.
func TestRingCopyOrder(t *testing.T) {
	st := openStore(t, t.TempDir())
	now := time.Now().UnixMilli()
	e := &Event{Host: "a.example", IP: "198.51.100.1", Method: "GET", Status: 200}
	for i := 0; i < ringSize+ringSize/3; i++ {
		e.T, e.Path = now, fmt.Sprintf("/%d", i) // one event reused: the ring must hold its own copy
		st.Add(e)
		if i == ringSize/2 { // not yet full: a summary is counted from the ring
			if r := st.Query(context.Background(), now-1000, now+1, 60000, 0, nil); r.Agg.Total != i+1 || len(r.Agg.Dims["path"]) != dims["path"]*resultScale+1 {
				t.Fatalf("summary of the ring: %d requests, %d paths", r.Agg.Total, len(r.Agg.Dims["path"]))
			}
		}
		if i == ringSize/2 || i == ringSize+ringSize/3-1 {
			st.mu.Lock()
			ring := st.ringCopy()
			st.mu.Unlock()
			if len(ring) != min(i+1, ringSize) || ring[len(ring)-1].Path != e.Path || ring[0].Path != fmt.Sprintf("/%d", max(0, i+1-ringSize)) {
				t.Fatalf("after %d events: %d in the copy, from %s to %s", i+1, len(ring), ring[0].Path, ring[len(ring)-1].Path)
			}
			for j := 1; j < len(ring); j++ {
				if ring[j].Seq != ring[j-1].Seq+1 {
					t.Fatalf("out of order at %d", j)
				}
			}
		}
	}
	if ips, reqs := st.Active(now, nil); ips != 1 || reqs != ringSize {
		t.Fatalf("active: %d addresses, %d requests", ips, reqs)
	}
}

// Counting goes through the dimensions in a fixed order; the result must not
// depend on that, and an aggregate made any other way must still count.
func TestAggAddCountsEveryDimension(t *testing.T) {
	e := benchEvent(3, 1)
	e.Edge, e.Bot, e.Dev, e.Class, e.Port, e.Status = "SYD", "Googlebot", "bot", "blacklist", 8443, 1234
	a := newAgg()
	a.Add(e)
	b := &Agg{Dims: map[string]map[string]int{}, scale: 1} // as read from a file
	for d := range dims {
		b.Dims[d] = map[string]int{}
	}
	b.Add(e)
	for d := range dims {
		want := map[string]int{dimValue(e, d): 1}
		if !reflect.DeepEqual(a.Dims[d], want) || !reflect.DeepEqual(b.Dims[d], want) {
			t.Errorf("%s: %v and %v, want %v", d, a.Dims[d], b.Dims[d], want)
		}
	}
	if a.Dims["status"]["1234"] != 1 || a.Dims["port"]["8443"] != 1 || a.Dims["outcome"]["blocked"] != 1 || a.Bots != 1 {
		t.Fatalf("%v", a.Dims)
	}
	if len(dimNames) != len(dims) {
		t.Fatalf("%d of %d dimensions listed", len(dimNames), len(dims))
	}
}

func TestUACacheGivesTheSameAnswer(t *testing.T) {
	uas := []string{"", " ", "curl/8.9.1", "Mozilla/5.0 (compatible; Googlebot/2.1)", "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0 Safari/537.36", "SomeApp/1.0"}
	for round := 0; round < 3; round++ {
		for _, ua := range uas {
			if got, want := parseUA(ua), classifyUA(ua); got != want {
				t.Fatalf("%q: %+v, want %+v", ua, got, want)
			}
		}
	}
	for i := 0; i < 3*uaCacheMax; i++ { // any number of different ones
		parseUA(fmt.Sprintf("agent-%d/1.0", i))
	}
	uaCache.Lock()
	n := len(uaCache.m)
	uaCache.Unlock()
	if n > uaCacheMax {
		t.Fatalf("%d user agents remembered", n)
	}
}

func TestCityCache(t *testing.T) {
	db := func(city string) *mmdb {
		m, err := newMMDB(buildMMDB(map[string][]byte{
			"1.0.0.0/8": mmMap("city", city, "state1", "R", "country_code", "AU", "latitude", -33.87, "longitude", 151.21),
			"2.0.0.0/8": mmMap("country_code", "NZ"),
		}))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	c := &CityDB{dir: t.TempDir(), v4: db("First")}
	for i := 0; i < 3; i++ {
		if l, ok := c.Lookup("1.2.3.4"); !ok || l.City != "First" || l.CC != "AU" {
			t.Fatalf("lookup %d: %+v %v", i, l, ok)
		}
		if l, ok := c.Lookup("2.2.3.4"); ok || l.City != "" {
			t.Fatalf("no city, lookup %d: %+v %v", i, l, ok)
		}
		if _, ok := c.Lookup("9.9.9.9"); ok {
			t.Fatal("an address the database does not have")
		}
	}
	if len(c.cache) != 2 {
		t.Fatalf("%d records remembered", len(c.cache))
	}
	// another database at the same place in memory must not answer from the old records
	*c.v4 = *db("Second")
	c.Load() // no files: the databases are swapped out and the records forgotten
	if c.cache != nil || c.Loaded() {
		t.Fatal("records kept across a swap")
	}
	if off, _ := db("x").find(netip.MustParseAddr("1.2.3.4")); off == 0 {
		t.Fatal("find")
	}
}
