package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A day some days back, so that it has ended, and events spread over it with
// more paths than an hour keeps, so that "(other)" is in play.
func savedTestDay() int64 {
	return time.Now().UTC().AddDate(0, 0, -3).Truncate(24 * time.Hour).UnixMilli()
}

func savedEvent(day int64, i int) *Event {
	e := benchEvent(i, day+int64(i%24)*hourMs+int64(i))
	e.Path = fmt.Sprintf("/p/%d", i%(dims["path"]+500))
	e.City, e.Reg, e.CC = fmt.Sprintf("City%d", i%40), "Region", "AU"
	e.Lat, e.Lon = float64(i%40)+0.5, 100.5
	return e
}

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// hoursOf returns the hourly totals the store gives for a day, built from
// the files if they are not in memory.
func hoursOf(st *Store, day int64) map[int64]Agg {
	st.ensureDay(dayOf(day))
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[int64]Agg{}
	for h := day; h < day+dayMs; h += hourMs {
		if a := st.hours[h]; a != nil {
			c := Agg{Total: a.Total, Out: a.Out, Bots: a.Bots, Dims: map[string]map[string]int{}, scale: a.scale}
			for d, m := range a.Dims {
				if len(m) > 0 {
					c.Dims[d] = map[string]int{}
					for k, n := range m {
						c.Dims[d][k] = n
					}
				}
			}
			out[h] = c
		}
	}
	return out
}

// rebuilt is what the events file alone gives: the saved totals are removed first.
func rebuilt(t *testing.T, dir string, day int64) map[int64]Agg {
	t.Helper()
	st := openStore(t, dir)
	os.Remove(st.savedPath(dayOf(day)))
	got := hoursOf(st, day)
	os.Remove(st.savedPath(dayOf(day)))
	return got
}

func sameHours(t *testing.T, what string, got, want map[int64]Agg) {
	t.Helper()
	if len(want) == 0 {
		t.Fatalf("%s: nothing to compare with", what)
	}
	if !reflect.DeepEqual(got, want) {
		n, m := 0, 0
		for _, a := range got {
			n += a.Total
		}
		for _, a := range want {
			m += a.Total
		}
		t.Fatalf("%s: the totals differ from a full count (%d hours and %d requests, want %d and %d)", what, len(got), n, len(want), m)
	}
}

// The saved totals of a day must give exactly what counting its events file
// gives, whatever happened to either file in between.
func TestSavedDayMatchesFullCount(t *testing.T) {
	dir := t.TempDir()
	day := savedTestDay()
	name := dayOf(day)
	st := openStore(t, dir)
	for i := 0; i < 4000; i++ {
		st.Add(savedEvent(day, i))
	}
	first := hoursOf(st, day)
	if _, err := os.Stat(st.savedPath(name)); err != nil {
		t.Fatalf("no totals saved: %v", err)
	}
	// more requests of that day arrive later (a host without logging, a backfill)
	for i := 4000; i < 7000; i++ {
		st.Add(savedEvent(day, i))
	}
	live := hoursOf(st, day)
	st.Close()
	want := rebuilt(t, dir, day)
	sameHours(t, "kept current in memory", live, want)
	if reflect.DeepEqual(first, want) {
		t.Fatal("the later requests changed nothing")
	}

	// Saved after the first 4000, then topped up from the rest of the file. A
	// line in the part already counted is blanked out: if it were read again,
	// its request would be missing.
	st = openStore(t, dir)
	saveFirst := func() {
		t.Helper()
		b, _ := os.ReadFile(st.path(name))
		lines := bytes.SplitAfter(b, []byte{'\n'})
		var part []byte
		for _, l := range lines[:4000] {
			part = append(part, l...)
		}
		os.WriteFile(st.path(name), part, 0o600)
		os.Remove(st.savedPath(name))
		tmp := openStore(t, dir)
		hoursOf(tmp, day)
		tmp.Close()
		os.WriteFile(st.path(name), b, 0o600)
	}
	saveFirst()
	b, _ := os.ReadFile(st.path(name))
	end := bytes.IndexByte(b, '\n')
	blanked := append(bytes.Repeat([]byte{' '}, end), b[end:]...)
	os.WriteFile(st.path(name), blanked, 0o600)
	sameHours(t, "saved totals and the rest of the file", hoursOf(st, day), want)
	st.Close()
	os.WriteFile(st.path(name), b, 0o600)

	// and now the saved file covers everything: nothing of the events file is read
	st = openStore(t, dir)
	hoursOf(st, day) // writes the saved file for the whole events file
	st.Close()
	os.WriteFile(st.path(name), blanked, 0o600)
	st = openStore(t, dir)
	sameHours(t, "saved totals alone", hoursOf(st, day), want)
	st.Close()
	os.WriteFile(st.path(name), b, 0o600)

	for what, damage := range map[string]func(st *Store){
		"events file cut short": func(st *Store) {
			os.WriteFile(st.path(name), b[:bytes.LastIndexByte(b[:len(b)/2], '\n')+1], 0o600)
		},
		"events file replaced by another of the same length": func(st *Store) {
			c := append([]byte(nil), b...)
			i := bytes.LastIndex(c, []byte(`"lang":"en-au"`))
			c[i+12] = 'x' // another language in the last line
			os.WriteFile(st.path(name), c, 0o600)
		},
		"saved file is rubbish": func(st *Store) { os.WriteFile(st.savedPath(name), []byte("not gzip"), 0o600) },
		"saved file is cut short": func(st *Store) {
			s, _ := os.ReadFile(st.savedPath(name))
			os.WriteFile(st.savedPath(name), s[:len(s)/2], 0o600)
		},
		"saved by another version": func(st *Store) { rewriteSaved(t, st.savedPath(name), func(sv *savedDay) { sv.V++ }) },
		"saved with other limits":  func(st *Store) { rewriteSaved(t, st.savedPath(name), func(sv *savedDay) { sv.Caps = "x" }) },
		"saved for another day":    func(st *Store) { rewriteSaved(t, st.savedPath(name), func(sv *savedDay) { sv.Day = "20200101" }) },
		"saved totals claim more of the file than there is": func(st *Store) {
			rewriteSaved(t, st.savedPath(name), func(sv *savedDay) { sv.Size += 10 })
		},
		"a count below zero": func(st *Store) {
			rewriteSaved(t, st.savedPath(name), func(sv *savedDay) {
				for _, a := range sv.Hours {
					a.Dims["host"]["site1.example"] = -5
				}
			})
		},
	} {
		os.WriteFile(st.path(name), b, 0o600)
		st = openStore(t, dir)
		hoursOf(st, day)
		st.Close()
		st = openStore(t, dir)
		damage(st)
		got := hoursOf(st, day)
		st.Close()
		sameHours(t, what, got, rebuilt(t, dir, day))
	}
}

func rewriteSaved(t *testing.T, path string, change func(*savedDay)) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(f)
	var sv savedDay
	if err := json.NewDecoder(zr).Decode(&sv); err != nil {
		t.Fatal(err)
	}
	f.Close()
	change(&sv)
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	json.NewEncoder(zw).Encode(&sv)
	zw.Close()
	os.WriteFile(path, out.Bytes(), 0o600)
}

// A line that was only half on disk when the day was counted is counted once
// it is whole, and only once.
func TestSavedDayAndHalfALine(t *testing.T) {
	dir := t.TempDir()
	day := savedTestDay()
	name := dayOf(day)
	st := openStore(t, dir)
	for i := 0; i < 50; i++ {
		st.Add(savedEvent(day, i))
	}
	st.Close()
	b, _ := os.ReadFile(st.path(name))
	whole := append([]byte(nil), b...)
	for _, cut := range []int{len(b) - 1, len(b) - 20} { // the line end missing, and half the line
		os.WriteFile(st.path(name), b[:cut], 0o600)
		os.Remove(st.savedPath(name))
		st = openStore(t, dir)
		hoursOf(st, day)
		st.Close()
		os.WriteFile(st.path(name), whole, 0o600)
		st = openStore(t, dir)
		got := hoursOf(st, day)
		st.Close()
		sameHours(t, fmt.Sprintf("cut at %d of %d", cut, len(b)), got, rebuilt(t, dir, day))
	}
}

// City positions are learned from events; a day read from its saved totals
// must bring them along, or its cities would have no dot on the map.
func TestSavedDayKeepsCityPositions(t *testing.T) {
	dir := t.TempDir()
	day := savedTestDay()
	st := openStore(t, dir)
	for i := 0; i < 200; i++ {
		st.Add(savedEvent(day, i))
	}
	hoursOf(st, day)
	st.Close()
	b, _ := os.ReadFile(st.savedPath(dayOf(day)))
	sv, err := decodeSaved(bytes.NewReader(b), dayOf(day))
	if err != nil {
		t.Fatal(err)
	}
	if l := sv.Locs["City7, Region, AU"]; l != [2]float64{7.5, 100.5} {
		t.Fatalf("position in the saved file: %v", l)
	}
	// After a restart nothing is known until a view asks. The day's events
	// file now holds one new request, so only that line is read.
	st = openStore(t, dir)
	if _, ok := st.locs.get("City7, Region, AU"); ok {
		t.Fatal("a new store already knows the city")
	}
	late := savedEvent(day, 0)
	late.City, late.Lat = "Elsewhere", 1.5
	st.Add(late)
	hoursOf(st, day)
	if l, ok := st.locs.get("City7, Region, AU"); !ok || l != [2]float64{7.5, 100.5} {
		t.Fatalf("position of a saved city: %v %v", l, ok)
	}
	if l, ok := st.locs.get("Elsewhere, Region, AU"); !ok || l != [2]float64{1.5, 100.5} {
		t.Fatalf("position of a city that came later: %v %v", l, ok)
	}
}

func TestIdleDaysLeaveMemory(t *testing.T) {
	dir := t.TempDir()
	day := savedTestDay()
	st := openStore(t, dir)
	for i := 0; i < 300; i++ {
		st.Add(savedEvent(day, i))
	}
	st.mu.Lock()
	st.floor = time.Now().UnixMilli()
	st.mu.Unlock()
	q := func() int { return st.Query(context.Background(), day, day+dayMs, hourMs, 0, nil).Agg.Total }
	if q() != 300 {
		t.Fatal("day not counted")
	}
	now := time.Now().UnixMilli()
	st.evictIdle(now + idleMs/2)
	st.mu.Lock()
	kept := st.loaded[dayOf(day)]
	st.mu.Unlock()
	st.evictIdle(now + idleMs + 1000)
	st.mu.Lock()
	gone := !st.loaded[dayOf(day)] && len(st.hours) == 0
	st.mu.Unlock()
	if !kept || !gone {
		t.Fatalf("kept while in use: %v, dropped when idle: %v", kept, gone)
	}
	st.Add(savedEvent(day, 300)) // arrives while the day is not in memory
	if q() != 301 {
		t.Fatal("the day came back with other totals")
	}
}

func TestEndedDaysAreSavedAndPruned(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	now := time.Now()
	today := now.UnixMilli() - now.UnixMilli()%dayMs
	for d := int64(0); d < 5; d++ {
		for i := 0; i < 20; i++ {
			st.Add(savedEvent(today-d*dayMs, i))
		}
	}
	st.Add(savedEvent(today, 99)) // today's file is the open one again
	old := now.Add(-time.Hour)
	saved := func() string {
		var out []string
		for _, d := range st.days() {
			if _, err := os.Stat(st.savedPath(d)); err == nil {
				out = append(out, d)
			}
		}
		return strings.Join(out, " ")
	}
	if st.saveEndedDay(context.Background(), now) {
		t.Fatalf("saved a day whose file was written a moment ago: %s", saved())
	}
	st.Flush()
	for _, d := range st.days() {
		os.Chtimes(st.path(d), old, old)
	}
	n := 0
	for st.saveEndedDay(context.Background(), now) {
		n++
	}
	want := strings.Join(st.days()[:4], " ") // every day but today
	if n != 4 || saved() != want {
		t.Fatalf("%d days saved (%s), want %s", n, saved(), want)
	}
	st.mu.Lock()
	inMemory := len(st.loaded)
	st.mu.Unlock()
	if inMemory != 0 {
		t.Fatalf("saving brought %d days into memory", inMemory)
	}
	if s := st.Stats(); s["hour_files"] != 4 || s["loaded_days"] != 0 {
		t.Fatalf("stats: %v", s)
	}
	os.WriteFile(st.savedPath("20200101"), []byte("x"), 0o600) // no events file for it
	tmp := st.savedPath(st.days()[1]) + ".tmp"
	os.WriteFile(tmp, []byte("x"), 0o600)
	os.Chtimes(tmp, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
	st.Prune(2, now)
	left, _ := os.ReadDir(dir)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	got := strings.Join(names, " ")
	if strings.Count(got, "events-") != 3 || strings.Count(got, "hours-") != 2 || strings.Contains(got, "20200101") || strings.Contains(got, ".tmp") {
		t.Fatalf("after pruning to two days: %s", got)
	}
}

func FuzzSavedDay(f *testing.F) {
	day := "20261205"
	gz := func(s string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write([]byte(s))
		zw.Close()
		return b.Bytes()
	}
	h := dayStart(day)
	f.Add(gz(fmt.Sprintf(`{"v":%d,"day":%q,"caps":%q,"size":10,"tail":"x","hours":{"%d":{"t":2,"o":[2,0,0,0],"b":0,"d":{"host":{"a":2},"city":{"X, AU":2}}}},"locs":{"X, AU":[1,2]}}`,
		savedVersion, day, capsSig, h)))
	f.Add(gz(fmt.Sprintf(`{"v":%d,"day":%q,"caps":%q,"size":10,"hours":{"%d":{"d":{"nope":{"a":1}}}}}`, savedVersion, day, capsSig, h+1)))
	f.Add(gz(`{"hours":{"0":null}}`))
	f.Add([]byte("not gzip"))
	f.Fuzz(func(t *testing.T, data []byte) {
		sv, err := decodeSaved(bytes.NewReader(data), day)
		if err != nil {
			return
		}
		if len(sv.Hours) > 24 {
			t.Fatalf("%d hours in a day", len(sv.Hours))
		}
		for at, a := range sv.Hours {
			if at < h || at >= h+dayMs || at%hourMs != 0 {
				t.Fatalf("hour %d is not in the day", at)
			}
			a.Add(&Event{T: at, Host: "new.example", IP: "198.51.100.1", Method: "GET", Path: "/", City: "C", CC: "AU"}) // must be usable
			for d, m := range a.Dims {
				if len(m) > dims[d]+1 {
					t.Fatalf("%d values of %s", len(m), d)
				}
				for k, n := range m {
					if len(k) > maxKey || n < 0 {
						t.Fatalf("%s: key of %d bytes, count %d", d, len(k), n)
					}
				}
			}
		}
	})
}
