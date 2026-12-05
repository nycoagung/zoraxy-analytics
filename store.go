package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Storage: one JSON line per request in data/events-YYYYMMDD.jsonl (UTC day),
// a ring of recent events for the realtime view, and per-hour aggregates that
// are built from the files on first use and then kept current.

const (
	ringSize   = 50000
	hourMs     = int64(3600 * 1000)
	dayMs      = 24 * hourMs
	aggKeepMs  = 32 * dayMs
	otherLabel = "(other)"
)

// dimension name -> cap on distinct values per aggregate
// (per hour while building, and for a whole query result). Values past the cap
// are counted under "(other)". Request data is attacker-controlled, so these
// caps and maxKey are what bound the plugin's memory.
var dims = map[string]int{
	"host": 300, "path": 1000, "ip": 5000, "cc": 300, "status": 100, "class": 60, "method": 30,
	"dev": 10, "os": 30, "br": 100, "bot": 100, "ref": 500, "proto": 10, "port": 60, "via": 10,
	"edge": 150, "lang": 60, "sch": 5, "src": 5, "outcome": 4, "city": 3000,
}

const (
	maxKey        = 160 // longest aggregate key; longer values are cut
	maxLoadedDays = 40  // days of hourly aggregates kept in memory
)

var outcomeNames = [4]string{"served", "client error", "server error", "blocked"}

func dimValue(e *Event, d string) string { return clip(dimRaw(e, d), maxKey) }

func dimRaw(e *Event, d string) string {
	switch d {
	case "host":
		return e.Host
	case "path":
		return e.Path
	case "ip":
		return e.IP
	case "cc":
		return e.CC
	case "city":
		return cityKey(e)
	case "status":
		return strconv.Itoa(e.Status)
	case "class":
		return e.Class
	case "method":
		return e.Method
	case "dev":
		return e.Dev
	case "os":
		return e.OS
	case "br":
		return e.Br
	case "bot":
		return e.Bot
	case "ref":
		return e.Ref
	case "proto":
		return e.Proto
	case "port":
		if e.Port == 0 {
			return ""
		}
		return strconv.Itoa(e.Port)
	case "via":
		return e.Via
	case "edge":
		return e.Edge
	case "lang":
		return e.Lang
	case "sch":
		return e.Sch
	case "src":
		return e.Src
	case "outcome":
		return outcomeNames[e.Outcome()]
	}
	return ""
}

// cityKey names a city across countries: "Sydney, New South Wales, AU".
func cityKey(e *Event) string {
	if e.City == "" {
		return ""
	}
	if e.Reg == "" {
		return e.City + ", " + e.CC
	}
	return e.City + ", " + e.Reg + ", " + e.CC
}

// cityLocs remembers where each city is, for the map. The database gives
// slightly different coordinates for different address ranges of one city;
// the first one seen is kept. Bounded like the aggregates.
var cityLocs = &cityLocTable{m: map[string][2]float64{}}

type cityLocTable struct {
	mu sync.RWMutex
	m  map[string][2]float64
}

func (t *cityLocTable) note(e *Event) {
	if e.City == "" || (e.Lat == 0 && e.Lon == 0) {
		return
	}
	k := clip(cityKey(e), maxKey)
	t.mu.RLock()
	_, ok := t.m[k]
	t.mu.RUnlock()
	if ok {
		return
	}
	t.mu.Lock()
	if len(t.m) < 20000 {
		t.m[k] = [2]float64{e.Lat, e.Lon}
	}
	t.mu.Unlock()
}

func (t *cityLocTable) get(k string) ([2]float64, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.m[k]
	return v, ok
}

type Agg struct {
	Total int
	Out   [4]int
	Bots  int
	Dims  map[string]map[string]int
}

func newAgg() *Agg {
	a := &Agg{Dims: make(map[string]map[string]int, len(dims))}
	for d := range dims {
		a.Dims[d] = map[string]int{}
	}
	return a
}

func (a *Agg) bump(d, v string, n int) {
	m := a.Dims[d]
	if _, ok := m[v]; !ok && len(m) >= dims[d] {
		v = otherLabel
	}
	m[v] += n
}

func (a *Agg) Add(e *Event) {
	cityLocs.note(e)
	a.Total++
	a.Out[e.Outcome()]++
	if e.Dev == "bot" {
		a.Bots++
	}
	for d := range dims {
		if v := dimValue(e, d); v != "" {
			a.bump(d, v, 1)
		}
	}
}

func (a *Agg) Merge(b *Agg) {
	a.Total += b.Total
	a.Bots += b.Bots
	for i := range a.Out {
		a.Out[i] += b.Out[i]
	}
	for d, m := range b.Dims {
		for v, n := range m {
			a.bump(d, v, n)
		}
	}
}

// Filter narrows a query. Eq matches a dimension exactly; Q is a
// case-insensitive substring over host, path, IP, user agent and referrer.
type Filter struct {
	Eq map[string]string
	Q  string
}

func (f *Filter) Empty() bool { return f == nil || (len(f.Eq) == 0 && f.Q == "") }

func (f *Filter) Match(e *Event) bool {
	if f == nil {
		return true
	}
	for d, v := range f.Eq {
		if dimValue(e, d) != v {
			return false
		}
	}
	if f.Q != "" {
		hay := strings.ToLower(e.Host + " " + e.Path + " " + e.Query + " " + e.IP + " " + e.UA + " " + e.Ref)
		if !strings.Contains(hay, f.Q) {
			return false
		}
	}
	return true
}

type Store struct {
	dir string

	mu      sync.Mutex
	ring    []Event
	head    int // next write position
	n       int
	seq     uint64
	floor   int64 // events older than this may be missing from the ring
	file    *os.File
	w       *bufio.Writer
	fileDay string
	hours   map[int64]*Agg      // hour start (ms) -> aggregate
	loaded  map[string]bool     // UTC day -> hours built from its file
	loading map[string]*[]Event // day being built -> events that arrived meanwhile
	loadMu  sync.Mutex          // one day is built at a time
	Written uint64
	LastErr string
}

func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, ring: make([]Event, ringSize), hours: map[int64]*Agg{}, loaded: map[string]bool{},
		loading: map[string]*[]Event{}}
	s.preload()
	return s, nil
}

func dayOf(ms int64) string { return time.UnixMilli(ms).UTC().Format("20060102") }

func (s *Store) path(day string) string { return filepath.Join(s.dir, "events-"+day+".jsonl") }

// days returns the stored UTC days, oldest first.
func (s *Store) days() []string {
	names, _ := filepath.Glob(filepath.Join(s.dir, "events-*.jsonl"))
	var out []string
	for _, n := range names {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(n), "events-"), ".jsonl")
		if _, err := time.Parse("20060102", d); err == nil {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func readDay(path string, fn func(*Event)) { readDayN(path, -1, fn) }

// readDayN reads at most limit bytes of a day file (all of it when limit < 0).
func readDayN(path string, limit int64, fn func(*Event)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	var r io.Reader = f
	if limit >= 0 {
		r = io.LimitReader(f, limit)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.T > 0 { // a torn last line is skipped
			fn(&e)
		}
	}
}

// preload fills the ring from the newest files so the realtime view survives a restart.
func (s *Store) preload() {
	days := s.days()
	if len(days) > 2 { // older files exist that the ring never sees
		days = days[len(days)-2:]
		if t, err := time.Parse("20060102", days[0]); err == nil {
			s.floor = t.UnixMilli() - 1
		}
	}
	for _, d := range days {
		readDay(s.path(d), func(e *Event) { s.push(e) })
	}
}

func (s *Store) push(e *Event) {
	s.seq++
	e.Seq = s.seq
	if s.n == ringSize {
		if old := s.ring[s.head].T; old > s.floor {
			s.floor = old
		}
	} else {
		s.n++
	}
	s.ring[s.head] = *e
	s.head = (s.head + 1) % ringSize
}

// Add stores one event.
func (s *Store) Add(e *Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	day := dayOf(e.T)
	if s.w == nil || s.fileDay != day {
		s.closeFile()
		f, err := os.OpenFile(s.path(day), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			s.LastErr = err.Error()
			return
		}
		s.file, s.w, s.fileDay = f, bufio.NewWriterSize(f, 64*1024), day
	}
	b, _ := json.Marshal(e)
	if _, err := s.w.Write(append(b, '\n')); err != nil {
		s.LastErr = err.Error()
	}
	s.Written++
	s.push(e)
	if s.loaded[day] {
		h := e.T - e.T%hourMs
		a := s.hours[h]
		if a == nil {
			a = newAgg()
			s.hours[h] = a
		}
		a.Add(e)
	} else if buf := s.loading[day]; buf != nil {
		*buf = append(*buf, *e)
	}
}

func (s *Store) closeFile() {
	if s.w != nil {
		s.w.Flush()
		s.file.Close()
		s.w, s.file = nil, nil
	}
}

func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w != nil {
		if err := s.w.Flush(); err != nil {
			s.LastErr = err.Error()
		} else {
			s.LastErr = ""
		}
	}
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeFile()
}

// Prune deletes files older than the retention and forgets old aggregates.
func (s *Store) Prune(retentionDays int, now time.Time) {
	cut := now.UTC().AddDate(0, 0, -retentionDays).Format("20060102")
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.days() {
		if d < cut && d != s.fileDay {
			os.Remove(s.path(d))
			delete(s.loaded, d)
		}
	}
	old := now.UnixMilli() - aggKeepMs
	for h := range s.hours {
		if h < old {
			delete(s.hours, h)
			delete(s.loaded, dayOf(h))
		}
	}
}

// ensureDay builds the hourly aggregates of one day from its file. The file is
// read without holding the store lock: the bytes on disk at the start are
// read, and events that arrive during the read are buffered and added after.
func (s *Store) ensureDay(day string) {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	s.mu.Lock()
	if s.loaded[day] {
		s.mu.Unlock()
		return
	}
	if s.w != nil {
		s.w.Flush()
	}
	var size int64
	if fi, err := os.Stat(s.path(day)); err == nil {
		size = fi.Size()
	}
	var buf []Event
	s.loading[day] = &buf
	s.mu.Unlock()

	built := map[int64]*Agg{}
	add := func(e *Event) {
		h := e.T - e.T%hourMs
		a := built[h]
		if a == nil {
			a = newAgg()
			built[h] = a
		}
		a.Add(e)
	}
	readDayN(s.path(day), size, add)

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range buf {
		add(&buf[i])
	}
	delete(s.loading, day)
	t, _ := time.Parse("20060102", day)
	for h := t.UnixMilli(); h < t.UnixMilli()+dayMs; h += hourMs {
		delete(s.hours, h)
	}
	for h, a := range built {
		s.hours[h] = a
	}
	s.loaded[day] = true
	// keep memory bounded when someone browses far back: drop the oldest days
	for len(s.loaded) > maxLoadedDays {
		oldest := ""
		for d := range s.loaded {
			if oldest == "" || d < oldest {
				oldest = d
			}
		}
		delete(s.loaded, oldest)
		ot, _ := time.Parse("20060102", oldest)
		for h := ot.UnixMilli(); h < ot.UnixMilli()+dayMs; h += hourMs {
			delete(s.hours, h)
		}
	}
}

// Result is the answer to a summary query.
type Result struct {
	Agg    *Agg
	Series map[int64]*[4]int // bucket start (ms) -> outcome counts
}

// Query aggregates [from, to). bucket is the series step in ms; offset shifts
// bucket boundaries so that daily buckets follow the viewer's time zone.
func (s *Store) Query(from, to, bucket, offset int64, f *Filter) *Result {
	res := &Result{Agg: newAgg(), Series: map[int64]*[4]int{}}
	slot := func(t int64) *[4]int {
		b := (t+offset)/bucket*bucket - offset
		p := res.Series[b]
		if p == nil {
			p = new([4]int)
			res.Series[b] = p
		}
		return p
	}
	add := func(e *Event) {
		res.Agg.Add(e)
		slot(e.T)[e.Outcome()]++
	}
	s.mu.Lock()
	if s.ringCovers(from) {
		s.eachRing(func(e *Event) {
			if e.T >= from && e.T < to && f.Match(e) {
				add(e)
			}
		})
		s.mu.Unlock()
		return res
	}
	if f.Empty() && from%hourMs == 0 {
		s.mu.Unlock()
		for d := from - from%dayMs; d < to; d += dayMs {
			s.ensureDay(dayOf(d))
		}
		s.mu.Lock()
		for h := from; h < to; h += hourMs {
			if a := s.hours[h]; a != nil {
				res.Agg.Merge(a)
				p := slot(h)
				for i := range p {
					p[i] += a.Out[i]
				}
			}
		}
		s.mu.Unlock()
		return res
	}
	if s.w != nil {
		s.w.Flush()
	}
	s.mu.Unlock()
	// filtered long ranges read the files without holding the lock
	for d := from - from%dayMs; d < to; d += dayMs {
		readDay(s.path(dayOf(d)), func(e *Event) {
			if e.T >= from && e.T < to && f.Match(e) {
				add(e)
			}
		})
	}
	return res
}

func (s *Store) ringCovers(from int64) bool { return from > s.floor }

func (s *Store) eachRing(fn func(*Event)) {
	start := (s.head - s.n + ringSize) % ringSize
	for i := 0; i < s.n; i++ {
		fn(&s.ring[(start+i)%ringSize])
	}
}

// Since returns ring events with a sequence number above seq, oldest first,
// at most limit (the newest ones), and the current sequence number.
func (s *Store) Since(seq uint64, limit int, f *Filter) ([]Event, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for i := 1; i <= s.n && len(out) < limit; i++ { // newest first, stop at what the caller has
		e := &s.ring[(s.head-i+ringSize)%ringSize]
		if e.Seq <= seq {
			break
		}
		if f.Match(e) {
			out = append(out, *e)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, s.seq
}

// Scan calls fn for every stored event in [from, to) that matches, oldest day
// first, reading one day file at a time. fn returns false to stop.
func (s *Store) Scan(from, to int64, f *Filter, fn func(*Event) bool) {
	s.Flush()
	stop := false
	for d := from - from%dayMs; d < to && !stop; d += dayMs {
		readDay(s.path(dayOf(d)), func(e *Event) {
			if !stop && e.T >= from && e.T < to && f.Match(e) {
				stop = !fn(e)
			}
		})
	}
}

// Active counts distinct client addresses seen since the given time.
func (s *Store) Active(since int64, f *Filter) (ips int, reqs int) {
	seen := map[string]bool{}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eachRing(func(e *Event) {
		if e.T >= since && f.Match(e) {
			seen[e.IP] = true
			reqs++
		}
	})
	return len(seen), reqs
}

// Recent returns up to limit matching events in [from, to), newest first.
func (s *Store) Recent(from, to int64, limit int, f *Filter) []Event {
	var out []Event
	s.mu.Lock()
	if s.ringCovers(from) {
		// Newest first, stopping at the limit: this runs under the lock that
		// new events wait on, so it must not copy the whole ring.
		for i := 1; i <= s.n && len(out) < limit; i++ {
			e := &s.ring[(s.head-i+ringSize)%ringSize]
			if e.T >= from && e.T < to && f.Match(e) {
				out = append(out, *e)
			}
		}
		s.mu.Unlock()
	} else {
		if s.w != nil {
			s.w.Flush()
		}
		s.mu.Unlock()
		for d := (to - 1) - (to-1)%dayMs; d >= from-from%dayMs && len(out) < limit; d -= dayMs {
			var day []Event
			readDay(s.path(dayOf(d)), func(e *Event) {
				if e.T >= from && e.T < to && f.Match(e) {
					day = append(day, *e)
					if len(day) > 4*limit { // keep memory bounded on busy days
						day = append(day[:0], day[len(day)-limit:]...)
					}
				}
			})
			out = append(day, out...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T > out[j].T })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Store) Stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	days := s.days()
	var size int64
	for _, d := range days {
		if fi, err := os.Stat(s.path(d)); err == nil {
			size += fi.Size()
		}
	}
	first := ""
	if len(days) > 0 {
		first = days[0]
	}
	return map[string]any{"days": len(days), "first_day": first, "bytes": size,
		"written": s.Written, "ring": s.n, "last_error": s.LastErr}
}
