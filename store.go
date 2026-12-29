package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Storage: one JSON line per request in data/events-YYYYMMDD.jsonl (UTC day),
// a ring of recent events for the realtime view, and per-hour aggregates that
// are built on first use (from the day's file, or from the totals saved
// beside it: see saved.go), kept current while they are in memory, and
// dropped again when no view has asked for them for a while.

const (
	ringSize   = 50000
	hourMs     = int64(3600 * 1000)
	dayMs      = 24 * hourMs
	otherLabel = "(other)"
)

// hourUp returns t, or the start of the next hour when t is inside one.
func hourUp(t int64) int64 { return t + (hourMs-t%hourMs)%hourMs }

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
	// A query result may hold this many times the per-hour cap, so that values
	// which first appear late in a long period still get their own row.
	resultScale  = 8
	flushAt      = 64 << 10 // buffered bytes that trigger a write
	maxUnwritten = 16 << 20 // buffered bytes kept while the disk refuses writes
	markEveryMs  = 60000    // spacing of the time -> file offset marks
	maxScans     = 2        // file scans running at once, not counting one export
	retryMs      = 1000     // pause between write attempts made while storing
	tailChunk    = 256 << 10
	readBuf      = 64 << 10 // also the longest line read; stored lines are far shorter
)

var outcomeNames = [4]string{"served", "client error", "server error", "blocked"}

// The dimensions in a fixed order, with their caps: counting a request goes
// through all of them, and a slice is much quicker to walk than the map.
var dimNames, dimCaps = func() ([]string, []int) {
	names := make([]string, 0, len(dims))
	for d := range dims {
		names = append(names, d)
	}
	sort.Strings(names)
	caps := make([]int, len(names))
	for i, d := range names {
		caps[i] = dims[d]
	}
	return names, caps
}()

var cityDim = sort.SearchStrings(dimNames, "city") // its place in dimNames

// statusText holds the status codes as text, so that counting a request
// does not make the same three digits again each time.
var statusText = func() (t [1000]string) {
	for i := range t {
		t[i] = strconv.Itoa(i)
	}
	return
}()

func dimValue(e *Event, d string) string { return cut(dimRaw(e, d), maxKey) }

// cut shortens s to n bytes. A shortened value is copied, so that as a map
// key it does not keep the longer original alive.
func cut(s string, n int) string {
	if len(s) > n {
		return strings.Clone(s[:cutLen(s, n)])
	}
	return s
}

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
		if e.Status >= 0 && e.Status < len(statusText) {
			return statusText[e.Status]
		}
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
		switch e.Port {
		case 0:
			return ""
		case 443:
			return "443"
		case 80:
			return "80"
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

// A cityLocTable remembers where each city is, for the map. The database
// gives slightly different coordinates for different address ranges of one
// city; the first one seen is kept. Bounded like the aggregates. A store has
// one (Store.locs), filled by the aggregates it makes.
const maxCityLocs = 20000

func newCityLocs() *cityLocTable { return &cityLocTable{m: map[string][2]float64{}} }

type cityLocTable struct {
	mu sync.RWMutex
	m  map[string][2]float64
}

// note remembers where the city counted under k is; 0, 0 means not known.
func (t *cityLocTable) note(k string, lat, lon float64) {
	if lat == 0 && lon == 0 {
		return
	}
	t.mu.RLock()
	_, ok := t.m[k]
	t.mu.RUnlock()
	if ok {
		return
	}
	t.mu.Lock()
	if len(t.m) < maxCityLocs {
		t.m[k] = [2]float64{lat, lon}
	}
	t.mu.Unlock()
}

// fill adds positions read from saved totals; one already known is kept.
func (t *cityLocTable) fill(m map[string][2]float64) {
	if len(m) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range m {
		if _, ok := t.m[k]; !ok && len(t.m) < maxCityLocs {
			t.m[k] = v
		}
	}
}

func (t *cityLocTable) get(k string) ([2]float64, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.m[k]
	return v, ok
}

// The JSON names are those of the saved hourly totals (see saved.go).
type Agg struct {
	Total int                       `json:"t"`
	Out   [4]int                    `json:"o"`
	Bots  int                       `json:"b"`
	Dims  map[string]map[string]int `json:"d"`
	scale int                       // multiplies the caps in dims
	by    []map[string]int          // the maps of Dims in the order of dimNames, for Add
	locs  *cityLocTable             // learns the position of each city counted; may be nil
}

func newAgg() *Agg { return newAggScaled(1) }

func newAggScaled(scale int) *Agg {
	a := &Agg{Dims: make(map[string]map[string]int, len(dims)), scale: scale}
	for d := range dims {
		a.Dims[d] = map[string]int{}
	}
	return a
}

func (a *Agg) Add(e *Event) {
	a.Total++
	a.Out[e.Outcome()]++
	if e.Dev == "bot" {
		a.Bots++
	}
	if a.by == nil { // also for an aggregate that was read from a file
		a.by = make([]map[string]int, len(dimNames))
		for i, d := range dimNames {
			a.by[i] = a.Dims[d]
		}
	}
	for i, d := range dimNames {
		v := dimRaw(e, d)
		if v == "" {
			continue
		}
		if len(v) > maxKey {
			v = cut(v, maxKey)
		}
		if i == cityDim && a.locs != nil {
			a.locs.note(v, e.Lat, e.Lon)
		}
		m := a.by[i]
		n, ok := m[v]
		if !ok && len(m) >= dimCaps[i]*a.scale {
			v = otherLabel
			n = m[v]
		}
		m[v] = n + 1
	}
}

func (a *Agg) Merge(b *Agg) {
	a.Total += b.Total
	a.Bots += b.Bots
	for i := range a.Out {
		a.Out[i] += b.Out[i]
	}
	for d, m := range b.Dims {
		dst, limit := a.Dims[d], dims[d]*a.scale
		if len(dst)+len(m) <= limit { // the cap is out of reach
			for v, n := range m {
				dst[v] += n
			}
			continue
		}
		// Some of these values may no longer get a row of their own. The
		// biggest go first, and so the same ones each time: in the order a map
		// gives them, the end of a long card would change at every refresh.
		vals := make([]string, 0, len(m))
		for v := range m {
			vals = append(vals, v)
		}
		sort.Slice(vals, func(i, j int) bool {
			if m[vals[i]] != m[vals[j]] {
				return m[vals[i]] > m[vals[j]]
			}
			return vals[i] < vals[j]
		})
		for _, v := range vals {
			n := m[v]
			if _, ok := dst[v]; !ok && len(dst) >= limit {
				v = otherLabel
			}
			dst[v] += n
		}
	}
}

// Filter narrows a query. Eq matches a dimension exactly; Q is a
// case-insensitive substring over host, path, IP, user agent and referrer.
type Filter struct {
	Eq map[string]string
	Q  string
}

// The dimensions that are stored as they are, under these JSON names.
var storedAs = map[string]string{
	"host": "h", "ip": "ip", "cc": "cc", "method": "m", "path": "p", "class": "c", "dev": "d", "os": "os", "br": "br",
	"bot": "bot", "ref": "ref", "proto": "pr", "sch": "sch", "via": "via", "edge": "edge", "lang": "lang", "src": "src",
}

// needles returns pieces of text that the stored line of every matching
// event holds. A line without one of them is passed over before it is
// decoded, which is most of what reading a file costs. It only ever rules
// lines out; Match still decides.
//
// A stored line is what json.Marshal made of the event, and a quote inside a
// value is written \", so a name with its opening quote cannot be met inside
// another value. Only a value of plain characters is looked for (plainText):
// those stand in the line as they are, whichever release wrote it, while
// others have been written in more than one way (an older release wrote a
// byte that was not UTF-8 as \ufffd, this one writes the character). A value
// as long as the longest key may be the cut start of a longer one, so its
// closing quote is left off.
func (f *Filter) needles() [][]byte {
	if f == nil {
		return nil
	}
	var out [][]byte
	for d, v := range f.Eq {
		if v == "" {
			continue // matches events without the field
		}
		switch name, ok := storedAs[d]; {
		case ok && plainText(v):
			n := `"` + name + `":"` + v
			if len(v) <= maxKey-utf8.UTFMax {
				n += `"`
			}
			out = append(out, []byte(n))
		case d == "status" && digits(v):
			out = append(out, []byte(`"s":`+v))
		case d == "port" && digits(v):
			out = append(out, []byte(`"port":`+v))
		}
	}
	return out
}

// plainText reports whether every JSON encoder writes s between quotes just
// as it is: printable ASCII without the characters that are, or may be,
// written as an escape.
func plainText(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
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
	dir  string
	locs *cityLocTable // where the cities in its aggregates are

	mu       sync.Mutex
	ring     []*Event // what is in it is never changed, so a reader may keep it after unlocking
	head     int      // next write position
	n        int
	seq      uint64
	floor    int64    // events older than this may be missing from the ring
	file     *os.File // nil while the file of fileDay could not be opened
	fileDay  string
	fileFrom int64  // first millisecond of fileDay
	fileSize int64  // bytes in the file of fileDay, counting buf
	buf      []byte // lines of fileDay not yet written
	cut      string // the first day that Prune left
	marks    []mark // for the file of fileDay
	lastMark int64
	retryAt  int64               // after a failed write, Add does not try again before this
	hours    map[int64]*Agg      // hour start (ms) -> aggregate
	loaded   map[string]bool     // UTC day -> hours built from its file
	used     map[string]int64    // loaded day -> when a view last asked for it
	querying int                 // views now being answered from the hourly totals
	skipSave map[string]int64    // day -> size of its events file when saving its totals did not work
	saveErr  bool                // the last save of a day's totals failed
	loading  map[string]*[]Event // day being built -> events that arrived meanwhile
	loadMu   sync.Mutex          // one day is built at a time

	// for the Suspicious view (probeday.go)
	probeDays  map[string]*probeDay
	skipProbes map[string]int64 // like skipSave
	probing    string           // day whose summary is being made
	probeBuf   []Event          // events of that day that arrived meanwhile

	scans   chan struct{} // limits file scans running at once
	exports chan struct{} // one export at a time, so exports cannot starve the dashboard
	Written uint64
	Dropped uint64 // times unwritten lines were given up
	LastErr string
}

// mark says: every byte of the open file before off was written before wall
// time t. Events are written after they happen, so a scan for events from a
// given time can start at the mark before it instead of at the top of the file.
type mark struct{ t, off int64 }

func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	os.Chmod(dir, 0o700) // also when the folder was there already: it holds every visitor's address
	s := &Store{dir: dir, locs: newCityLocs(), ring: make([]*Event, ringSize), hours: map[int64]*Agg{}, loaded: map[string]bool{},
		used: map[string]int64{}, skipSave: map[string]int64{},
		probeDays: map[string]*probeDay{}, skipProbes: map[string]int64{},
		loading: map[string]*[]Event{}, scans: make(chan struct{}, maxScans), exports: make(chan struct{}, 1)}
	s.preload()
	return s, nil
}

const dayFmt = "20060102"

func dayOf(ms int64) string { return time.UnixMilli(ms).UTC().Format(dayFmt) }

// dayStart returns the first millisecond of a stored day name.
func dayStart(day string) int64 {
	t, _ := time.Parse(dayFmt, day)
	return t.UnixMilli()
}

func (s *Store) path(day string) string { return filepath.Join(s.dir, "events-"+day+".jsonl") }

// days returns the stored UTC days, oldest first.
func (s *Store) days() []string {
	names, _ := filepath.Glob(filepath.Join(s.dir, "events-*.jsonl"))
	var out []string
	for _, n := range names {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(n), "events-"), ".jsonl")
		if _, err := time.Parse(dayFmt, d); err == nil {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// lineTime reads the time of a stored line without decoding the rest. Lines
// are written by json.Marshal, which puts "t" first.
func lineTime(b []byte) (int64, bool) {
	const pre = `{"t":`
	if !bytes.HasPrefix(b, []byte(pre)) {
		return 0, false
	}
	var t int64
	i := len(pre)
	for ; i < len(b) && b[i] >= '0' && b[i] <= '9' && i < len(pre)+15; i++ {
		t = t*10 + int64(b[i]-'0')
	}
	return t, i > len(pre) && i < len(b) && b[i] == ','
}

// readDay calls fn for the events of one day file whose time is in [from, to).
// It starts at the first line that begins at or after byte off and reads up
// to byte end (the whole file when end < 0). Lines outside the window, and
// lines without every piece of text in need (see Filter.needles), are skipped
// before they are decoded, which is most of the cost. It stops early when
// ctx ends.
func readDay(ctx context.Context, path string, off, end, from, to int64, need [][]byte, fn func(*Event)) {
	f, err := os.Open(path)
	if err != nil {
		return // no requests that day
	}
	defer f.Close()
	if end < 0 {
		end = math.MaxInt64
	}
	skip := off > 0 // start one byte early: the rest of that line is not ours
	if skip {
		off--
	}
	rd := bufio.NewReaderSize(io.NewSectionReader(f, off, end-off), readBuf)
	for n := 0; ; n++ {
		if n&2047 == 2047 && ctx.Err() != nil {
			return
		}
		b, err := rd.ReadSlice('\n')
		if err == bufio.ErrBufferFull { // longer than anything stored here: damage, passed over
			skip = true
			for err == bufio.ErrBufferFull {
				_, err = rd.ReadSlice('\n')
			}
		}
		if !skip && len(b) > 0 {
			if t, ok := lineTime(b); (!ok || (t >= from && t < to)) && hasAll(b, need) {
				var e Event
				if json.Unmarshal(b, &e) == nil && e.T >= from && e.T < to && e.T > 0 { // a torn line is skipped
					fn(&e)
				}
			}
		}
		skip = false
		if err != nil {
			if err != io.EOF {
				logf("reading %s: %v", filepath.Base(path), err)
			}
			return
		}
	}
}

func hasAll(line []byte, need [][]byte) bool {
	for _, n := range need {
		if !bytes.Contains(line, n) {
			return false
		}
	}
	return true
}

func readWholeDay(path string, fn func(*Event)) {
	readDay(context.Background(), path, 0, -1, math.MinInt64, math.MaxInt64, nil, fn)
}

// preload fills the ring from the newest files so the realtime view survives a restart.
func (s *Store) preload() {
	days := s.days()
	if len(days) > 2 { // older files exist that the ring never sees
		days = days[len(days)-2:]
		s.floor = dayStart(days[0]) - 1
	}
	for _, d := range days {
		readWholeDay(s.path(d), func(e *Event) { s.push(e) })
	}
}

// push puts a copy of e in the ring, so the caller may go on using e.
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
	c := *e
	s.ring[s.head] = &c
	s.head = (s.head + 1) % ringSize
}

// newAgg returns an empty aggregate that tells the store where its cities are.
func (s *Store) newAgg(scale int) *Agg {
	a := newAggScaled(scale)
	a.locs = s.locs
	return a
}

// hourAgg returns the aggregate of the hour t falls in, creating it in m.
func (s *Store) hourAgg(m map[int64]*Agg, t int64) *Agg {
	h := t - t%hourMs
	a := m[h]
	if a == nil {
		a = s.newAgg(1)
		m[h] = a
	}
	return a
}

// Add stores one event.
func (s *Store) Add(e *Event) {
	line, _ := json.Marshal(e)
	s.mu.Lock()
	defer s.mu.Unlock()
	day := s.fileDay // nearly always: naming the day anew costs more than the rest of this
	if day == "" || e.T < s.fileFrom || e.T >= s.fileFrom+dayMs {
		day = dayOf(e.T)
	}
	now := time.Now().UnixMilli()
	if s.fileDay != day {
		s.closeFile()
		s.fileDay, s.fileFrom, s.fileSize, s.marks, s.lastMark = day, dayStart(day), 0, nil, 0
		if err := s.openLocked(); err != nil {
			s.LastErr, s.retryAt = err.Error(), now+retryMs // the event waits in buf for the next try
		}
	}
	if s.file != nil && now-s.lastMark >= markEveryMs {
		s.marks, s.lastMark = append(s.marks, mark{now, s.fileSize}), now
	}
	s.buf = append(append(s.buf, line...), '\n')
	s.fileSize += int64(len(line) + 1)
	if len(s.buf) >= flushAt && now >= s.retryAt {
		s.flushLocked()
	}
	s.Written++
	s.push(e)
	if s.loaded[day] {
		s.hourAgg(s.hours, e.T).Add(e)
	} else if buf := s.loading[day]; buf != nil {
		*buf = append(*buf, *e)
	}
	if d := s.probeDays[day]; d != nil {
		d.add(e)
	}
	if s.probing == day { // also when there is a summary: it is about to be replaced
		s.probeBuf = append(s.probeBuf, *e)
	}
}

// openLocked opens the file of fileDay for appending.
func (s *Store) openLocked() error {
	f, err := os.OpenFile(s.path(s.fileDay), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	var size int64
	if fi, err := f.Stat(); err == nil {
		size = fi.Size()
	}
	if size > 0 {
		// A crash or a full disk can leave half a line at the end. It is closed
		// here, or the next event would be glued to it and lost with it.
		var last [1]byte
		if _, err := f.ReadAt(last[:], size-1); err == nil && last[0] != '\n' {
			if _, err := f.Write([]byte{'\n'}); err != nil {
				f.Close()
				return err
			}
			size++
		}
	}
	if size += int64(len(s.buf)); size != s.fileSize {
		s.fileSize, s.marks = size, nil // marks made before the size was known do not fit
	}
	s.file = f
	return nil
}

// flushLocked writes the buffered lines. When the disk refuses, the lines
// stay buffered for the next try, up to maxUnwritten.
func (s *Store) flushLocked() error {
	if len(s.buf) == 0 || s.fileDay == "" {
		return nil
	}
	err := error(nil)
	if s.file == nil {
		err = s.openLocked()
	}
	if err == nil {
		var n int
		n, err = s.file.Write(s.buf)
		s.buf = s.buf[:copy(s.buf, s.buf[n:])]
	}
	if err != nil {
		s.LastErr, s.retryAt = err.Error(), time.Now().UnixMilli()+retryMs
		if len(s.buf) > maxUnwritten {
			s.discardLocked()
		}
		return err
	}
	s.LastErr, s.retryAt = "", 0
	return nil
}

// discardLocked gives up the unwritten lines; the marks no longer fit the
// file. A half-written line in the file is closed when the file is next
// opened, so the file is closed here. The day's hourly totals counted those
// lines, so they are dropped too and built from the file when next needed:
// the totals never count a request that the file does not hold.
func (s *Store) discardLocked() {
	s.fileSize -= int64(len(s.buf))
	s.buf = s.buf[:0]
	s.marks = nil
	s.Dropped++
	s.forgetDay(s.fileDay)
	delete(s.probeDays, s.fileDay)
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

func (s *Store) closeFile() {
	if s.flushLocked() != nil && len(s.buf) > 0 {
		s.discardLocked() // these lines belong to this file and cannot go into the next
	}
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

// Flush writes buffered events to disk. It reports an error for as long as
// events wait unwritten.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeFile()
}

// Prune deletes files older than the retention, with their aggregates.
func (s *Store) Prune(retentionDays int, now time.Time) {
	cut := now.UTC().AddDate(0, 0, -retentionDays).Format(dayFmt)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cut = cut
	if s.fileDay < cut {
		s.closeFile() // the next request opens the file of its own day
		s.fileDay = ""
	}
	for _, d := range s.days() {
		if d < cut {
			os.Remove(s.path(d))
			os.Remove(s.savedPath(d))
			os.Remove(s.probesPath(d))
			delete(s.skipSave, d)
			delete(s.skipProbes, d)
			delete(s.probeDays, d)
			s.forgetDay(d)
		}
	}
	// and the requests in memory, which most views are answered from
	from := dayStart(cut)
	if keep := slices.DeleteFunc(s.ringCopy(), func(e *Event) bool { return e.T < from }); len(keep) < s.n {
		clear(s.ring)
		s.n = copy(s.ring, keep)
		s.head = s.n % ringSize
	}
	// saved totals whose events file is gone, and what a save that was cut
	// short left behind (one still being written is younger than that)
	for _, kind := range []string{"hours-", "probes-"} {
		saved, _ := filepath.Glob(filepath.Join(s.dir, kind+"*"))
		for _, n := range saved {
			if strings.HasSuffix(n, ".tmp") {
				if fi, err := os.Stat(n); err == nil && now.Sub(fi.ModTime()) > time.Hour {
					os.Remove(n)
				}
				continue
			}
			d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(n), kind), ".json.gz")
			if _, err := os.Stat(s.path(d)); os.IsNotExist(err) {
				os.Remove(n)
				delete(s.skipSave, d)
				delete(s.skipProbes, d)
			}
		}
	}
}

// forgetDay drops the hourly aggregates of one day. The caller holds s.mu.
func (s *Store) forgetDay(day string) {
	delete(s.loaded, day)
	delete(s.used, day)
	for h, end := dayStart(day), dayStart(day)+dayMs; h < end; h += hourMs {
		delete(s.hours, h)
	}
}

// ensureDay builds the hourly aggregates of one day from its file, or from
// the totals saved for it and the part of the file written since (countDay).
// The files are read without holding the store lock: the bytes on disk at the
// start are counted, and events that arrive meanwhile are buffered and added
// after.
func (s *Store) ensureDay(day string) {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	s.mu.Lock()
	if s.loaded[day] {
		s.mu.Unlock()
		return
	}
	var unwritten []byte // events of this day the disk has not taken yet
	if s.flushLocked() != nil && day == s.fileDay {
		unwritten = append(unwritten, s.buf...)
	}
	size := regularSize(s.path(day))
	var buf []Event
	s.loading[day] = &buf
	dropped, cut := s.Dropped, s.cut
	s.mu.Unlock()

	// What is saved is what the file holds, so not while lines wait unwritten.
	built, _ := s.countDay(context.Background(), day, size, len(unwritten) == 0)
	add := func(e *Event) { s.hourAgg(built, e.T).Add(e) }
	for _, line := range bytes.Split(unwritten, []byte{'\n'}) {
		var e Event
		if json.Unmarshal(line, &e) == nil && e.T > 0 {
			add(&e)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range buf {
		add(&buf[i])
	}
	delete(s.loading, day)
	s.forgetDay(day)
	if s.Dropped != dropped || s.cut != cut && day < s.cut {
		return // lines counted here were given up or deleted meanwhile: the next query counts again
	}
	for h, a := range built {
		s.hours[h] = a
	}
	s.loaded[day], s.used[day] = true, time.Now().UnixMilli()
}

// evictDays keeps memory bounded when someone browses far back: it drops the
// oldest loaded days, but never one inside [from, to), the period being shown.
// The caller holds s.mu.
func (s *Store) evictDays(from, to int64) {
	lo, hi := dayOf(from), dayOf(to-1)
	for len(s.loaded) > maxLoadedDays {
		oldest := ""
		for d := range s.loaded {
			if (d < lo || d > hi) && (oldest == "" || d < oldest) {
				oldest = d
			}
		}
		if oldest == "" {
			return
		}
		s.forgetDay(oldest)
	}
}

// scanFiles calls fn for every stored event in [from, to) that matches,
// oldest day first. fn returns false to stop. Only a few scans run at once
// (sem) and a scan ends when ctx does: these are the costly queries.
func (s *Store) scanFiles(ctx context.Context, sem chan struct{}, from, to int64, f *Filter, fn func(*Event) bool) {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return
	}
	s.Flush()
	stop, need := false, f.needles()
	for d := from - from%dayMs; d < to && !stop && ctx.Err() == nil; d += dayMs {
		day := dayOf(d)
		readDay(ctx, s.path(day), s.startOffset(day, from), -1, from, to, need, func(e *Event) {
			if !stop && f.Match(e) {
				stop = !fn(e)
			}
		})
	}
}

// startOffset returns where in a day's file a scan for events from the given
// time may start.
func (s *Store) startOffset(day string, from int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var off int64
	if day == s.fileDay {
		for _, m := range s.marks {
			if m.t > from-5000 { // a little slack for clocks and slow writers
				break
			}
			off = m.off
		}
	}
	return off
}

// Result is the answer to a summary query.
type Result struct {
	Agg    *Agg
	Series map[int64]*[4]int // bucket start (ms) -> outcome counts
}

// Query aggregates [from, to). bucket is the series step in ms; offset shifts
// bucket boundaries so that daily buckets follow the viewer's time zone.
func (s *Store) Query(ctx context.Context, from, to, bucket, offset int64, f *Filter) *Result {
	res := &Result{Agg: s.newAgg(resultScale), Series: map[int64]*[4]int{}}
	// Long unfiltered periods are counted in whole UTC hours, each hour by the
	// bar it starts in, which is how the hourly aggregates hold them: in a time
	// zone on a half hour the period, and each bar, then run that half hour
	// late. Read from the ring they are counted the same way, so the answer does
	// not depend on where it came from, and periods next to each other never
	// both count the hour they share.
	hours := f.Empty() && bucket >= hourMs
	if hours {
		from, to = hourUp(from), hourUp(to)
	}
	slot := func(t int64) *[4]int {
		if hours {
			t -= t % hourMs
		}
		b := (t+offset)/bucket*bucket - offset
		p := res.Series[b]
		if p == nil {
			p = new([4]int)
			res.Series[b] = p
		}
		return p
	}
	add := func(e *Event) bool {
		res.Agg.Add(e)
		slot(e.T)[e.Outcome()]++
		return true
	}
	s.mu.Lock()
	if s.ringCovers(from) {
		// Counted after the lock is given back: new requests wait on it, and
		// counting a full ring takes tens of milliseconds.
		ring := s.ringCopy()
		s.mu.Unlock()
		for _, e := range ring {
			if e.T >= from && e.T < to && f.Match(e) {
				add(e)
			}
		}
		return res
	}
	s.mu.Unlock()
	if hours { // from the hourly aggregates rather than the files
		s.mu.Lock()
		s.querying++
		s.mu.Unlock()
		day0 := from - from%dayMs
		for whole := false; !whole && ctx.Err() == nil; {
			for d := day0; d < to && ctx.Err() == nil; d += dayMs {
				s.ensureDay(dayOf(d))
			}
			// Added up one day at a time, so that new requests never wait on the
			// lock for a whole month. Another view, or lines the disk never took,
			// may have dropped a day again meanwhile. Then all of it is counted
			// anew: an answer without that day would be too low and not say so.
			res.Agg, res.Series = s.newAgg(resultScale), map[int64]*[4]int{}
			whole = true
			for d := day0; d < to && whole; d += dayMs {
				day := dayOf(d)
				s.mu.Lock()
				if whole = s.loaded[day]; whole {
					s.used[day] = time.Now().UnixMilli()
					for h := max(d, from); h < min(d+dayMs, to); h += hourMs {
						if a := s.hours[h]; a != nil {
							res.Agg.Merge(a)
							p := slot(h)
							for i := range p {
								p[i] += a.Out[i]
							}
						}
					}
				}
				s.mu.Unlock()
			}
		}
		s.mu.Lock()
		if ctx.Err() == nil { // a view that was given up must not cost another one its days
			s.evictDays(from, to)
		}
		s.querying--
		s.mu.Unlock()
		return res
	}
	s.scanFiles(ctx, s.scans, from, to, f, add)
	return res
}

func (s *Store) ringCovers(from int64) bool { return from > s.floor }

// ringCopy returns the events in the ring, oldest first. The caller holds
// s.mu, and may read the events after giving it back.
func (s *Store) ringCopy() []*Event {
	out := make([]*Event, 0, s.n)
	start := (s.head - s.n + ringSize) % ringSize
	if start+s.n <= ringSize {
		return append(out, s.ring[start:start+s.n]...)
	}
	return append(append(out, s.ring[start:]...), s.ring[:s.head]...)
}

// Since returns ring events with a sequence number above seq, oldest first,
// at most limit (the newest ones), and the current sequence number.
func (s *Store) Since(seq uint64, limit int, f *Filter) ([]Event, uint64) {
	// Only the events to look at are taken under the lock, which new requests
	// wait on. They are matched after it is given back: with a filter that
	// fits few of them, that is a search through the whole ring.
	s.mu.Lock()
	k, last := s.n, s.seq
	if seq < last && last-seq < uint64(k) {
		k = int(last - seq) // the others are what the caller has
	}
	if f.Empty() && limit < k {
		k = limit
	}
	if seq >= last || limit < 1 {
		k = 0
	}
	newest := make([]*Event, k) // newest first
	for i := range newest {
		newest[i] = s.ring[(s.head-1-i+ringSize)%ringSize]
	}
	s.mu.Unlock()
	var out []Event
	for _, e := range newest {
		if e.Seq <= seq || len(out) >= limit {
			break
		}
		if f.Match(e) {
			out = append(out, *e)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, last
}

// Scan calls fn for every stored event in [from, to) that matches, oldest day
// first, reading one day file at a time. fn returns false to stop. It is the
// export: one runs at a time, apart from the dashboard's own scans.
func (s *Store) Scan(ctx context.Context, from, to int64, f *Filter, fn func(*Event) bool) {
	s.scanFiles(ctx, s.exports, from, to, f, fn)
}

// Active reports, from the ring, how many distinct client addresses were seen
// in the last five minutes and how many requests in the last minute.
func (s *Store) Active(now int64, f *Filter) (ips5m, reqs1m int) {
	seen := map[string]bool{}
	s.mu.Lock()
	ring := s.ringCopy()
	s.mu.Unlock()
	for _, e := range ring {
		if e.T >= now-5*60000 && f.Match(e) {
			seen[e.IP] = true
			if e.T >= now-60000 {
				reqs1m++
			}
		}
	}
	return len(seen), reqs1m
}

// Recent returns up to limit matching events in [from, to), newest first.
func (s *Store) Recent(ctx context.Context, from, to int64, limit int, f *Filter) []Event {
	var out []Event
	s.mu.Lock()
	if s.ringCovers(from) {
		// Searched after the lock is given back, as in Query: new requests wait
		// on it, and a filter that fits few events is tried on all of them.
		ring := s.ringCopy()
		s.mu.Unlock()
		for i := len(ring) - 1; i >= 0 && len(out) < limit; i-- { // newest first
			if e := ring[i]; e.T >= from && e.T < to && f.Match(e) {
				out = append(out, *e)
			}
		}
	} else {
		s.mu.Unlock()
		out = s.recentFromFiles(ctx, from, to, limit, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T > out[j].T })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// recentFromFiles collects the last matching events of the newest day file,
// and of older days only while more are needed. The newest events are at the
// end of a file, so the end is read first, and more of the file only when
// that did not give enough.
func (s *Store) recentFromFiles(ctx context.Context, from, to int64, limit int, f *Filter) []Event {
	select {
	case s.scans <- struct{}{}:
		defer func() { <-s.scans }()
	case <-ctx.Done():
		return nil
	}
	s.Flush()
	var out []Event
	need := f.needles()
	first := from - from%dayMs
	for d := (to - 1) - (to-1)%dayMs; d >= first && len(out) < limit && ctx.Err() == nil; d -= dayMs {
		day := dayOf(d)
		path := s.path(day)
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		size, lo := fi.Size(), s.startOffset(day, from)
		for chunk := int64(tailChunk); ctx.Err() == nil; chunk *= 8 {
			off := size - chunk
			if off < lo {
				off = lo
			}
			var got []Event
			readDay(ctx, path, off, size, from, to, need, func(e *Event) {
				if !f.Match(e) {
					return
				}
				got = append(got, *e)
				if len(got) > 4*limit { // keep memory bounded on busy days
					got = append(got[:0], got[len(got)-limit:]...)
				}
			})
			if off == lo || len(out)+len(got) >= limit {
				out = append(out, got...)
				break
			}
		}
	}
	return out
}

func (s *Store) Stats() map[string]any {
	days := s.days()
	var size, savedSize int64
	saved := 0
	for _, d := range days {
		if fi, err := os.Stat(s.path(d)); err == nil {
			size += fi.Size()
		}
		if fi, err := os.Stat(s.savedPath(d)); err == nil {
			saved++
			savedSize += fi.Size()
		}
		size += regularSize(s.probesPath(d))
	}
	first := ""
	if len(days) > 0 {
		first = days[0]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"days": len(days), "first_day": first, "bytes": size + savedSize,
		"hour_files": saved, "hour_bytes": savedSize, "loaded_days": len(s.loaded),
		"written": s.Written, "ring": s.n, "last_error": s.LastErr, "dropped_writes": s.Dropped}
}
