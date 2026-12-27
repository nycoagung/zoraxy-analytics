package main

import (
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// Saved hourly totals: data/hours-YYYYMMDD.json.gz holds the hourly
// aggregates of one day's events file, so that a Day, Week or Month view
// after a restart does not have to read every request again.
//
// A saved file is only ever a shortcut to what the events file says. It
// records how much of that file it counts (always up to a line end) and how
// those bytes end. Events files only grow, so:
//   - the events file is as long as that and ends the same way: the saved
//     totals are the answer;
//   - it is longer: the saved totals, and then only the new part is read;
//   - anything else (shorter, ends differently, a saved file that cannot be
//     read or was written with other limits): the events file is read whole,
//     as if nothing had been saved.
//
// Deleting these files is always safe. They hold addresses and paths like the
// events files do, so they get the same permissions and go when their day does.

const (
	savedVersion  = 1
	savedTailLen  = 256        // bytes at the end of the counted part that are remembered
	maxSavedBytes = 64 << 20   // one day unpacked; the limits in dims allow about 45 MB
	idleMs        = 10 * 60000 // a day no view has asked for this long leaves memory
	quietMs       = 10 * 60000 // an ended day is saved once its file has been left alone this long
	saveKeepDays  = 32         // ended days this far back are saved ahead of need
	maintainEvery = time.Minute
)

type savedDay struct {
	V     int                   `json:"v"`
	Day   string                `json:"day"`
	Caps  string                `json:"caps"` // the limits the totals were counted with
	Size  int64                 `json:"size"` // bytes of the events file counted
	Tail  string                `json:"tail"` // how those bytes end
	Hours map[int64]*Agg        `json:"hours"`
	Locs  map[string][2]float64 `json:"locs,omitempty"` // where the cities in Hours are
}

// capsSig changes when a limit does: totals counted with other limits are
// not what this build would count.
var capsSig = func() string {
	names := make([]string, 0, len(dims))
	for d, n := range dims {
		names = append(names, fmt.Sprintf("%s=%d", d, n))
	}
	sort.Strings(names)
	h := fnv.New64a()
	fmt.Fprintf(h, "%s key=%d", strings.Join(names, ","), maxKey)
	return hex.EncodeToString(h.Sum(nil))
}()

func (s *Store) savedPath(day string) string {
	return filepath.Join(s.dir, "hours-"+day+".json.gz")
}

// regularSize returns the size of a file, 0 when there is none.
func regularSize(path string) int64 {
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		return fi.Size()
	}
	return 0
}

// tailSum describes how the first size bytes of a file end. ok is false when
// they cannot be read or do not end with a line end.
func tailSum(path string, size int64) (sum string, ok bool) {
	f, err := os.Open(path)
	if err != nil || size <= 0 {
		return "", false
	}
	defer f.Close()
	n := min(size, savedTailLen)
	b := make([]byte, n)
	if _, err := f.ReadAt(b, size-n); err != nil || b[n-1] != '\n' {
		return "", false
	}
	h := fnv.New64a()
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), true
}

var errSaved = errors.New("saved totals cannot be used")

// decodeGzip reads one value from a saved file, of at most maxSavedBytes.
func decodeGzip(r io.Reader, v any) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	lim := &io.LimitedReader{R: zr, N: maxSavedBytes}
	dec := json.NewDecoder(lim)
	if err := dec.Decode(v); err != nil {
		return err
	}
	// To the end of the file: that is where its checksum is tested, and a
	// file with more in it than a day can hold is not one of ours.
	if _, err := io.Copy(io.Discard, io.MultiReader(dec.Buffered(), lim)); err != nil {
		return err
	}
	if lim.N <= 0 {
		return errSaved
	}
	return nil
}

// decodeSaved reads saved totals and checks everything the rest of the code
// relies on: the file may be damaged, or not ours at all.
func decodeSaved(r io.Reader, day string) (*savedDay, error) {
	var sv savedDay
	if err := decodeGzip(r, &sv); err != nil {
		return nil, err
	}
	start := dayStart(day)
	if sv.V != savedVersion || sv.Day != day || sv.Caps != capsSig || sv.Size <= 0 || sv.Hours == nil || len(sv.Hours) > 24 || len(sv.Locs) > maxCityLocs {
		return nil, errSaved
	}
	for at, a := range sv.Hours {
		if a == nil || at < start || at >= start+dayMs || at%hourMs != 0 || a.Total < 0 || a.Bots < 0 {
			return nil, errSaved
		}
		for _, n := range a.Out {
			if n < 0 {
				return nil, errSaved
			}
		}
		for d, m := range a.Dims {
			limit, known := dims[d]
			if !known || len(m) > limit+1 {
				return nil, errSaved
			}
			for k, n := range m {
				if len(k) > maxKey || n < 0 {
					return nil, errSaved
				}
			}
		}
		if a.Dims == nil {
			a.Dims = make(map[string]map[string]int, len(dims))
		}
		for d := range dims { // an hour is saved without its empty dimensions
			if a.Dims[d] == nil {
				a.Dims[d] = map[string]int{}
			}
		}
		a.scale = 1
	}
	for k, l := range sv.Locs {
		if len(k) > maxKey || !(l[0] >= -90 && l[0] <= 90 && l[1] >= -180 && l[1] <= 180) {
			return nil, errSaved
		}
	}
	return &sv, nil
}

// loadSaved returns the saved totals of a day when they count the start of
// its events file as it is now, size bytes long.
func (s *Store) loadSaved(day string, size int64) *savedDay {
	f, err := os.Open(s.savedPath(day))
	if err != nil {
		return nil
	}
	defer f.Close()
	sv, err := decodeSaved(f, day)
	if err != nil || sv.Size > size {
		return nil
	}
	if sum, ok := tailSum(s.path(day), sv.Size); !ok || sum != sv.Tail {
		return nil
	}
	return sv
}

// saveDay writes the totals of the first size bytes of a day's events file.
// Nothing is saved when those bytes end inside a line: the rest of that line
// may still come, and it could then be counted neither now nor later.
func (s *Store) saveDay(day string, size int64, hours map[int64]*Agg) {
	sum, ok := tailSum(s.path(day), size)
	if !ok {
		return
	}
	sv := savedDay{V: savedVersion, Day: day, Caps: capsSig, Size: size, Tail: sum, Hours: map[int64]*Agg{}, Locs: map[string][2]float64{}}
	for at, a := range hours {
		small := &Agg{Total: a.Total, Out: a.Out, Bots: a.Bots, Dims: map[string]map[string]int{}}
		for d, m := range a.Dims {
			if len(m) > 0 {
				small.Dims[d] = m
			}
		}
		sv.Hours[at] = small
		for k := range a.Dims["city"] {
			if l, ok := s.locs.get(k); ok {
				sv.Locs[k] = l
			}
		}
	}
	s.writeSaved(s.savedPath(day), day, &sv)
}

// writeSaved writes a saved file whole or not at all.
func (s *Store) writeSaved(path, day string, v any) {
	tmp := path + ".tmp"
	err := func() error {
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		zw, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
		err = json.NewEncoder(zw).Encode(v)
		if cerr := zw.Close(); err == nil {
			err = cerr
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp, path)
		}
		return err
	}()
	s.mu.Lock()
	said := s.saveErr
	s.saveErr = err != nil
	s.mu.Unlock()
	if err != nil {
		os.Remove(tmp)
		if !said { // say it once, not for every day
			logf("cannot save the totals of %s (they are counted again when needed): %v", day, err)
		}
	}
}

// countDay returns the hourly totals of the first size bytes of a day's
// events file, from the saved totals as far as they go. With save, what it
// had to read is saved for the next time. ok is false when ctx ended first.
func (s *Store) countDay(ctx context.Context, day string, size int64, save bool) (hours map[int64]*Agg, ok bool) {
	hours = map[int64]*Agg{}
	var counted int64
	if sv := s.loadSaved(day, size); sv != nil {
		hours, counted = sv.Hours, sv.Size
		s.locs.fill(sv.Locs)
		for _, a := range hours {
			a.locs = s.locs
		}
	}
	if size > counted {
		// Only this day's hours: a line of another day (a file put there by
		// hand) must not replace that day's totals.
		start := dayStart(day)
		readDay(ctx, s.path(day), counted, size, start, start+dayMs, nil, func(e *Event) { s.hourAgg(hours, e.T).Add(e) })
	}
	if ctx.Err() != nil {
		return nil, false
	}
	switch {
	case !save || size == 0:
	case size > counted:
		s.saveDay(day, size, hours)
	default: // still good: say so, for saveEndedDay
		now := time.Now()
		os.Chtimes(s.savedPath(day), now, now)
	}
	return hours, true
}

// evictIdle drops the hourly totals of days that no view has asked for in
// idleMs. Reading them again from the saved files is quick, so memory holds
// them only while somebody is looking.
func (s *Store) evictIdle(now int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgetProbes(now)
	if s.querying > 0 {
		// A long view over many days builds them one after another; the
		// first must still be there when the last is done.
		return
	}
	for d := range s.loaded {
		if now-s.used[d] > idleMs {
			s.forgetDay(d)
		}
	}
}

// saveEndedDay saves the totals of one ended day that has none, or whose
// events file changed since (the newest such day first), and reports whether
// it found one. The day is not brought into memory.
func (s *Store) saveEndedDay(ctx context.Context, now time.Time) bool {
	return s.saveEnded(ctx, now, true, s.skipSave, func(day string, ev os.FileInfo) bool {
		sv, err := os.Stat(s.savedPath(day))
		return err == nil && !sv.ModTime().Before(ev.ModTime())
	}, func(day string, size int64) bool {
		_, ok := s.countDay(ctx, day, size, true)
		return ok
	})
}

// saveEnded calls count for the first ended day whose saved file does not fit
// its events file, and reports whether that made one that does. A file that
// was written in the last quietMs is left for later: late requests come in
// bursts. skip remembers the days where it did not work.
func (s *Store) saveEnded(ctx context.Context, now time.Time, newestFirst bool, skip map[string]int64,
	fits func(day string, ev os.FileInfo) bool, count func(day string, size int64) bool) bool {
	today := dayOf(now.UnixMilli())
	first := dayOf(now.UnixMilli() - saveKeepDays*dayMs)
	days := s.days()
	if newestFirst {
		slices.Reverse(days)
	}
	for _, day := range days {
		if day >= today || day < first {
			continue
		}
		ev, err := os.Stat(s.path(day))
		if err != nil || ev.Size() == 0 || now.Sub(ev.ModTime()) < quietMs*time.Millisecond || fits(day, ev) {
			continue
		}
		s.loadMu.Lock() // one day is counted at a time, here or for a view
		s.mu.Lock()
		clean := s.flushLocked() == nil || day != s.fileDay
		size := regularSize(s.path(day))
		tried := skip[day] == size
		s.mu.Unlock()
		done := false
		if clean && size > 0 && !tried && count(day, size) {
			done = fits(day, ev)
			s.mu.Lock()
			if delete(skip, day); !done {
				// The file ends inside a line, or the disk refused. Counting
				// it again every minute would change nothing; wait for it to grow.
				skip[day] = size
			}
			s.mu.Unlock()
		}
		s.loadMu.Unlock()
		if done {
			return true
		}
	}
	return false
}

// Maintain keeps memory and the saved totals in order until ctx ends.
func (s *Store) Maintain(ctx context.Context) {
	tick := time.NewTicker(maintainEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.evictIdle(now.UnixMilli())
			s.saveEndedDay(ctx, now)
			s.saveEndedProbes(ctx, now)
		}
	}
}
