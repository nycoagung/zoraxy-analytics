package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The Suspicious view needs, of all requests, only the probes and what the
// addresses that sent them asked for in the 24 hours after. That much of each
// day is kept in data/probes-YYYYMMDD.json.gz, so that a view of a month does
// not read a month of requests.
//
// Like the hourly totals (saved.go) such a file is only a shortcut to what
// the events file says: it records how much of that file it covers and how
// those bytes end, and it is made anew when anything does not fit. It also
// names the list of patterns it was made with (probeSum): after an update
// with another list, every day is read once more. Deleting these files is
// always safe.

// A probeItem is one request in a probeDay. The texts are kept once per day,
// in the tables of the day.
type probeItem struct {
	T      uint32 // milliseconds since the start of the day
	IP     uint32
	Path   uint32 // 0 for an ordinary request
	Host   uint16
	Status uint16
	Rule   uint8 // its place in probeRules, counted from 1; 0 is an ordinary request
	Flags  uint16
}

const (
	probeInPath   = 1 << iota // the path itself is what was asked for
	probePlain                // GET or HEAD
	probeBlocked              // refused by a rule of Zoraxy
	probeUnlogged             // no access log line: the answer is not known
	probeHidden               // a proxy did not say who the visitor is
	probePHP                  // the path is one that a web server hands to PHP
	probeBanned               // refused by this plugin, so nobody knows what the site would have answered
	probeUnasked              // let through, and only the log tells: Zoraxy does not ask the plugin about this site
	probeDoubt                // for the ban an ordinary request, see sniffed.excuse; of requests before 2.3.0 only the method is known
	probeFlagsEnd
)

// What a visitor sends decides how much there is to keep, so all of it has a
// limit, for each day. Past one the figures are "at least". There is as much
// room again for paths and hosts that gave an answer (2xx): made-up ones that
// did not must not crowd them out.
const (
	maxProbes     = 50000
	maxRest       = 50000 // ordinary requests of addresses that sent a probe
	maxRestEach   = 10000 // of one address
	maxProbeIPs   = 10000
	maxProbePaths = 5000
	maxProbeHosts = 1000

	probeMemory = dayMs // how long after a probe the ordinary requests of its address are kept
)

type probeDay struct {
	start int64
	size  int64 // bytes of the events file read
	prev  int64 // bytes of the events file of the day before, which told who had probed; -1: not asked
	used  int64 // when a view last asked for it

	capped     bool // probes, addresses, paths or hosts are missing
	restCapped bool // only ordinary requests are

	ips, ccs, hosts, paths []string
	own                    []bool // the address was marked as one of the owner's (Event.Own)
	logs                   []bool // the host writes access log lines
	items                  []probeItem

	ipAt, hostAt, pathAt map[string]uint32
	last                 []int64 // the latest probe of each address
	restOf               []int   // ordinary requests kept of each address
	probes, rest         int
	before               map[string]int64 // addresses that sent a probe the day before, and when
}

func newProbeDay(start int64) *probeDay {
	return &probeDay{start: start, prev: -1, paths: []string{""}, ipAt: map[string]uint32{}, hostAt: map[string]uint32{}, pathAt: map[string]uint32{}}
}

// ownMark keeps the owner's own requests apart from those of the neighbours
// that share the masked address with them.
const ownMark = "\x00own"

func probeKey(ip string, own bool) string {
	if own {
		return ip + ownMark
	}
	return ip
}

// index returns the place of s in a table, putting it there when there is
// room. When there is none, s is counted under "(other)".
func (d *probeDay) index(table *[]string, at map[string]uint32, s string, limit int) uint32 {
	i, ok := at[s]
	if !ok {
		if len(*table) >= limit && s != otherLabel {
			d.capped = true
			return d.index(table, at, otherLabel, limit)
		}
		i = uint32(len(*table))
		*table = append(*table, strings.Clone(s))
		at[(*table)[i]] = i
	}
	return i
}

func (d *probeDay) address(key, cc string) uint32 {
	i, ok := d.ipAt[key]
	if !ok && len(d.ips) >= maxProbeIPs && key != otherLabel {
		d.capped = true
		return d.address(otherLabel, "")
	}
	if !ok {
		i = uint32(len(d.ips))
		ip, own := strings.CutSuffix(key, ownMark)
		d.ips, d.ccs, d.own = append(d.ips, strings.Clone(ip)), append(d.ccs, strings.Clone(cc)), append(d.own, own)
		d.last, d.restOf = append(d.last, 0), append(d.restOf, 0)
		d.ipAt[strings.Clone(key)] = i
	}
	return i
}

// add takes in one request, in the order they were recorded.
func (d *probeDay) add(e *Event) {
	r, inPath := probeOf(e)
	unlogged := e.Class == "unlogged"
	host, known := d.hostAt[cut(e.Host, maxKey)]
	if known && !unlogged {
		d.logs[host] = true
	}
	hidden := e.IP == "" || strings.HasPrefix(e.Via, "proxy (")
	if r == nil && hidden || e.T < d.start {
		return
	}
	ip := e.IP
	if hidden {
		ip = ""
	}
	key := probeKey(ip, e.Own)
	it := probeItem{T: uint32(e.T - d.start), Status: uint16(min(max(e.Status, 0), 999))}
	maxHosts := maxProbeHosts
	if r == nil {
		i, here := d.ipAt[key]
		last, sent := d.before[key]
		if here && d.last[i] > last {
			last, sent = d.last[i], true
		}
		if !sent || e.T-last > probeMemory {
			return
		}
		if here && d.restOf[i] >= maxRestEach { // see snapshot
			return
		}
		if d.rest >= maxRest || !here && len(d.ips) >= maxProbeIPs {
			d.restCapped = true
			return
		}
		it.IP = d.address(key, e.CC)
		d.rest++
		d.restOf[it.IP]++
	} else {
		if d.probes >= maxProbes {
			d.capped = true
			return
		}
		it.IP = d.address(key, e.CC)
		d.last[it.IP] = max(d.last[it.IP], e.T)
		d.probes++
		it.Rule = r.at
		room := 1
		if answered(it.Status) {
			room = 2
		}
		it.Path = d.index(&d.paths, d.pathAt, cut(e.Path, maxKey), maxProbePaths*room)
		maxHosts = maxProbeHosts * room
	}
	if !known {
		if host = d.index(&d.hosts, d.hostAt, cut(e.Host, maxKey), maxHosts); int(host) == len(d.logs) {
			d.logs = append(d.logs, !unlogged)
		}
	}
	it.Host = uint16(host)
	for _, f := range []struct {
		on   bool
		flag uint16
	}{{inPath, probeInPath}, {e.Method == http.MethodGet || e.Method == http.MethodHead, probePlain}, {e.Blocked() && !e.Banned(), probeBlocked}, {e.Banned(), probeBanned},
		{unlogged, probeUnlogged}, {hidden, probeHidden}, {r != nil && toPHP(e.Path), probePHP},
		{e.Src != "both" && e.Src != "sniff" && !e.Blocked(), probeUnasked}, {e.Excuse != "" || storesFiles(e.Method), probeDoubt}} {
		if f.on {
			it.Flags |= f.flag
		}
	}
	d.items = append(d.items, it)
}

// snapshot returns what a view reads. Items and tables only ever grow, so the
// part that is there now can be read while requests are added.
func (d *probeDay) snapshot() *probeDay {
	return &probeDay{start: d.start, capped: d.capped, restCapped: d.restCapped, ips: d.ips, ccs: d.ccs, own: d.own, hosts: d.hosts, paths: d.paths, items: d.items,
		logs: slices.Clone(d.logs), restOf: slices.Clone(d.restOf)}
}

// senders returns who sent a probe that day, and when last.
func (d *probeDay) senders() map[string]int64 {
	out := map[string]int64{}
	for _, it := range d.items {
		if it.Rule > 0 && it.Flags&probeHidden == 0 {
			key := probeKey(d.ips[it.IP], d.own[it.IP])
			out[key] = max(out[key], d.start+int64(it.T))
		}
	}
	return out
}

// ---------- the saved file ----------

const probesVersion = 2

// The first three fields come first in the file, where savedProbesFit reads
// them without the rest.
type savedProbes struct {
	V      int      `json:"v"`
	Rules  string   `json:"rules"` // probeSum of the list it was made with
	Prev   int64    `json:"prev"`  // see probeDay.prev
	Day    string   `json:"day"`
	Size   int64    `json:"size"` // bytes of the events file read
	Tail   string   `json:"tail"` // how those bytes end
	Capped bool     `json:"capped,omitempty"`
	RestC  bool     `json:"rest_capped,omitempty"`
	IPs    []string `json:"ips"`
	CCs    []string `json:"ccs"`
	Hosts  []string `json:"hosts"`
	Paths  []string `json:"paths"`
	Own    []bool   `json:"own"`
	Logs   []bool   `json:"logs"`
	Items  []uint32 `json:"items"` // probeItemLen numbers for each
}

const probeItemLen = 7

func (s *Store) probesPath(day string) string {
	return filepath.Join(s.dir, "probes-"+day+".json.gz")
}

// saveProbes writes the summary of a day. As with the hourly totals, nothing
// is saved when the part read ends inside a line.
func (s *Store) saveProbes(day string, d *probeDay) {
	sum, ok := tailSum(s.path(day), d.size)
	if !ok {
		return
	}
	sv := savedProbes{V: probesVersion, Rules: probeSum, Prev: d.prev, Day: day, Size: d.size, Tail: sum, Capped: d.capped, RestC: d.restCapped,
		IPs: d.ips, CCs: d.ccs, Hosts: d.hosts, Paths: d.paths, Own: d.own, Logs: d.logs, Items: make([]uint32, 0, len(d.items)*probeItemLen)}
	for _, it := range d.items {
		sv.Items = append(sv.Items, it.T, it.IP, it.Path, uint32(it.Host), uint32(it.Status), uint32(it.Rule), uint32(it.Flags))
	}
	s.writeSaved(s.probesPath(day), day, &sv)
}

// loadProbes returns the saved summary of a day when it covers the start of
// its events file, size bytes long, and was made with today's list. prev is
// the length of the events file of the day before (0: there is none).
func (s *Store) loadProbes(day string, size, prev int64) *probeDay {
	f, err := os.Open(s.probesPath(day))
	if err != nil {
		return nil
	}
	defer f.Close()
	sv, err := decodeProbes(f, day)
	if err != nil || sv.Size > size || prev > 0 && sv.Prev != prev {
		return nil
	}
	if sum, ok := tailSum(s.path(day), sv.Size); !ok || sum != sv.Tail {
		return nil
	}
	return sv.day(dayStart(day))
}

// day makes the summary in memory from a saved one that decodeProbes found good.
func (sv *savedProbes) day(start int64) *probeDay {
	d := newProbeDay(start)
	d.size, d.prev, d.capped, d.restCapped = sv.Size, sv.Prev, sv.Capped, sv.RestC
	d.ips, d.ccs, d.own, d.hosts, d.logs, d.paths = sv.IPs, sv.CCs, sv.Own, sv.Hosts, sv.Logs, sv.Paths
	d.last, d.restOf = make([]int64, len(d.ips)), make([]int, len(d.ips))
	d.items = make([]probeItem, 0, len(sv.Items)/probeItemLen)
	for v := sv.Items; len(v) > 0; v = v[probeItemLen:] {
		it := probeItem{T: v[0], IP: v[1], Path: v[2], Host: uint16(v[3]), Status: uint16(v[4]), Rule: uint8(v[5]), Flags: uint16(v[6])}
		d.items = append(d.items, it)
		if it.Rule == 0 {
			d.rest++
			d.restOf[it.IP]++
		} else {
			d.probes++
			d.last[it.IP] = max(d.last[it.IP], d.start+int64(it.T))
		}
	}
	for i, ip := range d.ips {
		d.ipAt[probeKey(ip, d.own[i])] = uint32(i)
	}
	for i, h := range d.hosts {
		d.hostAt[h] = uint32(i)
	}
	for i, p := range d.paths[1:] {
		d.pathAt[p] = uint32(i + 1)
	}
	return d
}

// decodeProbes reads a saved summary and checks everything the rest of the
// code relies on: the file may be damaged, or not ours at all.
func decodeProbes(r io.Reader, day string) (*savedProbes, error) {
	var sv savedProbes
	if err := decodeGzip(r, &sv); err != nil {
		return nil, err
	}
	n := len(sv.IPs)
	if sv.V != probesVersion || sv.Rules != probeSum || sv.Day != day || sv.Size <= 0 || n > maxProbeIPs+1 || len(sv.CCs) != n || len(sv.Own) != n ||
		len(sv.Hosts) > 2*maxProbeHosts+1 || len(sv.Logs) != len(sv.Hosts) || len(sv.Paths) == 0 || len(sv.Paths) > 2*maxProbePaths+1 || sv.Paths[0] != "" ||
		len(sv.Items)%probeItemLen != 0 || len(sv.Items) > (maxProbes+maxRest)*probeItemLen {
		return nil, errSaved
	}
	for _, table := range [][]string{sv.IPs, sv.CCs, sv.Hosts, sv.Paths} {
		for _, s := range table {
			if len(s) > maxKey {
				return nil, errSaved
			}
		}
	}
	for v := sv.Items; len(v) > 0; v = v[probeItemLen:] {
		if v[0] >= uint32(dayMs) || v[1] >= uint32(n) || v[2] >= uint32(len(sv.Paths)) || v[3] >= uint32(len(sv.Hosts)) || v[4] > 999 ||
			v[5] > uint32(len(probeRules)) || v[6] >= probeFlagsEnd {
			return nil, errSaved
		}
	}
	return &sv, nil
}

// savedProbesFit reports whether the saved summary of a day was made with
// today's list, and with the day before as it is now. Only the start of the
// file is read.
func (s *Store) savedProbesFit(day string, prev int64) bool {
	f, err := os.Open(s.probesPath(day))
	if err != nil {
		return false
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	head := make([]byte, 100)
	n, _ := io.ReadFull(zr, head)
	var v int
	var rules string
	var had int64
	if _, err := fmt.Sscanf(string(head[:n]), `{"v":%d,"rules":%q,"prev":%d,`, &v, &rules, &had); err != nil {
		return false
	}
	return v == probesVersion && rules == probeSum && (prev == 0 || had == prev)
}

// ---------- the days in memory ----------

func dayBefore(day string) string { return dayOf(dayStart(day) - dayMs) }

// probesOf returns the summary of one day, from memory, from its saved file
// and the part of the events file written since, or from all of the events
// file. whole asks for the ordinary requests too of addresses that sent their
// probe the day before; without it they may be missing. nil when ctx ended.
func (s *Store) probesOf(ctx context.Context, day string, whole bool) *probeDay {
	s.loadMu.Lock() // one day is built at a time, here or for the hourly totals
	defer s.loadMu.Unlock()
	return s.probesLocked(ctx, day, whole)
}

func (s *Store) probesLocked(ctx context.Context, day string, whole bool) *probeDay {
	var before map[string]int64
	prev := int64(-1)
	if whole {
		prev = regularSize(s.path(dayBefore(day)))
	}
	s.mu.Lock()
	d := s.probeDays[day]
	// A request of the day before may be recorded after midnight, and may be a
	// probe: its file is then longer than when this summary was made.
	if d != nil && (!whole || d.prev >= 0 && (prev == 0 || prev == d.prev)) {
		d.used = time.Now().UnixMilli()
		defer s.mu.Unlock()
		return d.snapshot()
	}
	s.mu.Unlock()
	if prev > 0 {
		b := s.probesLocked(ctx, dayBefore(day), false)
		if b == nil {
			return nil
		}
		before = b.senders()
	}

	s.mu.Lock()
	var unwritten []byte // events of this day the disk has not taken yet
	if s.flushLocked() != nil && day == s.fileDay {
		unwritten = append(unwritten, s.buf...)
	}
	size := regularSize(s.path(day))
	s.probing, s.probeBuf = day, nil // events that arrive from here on
	dropped, cut := s.Dropped, s.cut
	s.mu.Unlock()

	d = s.countProbes(ctx, day, size, prev, before, len(unwritten) == 0)
	if d != nil {
		for _, line := range bytes.Split(unwritten, []byte{'\n'}) {
			var e Event
			if json.Unmarshal(line, &e) == nil && e.T > 0 {
				d.add(&e)
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	arrived := s.probeBuf
	s.probing, s.probeBuf = "", nil
	if d == nil {
		return nil
	}
	for i := range arrived {
		d.add(&arrived[i])
	}
	d.used = time.Now().UnixMilli()
	if s.Dropped == dropped && (s.cut == cut || day >= s.cut) { // else lines counted here were given up or deleted: count again next time
		s.probeDays[day] = d
	}
	return d.snapshot()
}

// countProbes makes the summary of the first size bytes of a day's events
// file, from the saved one as far as that goes. prev -1: who sent a probe the
// day before is not known, so ordinary requests may be missing, and what was
// read is not saved. nil when ctx ended first.
func (s *Store) countProbes(ctx context.Context, day string, size, prev int64, before map[string]int64, save bool) *probeDay {
	d := s.loadProbes(day, size, prev)
	if d == nil {
		d = newProbeDay(dayStart(day))
		d.prev = prev
	}
	d.before = before
	if size > d.size {
		// Only this day's requests: another day's would stand at a wrong time.
		readDay(ctx, s.path(day), d.size, size, d.start, d.start+dayMs, nil, d.add)
		if ctx.Err() != nil {
			return nil
		}
		if d.size = size; prev < 0 {
			d.prev = -1
		} else if save {
			s.saveProbes(day, d)
		}
	}
	return d
}

// forgetProbes drops the summaries no view has asked for in idleMs, and the
// oldest while there are more than a view needs. The caller holds s.mu.
func (s *Store) forgetProbes(now int64) {
	for day, d := range s.probeDays {
		if now-d.used > idleMs {
			delete(s.probeDays, day)
		}
	}
	for len(s.probeDays) > maxLoadedDays {
		oldest := ""
		for day, d := range s.probeDays {
			if oldest == "" || d.used < s.probeDays[oldest].used {
				oldest = day
			}
		}
		delete(s.probeDays, oldest)
	}
}

// saveEndedProbes makes the summary of one ended day that has none it can
// use, the oldest first (each day needs the one before it), and reports
// whether it found one.
func (s *Store) saveEndedProbes(ctx context.Context, now time.Time) bool {
	return s.saveEnded(ctx, now, false, s.skipProbes, func(day string, ev os.FileInfo) bool {
		sv, err := os.Stat(s.probesPath(day))
		return err == nil && !sv.ModTime().Before(ev.ModTime()) && s.savedProbesFit(day, regularSize(s.path(dayBefore(day))))
	}, func(day string, size int64) bool {
		prev := regularSize(s.path(dayBefore(day)))
		var before map[string]int64
		if prev > 0 {
			b := s.countProbes(ctx, dayBefore(day), prev, -1, nil, false)
			if b == nil {
				return false
			}
			before = b.senders()
		}
		os.Remove(s.probesPath(day)) // it does not fit, and would only be read in vain
		return s.countProbes(ctx, day, size, prev, before, true) != nil
	})
}
