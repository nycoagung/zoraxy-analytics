package main

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// The Suspicious view: who sent probes, whether one got a real answer, and
// what a ban would have done. It only counts what is stored already.

const (
	// How a site answers is judged over this long, so that one probe in the
	// last half hour is held against what the site said all week.
	judgeMs = 7 * dayMs
	// A server has one or two of the programs meant by probeRule.group. One
	// that says yes to this many has said nothing.
	groupsOfAll = 3
	// A banned address stands out when it lost this many ordinary answers for
	// each of its probes, and in this many different quarters of an hour:
	// likely a person or a monitor. A scanner that reads the whole site as
	// well does so in one go, and one that comes back sends probes each time.
	ordinaryShare    = 30
	ordinaryQuarters = 3

	probeRows    = 200 // addresses listed
	answerRows   = 100 // answers listed, of each sort
	answerShare  = 5   // of these, for one pattern on one site, when the list is cut
	ordinaryRows = 20
	maxVisitors  = 50000 // addresses followed; probes of further ones are only counted
)

type probeQuery struct {
	from, to int64
	f        *Filter
	own      []string // own_ips, as written in config.json
	banRule
	skip map[string]bool // sites without the ban
	safe []netip.Prefix  // addresses that are never banned
}

type probeAddr struct {
	IP       string         `json:"ip"`
	CC       string         `json:"cc"`
	First    int64          `json:"first"`
	Last     int64          `json:"last"`
	N        int            `json:"n"`
	Sites    int            `json:"sites"`
	Answered int            `json:"answered"` // with 2xx
	Kinds    map[string]int `json:"kinds"`
	Ban      string         `json:"ban,omitempty"` // when it is banned now: the address in the list of bans
}

type probeAnswer struct {
	Host   string `json:"h"`
	Path   string `json:"p"`
	Name   string `json:"name"` // of the pattern
	Kind   string `json:"kind"`
	N      int    `json:"n"`
	IPs    int    `json:"ips"` // different addresses
	Last   int64  `json:"last"`
	Status int    `json:"s"`   // the latest 2xx
	Now    int    `json:"now"` // the latest answer of all to this path
	Why    string `json:"why,omitempty"`

	from map[string]bool
}

type normalPage struct {
	Host  string `json:"h"`
	N     int    `json:"n"`
	Paths int    `json:"paths"`
}

// probeAnswers sorts the probes that got a 2xx. NLook, NPage and NUnknown
// count requests; the lists may be cut, and the ...Rows are what they held.
type probeAnswers struct {
	NLook    int           `json:"n_look"`
	NPage    int           `json:"n_page"`
	NUnknown int           `json:"n_unknown"`
	Look     []probeAnswer `json:"look"`
	Page     []normalPage  `json:"page"` // sites that answer everything
	Unknown  []probeAnswer `json:"unknown"`

	LookRows    int `json:"look_rows"`
	PageRows    int `json:"page_rows"`
	UnknownRows int `json:"unknown_rows"`
}

type banned struct {
	IP   string `json:"ip"`
	CC   string `json:"cc"`
	N    int    `json:"n"`
	Lost int    `json:"lost"`
}

type banPreview struct {
	Addresses int      `json:"addresses"`
	Stopped   int      `json:"stopped"`
	Of        int      `json:"of"`      // probes that the ban counts, of known visitors
	Lost      int      `json:"lost"`    // ordinary requests that had been answered
	Refused   int      `json:"refused"` // ordinary requests that got an error anyway
	Blocked   int      `json:"blocked"` // requests a rule of Zoraxy had refused already
	Capped    bool     `json:"capped"`  // not all ordinary requests were kept
	NOrdinary int      `json:"n_ordinary"`
	Ordinary  []banned `json:"ordinary"`
}

type ownEntry struct {
	Entry string         `json:"entry"`
	IP    string         `json:"ip,omitempty"` // of a single address
	N     int            `json:"n"`
	Last  int64          `json:"last"`
	Look  int            `json:"look"` // of these, answers to look at
	Kinds map[string]int `json:"kinds"`
}

type probeResult struct {
	Probes    int          `json:"probes"`
	Addresses int          `json:"addresses"`
	Sites     int          `json:"sites"`
	Hidden    int          `json:"hidden"` // probes whose visitor a proxy did not name
	Capped    bool         `json:"capped"`
	Rows      []probeAddr  `json:"rows"`
	Answers   probeAnswers `json:"answers"`
	Ban       banPreview   `json:"ban"`
	Own       []ownEntry   `json:"own"`
}

// hostAnswers is what a site said to the probes for files and pages that no
// ordinary site has. A site that says yes to several unrelated programs says
// yes to everything: a page that builds itself in the browser answers any
// path with that page. This is as near as the log gets, for it does not say
// how long an answer was.
type hostAnswers struct {
	// Many servers say "not found" to a .php path that is not there, and send
	// their start page for any other. So the two are counted apart.
	php, other answerCount
}

type answerCount struct {
	yes   map[string]bool // groups answered with 2xx
	nYes  int
	nNone int // "not found"
}

func (h *hostAnswers) add(group string, status uint16, php bool) {
	c := &h.other
	if php {
		c = &h.php
	}
	if gone(status) {
		c.nNone++
		return
	}
	if c.nYes++; c.yes == nil {
		c.yes = map[string]bool{}
	}
	c.yes[group] = true
}

// everything reports whether the site sends its normal page for every path,
// or, with php, for every .php path.
func (h *hostAnswers) everything(php bool) bool {
	if h == nil {
		return false
	}
	groups, yes, none := len(h.other.yes), h.other.nYes, h.other.nNone
	if h.php.nNone == 0 || h.php.nYes > h.php.nNone { // .php paths are answered like the others
		yes, none = yes+h.php.nYes, none+h.php.nNone
		for g := range h.php.yes {
			if !h.other.yes[g] {
				groups++
			}
		}
	} else if php {
		return false
	}
	return groups >= groupsOfAll && yes > none
}

// saysNo reports whether the site said "not found" to a path that this one
// can be compared with.
func (h *hostAnswers) saysNo(php bool) bool {
	return h != nil && (h.other.nNone > 0 || php && h.php.nNone > 0)
}

func answered(status uint16) bool { return status >= 200 && status < 300 }
func gone(status uint16) bool     { return status == 404 || status == 410 }

// seen says whether an entry counts: of a site that writes log lines, only
// those that have one. Releases before 1.8.1 stored requests of some hosts a
// second time, without it.
func (d *probeDay) seen(it probeItem) bool { return it.Flags&probeUnlogged == 0 || !d.logs[it.Host] }

// judge adds what the sites said that day, in [from, to), to m.
func (d *probeDay) judge(from, to int64, m map[string]*hostAnswers) {
	for _, it := range d.items {
		const plain = probeInPath | probePlain
		if t := d.start + int64(it.T); it.Rule == 0 || t < from || t >= to || it.Flags&plain != plain {
			continue
		}
		// Any "not found" shows that the site can say so. A script that an
		// intruder left there answers for itself: it is no start page.
		r := &probeRules[it.Rule-1]
		if yes := answered(it.Status) && r.when == always && r.kind != kindDoor; !yes && !gone(it.Status) {
			continue
		}
		if d.hosts[it.Host] == otherLabel { // that is not one site
			continue
		}
		h := m[d.hosts[it.Host]]
		if h == nil {
			h = &hostAnswers{}
			m[d.hosts[it.Host]] = h
		}
		h.add(r.group, it.Status, it.Flags&probePHP != 0)
	}
}

// visitor is what is known of one address while the requests are gone
// through in the order of their time.
type visitor struct {
	probeAddr
	own      int             // place in the list of own addresses, counted from 1
	all      int             // its probes, also those before the period
	site     string          // the first site it tried
	sites    map[string]bool // all of them, once there is a second
	safe     bool            // no address that is ever banned
	recent   banCount        // its last probes, for the ban
	until    int64           // banned until
	wasIn    bool            // a ban was on during the period
	lost     int             // ordinary answers a ban would have cost it, also those before the period
	lostNow  bool            // one of them in the period
	quarters int             // the different quarters of an hour they came in
	quarter  int64           // the last of these
	fromKind [8]int
}

// Probes answers the Suspicious view for [q.from, q.to).
func (s *Store) Probes(ctx context.Context, q probeQuery) *probeResult {
	lead := max(0, q.from-q.ban-q.window) // a ban that began before the period may still be on
	judge := max(0, min(q.from, q.to-judgeMs))
	start := min(lead, judge)
	sites := map[string]*hostAnswers{}
	var days []*probeDay
	for d := start - start%dayMs; d < q.to; d += dayMs {
		day := s.probesOf(ctx, dayOf(d), d+dayMs > lead)
		if day == nil {
			break // ctx ended
		}
		day.judge(judge, q.to, sites)
		days = append(days, day)
	}
	s.mu.Lock()
	s.forgetProbes(0)
	s.mu.Unlock()
	if !q.f.Empty() { // the summaries do not hold all that a filter may ask for
		days = []*probeDay{s.filteredProbes(ctx, lead, q.to, q.f)}
	}
	v := newProbeView(q, sites)
	for _, d := range days {
		v.addDay(d, lead)
	}
	return v.result()
}

// filteredProbes makes one summary of [from, to) from the matching requests.
func (s *Store) filteredProbes(ctx context.Context, from, to int64, f *Filter) *probeDay {
	d := newProbeDay(from - from%dayMs)
	s.mu.Lock()
	if s.ringCovers(from) {
		ring := s.ringCopy()
		s.mu.Unlock()
		for _, e := range ring {
			if e.T >= from && e.T < to && f.Match(e) {
				d.add(e)
			}
		}
		return d
	}
	s.mu.Unlock()
	s.scanFiles(ctx, s.scans, from, to, f, func(e *Event) bool { d.add(e); return true })
	return d
}

type probeView struct {
	q       probeQuery
	sites   map[string]*hostAnswers
	own     []netip.Prefix // an entry that is none (loadConfig refuses those) keeps its place
	who     map[string]*visitor
	res     *probeResult
	hosts   map[string]bool
	answers map[[2]string]*probeAnswer // by host and path
	latest  map[[2]string]uint16
	pages   map[string]map[string]bool // site that answers everything -> paths
	nPage   map[string]int
}

func newProbeView(q probeQuery, sites map[string]*hostAnswers) *probeView {
	v := &probeView{q: q, sites: sites, who: map[string]*visitor{}, hosts: map[string]bool{}, answers: map[[2]string]*probeAnswer{},
		latest: map[[2]string]uint16{}, pages: map[string]map[string]bool{}, nPage: map[string]int{},
		res: &probeResult{Rows: []probeAddr{}, Own: []ownEntry{}, Answers: probeAnswers{Look: []probeAnswer{}, Page: []normalPage{}, Unknown: []probeAnswer{}},
			Ban: banPreview{Ordinary: []banned{}}}}
	for _, entry := range q.own {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		p, _ := parsePrefix(entry)
		v.own = append(v.own, p)
		o := ownEntry{Entry: entry, Kinds: map[string]int{}}
		if p.IsSingleIP() {
			o.IP = p.Addr().String()
		}
		v.res.Own = append(v.res.Own, o)
	}
	return v
}

// ownPlace returns which entry of own_ips an address belongs to, counted from
// 1, or 0. marked: it was recorded as one of them and is a whole network now.
func (v *probeView) ownPlace(ip string, marked bool) int {
	if marked {
		if p, ok := parsePrefix(ip); ok {
			for i, o := range v.own {
				if o.IsValid() && o.Overlaps(p) {
					return i + 1
				}
			}
		}
		return len(v.own) + 1 // no longer in the list
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return 0
	}
	for i, o := range v.own {
		if o.Contains(a.Unmap()) {
			return i + 1
		}
	}
	return 0
}

func (v *probeView) addDay(d *probeDay, lead int64) {
	v.res.Capped = v.res.Capped || d.capped
	v.res.Ban.Capped = v.res.Ban.Capped || d.restCapped
	items := d.items
	byTime := func(a, b probeItem) int { return int(int64(a.T) - int64(b.T)) }
	if !slices.IsSortedFunc(items, byTime) { // some are recorded late
		items = slices.Clone(items)
		slices.SortStableFunc(items, byTime)
	}
	who := make([]*visitor, len(d.ips))
	for _, it := range items {
		t := d.start + int64(it.T)
		if t < lead || t >= v.q.to || !d.seen(it) {
			continue
		}
		var u *visitor
		if it.Flags&probeHidden == 0 && d.ips[it.IP] != otherLabel {
			if u = who[it.IP]; u == nil {
				if u = v.visitor(d.ips[it.IP], d.ccs[it.IP], d.own[it.IP]); u != nil && u.own == 0 && d.restOf[it.IP] >= maxRestEach {
					v.res.Ban.Capped = true
				}
				who[it.IP] = u
			}
		}
		v.add(d, it, t, u)
	}
}

// visitor returns what is known of an address, or nil when there are too many.
func (v *probeView) visitor(ip, cc string, marked bool) *visitor {
	key := probeKey(ip, marked)
	u := v.who[key]
	if u == nil {
		if len(v.who) >= maxVisitors {
			v.res.Capped = true
			return nil
		}
		u = &visitor{probeAddr: probeAddr{IP: ip}, own: v.ownPlace(ip, marked)}
		if p, ok := parsePrefix(ip); ok {
			u.safe = neverBanned(p.Addr()) || containsAddr(v.q.safe, p.Addr())
		}
		v.who[key] = u
	}
	if cc != "" {
		u.CC = cc
	}
	return u
}

// add goes through one request. u is nil when the visitor is not known.
func (v *probeView) add(d *probeDay, it probeItem, t int64, u *visitor) {
	shown := t >= v.q.from
	if u != nil && u.own == 0 && !v.q.skip[d.hosts[it.Host]] && it.Flags&probeUnasked == 0 {
		v.ban(d, it, t, u, shown)
	}
	if it.Rule == 0 || !shown {
		return
	}
	r := &probeRules[it.Rule-1]
	if u != nil && u.own > 0 {
		v.addOwn(d, it, t, u, r)
		return
	}
	v.res.Probes++
	v.hosts[d.hosts[it.Host]] = true
	if it.Flags&probeHidden != 0 {
		v.res.Hidden++
	}
	if u != nil {
		if u.N == 0 {
			u.First = t
		}
		u.N++
		u.Last = t
		u.tried(d.hosts[it.Host])
		u.fromKind[slices.Index(probeKinds, r.kind)]++
		if answered(it.Status) {
			u.Answered++
		}
	}
	v.addAnswer(d, it, t, u, r)
}

// ban moves the preview on by one request. One that the ban now on refused is
// taken as if it had got through: the preview is about another ban in its
// place.
func (v *probeView) ban(d *probeDay, it probeItem, t int64, u *visitor, shown bool) {
	blocked := it.Flags&probeBlocked != 0
	var r *probeRule // nil: an ordinary request, as far as a ban goes
	if it.Rule > 0 && it.Flags&probeDoubt == 0 && countsForBan(&probeRules[it.Rule-1]) {
		r = &probeRules[it.Rule-1]
		u.all++
		if shown && !blocked {
			v.res.Ban.Of++
		}
	}
	if t < u.until {
		lost := r == nil && (it.Status < 400 && !blocked || it.Flags&probeBanned != 0)
		if lost {
			u.lost++
			u.lostNow = u.lostNow || shown
			if q := t / (hourMs / 4); q != u.quarter {
				u.quarter = q
				u.quarters++
			}
		}
		if !shown {
			return
		}
		if !u.wasIn {
			u.wasIn = true
			v.res.Ban.Addresses++
		}
		switch {
		case blocked:
			v.res.Ban.Blocked++
		case lost:
			v.res.Ban.Lost++
		case r == nil:
			v.res.Ban.Refused++
		default:
			v.res.Ban.Stopped++
		}
		return
	}
	// Zoraxy does not ask about what it refuses itself.
	if r == nil || u.safe || blocked || !u.recent.add(probeMark{t: t, what: probeWhat(d.hosts[it.Host], d.paths[it.Path], r, t)}, v.q.banRule) {
		return
	}
	u.until, u.recent = t+v.q.ban, nil
	if !shown {
		return
	}
	if !u.wasIn {
		u.wasIn = true
		v.res.Ban.Addresses++
	}
	if r.when != notFound { // it is refused itself, unless the answer was what made it a probe
		v.res.Ban.Stopped++
	}
}

// tried notes a site. Most addresses try one, and need no map.
func (u *visitor) tried(site string) {
	switch {
	case u.N == 1:
		u.site, u.Sites = site, 1
	case u.sites == nil && u.site != site:
		u.sites, u.Sites = map[string]bool{u.site: true, site: true}, 2
	case u.sites != nil:
		u.sites[site] = true
		u.Sites = len(u.sites)
	}
}

func (v *probeView) addAnswer(d *probeDay, it probeItem, t int64, u *visitor, r *probeRule) {
	host, path, php := d.hosts[it.Host], d.paths[it.Path], it.Flags&probePHP != 0
	key := [2]string{host, path}
	if it.Status > 0 {
		v.latest[key] = it.Status
	}
	if !answered(it.Status) {
		return
	}
	ans := &v.res.Answers
	switch {
	case r.mute || it.Flags&probeInPath == 0:
		ans.NUnknown++
	case v.sites[host].everything(php):
		ans.NPage++
		if v.pages[host] == nil {
			v.pages[host] = map[string]bool{}
		}
		v.pages[host][path] = true
		v.nPage[host]++
		return
	default:
		ans.NLook++
	}
	a := v.answers[key]
	if a == nil {
		a = &probeAnswer{Host: host, Path: path, from: map[string]bool{}}
		v.answers[key] = a
	}
	if a.N++; a.Why == "" || a.Why == "unknown" {
		a.Name, a.Kind = r.name, r.kind
		switch {
		case r.mute || it.Flags&probeInPath == 0:
			a.Why = "unknown"
		case v.sites[host].saysNo(php):
			a.Why = "differs" // it says no to others
		default:
			a.Why = "few" // too little to compare with
		}
	}
	a.Last, a.Status = t, int(it.Status)
	if u != nil {
		a.from[u.IP] = true
	}
}

func (v *probeView) addOwn(d *probeDay, it probeItem, t int64, u *visitor, r *probeRule) {
	if u.own > len(v.res.Own) {
		v.res.Own = append(v.res.Own, ownEntry{Entry: u.IP, IP: u.IP, Kinds: map[string]int{}})
	}
	o := &v.res.Own[u.own-1]
	o.N++
	o.Last = max(o.Last, t)
	o.Kinds[r.kind]++
	if answered(it.Status) && !r.mute && it.Flags&probeInPath != 0 && !v.sites[d.hosts[it.Host]].everything(it.Flags&probePHP != 0) {
		o.Look++
	}
}

func (v *probeView) result() *probeResult {
	res := v.res
	res.Sites = len(v.hosts)
	for _, u := range v.who {
		if u.own > 0 {
			continue
		}
		if u.lostNow && u.quarters >= ordinaryQuarters && u.lost >= ordinaryShare*u.all {
			res.Ban.Ordinary = append(res.Ban.Ordinary, banned{u.IP, u.CC, u.all, u.lost})
		}
		if u.N == 0 {
			continue
		}
		u.Kinds = map[string]int{}
		for i, n := range u.fromKind {
			if n > 0 {
				u.Kinds[probeKinds[i]] = n
			}
		}
		res.Rows = append(res.Rows, u.probeAddr)
	}
	res.Addresses, res.Ban.NOrdinary = len(res.Rows), len(res.Ban.Ordinary)
	sort.Slice(res.Rows, func(i, j int) bool {
		a, b := &res.Rows[i], &res.Rows[j]
		if a.N != b.N {
			return a.N > b.N
		}
		if a.Last != b.Last {
			return a.Last > b.Last
		}
		return a.IP < b.IP
	})
	sort.Slice(res.Ban.Ordinary, func(i, j int) bool {
		a, b := &res.Ban.Ordinary[i], &res.Ban.Ordinary[j]
		if a.Lost != b.Lost {
			return a.Lost > b.Lost
		}
		return a.IP < b.IP
	})
	res.Rows, res.Ban.Ordinary = firstOf(res.Rows, probeRows), firstOf(res.Ban.Ordinary, ordinaryRows)

	ans := &res.Answers
	for key, a := range v.answers {
		if a.IPs, a.Now = len(a.from), int(v.latest[key]); key[0] == otherLabel || key[1] == otherLabel {
			a.Now = a.Status // the latest of many paths says nothing of one
		}
		if a.from = nil; a.Why == "unknown" {
			a.Why = ""
			ans.Unknown = append(ans.Unknown, *a)
		} else {
			ans.Look = append(ans.Look, *a)
		}
	}
	for host, paths := range v.pages {
		ans.Page = append(ans.Page, normalPage{host, v.nPage[host], len(paths)})
	}
	ans.LookRows, ans.PageRows, ans.UnknownRows = len(ans.Look), len(ans.Page), len(ans.Unknown)
	ans.Look, ans.Unknown = cutAnswers(ans.Look), cutAnswers(ans.Unknown)
	sort.Slice(ans.Page, func(i, j int) bool {
		a, b := &ans.Page[i], &ans.Page[j]
		if a.N != b.N {
			return a.N > b.N
		}
		return a.Host < b.Host
	})
	ans.Page = firstOf(ans.Page, answerRows)
	return res
}

// cutAnswers puts the latest answers first and keeps answerRows of them. When
// there are more, a site that says yes to one pattern at a hundred paths takes
// answerShare places before the others have had theirs, and sites with little
// to compare with (made-up names, mostly) come last.
func cutAnswers(list []probeAnswer) []probeAnswer {
	latest := func(a, b probeAnswer) int {
		if a.Last != b.Last {
			return cmp.Compare(b.Last, a.Last)
		}
		return strings.Compare(a.Host+a.Path, b.Host+b.Path)
	}
	slices.SortFunc(list, latest)
	if len(list) <= answerRows {
		return list
	}
	n := map[[2]string]int{}
	var turns [4][]probeAnswer
	for _, a := range list {
		turn := 0
		if n[[2]string{a.Host, a.Name}]++; n[[2]string{a.Host, a.Name}] > answerShare {
			turn = 2
		}
		if a.Why == "few" {
			turn++
		}
		turns[turn] = append(turns[turn], a)
	}
	list = slices.Concat(turns[:]...)[:answerRows]
	slices.SortFunc(list, latest)
	return list
}

func firstOf[T any](list []T, n int) []T {
	if len(list) > n {
		return list[:n]
	}
	return list
}
