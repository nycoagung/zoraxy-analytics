package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// The ban: an address that sends several probes (see probes.go) within a few
// minutes is refused on every site for some hours. Zoraxy asks the plugin
// about each request of the hosts it is assigned to, and answers the visitor
// with 403 when the plugin says so.
//
// A wrong ban locks somebody out, so whenever it is in doubt who sent a
// request, or whether they meant to, it does not count. Errors never count:
// programs that sync files or poll a home server collect thousands of them.

const (
	// Zoraxy's words for a refusal (src/mod/plugins/zoraxy_plugin), since 3.3.6.
	denyCode   = 286
	denyReason = "banned"
	denyStatus = "403" // not 404: Cloudflare keeps "not found" for a while and would send it to others as well

	// A banned address that sent so many ordinary requests for each probe, in
	// ordinaryQuarters or more, is likely a person or a monitor. The preview
	// asks for more (ordinaryShare): there a visit is a page with all its
	// pictures, here it is one refused request.
	refusedShare = 5

	maxWatched = 20000 // addresses whose last probes are remembered
	maxBans    = 20000
	banRows    = 200 // bans listed
	maxCauses  = 5   // probes listed of each

	saveBansEvery = 5 * time.Second // at most, while bans come and go
	saveFigsEvery = time.Minute     // when only their figures changed, or there are more than manyBans
	manyBans      = 1000            // a flood of them makes a file of many megabytes
)

// bannedClass is how Zoraxy writes such a refusal into its access log.
const bannedClass = "plugin-deny:" + pluginID + ":" + denyReason

// Why there are no bans. The page has words for each.
const (
	offConfig = "config" // auto_ban is false
	offError  = "error"  // config.json cannot be read
	offZoraxy = "zoraxy" // too old to refuse anything
)

// banRule is when a ban begins and how long it lasts.
type banRule struct {
	limit       int   // this many different probes
	window, ban int64 // within this time, for this long (at most a day)
}

// countsForBan says whether a pattern may ban. Those that a site's own pages
// ask for too are only shown: a WordPress editor in a browser that sends no
// referrer looks the same as an attack.
func countsForBan(r *probeRule) bool { return r.when != foreign }

// neverBanned are addresses that no visitor from outside has. One of them is
// a device at home, or the gateway of a container network, behind which
// everybody has the same address.
func neverBanned(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() || carrierNet.Contains(a)
}

var carrierNet = netip.MustParsePrefix("100.64.0.0/10")

type banCause struct {
	Host string `json:"h"`
	Path string `json:"p"`
	Name string `json:"name"` // of the pattern
}

// probeMark is one probe on its way to a ban.
type probeMark struct {
	t     int64
	what  uint64    // see probeWhat
	cause *banCause // nil in the preview
}

// probeWhat tells different probes apart: by host and path, but some only by
// their kind. Of pages that are missing, a search engine that knows some old
// WordPress sites asks for several, and an owner tries several names to find
// their own phpMyAdmin. A program that puts addresses together carelessly asks
// for "/../a.png" and "/../b.png".
func probeWhat(host, path string, r *probeRule) uint64 {
	if r.when == notFound || r.id == "climb" {
		host, path = "", r.group
	}
	return maphash.String(sumSeed, cut(host, maxKey)+"\x00"+cut(path, maxKey))
}

// banCount holds the last probes of one address, of the same ones the latest:
// people reload a page, a search box may send what is typed letter by letter,
// and a monitor checks all day that a file stays closed.
type banCount []probeMark

// add takes in a probe and reports whether it is the one that brings a ban.
// Its time may be before that of the others: a line of the log can come late,
// and a clock can be set back.
func (c *banCount) add(m probeMark, r banRule) bool {
	*c = append(slices.DeleteFunc(*c, func(o probeMark) bool {
		return o.what == m.what || m.t-o.t > r.window || o.t-m.t > r.window
	}), m)
	return len(*c) >= r.limit
}

// banRow is one ban, as it is saved and as the page shows it.
type banRow struct {
	IP       string     `json:"ip"` // with mask_ips, on the page, its network
	CC       string     `json:"cc"`
	From     int64      `json:"from"`
	Until    int64      `json:"until"`
	Why      []banCause `json:"why"`
	Probes   int        `json:"probes"`   // that brought it, and since
	Refused  int        `json:"refused"`  // requests, also the probe that completed the ban
	Ordinary int        `json:"ordinary"` // of these, the ones that fit no pattern
	Asked    string     `json:"asked"`    // host and path of the last of them
	Quarters int        `json:"quarters"` // different quarters of an hour these came in
	Quarter  int64      `json:"quarter"`  // the last of them
	Last     int64      `json:"last"`     // the last request refused, 0: none
	Person   bool       `json:"person,omitempty"`
}

// over reports whether a ban has ended. One that would last longer than any
// can began while the clock was ahead.
func (r *banRow) over(now int64) bool { return now >= r.Until || r.Until-now > dayMs+hourMs }

type banList struct {
	On   bool     `json:"on"`
	Off  string   `json:"off,omitempty"` // why not, see offConfig
	N    int      `json:"n"`
	Mask bool     `json:"mask_ips"`
	Bans []banRow `json:"bans"`
}

type Bans struct {
	cfg  Config
	rule banRule
	geo  *GeoDB
	safe []netip.Prefix  // never banned: the owner's, ignored ones, proxies
	skip map[string]bool // sites without the ban

	mu      sync.Mutex
	off     string
	path    string // "": kept in memory only
	bans    map[netip.Addr]*banRow
	watched map[netip.Addr]*banCount
	changed bool // a ban came or went since the last save
	counted bool // only the figures of one changed
	saveErr bool
	savedAt time.Time
}

func NewBans(cfg Config, geo *GeoDB, trusted []netip.Prefix) *Bans {
	b := &Bans{cfg: cfg, rule: cfg.banRule(), geo: geo, off: offConfig, skip: hostSet(cfg.BanSkipHosts), bans: map[netip.Addr]*banRow{}, watched: map[netip.Addr]*banCount{}}
	b.safe = slices.Concat(parsePrefixes(cfg.OwnIPs), parsePrefixes(cfg.IgnoreIPs), parsePrefixes(cloudflareRanges), trusted)
	return b
}

// Open begins to ban, when config.json and this Zoraxy allow it, and goes on
// with the bans of the last run.
func (b *Bans) Open(zoraxy string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	path := filepath.Join(b.cfg.DataDir, "bans.json")
	b.off, b.path = "", ""
	switch {
	case b.cfg.Err != "": // decides nothing, so the bans stay for the next start
		b.off = offError
		return
	case !b.cfg.AutoBan:
		b.off = offConfig
	case !canRefuse(zoraxy):
		b.off = offZoraxy
	}
	if b.off != "" || b.cfg.MaskIPs { // no full address may be left on the disk
		os.Remove(path)
		os.Remove(path + ".tmp")
		return
	}
	b.path = path
	b.load(time.Now().UnixMilli())
}

// canRefuse says whether this Zoraxy knows the answer that refuses a request.
// An older one takes it for a plugin that has nothing to say. A version that
// cannot be read is taken for a new one.
func canRefuse(version string) bool {
	var v [3]int
	if n, _ := fmt.Sscanf(strings.TrimPrefix(version, "v"), "%d.%d.%d", &v[0], &v[1], &v[2]); n < 3 {
		return true
	}
	return slices.Compare(v[:], []int{3, 3, 6}) >= 0
}

type savedBans struct {
	V    int      `json:"v"`
	Bans []banRow `json:"bans"`
}

const bansVersion = 1

func (b *Bans) load(now int64) {
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return
	}
	var sv savedBans
	if json.Unmarshal(raw, &sv) != nil || sv.V != bansVersion {
		logf("cannot read the saved bans, starting without")
		return
	}
	for _, r := range sv.Bans {
		a, err := netip.ParseAddr(r.IP)
		if err != nil || r.over(now) || b.isSafe(a) || len(b.bans) >= maxBans {
			b.changed = true
			continue
		}
		if r.Why == nil {
			r.Why = []banCause{} // the page expects a list
		}
		b.bans[a] = &r
	}
}

// Save writes the bans when something changed and it is time to. last is the
// save at the end, which waits for nothing.
func (b *Bans) Save(last bool) {
	now := time.Now()
	b.mu.Lock()
	wait := saveFigsEvery
	if b.changed && len(b.bans) <= manyBans {
		wait = saveBansEvery
	}
	if b.path == "" || !b.changed && !b.counted || !last && now.Sub(b.savedAt) <= wait {
		b.mu.Unlock()
		return
	}
	sv := savedBans{V: bansVersion, Bans: make([]banRow, 0, len(b.bans))}
	for _, r := range b.bans {
		if !r.over(now.UnixMilli()) {
			sv.Bans = append(sv.Bans, *r)
		}
	}
	path := b.path
	b.changed, b.counted, b.savedAt = false, false, now
	b.mu.Unlock()

	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false) // no web page reads the file, and "&" would take six bytes
	enc.Encode(sv)
	err := os.WriteFile(path+".tmp", raw.Bytes(), 0o600)
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		if b.counted = true; !b.saveErr { // tried again in a minute; said once
			logf("cannot save the bans, a restart would forget them: %v", err)
		}
	}
	b.saveErr = err != nil
}

func (b *Bans) isSafe(a netip.Addr) bool { return neverBanned(a) || containsAddr(b.safe, a) }

// shown is how an address may leave the memory.
func (b *Bans) shown(a netip.Addr) string {
	if b.cfg.MaskIPs {
		return maskIP(a.String())
	}
	return a.String()
}

// refuse reports whether an address is banned, and counts the request. r is
// the pattern of a probe, nil for an ordinary request.
func (b *Bans) refuse(a netip.Addr, t int64, host, path string, r *probeRule) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	row := b.bans[a]
	if row == nil {
		return false
	}
	if row.over(t) {
		delete(b.bans, a)
		b.changed = true
		return false
	}
	b.counted = true
	row.Refused++
	row.Last = t
	if r != nil {
		if r.when == always { // a login page may well be there
			row.Probes++
		}
		return true
	}
	row.Ordinary++
	row.Asked = strings.Clone(cut(host+path, maxKey))
	if q := t / (hourMs / 4); q != row.Quarter {
		row.Quarter = q
		row.Quarters++
	}
	return true
}

// probe counts a probe and reports whether it brought a ban.
func (b *Bans) probe(a netip.Addr, t int64, host, path string, r *probeRule) bool {
	if b.isSafe(a) {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.off != "" || b.bans[a] != nil {
		return false
	}
	c := b.watched[a]
	if c == nil {
		if len(b.watched) >= maxWatched {
			b.makeRoom(t)
		}
		c = &banCount{}
		b.watched[a] = c
	}
	cause := &banCause{Host: strings.Clone(cut(host, maxKey)), Path: strings.Clone(cut(path, maxKey)), Name: r.name} // not the whole request
	if !c.add(probeMark{t, probeWhat(host, path, r), cause}, b.rule) {
		return false
	}
	row := &banRow{IP: a.String(), CC: b.geo.Country(a.String()), From: t, Until: t + b.rule.ban, Probes: len(*c)}
	for _, m := range firstOf(*c, maxCauses) {
		row.Why = append(row.Why, *m.cause)
	}
	if r.when == always { // the hook asks before the request goes on
		row.Refused, row.Last = 1, t
	}
	delete(b.watched, a)
	if len(b.bans) >= maxBans {
		b.liftOldest()
	}
	b.bans[a] = row
	b.changed = true
	return true
}

// takeBack lets a probe count no more.
func (b *Bans) takeBack(a netip.Addr, what uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.watched[a]
	if c == nil {
		return
	}
	if *c = slices.DeleteFunc(*c, func(o probeMark) bool { return o.what == what }); len(*c) == 0 {
		delete(b.watched, a)
	}
}

// makeRoom forgets the addresses whose probes are too old to count, and when
// that is not enough, others until a tenth of the places is free: a flood must
// not make it go through all of them each time. The caller holds b.mu.
func (b *Bans) makeRoom(t int64) {
	b.forget(t)
	for a := range b.watched {
		if len(b.watched) <= maxWatched*9/10 {
			break
		}
		delete(b.watched, a)
	}
}

func (b *Bans) forget(t int64) {
	for a, c := range b.watched {
		if t-(*c)[len(*c)-1].t > b.rule.window {
			delete(b.watched, a)
		}
	}
}

func (b *Bans) liftOldest() {
	var first netip.Addr
	for a, r := range b.bans {
		if !first.IsValid() || r.Until < b.bans[first].Until {
			first = a
		}
	}
	delete(b.bans, first)
}

// sweep lets go of what is over.
func (b *Bans) sweep(now int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.forget(now)
	for a, r := range b.bans {
		if r.over(now) {
			delete(b.bans, a)
			b.changed = true
		}
	}
}

// Lift ends the ban of an address, given as the page shows it or as somebody
// typed it, and reports whether there was one. With mask_ips the page shows
// networks, and all bans of the network end.
func (b *Bans) Lift(ip string) bool {
	ip = strings.TrimSpace(ip)
	if a, err := netip.ParseAddr(ip); err == nil {
		ip = b.shown(a.Unmap())
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	found := false
	for a := range b.bans {
		if b.shown(a) == ip {
			delete(b.bans, a)
			found, b.changed = true, true
		}
	}
	return found
}

// List returns the bans: those that look like a mistake first, then the latest.
func (b *Bans) List() banList {
	b.sweep(time.Now().UnixMilli())
	b.mu.Lock()
	l := banList{On: b.off == "", Off: b.off, N: len(b.bans), Mask: b.cfg.MaskIPs, Bans: make([]banRow, 0, len(b.bans))}
	for a, r := range b.bans {
		row := *r
		row.IP = b.shown(a)
		row.Person = r.Quarters >= ordinaryQuarters && r.Ordinary >= refusedShare*r.Probes
		l.Bans = append(l.Bans, row)
	}
	b.mu.Unlock()
	slices.SortFunc(l.Bans, func(x, y banRow) int {
		if x.Person != y.Person {
			if x.Person {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(y.From, x.From), strings.Compare(x.IP, y.IP))
	})
	l.Bans = firstOf(l.Bans, banRows)
	return l
}

// Refuses decides about a request that Zoraxy asks about, after OnSniff.
func (p *Pipeline) Refuses(s *sniffed) bool {
	if p.bans.Off() != "" || p.ignHost[s.host] || p.bans.skip[s.host] {
		return false
	}
	ip, via := p.client(s)
	a, err := netip.ParseAddr(ip)
	if err != nil || strings.HasPrefix(via, "proxy (") { // the visitor is not known
		return false
	}
	r, _ := findProbe(s.path, s.query, s.ua)
	if r != nil && (!countsForBan(r) || s.doubtful(ip, via)) {
		if s.signsIn { // and was asked to, when it sent the same without its password
			p.bans.takeBack(a, probeWhat(s.host, s.path, r))
		}
		r = nil // an ordinary request, as far as the ban goes
	}
	t := s.at.UnixMilli()
	if p.bans.refuse(a, t, s.host, s.path, r) {
		return true
	}
	// A page that is ordinary elsewhere counts once the answer is known, see answered.
	return r != nil && r.when == always && p.bans.probe(a, t, s.host, s.path, r)
}

// answered counts a request whose answer was "not found". The address of a
// line without a request is Zoraxy's opinion and is not enough for a ban.
func (p *Pipeline) answered(e *Event, s *sniffed) {
	if !gone(uint16(e.Status)) || p.bans.Off() != "" || p.bans.skip[s.host] || strings.HasPrefix(e.Via, "proxy (") || s.doubtful(e.IP, e.Via) {
		return
	}
	if r, _ := findProbe(s.path, s.query, s.ua); r != nil && r.when == notFound {
		if a, err := netip.ParseAddr(e.IP); err == nil {
			p.bans.probe(a, s.at.UnixMilli(), s.host, s.path, r)
		}
	}
}

// doubtful reports whether ip, the visitor as far as is known, may not have
// sent a request itself, or not meant to. Such a request does not count:
//   - A page had the browser send it: a link, a picture in a forum or in web
//     mail. Anybody who can write there could get the readers banned.
//   - The address passes on what others send, and nobody told the plugin:
//     all its visitors would be banned with the first scanner among them.
//   - A Cloudflare Worker sent it. Its author can write any visitor address,
//     and it comes from Cloudflare, whose word is taken for that.
//   - It signs in, stores or lists files, as programs for a network drive or
//     a backup do. They may well do so with a folder that has a .git in it.
//
// An attacker can make a request look like this, and is then not banned for
// it: a scanner missed does less harm than everybody behind a proxy locked
// out. It changes nothing for one who is banned.
func (s *sniffed) doubtful(ip, via string) bool {
	switch s.method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
		return s.byPage || s.byWorker || s.signsIn || s.forOthers(ip, via)
	}
	return true
}

// forOthers reports whether the headers say that ip passes on what somebody
// else sent. Some programs name themselves there. Of Cloudflare's visitors it
// is not asked: scanners like to write such headers, and what stands behind
// Cloudflare is seldom more than one company's proxy.
func (s *sniffed) forOthers(ip, via string) bool {
	other := func(v string) bool {
		a, ok := hopAddr(v)
		return !ok || a.String() != ip
	}
	var hops []string
	if s.xff != "" {
		hops = strings.Split(s.xff, ",")
	}
	switch via {
	case "direct":
		return slices.ContainsFunc(hops, other) || s.realIP != "" && other(s.realIP) || s.forwarded
	case "proxy": // a trusted one. Behind the visitor stand others of these, and in front whom the visitor names.
		for len(hops) > 0 && other(hops[len(hops)-1]) {
			hops = hops[:len(hops)-1]
		}
		return slices.ContainsFunc(hops, other)
	}
	return false
}

func (b *Bans) Off() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.off
}

func (a *App) handleBans(w http.ResponseWriter, r *http.Request) {
	c := a.pipe.bans.cfg
	writeJSON(w, r, struct {
		banList
		Rule map[string]int `json:"rule"`
		CSRF string         `json:"csrf"` // Zoraxy lets a POST through only with this
		Now  int64          `json:"now"`
	}{a.pipe.bans.List(), map[string]int{"n": c.BanProbes, "min": c.BanMinutes, "h": c.BanHours}, r.Header.Get("X-Zoraxy-Csrf"), time.Now().UnixMilli()})
}

// handleUnban lifts one ban. It is the only call of the page that changes
// anything. JSON content cannot come from another site's page (see handleSniff).
func (a *App) handleUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "JSON only", http.StatusUnsupportedMediaType)
		return
	}
	var q struct {
		IP string `json:"ip"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&q) != nil {
		http.Error(w, "not readable", http.StatusBadRequest)
		return
	}
	if !a.pipe.bans.Lift(q.IP) {
		http.Error(w, "not banned", http.StatusNotFound)
		return
	}
	logf("ban lifted on the page")
	w.WriteHeader(http.StatusOK)
}
