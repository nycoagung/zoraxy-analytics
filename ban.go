package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	banRows    = 200 // bans listed; the others can be looked for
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
	offWrong  = "wrong"  // one of its settings cannot be used
	offZoraxy = "zoraxy" // too old to refuse anything
)

// banRule is when a ban begins and how long it lasts.
type banRule struct {
	limit       int   // this many different probes
	window, ban int64 // within this time, for this long
}

// countsForBan says whether a pattern may ban. Those that a site's own pages
// ask for too are only shown: a front end that lists the authors looks the same
// as a scanner. Not so WordPress's batch calls: they are for writing, and who
// may write is signed in, which shows. See excuse.
func countsForBan(r *probeRule) bool { return r.when != foreign || r.id == batchCalls }

// batchCalls is the pattern of WordPress's batch calls.
const batchCalls = "wp-batch"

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
	Name string `json:"name"`           // of the pattern
	Kind string `json:"kind,omitempty"` // its kind; not in a ban saved before 2.2.0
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
// for "/../a.png" and "/../b.png". Of batch calls each is another try, though
// the address stays the same: what they carry is not known here.
func probeWhat(host, path string, r *probeRule, t int64) uint64 {
	if r.id == batchCalls {
		host, path = "", r.group+" "+strconv.FormatInt(t, 10)
	}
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

// over reports whether a ban has ended. One that is still to come began while
// the clock was ahead.
func (r *banRow) over(now int64) bool {
	return now >= r.Until || r.From-now > hourMs || r.Until-r.From > int64(banH.max)*hourMs
}

type banList struct {
	On      bool     `json:"on"`
	Off     string   `json:"off,omitempty"` // why not, see offConfig
	N       int      `json:"n"`
	Fit     int      `json:"fit"`            // of these, the ones looked for
	Refused int      `json:"refused"`        // requests of all of them
	Next    int64    `json:"next,omitempty"` // when the first of them ends
	Mask    bool     `json:"mask_ips"`
	Bans    []banRow `json:"bans"`
}

type Bans struct {
	geo     *GeoDB
	proxies []netip.Prefix
	zoraxy  string

	disk sync.Mutex // one at a time changes the file; taken before mu

	mu      sync.Mutex
	cfg     Config
	safe    []netip.Prefix // never banned: the owner's, ignored ones, proxies
	rule    banRule
	skip    map[string]bool // sites without the ban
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
	b := &Bans{geo: geo, proxies: slices.Concat(parsePrefixes(cloudflareRanges), trusted), off: offConfig, bans: map[netip.Addr]*banRow{}, watched: map[netip.Addr]*banCount{}}
	b.configure(cfg)
	return b
}

func (b *Bans) configure(c Config) {
	b.cfg, b.safe = c, slices.Concat(parsePrefixes(c.OwnIPs), parsePrefixes(c.IgnoreIPs), b.proxies)
}

// Open begins to ban, when config.json and this Zoraxy allow it, and goes on
// with the bans of the last run.
func (b *Bans) Open(zoraxy string) {
	b.disk.Lock()
	defer b.disk.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.zoraxy = zoraxy
	b.begin(!b.cfg.MaskIPs) // else they end with the restart
}

// Set puts other settings in force. A ban that is running keeps its end, but
// that of an address which may not be banned any more is lifted.
func (b *Bans) Set(c Config) {
	b.disk.Lock()
	defer b.disk.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	stood := b.off == offWrong // the bans of the last run are still to be read
	masked := b.cfg.MaskIPs
	b.configure(c)
	for a := range b.bans {
		if b.isSafe(a) {
			delete(b.bans, a)
			b.changed = true
		}
	}
	b.begin(stood)
	if masked && !c.MaskIPs { // now they may be saved
		b.changed = true
	}
}

// begin follows the settings; read says whether the file holds bans that are
// not in memory yet. The caller holds both locks.
func (b *Bans) begin(read bool) {
	b.rule, b.skip = b.cfg.banRule(), hostSet(b.cfg.BanSkipHosts)
	path := filepath.Join(b.cfg.DataDir, "bans.json")
	b.off, b.path = "", ""
	switch {
	case b.cfg.Err != "": // decides nothing, so the bans stay for the next start
		b.off = offError
		return
	case b.cfg.BanErr != "": // the same, but mask_ips is known
		if b.off = offWrong; !b.cfg.MaskIPs {
			return
		}
	case !canRefuse(b.zoraxy): // before the next: the page can change that one, and it would not help
		b.off = offZoraxy
	case !b.cfg.AutoBan:
		b.off = offConfig
	}
	if b.off != "" {
		clear(b.bans)
		clear(b.watched)
		b.changed = true // should the file stay, the next save after switching on empties it
	}
	if read && b.off == "" {
		b.load(path, time.Now().UnixMilli())
	}
	if b.off != "" || b.cfg.MaskIPs { // no full address may be left on the disk
		for _, file := range []string{path, path + ".tmp"} {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				logf("cannot remove the saved bans: %v", err)
			}
		}
		return
	}
	b.path = path
}

// lifts counts the bans that end when c is put in force: all of them when it
// switches the ban off, else those of addresses that it never bans. One that a
// list of c names by itself is not counted: that is why somebody named it.
func (b *Bans) lifts(c Config) (n int) {
	b.disk.Lock()
	defer b.disk.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	next, bans, now := Bans{proxies: b.proxies}, b.bans, time.Now().UnixMilli()
	next.configure(c)
	if b.off == offWrong { // those of the last run are still to be read
		held := Bans{bans: map[netip.Addr]*banRow{}}
		held.load(filepath.Join(b.cfg.DataDir, "bans.json"), now)
		bans = held.bans
	}
	for a, r := range bans {
		if !r.over(now) && (!c.AutoBan || next.isSafe(a) && !slices.Contains(next.safe, netip.PrefixFrom(a, a.BitLen()))) {
			n++
		}
	}
	return n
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

func (b *Bans) load(path string, now int64) {
	raw, err := os.ReadFile(path)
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
	b.disk.Lock()
	defer b.disk.Unlock()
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

// isSafe says whether an address is never banned. The caller holds b.mu.
func (b *Bans) isSafe(a netip.Addr) bool { return neverBanned(a) || containsAddr(b.safe, a) }

// never returns the networks that are never banned.
func (b *Bans) never() []netip.Prefix {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.safe
}

// shown is how an address may leave the memory. The caller holds b.mu.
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
		if r.when != notFound { // a login page may well be there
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.off != "" || b.bans[a] != nil || b.isSafe(a) {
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
	cause := &banCause{Host: strings.Clone(cut(host, maxKey)), Path: strings.Clone(cut(path, maxKey)), Name: r.name, Kind: r.kind} // not the whole request
	if !c.add(probeMark{t, probeWhat(host, path, r, t), cause}, b.rule) {
		return false
	}
	row := &banRow{IP: a.String(), CC: b.geo.Country(a.String()), From: t, Until: t + b.rule.ban, Probes: len(*c)}
	for _, m := range firstOf(*c, maxCauses) {
		row.Why = append(row.Why, *m.cause)
	}
	if r.when != notFound { // the hook asks before the request goes on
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
	b.mu.Lock()
	defer b.mu.Unlock()
	ip = strings.TrimSpace(ip)
	if a, err := netip.ParseAddr(ip); err == nil {
		ip = b.shown(a.Unmap())
	}
	found := false
	for a := range b.bans {
		if b.shown(a) == ip {
			delete(b.bans, a)
			found, b.changed = true, true
		}
	}
	return found
}

func (b *Bans) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.bans)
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
		l.Refused += r.Refused
		if l.Next == 0 || r.Until < l.Next {
			l.Next = r.Until
		}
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
	return l
}

// find leaves the bans that fit what somebody typed, and of these the first.
// The names of countries and kinds are the page's: it sends the codes of those
// that fit.
func (l *banList) find(q url.Values) {
	if text := strings.ToLower(strings.TrimSpace(cut(q.Get("find"), maxKey))); text != "" {
		ip := "" // it is an address: as the list has it
		if a, err := netip.ParseAddr(text); err == nil {
			if ip = a.Unmap().String(); l.Mask {
				ip = maskIP(ip)
			}
		}
		oneOf := func(list, code string) bool {
			return q.Has(list) && slices.Contains(strings.Split(q.Get(list), ","), code)
		}
		l.Bans = slices.DeleteFunc(l.Bans, func(r banRow) bool {
			return r.IP != ip && !strings.Contains(r.IP, text) && !oneOf("cc", r.CC) && !slices.ContainsFunc(r.Why, func(w banCause) bool {
				return oneOf("kind", w.Kind) || strings.Contains(strings.ToLower(w.Host+w.Path+"\n"+w.Name), text)
			})
		})
	}
	l.Fit = len(l.Bans)
	l.Bans = firstOf(l.Bans, banRows)
}

// mark says in each row of the Suspicious view whether the address is banned.
// A row from before mask_ips was switched on or off is written the other way.
func (b *Bans) mark(rows []probeAddr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now, names := time.Now().UnixMilli(), make(map[string]string, 2*len(b.bans))
	for a, r := range b.bans {
		if !r.over(now) {
			ip := a.String()
			names[ip], names[maskIP(ip)] = b.shown(a), b.shown(a)
		}
	}
	for i := range rows {
		rows[i].Ban = names[rows[i].IP]
	}
}

// Refuses decides about a request that Zoraxy asks about, after OnSniff.
func (p *Pipeline) Refuses(s *sniffed) bool {
	if p.now.Load().ignHost[s.host] || !p.bans.holds(s.host) {
		return false
	}
	ip, via := p.client(s)
	a, err := netip.ParseAddr(ip)
	if err != nil || strings.HasPrefix(via, "proxy (") { // the visitor is not known
		return false
	}
	r, _ := findProbe(s.path, s.query, s.ua)
	t := s.at.UnixMilli()
	if r != nil && (!countsForBan(r) || s.excuse(r, ip, via) != "") {
		if s.signsIn { // and was asked to, when it sent the same without its password
			p.bans.takeBack(a, probeWhat(s.host, s.path, r, t))
		}
		r = nil // an ordinary request, as far as the ban goes
	}
	if p.bans.refuse(a, t, s.host, s.path, r) {
		return true
	}
	// A page that is ordinary elsewhere counts once the answer is known, see answered.
	return r != nil && r.when != notFound && p.bans.probe(a, t, s.host, s.path, r)
}

// answered counts a request whose answer was "not found". The address of a
// line without a request is Zoraxy's opinion and is not enough for a ban.
func (p *Pipeline) answered(e *Event, s *sniffed) {
	if !gone(uint16(e.Status)) || !p.bans.holds(s.host) || strings.HasPrefix(e.Via, "proxy (") {
		return
	}
	if r, _ := findProbe(s.path, s.query, s.ua); r != nil && r.when == notFound && s.excuse(r, e.IP, e.Via) == "" {
		if a, err := netip.ParseAddr(e.IP); err == nil {
			p.bans.probe(a, s.at.UnixMilli(), s.host, s.path, r)
		}
	}
}

// excuse says why a probe does not count, or "" when it does. ip is the visitor
// as far as is known, who may not have sent it, or not meant to:
//   - A page had the browser send it: a link, a picture in a forum or in web
//     mail. Anybody who can write there could get the readers banned.
//   - The address passes on what others send, and nobody told the plugin:
//     all its visitors would be banned with the first scanner among them.
//   - A Cloudflare Worker sent it. Its author can write any visitor address,
//     and it comes from Cloudflare, whose word is taken for that.
//   - It signs in, stores or lists files, as programs for a network drive or
//     a backup do. They may well do so with a folder that has a .git in it.
//   - It is a batch call by somebody who writes in WordPress, or none that
//     writes anything.
//
// The answer is stored with the request, so nothing of what is private in the
// headers may be in it.
//
// An attacker can make a request look like this, and is then not banned for
// it: a scanner missed does less harm than everybody behind a proxy locked
// out. It changes nothing for one who is banned.
func (s *sniffed) excuse(r *probeRule, ip, via string) string {
	batch := r.id == batchCalls
	switch {
	case storesFiles(s.method), batch && s.method != http.MethodPost:
		return "method"
	case s.byPage:
		return "page " + s.fetch
	case s.byWorker:
		return "worker"
	case s.signsIn:
		return "password"
	case s.forOthers(ip, via):
		return "proxy"
	case batch && (s.inWP || refHost(s.referer) == s.host):
		return "wordpress"
	}
	return ""
}

// storesFiles reports whether a request does more than ask for a page: PUT,
// PROPFIND and the like.
func storesFiles(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodPost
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

// holds reports whether the ban is on for a site.
func (b *Bans) holds(host string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.off == "" && !b.skip[host]
}

func (a *App) handleBans(w http.ResponseWriter, r *http.Request) {
	c, l := a.pipe.config(), a.pipe.bans.List()
	l.find(r.URL.Query())
	writeJSON(w, r, struct {
		banList
		Rule map[string]int `json:"rule"`
		CSRF string         `json:"csrf"` // Zoraxy lets a POST through only with this
		Now  int64          `json:"now"`
		Why  string         `json:"wrong,omitempty"` // with offWrong: which setting
	}{l, map[string]int{"n": c.BanProbes, "min": c.BanMinutes, "h": c.BanHours}, r.Header.Get("X-Zoraxy-Csrf"), time.Now().UnixMilli(), c.BanErr})
}

// handleUnban lifts one ban.
func (a *App) handleUnban(w http.ResponseWriter, r *http.Request) {
	var q struct {
		IP string `json:"ip"`
	}
	if !readPost(w, r, &q) {
		return
	}
	if !a.pipe.bans.Lift(q.IP) {
		http.Error(w, "not banned", http.StatusNotFound)
		return
	}
	logf("ban lifted on the page")
	w.WriteHeader(http.StatusOK)
}
