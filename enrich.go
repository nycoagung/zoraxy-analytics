package main

import (
	"encoding/json"
	"hash/maphash"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cloudflare's published ranges (cloudflare.com/ips-v4, ips-v6). Used only to
// decide whether a forwarding header may name the real client. Override with
// trusted_proxies in config.json.
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

// parsePrefix reads one address or CIDR. An IPv4 address or range written the
// IPv6 way (::ffff:10.0.0.1, ::ffff:10.0.0.0/104) is taken as the IPv4 one,
// which is what request addresses are compared as.
func parsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 { // a range of IPv4 addresses, written the IPv6 way
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// parsePrefixes reads an address list. loadConfig has refused a config.json
// with an entry that cannot be read, so none is passed over here in practice.
func parsePrefixes(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, ok := parsePrefix(s); ok {
			out = append(out, p)
		} else if strings.TrimSpace(s) != "" {
			logf("config: %q is not an address or CIDR, ignored", s)
		}
	}
	return out
}

func inPrefixes(list []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && containsAddr(list, a.Unmap())
}

func containsAddr(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

// sniffPayload is what Zoraxy posts to the dynamic capture sniff endpoint.
type sniffPayload struct {
	Method     string              `json:"method"`
	Header     map[string][]string `json:"header"`
	RemoteAddr string              `json:"remote_addr"`
	ClientIP   string              `json:"client_ip"`
	Host       string              `json:"host"`
	RequestURI string              `json:"request_uri"`
	Proto      string              `json:"proto"`
}

// sniffed holds only the header values the dashboard shows. Cookies,
// Authorization and every other header are dropped here and never stored.
type sniffed struct {
	at                                    time.Time
	zip, peer                             string // Zoraxy's client IP (only used to find the log line), connecting address
	sport                                 int
	host, method, path, query, ua, proto  string
	key                                   string // its place in Pipeline.pending
	done                                  bool   // no longer pending
	sum                                   uint64 // of the whole call, to know a copy of it (0: not known)
	gap                                   time.Duration
	copied                                bool // taken for a copy of the request that came gap before it
	hport                                 int
	referer, lang, cfIP, cfCC, cfRay, xff string
	xfProto, cfVisitor                    string
	byPage                                bool   // a web page made the browser ask, not the person at it
	fetch                                 string // with byPage: what the browser says about it, for Event.Excuse
	inWP                                  bool   // signed in to WordPress, or on a page that is; who, is not kept
	byWorker                              bool   // sent by a Cloudflare Worker
	signsIn                               bool   // with a password or key in a header; which one is not kept
	realIP                                string // of the headers that proxies write; only a doubt about the visitor, see forOthers
	forwarded                             bool   // there is another such header
}

// spellNames covers header names in lower case, should they ever come. Zoraxy
// sends them in canonical form, since Go's server brings them into it.
func spellNames(h map[string][]string) {
	for k, v := range h {
		if k == "" || k[0] < 'a' || k[0] > 'z' {
			continue
		}
		if name := http.CanonicalHeaderKey(k); len(h[name]) == 0 {
			h[name] = v
		}
	}
}

// hdr returns one header value, cut to n bytes. name is in canonical form.
func hdr(h map[string][]string, name string, n int) string {
	if v := h[name]; len(v) > 0 {
		return clip(v[0], n)
	}
	return ""
}

// maxHops is how much of the end of an X-Forwarded-For list is kept.
const maxHops = 256

// lastHops returns the end of an X-Forwarded-For list. Proxies append, so
// the entries that can be believed are the last ones. Of a longer list the
// entry that was cut goes too and an empty one stands in its place: what is
// left of an address can read as another address.
func lastHops(xff string) string {
	if len(xff) > maxHops {
		xff = xff[len(xff)-maxHops:]
		i := strings.IndexByte(xff, ',')
		if i < 0 {
			return ""
		}
		xff = xff[i:]
	}
	return clip(xff, maxHops)
}

// forwardedFor returns the end of the X-Forwarded-For list of a request: all
// its header lines in order, since some proxies add theirs as a line of its
// own, and of the whole the end. The start is the visitor's to write, as long
// as they like, so nothing may be cut there before the end is taken.
func forwardedFor(h map[string][]string) string {
	v, out := h["X-Forwarded-For"], ""
	for i := len(v) - 1; i >= 0 && len(out) <= maxHops; i-- {
		line := v[i]
		if len(line) > maxHops+1 {
			line = line[len(line)-maxHops-1:]
		}
		if i == len(v)-1 {
			out = line
		} else {
			out = line + "," + out
		}
	}
	return lastHops(out)
}

// sumSeed is drawn anew at every start; the sums are kept in memory only.
var sumSeed = maphash.MakeSeed()

func decodeSniff(body []byte) (*sniffed, error) {
	var p sniffPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	spellNames(p.Header)
	s := &sniffed{at: time.Now(), sum: maphash.Bytes(sumSeed, body), method: strings.ToUpper(clip(p.Method, maxMethod)),
		proto: clip(p.Proto, 12), ua: hdr(p.Header, "User-Agent", maxField)}
	s.path, s.query = splitURI(p.RequestURI) // cut exactly as a log line's URI is, so the two can be joined
	s.host, s.hport = splitHostPort(p.Host)
	s.peer = cleanIP(p.RemoteAddr)
	if ap, err := netip.ParseAddrPort(p.RemoteAddr); err == nil {
		s.sport = int(ap.Port())
	}
	s.zip = s.peer
	if ip := cleanIP(p.ClientIP); ip != "" {
		s.zip = ip
	}
	// Only what is used is kept, and no more of it than is used: these wait
	// in memory until the log line arrives.
	s.referer = hdr(p.Header, "Referer", maxField)
	s.lang = hdr(p.Header, "Accept-Language", 64)
	s.cfIP = hdr(p.Header, "Cf-Connecting-Ip", 64)
	s.cfCC = hdr(p.Header, "Cf-Ipcountry", 8)
	s.cfRay = hdr(p.Header, "Cf-Ray", 64)
	s.xff = forwardedFor(p.Header)
	s.xfProto = hdr(p.Header, "X-Forwarded-Proto", 16)
	s.cfVisitor = hdr(p.Header, "Cf-Visitor", 64)
	site, dest := hdr(p.Header, "Sec-Fetch-Site", 16), hdr(p.Header, "Sec-Fetch-Dest", 16) // "none": the address was typed, or is a bookmark
	if s.byPage = site != "" && site != "none" || dest != "" && dest != "document"; s.byPage {
		s.fetch = word(site) + "/" + word(dest) + "/" + word(hdr(p.Header, "Sec-Fetch-Mode", 16))
	}
	s.inWP = hdr(p.Header, "X-Wp-Nonce", 16) != "" ||
		slices.ContainsFunc(p.Header["Cookie"], func(v string) bool { return strings.Contains(v, "wordpress_logged_in_") })
	s.byWorker = hdr(p.Header, "Cf-Worker", 16) != ""
	s.signsIn = hdr(p.Header, "Authorization", 16) != ""
	s.realIP = hdr(p.Header, "X-Real-Ip", 64)
	s.forwarded = hdr(p.Header, "Forwarded", 16) != ""
	return s, nil
}

// word returns a header value that is stored as it is only when it looks like
// one a browser sends: "same-origin".
func word(v string) string {
	switch {
	case v == "":
		return "-"
	case strings.Trim(v, "abcdefghijklmnopqrstuvwxyz-") != "" || len(v) > 15: // hdr cuts at 16
		return "?"
	}
	return v
}

// refHost returns the host of a referrer, or "".
func refHost(referer string) string {
	u, err := url.Parse(referer)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Pipeline joins sniffed requests with access log lines and stores the result.
type Pipeline struct {
	now     atomic.Pointer[inForce]
	geo     *GeoDB
	city    *CityDB // nil-safe
	store   *Store
	trusted []netip.Prefix
	cf      []netip.Prefix // Cloudflare's own ranges: only these may set CF-* headers
	bans    *Bans

	mu        sync.Mutex
	pending   map[string][]*sniffed
	npending  int
	queue     []*sniffed       // every sniff in arrival order, for eviction; joined ones are marked done
	hostLogAt map[string]int64 // host -> time of its last access log line
	halves    map[string][]half
	nhalves   int

	// counters for the status page
	LogLines, Sniffs, Joined, Unlogged, Hidden, Untrusted, Ignored, Evicted, BadSniffs, Copies uint64
	LastLog, LastSniff                                                                         int64
}

const (
	pendingMax  = 20000
	maxLogHosts = 5000 // hosts remembered as writing log lines
	// A sniffed request waits this long for its log line when its host has
	// never produced one (logging switched off for that host).
	pendingWait = 5 * time.Minute
	// Zoraxy writes the log line when the response ends, so on hosts that do
	// log, a download or stream may take hours to get its line.
	pendingWaitLogged = 6 * time.Hour

	// A host with several tags that have this plugin: Zoraxy offers each of its
	// requests once per tag, one call after the other. The calls are the same
	// byte for byte, but so are the requests of a client that repeats itself on
	// one connection, and those can follow as fast. On a host that logs, the
	// lines tell: a call taken for a copy waits copyWait for a line of its own,
	// after which it was one. Without lines only the time is left, and a call
	// within copyGap is a copy (under load they came up to 8 ms apart).
	copyWait = 30 * time.Second
	copyGap  = 20 * time.Millisecond

	// Zoraxy writes two lines for a request it refuses for the rate limit:
	// "ratelimit" 429 without the host, and "host" 307 with it. Each waits
	// this long for the other, and at most halvesMax wait at once.
	halfWait  = 3 * time.Second
	halvesMax = 2000
)

// half is one of the two log lines of a rate-limited request.
type half struct {
	e  *Event
	at time.Time
}

// rateLimitHalf reports whether e is one of those two lines, and which.
func rateLimitHalf(e *Event) (is, hasHost bool) {
	switch {
	case e.Class == "ratelimit" && e.Status == 429:
		return true, false
	case e.Class == "host" && e.Status == 307: // no other request is logged as plain "host"
		return true, true
	}
	return false, false
}

func NewPipeline(cfg Config, geo *GeoDB, city *CityDB, st *Store) *Pipeline {
	tp := cfg.TrustedProxies
	if len(tp) == 0 {
		tp = cloudflareRanges
	}
	p := &Pipeline{geo: geo, city: city, store: st, trusted: parsePrefixes(tp), cf: parsePrefixes(cloudflareRanges),
		pending: map[string][]*sniffed{}, hostLogAt: map[string]int64{}, halves: map[string][]half{}}
	p.now.Store(newInForce(cfg))
	p.bans = NewBans(cfg, geo, p.trusted)
	return p
}

// inForce are the settings at a moment. The page can change them at any time,
// so whoever needs several of them takes one look.
type inForce struct {
	Config
	ignIP, ownIP []netip.Prefix
	ignHost      map[string]bool
}

func newInForce(c Config) *inForce {
	return &inForce{Config: c, ignIP: parsePrefixes(c.IgnoreIPs), ownIP: parsePrefixes(c.OwnIPs), ignHost: hostSet(c.IgnoreHosts)}
}

// config returns the settings in force.
func (p *Pipeline) config() Config { return p.now.Load().Config }

// Set puts other settings in force, but for those that are read only at the
// start: the folders, the proxies, and whether old log files are read.
func (p *Pipeline) Set(c Config) {
	was := p.config()
	c.LogDir, c.LogPrefix, c.DataDir, c.TrustedProxies, c.Backfill = was.LogDir, was.LogPrefix, was.DataDir, was.TrustedProxies, was.Backfill
	p.now.Store(newInForce(c))
	p.bans.Set(c)
}

// joinKey is the same for a sniffed request and its log line: both sides pass
// a path and query cut by splitURI.
func joinKey(host, method, path, query string) string {
	return host + "\x00" + method + "\x00" + path + "?" + query
}

// OnSniff is called for every request Zoraxy offers to the plugin.
func (p *Pipeline) OnSniff(s *sniffed) {
	var unlogged []*sniffed
	p.mu.Lock()
	p.Sniffs++
	p.LastSniff = s.at.UnixMilli()
	// When full, the oldest waiting request gives way. Dropping the new one
	// instead would let a visitor fill the table with requests that never get
	// a log line and so switch the headers off for everybody. The request that
	// gives way is still recorded: from its log line, only without headers, or
	// right now when its host writes no log lines.
	for p.npending >= pendingMax && len(p.queue) > 0 {
		old := p.queue[0]
		p.queue = p.queue[1:]
		if !old.done {
			p.unpend(old)
			if p.isCopy(old) {
				continue
			}
			p.Evicted++
			if !p.logs(old.host) {
				unlogged = append(unlogged, old)
			}
		}
	}
	s.key = joinKey(s.host, s.method, s.path, s.query)
	list := p.pending[s.key]
	for i := len(list) - 1; i >= 0 && s.sum != 0; i-- {
		// Not from another copy: a third tag's call belongs to the first one's,
		// and the next request of a program that repeats itself does not.
		if c := list[i]; c.sum == s.sum && !(c.copied && c.gap < copyGap) {
			if s.gap = s.at.Sub(c.at); s.gap < copyWait {
				s.copied = true
				p.Copies++
			}
			break
		}
	}
	p.pending[s.key] = append(list, s)
	p.queue = append(p.queue, s)
	p.npending++
	if len(p.queue) > 2*p.npending+1024 { // mostly joined entries: drop them
		keep := make([]*sniffed, 0, p.npending+1024)
		for _, q := range p.queue {
			if !q.done {
				keep = append(keep, q)
			}
		}
		p.queue = keep
	}
	p.Unlogged += uint64(len(unlogged))
	p.mu.Unlock()
	for _, old := range unlogged {
		p.finishUnlogged(old)
	}
}

// isCopy reports whether s, which got no log line, is another request offered
// a second time. The caller holds p.mu.
func (p *Pipeline) isCopy(s *sniffed) bool {
	return s.copied && (s.gap < copyGap || p.logs(s.host))
}

// finishUnlogged records a sniffed request that has no access log line.
func (p *Pipeline) finishUnlogged(s *sniffed) {
	e := &Event{T: s.at.UnixMilli(), Host: s.host, Port: s.hport, IP: s.zip, Method: s.method,
		UA: s.ua, Class: "unlogged"}
	e.Path, e.Query = s.path, s.query
	p.finish(e, s)
}

// logs reports whether host is known to write access log lines. The caller
// holds p.mu.
func (p *Pipeline) logs(host string) bool {
	_, ok := p.hostLogAt[host]
	return ok
}

// noteLog remembers that host wrote a log line at at. When the table is full,
// the tenth of it that logged longest ago gives way. Refusing the new host
// instead would let a visitor fill the table with made-up host names, and the
// requests of every real host not yet in it would then be given up after
// pendingWait and recorded twice. The caller holds p.mu.
func (p *Pipeline) noteLog(host string, at int64) {
	if !p.logs(host) && len(p.hostLogAt) >= maxLogHosts {
		times := make([]int64, 0, len(p.hostLogAt))
		for _, t := range p.hostLogAt {
			times = append(times, t)
		}
		slices.Sort(times)
		limit := times[len(times)/10]
		for h, t := range p.hostLogAt {
			if t <= limit {
				delete(p.hostLogAt, h)
			}
		}
	}
	p.hostLogAt[host] = at
}

// unpend takes s out of the pending table. The caller holds p.mu.
func (p *Pipeline) unpend(s *sniffed) {
	list := p.pending[s.key]
	for i, c := range list {
		if c == s {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(p.pending, s.key)
	} else {
		p.pending[s.key] = list
	}
	s.done = true
	p.npending--
}

// OnLogLine is called by the log tailer, in file order.
func (p *Pipeline) OnLogLine(e *Event, rawURI string) {
	p.mu.Lock()
	p.LogLines++
	p.LastLog = e.T
	if is, hasHost := rateLimitHalf(e); is {
		e, hold := p.pair(e, hasHost, rawURI)
		p.mu.Unlock()
		if !hold {
			p.finish(e, nil)
		}
		return
	}
	p.noteLog(e.Host, e.T)
	// The log has no request number, so the line takes the oldest waiting
	// request that fits it. Where everybody arrives through one proxy address,
	// equal requests of different visitors fit equally, and they do not always
	// end in the order they began: one with the line's user agent goes first.
	// Of those that are left, one that was taken for a copy goes last; if a
	// line needs it, it was none.
	var s *sniffed
	best := -1
	path, query := splitURI(rawURI)
	lt := time.UnixMilli(e.T)
	for _, c := range p.pending[joinKey(e.Host, e.Method, path, query)] {
		if c.at.After(lt.Add(3 * time.Second)) {
			continue
		}
		if e.IP != "" && c.zip != "" && e.IP != c.zip {
			continue
		}
		fits := 0
		if c.ua == e.UA {
			fits = 2
		}
		if !c.copied {
			fits++
		}
		if fits > best {
			s, best = c, fits
		}
		if best == 3 {
			break
		}
	}
	if s != nil {
		p.unpend(s)
		p.Joined++
		if s.copied {
			p.Copies--
		}
	}
	p.mu.Unlock()
	p.finish(e, s)
}

// pair joins the two log lines of a rate-limited request into one event: the
// refusal, with the host taken from the other line. The first line to arrive
// waits (hold is true); when the second arrives the joined event is returned.
// A line whose partner never comes is recorded as it is, by SweepHalves. The
// caller holds p.mu.
func (p *Pipeline) pair(e *Event, hasHost bool, rawURI string) (out *Event, hold bool) {
	key := e.IP + "\x00" + e.Method + "\x00" + rawURI
	if q := p.halves[key]; len(q) > 0 {
		if _, otherHasHost := rateLimitHalf(q[0].e); otherHasHost != hasHost {
			other := q[0].e
			if len(q) == 1 {
				delete(p.halves, key)
			} else {
				p.halves[key] = q[1:]
			}
			p.nhalves--
			refusal, hosted := e, other
			if hasHost {
				refusal, hosted = other, e
			}
			refusal.Host, refusal.Port = hosted.Host, hosted.Port
			return refusal, false
		}
	}
	if p.nhalves >= halvesMax {
		return e, false
	}
	p.halves[key] = append(p.halves[key], half{e, time.Now()})
	p.nhalves++
	return nil, true
}

// SweepHalves records the rate-limit lines that waited long enough for their
// partner, or all of them.
func (p *Pipeline) SweepHalves(now time.Time, all bool) {
	var out []*Event
	p.mu.Lock()
	for key, q := range p.halves {
		n := 0
		for n < len(q) && (all || now.Sub(q[n].at) > halfWait) {
			out = append(out, q[n].e)
			n++
		}
		if n == len(q) {
			delete(p.halves, key)
		} else if n > 0 {
			p.halves[key] = q[n:]
		}
	}
	p.nhalves -= len(out)
	p.mu.Unlock()
	for _, e := range out {
		p.finish(e, nil)
	}
}

// Sweep emits sniffed requests that never got an access log line (logging
// switched off for that host, or a connection that is still open).
func (p *Pipeline) Sweep(now time.Time) { p.sweep(now, false) }

// SweepUnlogged is the sweep at shutdown. The requests still waiting on a
// host that writes no log lines are recorded now, since nothing else ever
// would: a restart would lose the last pendingWait of them. Those of a host
// that does log are left to their line, which is read after the restart.
func (p *Pipeline) SweepUnlogged() { p.sweep(time.Now(), true) }

func (p *Pipeline) sweep(now time.Time, last bool) {
	var old []*sniffed
	copies := 0
	p.mu.Lock()
	nowMs := now.UnixMilli()
	for h, at := range p.hostLogAt { // hosts that stopped logging make room for new ones
		if nowMs-at > dayMs {
			delete(p.hostLogAt, h)
		}
	}
	for key, list := range p.pending {
		keep := list[:0]
		for _, s := range list {
			wait := pendingWait
			isCopy := p.isCopy(s)
			if isCopy {
				wait = copyWait
			} else if p.logs(s.host) {
				wait = pendingWaitLogged
			} else if last {
				wait = -1
			}
			switch {
			case now.Sub(s.at) <= wait:
				keep = append(keep, s)
			case isCopy:
				s.done = true
				copies++
			default:
				s.done = true
				old = append(old, s)
				if s.copied {
					p.Copies--
				}
			}
		}
		for i := len(keep); i < len(list); i++ {
			list[i] = nil // let go of what moved out
		}
		if len(keep) == 0 {
			delete(p.pending, key)
		} else {
			p.pending[key] = keep
		}
	}
	p.npending -= len(old) + copies
	p.Unlogged += uint64(len(old))
	p.mu.Unlock()
	for _, s := range old {
		p.finishUnlogged(s)
	}
}

func (p *Pipeline) finish(e *Event, s *sniffed) {
	now := p.now.Load()
	if s != nil {
		if e.Src == "log" {
			e.Src = "both"
		} else {
			e.Src = "sniff"
		}
		p.applySniff(e, s)
	} else if inPrefixes(p.trusted, e.IP) {
		// Zoraxy logged the proxy's address and no headers are available.
		e.Via = viaHidden
	}
	if strings.HasPrefix(e.Via, "proxy (") {
		p.mu.Lock()
		if e.Via == viaUntrusted {
			p.Untrusted++
		} else {
			p.Hidden++
		}
		p.mu.Unlock()
	}
	if now.ignHost[e.Host] || (len(now.ignIP) > 0 && inPrefixes(now.ignIP, e.IP)) {
		p.mu.Lock()
		p.Ignored++
		p.mu.Unlock()
		return
	}
	if s != nil {
		p.answered(e, s)
		if r, _ := findProbe(s.path, s.query, s.ua); r != nil {
			e.Excuse = s.excuse(r, e.IP, e.Via)
		}
	}
	if !strings.HasPrefix(e.Via, "proxy (") {
		// e.CC holds Cloudflare's opinion here, when the request came through
		// Cloudflare. The plugin's own database decides, so that one address has
		// one country however it arrived; Cloudflare's answer fills the gaps.
		if db := p.geo.Country(e.IP); db != "" && (e.CC == "" || !now.CloudflareCountry) {
			e.CC = db
		}
		// The city is kept only when both databases agree on the country, so a
		// city never appears under another country's flag.
		if loc, ok := p.city.Lookup(e.IP); ok && e.CC != "" && loc.CC == e.CC {
			e.City, e.Reg, e.Lat, e.Lon = loc.City, loc.Region, loc.Lat, loc.Lon
		}
	}
	u := parseUA(e.UA)
	e.Dev, e.OS, e.Br, e.Bot = u.Dev, u.OS, u.Br, u.Bot
	query := e.Query
	if now.StoreQuery {
		e.Query = maskQuery(query)
	} else {
		e.Query = ""
	}
	if e.Query != query { // the last moment to see what the whole of it says
		before, _ := findProbe(e.Path, query, e.UA)
		if after, _ := findProbe(e.Path, e.Query, e.UA); after != before {
			if e.Probe = noProbe; before != nil {
				e.Probe = before.id
			}
		}
	}
	if now.MaskIPs {
		e.Own = len(now.ownIP) > 0 && inPrefixes(now.ownIP, e.IP)
		e.IP = maskIP(e.IP)
		e.Peer = maskIP(e.Peer)
		e.SPort = 0 // with the time, a source port can single out one device behind the prefix
	}
	p.store.Add(e)
}

// client names the visitor of a request and how they came.
func (p *Pipeline) client(s *sniffed) (ip, via string) {
	// The client is worked out here, from the address that connected and the
	// plugin's own list of trusted proxies. Zoraxy's opinion (s.zip) is not
	// used: with its "trust proxy headers" option it takes the first of
	// several headers, and a visitor can send one that the proxy in front
	// passes on untouched. A forwarding header is believed only when the
	// connection itself came from a trusted proxy, and only the header that
	// proxy is known to set.
	if ip = s.peer; ip == "" {
		ip = s.zip
	}
	peerTrusted, peerCF := p.peer(s)
	switch {
	case peerCF:
		via = "cloudflare"
	case peerTrusted:
		via = "proxy"
	case s.zip != "" && s.zip != ip:
		// Zoraxy trusts this proxy and the plugin was not told to.
		via = viaUntrusted
	default:
		via = "direct"
	}
	if peerTrusted {
		if a, err := netip.ParseAddr(strings.TrimSpace(s.cfIP)); err == nil && peerCF {
			ip = a.Unmap().String()
		} else if x := p.forwardedClient(s.xff); x != "" {
			ip = x
		} else {
			// The proxy did not say who the visitor is, or not readably. Its
			// own address is all there is, as for a line seen only in the log.
			via = viaHidden
		}
	}
	return ip, via
}

// peer says whether the connection came from a trusted proxy, and whether that
// was Cloudflare.
func (p *Pipeline) peer(s *sniffed) (trusted, cloudflare bool) {
	trusted = inPrefixes(p.trusted, s.peer)
	return trusted, trusted && s.cfRay != "" && inPrefixes(p.cf, s.peer)
}

func (p *Pipeline) applySniff(e *Event, s *sniffed) {
	e.Proto, e.SPort = s.proto, s.sport
	if e.UA == "" {
		e.UA = s.ua
	}
	e.IP, e.Via = p.client(s)
	if e.IP != s.peer {
		e.Peer = s.peer
	}
	peerTrusted, peerCF := p.peer(s)
	if peerCF {
		cc := strings.ToUpper(strings.TrimSpace(s.cfCC))
		if len(cc) == 2 && cc != "XX" && cc != "T1" && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
			e.CC = cc
		}
		if i := strings.LastIndexByte(s.cfRay, '-'); i > 0 && len(s.cfRay)-i == 4 {
			if edge := s.cfRay[i+1:]; isAlpha(edge) {
				e.Edge = strings.ToUpper(edge)
			}
		}
	}
	if peerTrusted {
		cfVisitor := ""
		if peerCF { // a CF-* header is Cloudflare's to set, like the others above
			cfVisitor = s.cfVisitor
		}
		switch {
		case strings.Contains(cfVisitor, `"scheme":"https"`), strings.EqualFold(s.xfProto, "https"):
			e.Sch = "https"
		case strings.Contains(cfVisitor, `"scheme":"http"`), strings.EqualFold(s.xfProto, "http"):
			e.Sch = "http"
		}
	}
	if e.Port == 0 {
		e.Port = s.hport
	}
	if e.Port == 0 {
		switch e.Sch {
		case "https":
			e.Port = 443
		case "http":
			e.Port = 80
		}
	}
	if s.lang != "" {
		l := s.lang
		if i := strings.IndexAny(l, ",;"); i >= 0 {
			l = l[:i]
		}
		l = strings.ToLower(strings.TrimSpace(l))
		if len(l) >= 1 && len(l) <= 12 && isLangTag(l) {
			e.Lang = l
		}
	}
	if s.referer != "" {
		if u, err := url.Parse(s.referer); err == nil && u.Host != "" {
			e.Ref = clip(strings.ToLower(u.Hostname()), 255)
			e.RefP = clip(u.EscapedPath(), 255) // the referrer's query string is dropped
		}
	}
}

// Via values for a request whose visitor is not known. They start with
// "proxy (", which is how the rest of the code recognises them.
const (
	viaHidden    = "proxy (client hidden)"
	viaUntrusted = "proxy (not in trusted_proxies)"
)

// hopAddr reads one entry of X-Forwarded-For: an address, which some proxies
// write with the port (192.0.2.1:4711, [2001:db8::1]:4711).
func hopAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// forwardedClient names the visitor from the end of an X-Forwarded-For list,
// or returns "" when the list does not say. Each entry was added by the hop
// to its right, so from the right every entry is true for as long as the one
// before it was a trusted proxy: the visitor is the first that is not one. A
// list of trusted addresses only (a visitor inside a trusted range) names its
// first; an entry that cannot be read ends the search.
func (p *Pipeline) forwardedClient(xff string) string {
	if xff == "" {
		return ""
	}
	parts := strings.Split(xff, ",")
	first := ""
	for i := len(parts) - 1; i >= 0; i-- {
		a, ok := hopAddr(parts[i])
		if !ok {
			return ""
		}
		first = a.String()
		if !inPrefixes(p.trusted, first) {
			return first
		}
	}
	return first
}

func isAlpha(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return s != ""
}

func isLangTag(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '*') {
			return false
		}
	}
	return true
}

func maskIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	bits := 24
	if a.Is6() && !a.Is4In6() {
		bits = 48
	}
	if p, err := a.Unmap().Prefix(bits); err == nil {
		return p.Addr().String() + "/" + strconv.Itoa(bits)
	}
	return ip
}

// BadSniff counts a sniff call whose payload could not be read.
func (p *Pipeline) BadSniff() {
	p.mu.Lock()
	p.BadSniffs++
	p.mu.Unlock()
}

func (p *Pipeline) Counters() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return map[string]any{"log_lines": p.LogLines, "sniffs": p.Sniffs, "joined": p.Joined,
		"unlogged": p.Unlogged, "hidden_client": p.Hidden, "ignored": p.Ignored, "evicted": p.Evicted, "bad_sniffs": p.BadSniffs,
		"copies": p.Copies, "pending": p.npending, "last_log": p.LastLog, "last_sniff": p.LastSniff, "untrusted_proxy": p.Untrusted}
}
