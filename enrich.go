package main

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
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

func parsePrefixes(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else if s != "" {
			logf("config: %q is not an address or CIDR, ignored", s)
		}
	}
	return out
}

func inPrefixes(list []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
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
	zip, peer                             string // Zoraxy's client IP, connecting address
	sport                                 int
	host, method, path, query, ua, proto  string
	key                                   string // its place in Pipeline.pending
	done                                  bool   // no longer pending
	hport                                 int
	referer, lang, cfIP, cfCC, cfRay, xff string
	xfProto, cfVisitor                    string
}

// hdr returns one header value. name is in canonical form, which is what
// Zoraxy sends; the slow search covers anything else.
func hdr(h map[string][]string, name string) string {
	if v := h[name]; len(v) > 0 {
		return clip(v[0], maxField)
	}
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return clip(v[0], maxField)
		}
	}
	return ""
}

func decodeSniff(body []byte) (*sniffed, error) {
	var p sniffPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	s := &sniffed{at: time.Now(), method: strings.ToUpper(clip(p.Method, maxMethod)),
		proto: clip(p.Proto, 12), ua: hdr(p.Header, "User-Agent")}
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
	s.referer = hdr(p.Header, "Referer")
	s.lang = hdr(p.Header, "Accept-Language")
	s.cfIP = hdr(p.Header, "Cf-Connecting-Ip")
	s.cfCC = hdr(p.Header, "Cf-Ipcountry")
	s.cfRay = hdr(p.Header, "Cf-Ray")
	s.xff = hdr(p.Header, "X-Forwarded-For")
	s.xfProto = hdr(p.Header, "X-Forwarded-Proto")
	s.cfVisitor = hdr(p.Header, "Cf-Visitor")
	return s, nil
}

// Pipeline joins sniffed requests with access log lines and stores the result.
type Pipeline struct {
	cfg     Config
	geo     *GeoDB
	city    *CityDB // nil-safe
	store   *Store
	trusted []netip.Prefix
	cf      []netip.Prefix // Cloudflare's own ranges: only these may set CF-* headers
	ignIP   []netip.Prefix
	ignHost map[string]bool

	mu        sync.Mutex
	pending   map[string][]*sniffed
	npending  int
	queue     []*sniffed       // every sniff in arrival order, for eviction; joined ones are marked done
	hostLogAt map[string]int64 // host -> time of its last access log line

	// counters for the status page
	LogLines, Sniffs, Joined, Unlogged, Hidden, Ignored, Evicted, BadSniffs uint64
	LastLog, LastSniff                                                      int64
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
)

func NewPipeline(cfg Config, geo *GeoDB, city *CityDB, st *Store) *Pipeline {
	tp := cfg.TrustedProxies
	if len(tp) == 0 {
		tp = cloudflareRanges
	}
	p := &Pipeline{cfg: cfg, geo: geo, city: city, store: st, trusted: parsePrefixes(tp), cf: parsePrefixes(cloudflareRanges),
		ignIP: parsePrefixes(cfg.IgnoreIPs), ignHost: map[string]bool{}, pending: map[string][]*sniffed{},
		hostLogAt: map[string]int64{}}
	for _, h := range cfg.IgnoreHosts {
		p.ignHost[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return p
}

// joinKey is the same for a sniffed request and its log line: both sides pass
// a path and query cut by splitURI.
func joinKey(host, method, path, query string) string {
	return host + "\x00" + method + "\x00" + path + "?" + query
}

// OnSniff is called for every request Zoraxy offers to the plugin.
func (p *Pipeline) OnSniff(s *sniffed) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Sniffs++
	p.LastSniff = s.at.UnixMilli()
	// When full, the oldest waiting request gives way. Dropping the new one
	// instead would let a visitor fill the table with requests that never get
	// a log line and so switch the headers off for everybody. The request that
	// gives way is still recorded from its log line, only without headers.
	for p.npending >= pendingMax && len(p.queue) > 0 {
		old := p.queue[0]
		p.queue = p.queue[1:]
		if !old.done {
			p.unpend(old)
			p.Evicted++
		}
	}
	s.key = joinKey(s.host, s.method, s.path, s.query)
	p.pending[s.key] = append(p.pending[s.key], s)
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
	if len(p.hostLogAt) < maxLogHosts || p.hostLogAt[e.Host] != 0 {
		p.hostLogAt[e.Host] = e.T
	}
	var s *sniffed
	path, query := splitURI(rawURI)
	lt := time.UnixMilli(e.T)
	for _, c := range p.pending[joinKey(e.Host, e.Method, path, query)] {
		if c.at.After(lt.Add(3 * time.Second)) {
			continue
		}
		if e.IP != "" && c.zip != "" && e.IP != c.zip {
			continue
		}
		s = c
		break
	}
	if s != nil {
		p.unpend(s)
		p.Joined++
	}
	p.mu.Unlock()
	p.finish(e, s)
}

// Sweep emits sniffed requests that never got an access log line (logging
// switched off for that host, or a connection that is still open).
func (p *Pipeline) Sweep(now time.Time) {
	var old []*sniffed
	p.mu.Lock()
	nowMs := now.UnixMilli()
	for h, at := range p.hostLogAt { // hosts that stopped logging make room for new ones
		if nowMs-at > dayMs {
			delete(p.hostLogAt, h)
		}
	}
	for _, list := range p.pending {
		for _, s := range list {
			wait := pendingWait
			if p.hostLogAt[s.host] != 0 {
				wait = pendingWaitLogged
			}
			if now.Sub(s.at) > wait {
				old = append(old, s)
			}
		}
	}
	for _, s := range old {
		p.unpend(s)
	}
	p.Unlogged += uint64(len(old))
	p.mu.Unlock()
	for _, s := range old {
		e := &Event{T: s.at.UnixMilli(), Host: s.host, Port: s.hport, IP: s.zip, Method: s.method,
			UA: s.ua, Class: "unlogged"}
		e.Path, e.Query = s.path, s.query
		p.finish(e, s)
	}
}

func (p *Pipeline) finish(e *Event, s *sniffed) {
	if s != nil {
		if e.Src == "log" {
			e.Src = "both"
		} else {
			e.Src = "sniff"
		}
		p.applySniff(e, s)
	} else if inPrefixes(p.trusted, e.IP) {
		// Zoraxy logged the proxy's address and no headers are available.
		e.Via = "proxy (client hidden)"
		p.mu.Lock()
		p.Hidden++
		p.mu.Unlock()
	}
	if p.ignHost[e.Host] || (len(p.ignIP) > 0 && inPrefixes(p.ignIP, e.IP)) {
		p.mu.Lock()
		p.Ignored++
		p.mu.Unlock()
		return
	}
	if !strings.HasPrefix(e.Via, "proxy (") {
		// e.CC holds Cloudflare's opinion here, when the request came through
		// Cloudflare. The plugin's own database decides, so that one address has
		// one country however it arrived; Cloudflare's answer fills the gaps.
		if db := p.geo.Country(e.IP); db != "" && (e.CC == "" || !p.cfg.CloudflareCountry) {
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
	if p.cfg.StoreQuery {
		e.Query = maskQuery(e.Query)
	} else {
		e.Query = ""
	}
	if p.cfg.MaskIPs {
		e.IP = maskIP(e.IP)
		e.Peer = maskIP(e.Peer)
	}
	p.store.Add(e)
}

func (p *Pipeline) applySniff(e *Event, s *sniffed) {
	e.Proto, e.SPort = s.proto, s.sport
	if e.UA == "" {
		e.UA = s.ua
	}
	peerTrusted := inPrefixes(p.trusted, s.peer)
	peerCF := peerTrusted && s.cfRay != "" && inPrefixes(p.cf, s.peer)
	ip := s.zip
	switch {
	case !peerTrusted:
		e.Via = "direct"
	case peerCF:
		e.Via = "cloudflare"
	default:
		e.Via = "proxy"
	}
	// Forwarding headers are believed only when the connection itself came
	// from a trusted proxy; anyone else can forge them.
	if peerTrusted && inPrefixes(p.trusted, ip) {
		if a, err := netip.ParseAddr(strings.TrimSpace(s.cfIP)); err == nil && peerCF {
			ip = a.Unmap().String()
		} else if x := p.rightmostUntrusted(s.xff); x != "" {
			ip = x
		}
	}
	if ip != s.peer {
		e.Peer = s.peer
	}
	e.IP = ip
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
		switch {
		case strings.Contains(s.cfVisitor, `"scheme":"https"`), strings.EqualFold(s.xfProto, "https"):
			e.Sch = "https"
		case strings.Contains(s.cfVisitor, `"scheme":"http"`), strings.EqualFold(s.xfProto, "http"):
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

func (p *Pipeline) rightmostUntrusted(xff string) string {
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return ""
		}
		if s := a.Unmap().String(); !inPrefixes(p.trusted, s) {
			return s
		}
	}
	return ""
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
		"pending": p.npending, "last_log": p.LastLog, "last_sniff": p.LastSniff}
}
