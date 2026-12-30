package main

// Event is one request seen by Zoraxy. JSON keys are short because one line
// is stored per request.
type Event struct {
	Seq    uint64  `json:"-"`
	T      int64   `json:"t"`             // unix milliseconds
	Host   string  `json:"h"`             // requested hostname (origin)
	IP     string  `json:"ip"`            // client address
	CC     string  `json:"cc,omitempty"`  // ISO country, "LAN" for private addresses
	City   string  `json:"ci,omitempty"`  // city, when a city database is loaded
	Reg    string  `json:"rg,omitempty"`  // state / region of the city
	Lat    float64 `json:"la,omitempty"`  // approximate position of the city
	Lon    float64 `json:"lo,omitempty"`  //
	Method string  `json:"m"`             //
	Path   string  `json:"p"`             //
	Query  string  `json:"q,omitempty"`   // sensitive values masked
	Status int     `json:"s"`             // 0 = no access log line seen
	Class  string  `json:"c,omitempty"`   // Zoraxy router class (host, blacklist, ...)
	UA     string  `json:"ua,omitempty"`  //
	Dev    string  `json:"d,omitempty"`   // desktop, mobile, tablet, tv, bot, unknown
	OS     string  `json:"os,omitempty"`  //
	Br     string  `json:"br,omitempty"`  // browser or client software
	Bot    string  `json:"bot,omitempty"` // bot / tool name
	// Fields below need the sniff hook (the plugin assigned to the host's tag).
	Ref   string `json:"ref,omitempty"`   // referrer host
	RefP  string `json:"refp,omitempty"`  // referrer path
	Proto string `json:"pr,omitempty"`    // HTTP/1.1, HTTP/2.0
	Sch   string `json:"sch,omitempty"`   // scheme the visitor used, when a proxy reports it
	Port  int    `json:"port,omitempty"`  // destination port
	SPort int    `json:"sport,omitempty"` // source port of the connection to Zoraxy
	Peer  string `json:"peer,omitempty"`  // address that connected to Zoraxy, when not the client
	Via   string `json:"via,omitempty"`   // cloudflare, proxy, direct
	Edge  string `json:"edge,omitempty"`  // Cloudflare data centre
	Lang  string `json:"lang,omitempty"`  // first Accept-Language tag
	Src   string `json:"src,omitempty"`   // log, sniff, both
	Odd   bool   `json:"odd,omitempty"`   // log line was ambiguous (URI with spaces): method, path and user agent are uncertain
	// Kept for the Suspicious view, only when the rest of the line no longer shows it.
	Probe string `json:"pb,omitempty"`  // pattern (probeRule.id) that the query fitted before it was left out or masked
	Own   bool   `json:"own,omitempty"` // the address was in own_ips before it was masked
	// Why a probe did not count for a ban, see sniffed.excuse; "" for one that did, and for all requests before 2.3.0.
	Excuse string `json:"ex,omitempty"`
}

// blockedClasses are requests Zoraxy rejected by its own rules.
var blockedClasses = map[string]bool{
	"blacklist": true, "whitelist": true, "ratelimit": true, "exploit-blocked": true,
	"captcha-required": true, "mtls-blocked": true, "plugin-deny": true,
	"vdir-block": true, "root-no_resp": true, "root-teapot": true,
}

func (e *Event) Blocked() bool {
	c := e.Class
	if len(c) > 11 && c[:11] == "plugin-deny" {
		c = "plugin-deny"
	}
	return blockedClasses[c]
}

// Banned reports whether this plugin refused the request (see ban.go).
func (e *Event) Banned() bool { return e.Class == bannedClass }

// outcome index: 0 served, 1 client error, 2 server error, 3 blocked
func (e *Event) Outcome() int {
	switch {
	case e.Blocked():
		return 3
	case e.Status >= 500:
		return 2
	case e.Status >= 400:
		return 1
	}
	return 0
}
