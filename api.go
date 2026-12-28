package main

import (
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed ui
var uiFS embed.FS

const uiPath = "/ui"

func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		// Everything shown comes from request data an attacker controls, so the
		// page may run only its own script files and load nothing from elsewhere.
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// static lets the browser keep the page's own files (the map outlines are the
// big one) and ask only whether they changed. The tag is a hash of all of
// them, so it changes exactly when a file does; the file server answers the
// "has it changed" question itself.
func static(files fs.FS, h http.Handler) http.Handler {
	sum := sha256.New()
	fs.WalkDir(files, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, err := fs.ReadFile(files, p); err == nil {
				io.WriteString(sum, p)
				sum.Write(b)
			}
		}
		return nil
	})
	etag := `"` + hex.EncodeToString(sum.Sum(nil)[:8]) + `"`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		h.ServeHTTP(w, r)
	})
}

// ownHost refuses a request that names this server's port under a host name.
// Through Zoraxy the page arrives under Zoraxy's own address and port, and
// directly it is 127.0.0.1; a name with this port is a foreign web page that
// had its name pointed at this machine to read the dashboard (DNS rebinding).
func (a *App) ownHost(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, port, err := net.SplitHostPort(r.Host); err == nil && a.port != 0 && port == strconv.Itoa(a.port) &&
			net.ParseIP(host) == nil && !strings.EqualFold(host, "localhost") {
			http.Error(w, "unknown host", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// ownPage refuses a call that the browser says another site's page makes.
// Such a page cannot read the answer, but it could still keep the plugin
// busy counting, or hold the one export, from a browser on the proxy host.
// The dashboard's own calls are "same-origin"; an address typed by hand is
// "none"; a program, or an old browser, sends no such header.
func ownPage(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
			http.Error(w, "not from the dashboard", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func getOnly(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fn(w, r)
	}
}

// acceptsGzip reads an Accept-Encoding header: gzip must be listed, and not
// as refused ("gzip;q=0").
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		name, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if q, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(params)), "q="); ok {
			if v, err := strconv.ParseFloat(strings.TrimSpace(q), 64); err == nil && v <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

// writeJSON compresses when the browser accepts it: the dashboard asks for a
// summary every few seconds, all day.
func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !acceptsGzip(r.Header.Get("Accept-Encoding")) {
		json.NewEncoder(w).Encode(v)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Vary", "Accept-Encoding")
	zw, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	json.NewEncoder(zw).Encode(v)
	zw.Close()
}

// window is a period to show: from and to (ms, to not included, cut at
// now), the length of a bar and where bars start (see Store.Query). end is
// where the period ends, even if that is still to come. A bar starting at
// fold, if set, is added to the one before it.
type window struct{ from, to, end, bucket, offset, fold int64 }

// A period's numbers are final this long after it ends: a request seen only
// through the hook, on a host that writes no log line, is recorded pendingWait
// later, at the next sweep. A long download, stream or websocket is recorded
// when it ends, which can be later still; that is not waited for.
const settleMs = int64((pendingWait + sweepEvery + 5*time.Second) / time.Millisecond)

const (
	maxShift     = 400     // periods one may page back
	maxTZ        = 14 * 60 // minutes; the widest real UTC offset
	mapCountries = 300     // countries sent for the map, whatever "top" is
	mapCities    = 200     // cities sent for the map; the page draws this many dots
	maxExport    = 1000000 // rows in one CSV export
	// Bytes of one sniff payload. Zoraxy accepts about 1 MB of headers and
	// sends them as JSON, where one byte can become six ("<" is written
	// \u003c): a smaller limit lets a visitor grow a header until the call is
	// refused, and so be recorded without headers.
	maxSniff   = 8 << 20
	csvLatCol  = 7
	csvLonCol  = 8
	defaultTop = 10
	expandTop  = 200 // rows of a card the viewer opened
	apiTimeout = 60 * time.Second
	// An export whose reader takes nothing for this long is given up, so that
	// it does not hold the one export for ever.
	exportStall = 2 * time.Minute
)

var ranges = map[string]struct{ span, bucket int64 }{
	"30m": {30 * 60000, 60000},
	"1h":  {60 * 60000, 60000},
	"24h": {24 * hourMs, hourMs},
	"7d":  {7 * dayMs, hourMs},
	"30d": {30 * dayMs, dayMs},
}

// A period chosen by its start and end (a bar of the chart, a date range) is
// at most maxCustom long (31 days, and the hour a clock change can add), so
// it fits in the hourly aggregates kept in memory. Its bars are as long as
// the first entry here that its length fits in.
const maxCustom = 31*dayMs + hourMs

var customBuckets = []struct{ upTo, bucket int64 }{
	{2 * 60000, 1000},          // up to 2 minutes: seconds
	{10 * 60000, 10000},        // up to 10 minutes: 10 seconds
	{2 * hourMs, 60000},        // up to 2 hours: minutes
	{12 * hourMs, 5 * 60000},   // up to 12 hours: 5 minutes
	{8*dayMs + hourMs, hourMs}, // up to 8 days (and a clock change's hour): hours
	{maxCustom, dayMs},         // longer: days
}

// customWindow reads ?from=&to= (milliseconds since 1970, to not included).
// ok is false when one is missing or not a number, or to is not after from.
// The bars are chosen by the length asked for, so a day that has only begun
// is still shown by hours. A period still to come is empty.
//
// Bars start at from, except hourly ones: those are UTC hours, as in Day and
// Week, and the period is moved to whole hours (in a time zone on a half hour
// a day then runs from 00:30 to 00:30), so that each bar holds what its label
// says whether or not a filter is set. Daily bars run from from, like Month,
// and are counted in whole UTC hours when there is no filter.
func customWindow(q url.Values, now int64) (window, bool) {
	from, err1 := strconv.ParseInt(q.Get("from"), 10, 64)
	to, err2 := strconv.ParseInt(q.Get("to"), 10, 64)
	if err1 != nil || err2 != nil || from < 0 || to <= from {
		return window{}, false
	}
	if to-from > maxCustom { // its last maxCustom
		from = to - maxCustom
	}
	if lim := now + maxCustom; from > lim { // far in the future: empty either way, and kept clear of the int64 limit
		from, to = lim, lim+(to-from)
	}
	w := window{from: from, to: to}
	for _, b := range customBuckets {
		if w.bucket = b.bucket; to-from <= b.upTo {
			break
		}
	}
	switch {
	case w.bucket == hourMs:
		w.from, w.to = hourUp(w.from), hourUp(w.to)
	case w.bucket == dayMs:
		w.offset = (dayMs - from%dayMs) % dayMs
		// Across a clock change a range of whole days is an hour longer than
		// its days. That hour goes into the last day, not a bar of its own.
		if rem := (to - from) % dayMs; rem != 0 && rem <= hourMs {
			w.fold = to - rem
		}
	default:
		w.offset = (w.bucket - from%w.bucket) % w.bucket
	}
	w.end = w.to
	if w.to > now {
		w.to = now + 1
	}
	if w.to < w.from { // still to come
		w.to = w.from
	}
	return w, true
}

// parseWindow turns ?range=&shift=&tz= into a time window. shift moves the
// window back by whole periods; tz is the viewer's offset in minutes east of UTC.
// ?from=&to= choose the period directly instead (see customWindow); the name
// is empty when they make no sense.
func parseWindow(r *http.Request, now time.Time) (window, string) {
	q := r.URL.Query()
	if q.Has("from") || q.Has("to") {
		if w, ok := customWindow(q, now.UnixMilli()); ok {
			return w, "custom"
		}
		return window{}, ""
	}
	name := q.Get("range")
	rg, ok := ranges[name]
	if !ok {
		name, rg = "30m", ranges["30m"]
	}
	shift, _ := strconv.ParseInt(q.Get("shift"), 10, 64)
	if shift < 0 || shift > maxShift {
		shift = 0
	}
	tz, _ := strconv.ParseInt(q.Get("tz"), 10, 64)
	if tz < -maxTZ || tz > maxTZ {
		tz = 0
	}
	w := window{bucket: rg.bucket}
	if rg.bucket == dayMs { // only daily buckets follow the viewer's time zone
		w.offset = tz * 60000
	}
	n := now.UnixMilli()
	step := rg.bucket
	if step > hourMs {
		step = hourMs // long windows start on the hour so hourly aggregates can be used
	}
	end := n - n%step + step // end of the current minute / hour
	if rg.bucket == dayMs {  // end of the viewer's current day
		end = (n+w.offset)/dayMs*dayMs + dayMs - w.offset
	}
	w.to = end - shift*rg.span
	w.from = w.to - rg.span
	w.end = w.to
	if shift == 0 && w.to > n {
		w.to = n + 1
	}
	return w, name
}

func parseFilter(r *http.Request) *Filter {
	f := &Filter{Eq: map[string]string{}}
	q := r.URL.Query()
	for k, v := range q {
		if d := strings.TrimPrefix(k, "f."); d != k && len(v) > 0 {
			if _, ok := dims[d]; ok {
				f.Eq[d] = clip(v[0], maxKey) // no value is longer
			}
		}
	}
	f.Q = strings.ToLower(strings.TrimSpace(clip(q.Get("q"), 200)))
	return f
}

type kv struct {
	K string `json:"k"`
	N int    `json:"n"`
}

func topN(m map[string]int, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].K < out[j].K
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// badWindow answers a request whose from and to make no sense.
func badWindow(w http.ResponseWriter, name string) bool {
	if name == "" {
		http.Error(w, "from and to must be milliseconds since 1970, from before to", http.StatusBadRequest)
		return true
	}
	return false
}

func (a *App) handleSummary(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	win, name := parseWindow(r, now)
	if badWindow(w, name) {
		return
	}
	f := parseFilter(r)
	top, _ := strconv.Atoi(r.URL.Query().Get("top"))
	if top < 1 || top > 1000 {
		top = defaultTop
	}
	res := a.store.Query(r.Context(), win.from, win.to, win.bucket, win.offset, f)
	type dimOut struct {
		Distinct int  `json:"distinct"`
		Top      []kv `json:"top"`
	}
	only := r.URL.Query().Get("dim")
	expand := map[string]bool{} // cards the viewer opened get more rows
	for _, d := range strings.Split(r.URL.Query().Get("expand"), ",") {
		expand[d] = true
	}
	dm := map[string]dimOut{}
	for d, m := range res.Agg.Dims {
		if only != "" && d != only {
			continue
		}
		n := top
		if expand[d] && n < expandTop {
			n = expandTop
		}
		if d == "cc" && n < mapCountries { // the map needs every country
			n = mapCountries
		}
		if d == "city" && n < mapCities { // and the busiest cities
			n = mapCities
		}
		dm[d] = dimOut{len(m), topN(m, n)}
	}
	locs := map[string][2]float64{} // where the listed cities are
	for _, c := range dm["city"].Top {
		if l, ok := a.store.locs.get(c.K); ok {
			locs[c.K] = l
		}
	}
	if p := res.Series[win.fold]; win.fold > 0 && p != nil { // into the bar before it
		q := res.Series[win.fold-win.bucket]
		if q == nil {
			q = new([4]int)
			res.Series[win.fold-win.bucket] = q
		}
		for i := range p {
			q[i] += p[i]
		}
	}
	series := [][5]int64{} // [] for a period still to come, not null
	first := (win.from+win.offset)/win.bucket*win.bucket - win.offset
	for t := first; t < win.to && (win.fold == 0 || t < win.fold); t += win.bucket {
		row := [5]int64{t}
		if p := res.Series[t]; p != nil {
			for i, v := range p {
				row[i+1] = int64(v)
			}
		}
		series = append(series, row)
	}
	n := now.UnixMilli()
	end := win.end // as counted: see Store.Query
	if f.Empty() && win.bucket >= hourMs {
		end = hourUp(end)
	}
	ips5, req1 := a.store.Active(n, f)
	_, capped := res.Agg.Dims["ip"][otherLabel] // more addresses than are counted one by one
	writeJSON(w, r, map[string]any{
		"range": name, "from": win.from, "to": win.to, "bucket": win.bucket, "now": n, "final": n >= end+settleMs,
		"total": res.Agg.Total, "out": res.Agg.Out, "bots": res.Agg.Bots,
		"unique_ips": uniques(res.Agg.Dims["ip"]), "unique_ips_capped": capped, "active_ips_5m": ips5, "req_last_min": req1,
		"series": series, "dims": dm, "city_loc": locs,
	})
}

// A ban: so many probes, within so many minutes, for so many hours. No longer
// than probeMemory, for that is how long ordinary requests are kept after a
// probe, and the preview needs them.
type banLimit struct{ usual, max int }

var banN, banMin, banH = banLimit{3, 20}, banLimit{10, 60}, banLimit{24, int(probeMemory / hourMs)}

// read returns the number of a query, or without a good one that of config.json.
func (l banLimit) read(s string, set int) int {
	if n, err := strconv.Atoi(s); err == nil && l.bad("", n) == "" {
		return n
	}
	return set
}

func (l banLimit) bad(setting string, n int) string {
	if n >= 1 && n <= l.max {
		return ""
	}
	return fmt.Sprintf("%s: %d is not between 1 and %d", setting, n, l.max)
}

func (a *App) handleProbes(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	win, name := parseWindow(r, now)
	if badWindow(w, name) {
		return
	}
	q := r.URL.Query()
	c := a.cfg
	c.BanProbes, c.BanMinutes, c.BanHours = banN.read(q.Get("ban_n"), c.BanProbes), banMin.read(q.Get("ban_min"), c.BanMinutes), banH.read(q.Get("ban_h"), c.BanHours)
	res := a.store.Probes(r.Context(), probeQuery{from: win.from, to: win.to, f: parseFilter(r), own: c.OwnIPs, banRule: c.banRule(), skip: a.pipe.bans.skip, safe: a.pipe.bans.safe})
	writeJSON(w, r, struct {
		*probeResult
		Range    string         `json:"range"`
		From     int64          `json:"from"`
		To       int64          `json:"to"`
		Bucket   int64          `json:"bucket"`
		Now      int64          `json:"now"`
		Final    bool           `json:"final"`
		Rule     map[string]int `json:"rule"`
		Patterns int            `json:"patterns"`
		Date     string         `json:"patterns_date"`
		Query    bool           `json:"store_query"`
		Mask     bool           `json:"mask_ips"`
	}{res, name, win.from, win.to, win.bucket, now.UnixMilli(), now.UnixMilli() >= win.end+settleMs,
		map[string]int{"n": c.BanProbes, "min": c.BanMinutes, "h": c.BanHours}, len(probeRules), probeDate, a.cfg.StoreQuery, a.cfg.MaskIPs})
}

func (a *App) handleLive(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	limit := 200
	if since == 0 {
		limit = 60
	}
	ev, seq := a.store.Since(since, limit, parseFilter(r))
	// boot tells the page that the plugin restarted and sequence numbers began again
	writeJSON(w, r, map[string]any{"seq": seq, "boot": a.started.UnixMilli(), "now": time.Now().UnixMilli(), "events": wire(ev)})
}

func (a *App) handleEvents(w http.ResponseWriter, r *http.Request) {
	win, name := parseWindow(r, time.Now())
	if badWindow(w, name) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit < 1 || limit > 2000 {
		limit = 200
	}
	writeJSON(w, r, map[string]any{"events": wire(a.store.Recent(r.Context(), win.from, win.to, limit, parseFilter(r)))})
}

// wireEvent adds the sequence number, which is not stored.
type wireEvent struct {
	Event
	Seq uint64 `json:"seq"`
}

func wire(ev []Event) []wireEvent {
	out := make([]wireEvent, len(ev))
	for i, e := range ev {
		out[i] = wireEvent{e, e.Seq}
	}
	return out
}

// csvSafe stops spreadsheet programs from running a cell as a formula. Where
// the list separator is the semicolon, a spreadsheet also starts a cell after
// each ";" of a value, so a formula sign there gets the same quote.
func csvSafe(s string) string {
	const signs = "=+-@\t\r"
	if s == "" {
		return s
	}
	if strings.IndexByte(signs, s[0]) >= 0 {
		s = "'" + s
	}
	if strings.IndexByte(s, ';') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(s[i])
		if s[i] == ';' && i+1 < len(s) && strings.IndexByte(signs, s[i+1]) >= 0 {
			b.WriteByte('\'')
		}
	}
	return b.String()
}

func (a *App) handleExport(w http.ResponseWriter, r *http.Request) {
	win, name := parseWindow(r, time.Now())
	if badWindow(w, name) {
		return
	}
	if name == "custom" { // name the file by its period, in UTC
		stamp := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("20060102T150405Z") }
		name = stamp(win.from) + "-" + stamp(win.to)
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="zoraxy-traffic-`+name+`.csv"`)
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(exportStall))
	defer rc.SetWriteDeadline(time.Time{}) // the connection may carry other requests after this one
	cw := csv.NewWriter(w)
	cw.Write([]string{"time", "host", "port", "client_ip", "country", "city", "region", "latitude", "longitude", "method", "path", "query", "status", "class",
		"device", "os", "client", "bot", "referrer", "referrer_path", "protocol", "scheme", "via", "peer", "source_port",
		"cf_edge", "language", "source", "user_agent"})
	rows := 0
	a.store.Scan(r.Context(), win.from, win.to, parseFilter(r), func(e *Event) bool {
		lat, lon := "", ""
		if e.Lat != 0 || e.Lon != 0 {
			lat, lon = strconv.FormatFloat(e.Lat, 'f', -1, 64), strconv.FormatFloat(e.Lon, 'f', -1, 64)
		}
		row := []string{time.UnixMilli(e.T).UTC().Format(time.RFC3339), e.Host, itoa0(e.Port), e.IP, e.CC, e.City, e.Reg, lat, lon, e.Method,
			e.Path, e.Query, strconv.Itoa(e.Status), e.Class, e.Dev, e.OS, e.Br, e.Bot, e.Ref, e.RefP, e.Proto, e.Sch,
			e.Via, e.Peer, itoa0(e.SPort), e.Edge, e.Lang, e.Src, e.UA}
		for j := range row {
			if j != csvLatCol && j != csvLonCol { // latitude and longitude are numbers we made; a leading minus is not a formula
				row[j] = csvSafe(row[j])
			}
		}
		if rows++; rows%1000 == 0 {
			rc.SetWriteDeadline(time.Now().Add(exportStall))
		}
		return cw.Write(row) == nil && rows < maxExport
	})
	cw.Flush()
}

// uniques counts distinct values, leaving out the overflow bucket.
func uniques(m map[string]int) int {
	n := len(m)
	if _, ok := m[otherLabel]; ok {
		n--
	}
	return n
}

func itoa0(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	tail := a.tail.Status()
	tail["catching_up"] = a.catchingUp
	a.mu.Unlock()
	ready, n, src := a.geo.Ready()
	writeJSON(w, r, map[string]any{
		"version": version, "zoraxy": a.zoraxyVersion, "started": a.started.UnixMilli(), "now": time.Now().UnixMilli(),
		"log": tail, "pipeline": a.pipe.Counters(), "store": a.store.Stats(),
		"geo":  map[string]any{"ready": ready, "ranges": n, "source": src},
		"city": a.city.Status(),
		"config": map[string]any{"retention_days": a.cfg.RetentionDays, "store_query": a.cfg.StoreQuery, "mask_ips": a.cfg.MaskIPs, "cloudflare_country": a.cfg.CloudflareCountry, "city_update": a.cfg.CityUpdate,
			"error": a.cfg.Err, "warning": a.cfg.Warn},
	})
}

// handleSniff receives every request of the hosts the plugin is assigned to.
// It answers "skip", and Zoraxy goes on as if the plugin were not there, or
// refuses the request of a banned address (see ban.go).
//
// Only a call shaped like Zoraxy's is recorded. A web page open in a browser
// on the proxy host cannot make one: JSON content and the request ID header
// both need a cross-origin permission this server never gives. Another program
// on the host still can; the port is local and has no login.
func (a *App) handleSniff(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Err == "" && r.Method == http.MethodPost && r.Header.Get("X-Zoraxy-RequestID") != "" && r.Header.Get("Origin") == "" &&
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var s *sniffed
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSniff))
		if err == nil {
			s, err = decodeSniff(body)
		}
		if err == nil {
			a.pipe.OnSniff(s)
			if a.pipe.Refuses(s) {
				w.Header().Set("X-Zoraxy-Deny-Status", denyStatus)
				w.Header().Set("X-Zoraxy-Deny-Reason", denyReason)
				w.WriteHeader(denyCode)
				io.WriteString(w, "DENY")
				return
			}
		} else {
			a.pipe.BadSniff() // too long, cut short or not what Zoraxy sends
		}
	}
	w.WriteHeader(http.StatusNotImplemented)
	io.WriteString(w, "SKIP")
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(uiFS, "ui")
	mux.Handle(uiPath+"/", a.ownHost(secure(static(sub, http.StripPrefix(uiPath, http.FileServer(http.FS(sub)))))))
	// A query that takes longer than apiTimeout is given up: the page would
	// have asked again long before. The export streams and has no such limit.
	api := func(p string, fn http.HandlerFunc) {
		mux.Handle(uiPath+"/api/"+p, a.ownHost(ownPage(secure(http.TimeoutHandler(getOnly(fn), apiTimeout, "timeout")))))
	}
	api("summary", a.handleSummary)
	api("probes", a.handleProbes)
	api("live", a.handleLive)
	api("events", a.handleEvents)
	api("status", a.handleStatus)
	api("bans", a.handleBans)
	mux.Handle(uiPath+"/api/unban", a.ownHost(ownPage(secure(http.HandlerFunc(a.handleUnban)))))
	mux.Handle(uiPath+"/api/export.csv", a.ownHost(ownPage(secure(getOnly(a.handleExport)))))
	mux.HandleFunc(sniffPath+"/", a.handleSniff)
	mux.HandleFunc(ingressPath+"/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	return mux
}
