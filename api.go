package main

import (
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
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
		// page may run only its own script file and load nothing from elsewhere.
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

func getOnly(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fn(w, r)
	}
}

// writeJSON compresses when the browser accepts it: the dashboard asks for a
// summary every few seconds, all day.
func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		json.NewEncoder(w).Encode(v)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Vary", "Accept-Encoding")
	zw, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	json.NewEncoder(zw).Encode(v)
	zw.Close()
}

type window struct{ from, to, bucket, offset int64 }

const (
	maxShift     = 400     // periods one may page back
	maxTZ        = 14 * 60 // minutes; the widest real UTC offset
	mapCountries = 300     // countries sent for the map, whatever "top" is
	mapCities    = 200     // cities sent for the map; the page draws this many dots
	maxExport    = 1000000 // rows in one CSV export
	maxSniff     = 1 << 20 // bytes of one sniff payload
	csvLatCol    = 7
	csvLonCol    = 8
	defaultTop   = 10
	expandTop    = 200 // rows of a card the viewer opened
	apiTimeout   = 60 * time.Second
)

var ranges = map[string]struct{ span, bucket int64 }{
	"30m": {30 * 60000, 60000},
	"1h":  {60 * 60000, 60000},
	"24h": {24 * hourMs, hourMs},
	"7d":  {7 * dayMs, hourMs},
	"30d": {30 * dayMs, dayMs},
}

// parseWindow turns ?range=&shift=&tz= into a time window. shift moves the
// window back by whole periods; tz is the viewer's offset in minutes east of UTC.
func parseWindow(r *http.Request, now time.Time) (window, string) {
	q := r.URL.Query()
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

func (a *App) handleSummary(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	win, name := parseWindow(r, now)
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
		if l, ok := cityLocs.get(c.K); ok {
			locs[c.K] = l
		}
	}
	var series [][5]int64
	first := (win.from+win.offset)/win.bucket*win.bucket - win.offset
	for t := first; t < win.to; t += win.bucket {
		row := [5]int64{t}
		if p := res.Series[t]; p != nil {
			for i, v := range p {
				row[i+1] = int64(v)
			}
		}
		series = append(series, row)
	}
	n := now.UnixMilli()
	ips5, req1 := a.store.Active(n, f)
	_, capped := res.Agg.Dims["ip"][otherLabel] // more addresses than are counted one by one
	writeJSON(w, r, map[string]any{
		"range": name, "from": win.from, "to": win.to, "bucket": win.bucket, "now": n,
		"total": res.Agg.Total, "out": res.Agg.Out, "bots": res.Agg.Bots,
		"unique_ips": uniques(res.Agg.Dims["ip"]), "unique_ips_capped": capped, "active_ips_5m": ips5, "req_last_min": req1,
		"series": series, "dims": dm, "city_loc": locs,
	})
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
	win, _ := parseWindow(r, time.Now())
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

// csvSafe stops spreadsheet programs from running a cell as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (a *App) handleExport(w http.ResponseWriter, r *http.Request) {
	win, name := parseWindow(r, time.Now())
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="zoraxy-traffic-`+name+`.csv"`)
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
		rows++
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
// It always answers "skip", so the plugin never handles or delays traffic
// beyond this one local call.
//
// Only a call shaped like Zoraxy's is recorded. A web page open in a browser
// on the proxy host cannot make one: JSON content and the request ID header
// both need a cross-origin permission this server never gives. Another program
// on the host still can; the port is local and has no login.
func (a *App) handleSniff(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Err == "" && r.Method == http.MethodPost && r.Header.Get("X-Zoraxy-RequestID") != "" && r.Header.Get("Origin") == "" &&
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSniff)); err == nil {
			if s, err := decodeSniff(body); err == nil {
				a.pipe.OnSniff(s)
			} else {
				a.pipe.BadSniff()
			}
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
		mux.Handle(uiPath+"/api/"+p, a.ownHost(secure(http.TimeoutHandler(getOnly(fn), apiTimeout, "timeout"))))
	}
	api("summary", a.handleSummary)
	api("live", a.handleLive)
	api("events", a.handleEvents)
	api("status", a.handleStatus)
	mux.Handle(uiPath+"/api/export.csv", a.ownHost(secure(getOnly(a.handleExport))))
	mux.HandleFunc(sniffPath+"/", a.handleSniff)
	mux.HandleFunc(ingressPath+"/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	return mux
}
