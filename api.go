package main

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"io"
	"io/fs"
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

func getOnly(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fn(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

type window struct{ from, to, bucket, offset int64 }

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
	if shift < 0 || shift > 400 {
		shift = 0
	}
	tz, _ := strconv.ParseInt(q.Get("tz"), 10, 64)
	if tz < -840 || tz > 840 {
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
				f.Eq[d] = clip(v[0], maxField)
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
		top = 10
	}
	res := a.store.Query(win.from, win.to, win.bucket, win.offset, f)
	type dimOut struct {
		Distinct int  `json:"distinct"`
		Top      []kv `json:"top"`
	}
	only := r.URL.Query().Get("dim")
	dm := map[string]dimOut{}
	for d, m := range res.Agg.Dims {
		if only != "" && d != only {
			continue
		}
		n := top
		if (d == "cc" || d == "city") && n < 300 {
			n = 300 // the map needs every country, and the busiest cities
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
	ips5, _ := a.store.Active(n-5*60000, f)
	_, req1 := a.store.Active(n-60000, f)
	writeJSON(w, map[string]any{
		"range": name, "from": win.from, "to": win.to, "bucket": win.bucket, "now": n,
		"total": res.Agg.Total, "out": res.Agg.Out, "bots": res.Agg.Bots,
		"unique_ips": uniques(res.Agg.Dims["ip"]), "active_ips_5m": ips5, "req_last_min": req1,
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
	writeJSON(w, map[string]any{"seq": seq, "now": time.Now().UnixMilli(), "events": wire(ev)})
}

func (a *App) handleEvents(w http.ResponseWriter, r *http.Request) {
	win, _ := parseWindow(r, time.Now())
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit < 1 || limit > 2000 {
		limit = 200
	}
	writeJSON(w, map[string]any{"events": wire(a.store.Recent(win.from, win.to, limit, parseFilter(r)))})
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
	a.store.Scan(win.from, win.to, parseFilter(r), func(e *Event) bool {
		lat, lon := "", ""
		if e.Lat != 0 || e.Lon != 0 {
			lat, lon = strconv.FormatFloat(e.Lat, 'f', -1, 64), strconv.FormatFloat(e.Lon, 'f', -1, 64)
		}
		row := []string{time.UnixMilli(e.T).UTC().Format(time.RFC3339), e.Host, itoa0(e.Port), e.IP, e.CC, e.City, e.Reg, lat, lon, e.Method,
			e.Path, e.Query, strconv.Itoa(e.Status), e.Class, e.Dev, e.OS, e.Br, e.Bot, e.Ref, e.RefP, e.Proto, e.Sch,
			e.Via, e.Peer, itoa0(e.SPort), e.Edge, e.Lang, e.Src, e.UA}
		for j := range row {
			if j != 7 && j != 8 { // latitude and longitude are numbers we made; a leading minus is not a formula
				row[j] = csvSafe(row[j])
			}
		}
		rows++
		return cw.Write(row) == nil && rows < 1000000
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
	tail := map[string]any{"dir": a.cfg.LogDir, "found": a.tail.Found, "file": a.tail.st.File,
		"offset": a.tail.st.Offset, "error": a.tail.Err, "catching_up": a.catchingUp}
	a.mu.Unlock()
	ready, n, src := a.geo.Ready()
	writeJSON(w, map[string]any{
		"version": version, "zoraxy": a.zoraxyVersion, "started": a.started.UnixMilli(), "now": time.Now().UnixMilli(),
		"log": tail, "pipeline": a.pipe.Counters(), "store": a.store.Stats(),
		"geo":    map[string]any{"ready": ready, "ranges": n, "source": src},
		"city":   a.city.Status(),
		"config": map[string]any{"retention_days": a.cfg.RetentionDays, "store_query": a.cfg.StoreQuery, "mask_ips": a.cfg.MaskIPs, "city_update": a.cfg.CityUpdate},
	})
}

// handleSniff receives every request of the hosts the plugin is assigned to.
// It always answers "skip", so the plugin never handles or delays traffic
// beyond this one local call.
func (a *App) handleSniff(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err == nil && r.Method == http.MethodPost {
		if s, err := decodeSniff(body); err == nil {
			a.pipe.OnSniff(s)
		}
	}
	w.WriteHeader(http.StatusNotImplemented)
	io.WriteString(w, "SKIP")
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(uiFS, "ui")
	mux.Handle(uiPath+"/", secure(http.StripPrefix(uiPath, http.FileServer(http.FS(sub)))))
	api := func(p string, fn http.HandlerFunc) { mux.Handle(uiPath+"/api/"+p, secure(getOnly(fn))) }
	api("summary", a.handleSummary)
	api("live", a.handleLive)
	api("events", a.handleEvents)
	api("export.csv", a.handleExport)
	api("status", a.handleStatus)
	mux.HandleFunc(sniffPath+"/", a.handleSniff)
	mux.HandleFunc(ingressPath+"/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	return mux
}
