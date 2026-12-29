package main

// City lookup from a city-level IP database in MaxMind DB format, kept in
// ./geo/ in the plugin folder. Such a database is far too large to embed (about
// 130 MB on disk), so the plugin fetches it itself: the DB-IP "IP to City Lite" data
// (CC BY 4.0, https://db-ip.com) as republished by the ip-location-db project
// on the npm registry. It checks for a newer copy once a week. Only the
// registry is contacted, and no visitor data is sent; lookups are local.
//
// Any other *.mmdb city database placed in ./geo/ by hand (DB-IP's own file,
// GeoLite2-City) is used as well; set "city_update": false in config.json to
// stop the downloads.

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
)

// variables only so the tests can point them at a local server
var (
	cityMetaURL   = "https://registry.npmjs.org/@ip-location-db%2Fdbip-city-mmdb/latest"
	cityTarPrefix = "https://registry.npmjs.org/"
)

const (
	cityCheckEvery = 7 * 24 * time.Hour
	cityMaxTar     = 600 << 20 // compressed download
	cityMaxFile    = 600 << 20 // one unpacked database
)

// the files wanted from the package, and the names they get in ./geo/
var cityFiles = map[string]string{
	"dbip-city-ipv4.mmdb": "city-ipv4.mmdb",
	"dbip-city-ipv6.mmdb": "city-ipv6.mmdb",
}

type CityLoc struct {
	City, Region, CC string
	Lat, Lon         float64
}

type cityState struct {
	Version string `json:"version"` // package version of the downloaded files
	Checked int64  `json:"checked"` // unix seconds of the last successful check
}

type CityDB struct {
	dir string // the geo folder

	mu     sync.RWMutex
	v4, v6 *mmdb
	files  []string
	st     cityState
	busy   bool
	err    string

	// Records already decoded, by database and place in its file. One record
	// serves a whole address range, so most requests find theirs here.
	// Emptied when full and when the databases are swapped.
	cmu   sync.Mutex
	cache map[cityRef]cityHit
}

const cityCacheMax = 8192

type cityRef struct {
	db  *mmdb
	off int
}

type cityHit struct {
	loc CityLoc
	ok  bool
}

func NewCityDB(dir string) *CityDB {
	c := &CityDB{dir: filepath.Join(dir, "geo")}
	if b, err := os.ReadFile(filepath.Join(c.dir, "city.json")); err == nil {
		if err := json.Unmarshal(b, &c.st); err != nil {
			logf("geo/city.json is damaged (%v): the city database will be checked again", err)
			c.st = cityState{}
		}
	}
	if left, _ := filepath.Glob(filepath.Join(c.dir, "*.mmdb.tmp")); len(left) > 0 {
		for _, f := range left { // a download that was cut short
			os.Remove(f)
		}
	}
	c.Load()
	return c
}

// Load opens every *.mmdb in the geo folder and swaps it in. An IPv6 database
// also answers IPv4 lookups when there is no IPv4 one.
func (c *CityDB) Load() {
	names, _ := filepath.Glob(filepath.Join(c.dir, "*.mmdb"))
	sort.Strings(names)
	var v4, v6 *mmdb
	var files []string
	for _, n := range names {
		m, err := openMMDB(n)
		if err != nil {
			logf("city database %s ignored: %v", filepath.Base(n), err)
			continue
		}
		files = append(files, filepath.Base(n))
		if m.ipVer == 4 {
			v4.Close()
			v4 = m
		} else {
			v6.Close()
			v6 = m
		}
	}
	c.mu.Lock()
	old4, old6 := c.v4, c.v6
	c.v4, c.v6, c.files = v4, v6, files
	c.cmu.Lock()
	c.cache = nil // its records are those of the old files
	c.cmu.Unlock()
	c.mu.Unlock() // no lookup is running on the old maps past this point
	old4.Close()
	old6.Close()
	if len(files) > 0 {
		logf("city database loaded: %s", strings.Join(files, ", "))
	}
}

func (c *CityDB) Loaded() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.loaded()
}

// loaded is Loaded for callers that hold the lock.
func (c *CityDB) loaded() bool { return c.v4 != nil || c.v6 != nil }

// Lookup returns the city for an address. ok is false when the database has
// no city for it (or there is no database).
func (c *CityDB) Lookup(ip string) (loc CityLoc, ok bool) {
	if c == nil {
		return loc, false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return loc, false
	}
	a = a.Unmap()
	c.mu.RLock()
	defer c.mu.RUnlock()
	// The database is a memory-mapped file. If someone overwrites it in place
	// the mapping can lose pages, and reading them is a fault that would end
	// the process; turn that into "no city" instead.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if recover() != nil {
			loc, ok = CityLoc{}, false
		}
	}()
	m := c.v6
	if a.Is4() && c.v4 != nil {
		m = c.v4
	}
	off, err := m.find(a)
	if err != nil || off == 0 {
		return loc, false
	}
	ref := cityRef{m, off}
	c.cmu.Lock()
	hit, known := c.cache[ref]
	c.cmu.Unlock()
	if known {
		return hit.loc, hit.ok
	}
	if v, err := m.recordAt(off); err == nil {
		if rec, _ := v.(map[string]any); rec != nil {
			hit.loc = cityFromRecord(rec)
			hit.ok = hit.loc.City != ""
		}
	}
	c.cmu.Lock()
	if c.cache == nil || len(c.cache) >= cityCacheMax {
		c.cache = map[cityRef]cityHit{}
	}
	c.cache[ref] = hit
	c.cmu.Unlock()
	return hit.loc, hit.ok
}

func str(v any) string { s, _ := v.(string); return strings.TrimSpace(s) }

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case uint64:
		return float64(x), true
	case int64:
		return float64(x), true
	}
	return 0, false
}

func sub(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		if m == nil {
			return nil
		}
		v = m[k]
	}
	return v
}

// cityFromRecord reads both layouts in use: the flat one of ip-location-db
// (city, state1, country_code, latitude, longitude) and the nested one of
// DB-IP's and MaxMind's own files (city.names.en, location.latitude, ...).
func cityFromRecord(rec map[string]any) CityLoc {
	var l CityLoc
	var lat, lon float64
	var ok1, ok2 bool
	if _, flat := rec["country_code"]; flat {
		l.City, l.Region, l.CC = str(rec["city"]), str(rec["state1"]), str(rec["country_code"])
		lat, ok1 = num(rec["latitude"])
		lon, ok2 = num(rec["longitude"])
	} else {
		l.City, l.CC = str(sub(rec, "city", "names", "en")), str(sub(rec, "country", "iso_code"))
		if subs, _ := rec["subdivisions"].([]any); len(subs) > 0 {
			l.Region = str(sub(subs[0], "names", "en"))
		}
		lat, ok1 = num(sub(rec, "location", "latitude"))
		lon, ok2 = num(sub(rec, "location", "longitude"))
	}
	l.CC = strings.ToUpper(l.CC)
	if len(l.CC) != 2 {
		l.CC = ""
	}
	l.City, l.Region = clip(l.City, 60), clip(l.Region, 60)
	if ok1 && ok2 && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 && !(lat == 0 && lon == 0) {
		l.Lat, l.Lon = math.Round(lat*1000)/1000, math.Round(lon*1000)/1000
	}
	return l
}

// Status is shown on the dashboard's status line.
func (c *CityDB) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var built int64
	for _, m := range []*mmdb{c.v4, c.v6} {
		if m != nil && m.built > built {
			built = m.built
		}
	}
	return map[string]any{"loaded": c.loaded(), "files": c.files, "built": built * 1000,
		"version": c.st.Version, "checked": c.st.Checked * 1000, "downloading": c.busy, "error": c.err}
}

func (c *CityDB) set(busy bool, err error) {
	c.mu.Lock()
	c.busy = busy
	if !busy {
		c.err = ""
		if err != nil {
			c.err = err.Error()
		}
	}
	c.mu.Unlock()
}

// Run checks for a newer database weekly until ctx ends, as long as on says
// that it may. After a failure it tries again in an hour, then twice a day.
func (c *CityDB) Run(ctx context.Context, on func() bool) { c.run(ctx, 5*time.Second, on) }

func (c *CityDB) run(ctx context.Context, look time.Duration, on func() bool) {
	wait := look
	c.mu.RLock()
	if next := time.Until(time.Unix(c.st.Checked, 0).Add(cityCheckEvery)); c.loaded() && c.st.Version != "" && next > wait {
		wait = min(next, cityCheckEvery) // a clock that was once ahead must not postpone this for ever
	}
	c.mu.RUnlock()
	fails, due := 0, time.Now().Add(wait)
	tick := time.NewTicker(look)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if now.Before(due) || !on() {
				continue
			}
		}
		c.set(true, nil)
		err := c.updateWhile(ctx, look, on)
		if err != nil && !on() { // no failure: it goes on when it is switched on again
			c.set(false, nil)
			continue
		}
		c.set(false, err)
		switch {
		case err == nil:
			fails, wait = 0, cityCheckEvery
		case ctx.Err() != nil:
			return
		default:
			fails++
			logf("city database update failed: %v", err)
			if wait = time.Hour; fails > 3 {
				wait = 12 * time.Hour
			}
		}
		due = time.Now().Add(wait)
	}
}

// updateWhile is update, given up when on says no.
func (c *CityDB) updateWhile(ctx context.Context, look time.Duration, on func() bool) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		for tick := time.Tick(look); ctx.Err() == nil; {
			select {
			case <-ctx.Done():
			case <-tick:
				if !on() {
					stop()
				}
			}
		}
	}()
	return c.update(ctx)
}

var cityHTTP = &http.Client{
	Timeout: 30 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// stay on the registry: same scheme and host as the first request
		if req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host || len(via) > 3 {
			return errors.New("redirect refused")
		}
		return nil
	},
}

func cityGet(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "zoraxy-traffic-analytics/"+version)
	resp, err := cityHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return resp, nil
}

// update asks the registry for the current package version and, when it is
// not the one on disk, downloads and installs it.
func (c *CityDB) update(ctx context.Context) error {
	resp, err := cityGet(ctx, cityMetaURL)
	if err != nil {
		return err
	}
	var meta struct {
		Version string `json:"version"`
		Dist    struct {
			Tarball   string `json:"tarball"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta)
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("registry answer: %w", err)
	}
	sum, isSHA512 := strings.CutPrefix(meta.Dist.Integrity, "sha512-")
	if meta.Version == "" || len(meta.Version) > 64 || !strings.HasPrefix(meta.Dist.Tarball, cityTarPrefix) || !isSHA512 {
		return errors.New("registry answer: unexpected content")
	}
	c.mu.RLock()
	installed := 0
	for _, f := range c.files {
		for _, want := range cityFiles {
			if f == want {
				installed++
			}
		}
	}
	have := c.st.Version == meta.Version && installed == len(cityFiles)
	c.mu.RUnlock()
	if !have {
		if err := c.fetch(ctx, meta.Dist.Tarball, sum); err != nil {
			return err
		}
		c.Load()
		logf("city database updated to %s", meta.Version)
	}
	c.mu.Lock()
	c.st = cityState{Version: meta.Version, Checked: time.Now().Unix()}
	b, _ := json.Marshal(c.st)
	c.mu.Unlock()
	tmp := filepath.Join(c.dir, "city.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(c.dir, "city.json"))
}

// fetch downloads the package, checks it against the registry's SHA-512, and
// only then moves the databases into place.
func (c *CityDB) fetch(ctx context.Context, url, wantSum string) (err error) {
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return err
	}
	resp, err := cityGet(ctx, url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tmps []string
	defer func() {
		for _, t := range tmps {
			os.Remove(t) // already renamed away on success
		}
	}()
	h := sha512.New()
	body := io.TeeReader(io.LimitReader(resp.Body, cityMaxTar), h)
	zr, err := gzip.NewReader(body)
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	got := map[string]string{} // final name -> temporary file
	for len(got) < len(cityFiles) {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("package: %w", err)
		}
		final, want := cityFiles[path.Base(hd.Name)]
		if !want || hd.Typeflag != tar.TypeReg || hd.Size > cityMaxFile {
			continue
		}
		if _, twice := got[final]; twice { // or a package could go on for ever under one name
			return errors.New("package: a database file is in it twice")
		}
		tmp := filepath.Join(c.dir, final+".tmp")
		tmps = append(tmps, tmp)
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, io.LimitReader(tr, cityMaxFile))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("package: %w", err)
		}
		got[final] = tmp
	}
	if _, err := io.Copy(io.Discard, body); err != nil { // the checksum covers the whole file
		return err
	}
	if len(got) != len(cityFiles) {
		return errors.New("package: database files missing")
	}
	if base64.StdEncoding.EncodeToString(h.Sum(nil)) != wantSum {
		return errors.New("package: checksum mismatch")
	}
	for _, tmp := range got {
		m, err := openMMDB(tmp)
		if err != nil {
			return fmt.Errorf("package: %w", err)
		}
		m.Close()
	}
	for final, tmp := range got {
		if err := os.Rename(tmp, filepath.Join(c.dir, final)); err != nil {
			return err
		}
	}
	return nil
}
