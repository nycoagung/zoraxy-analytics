package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A tiny MaxMind DB writer, enough to build test databases: 24-bit records,
// IPv4 tree, each prefix pointing at one value in the data section.

func mmStr(s string) []byte { return append([]byte{2<<5 | byte(len(s))}, s...) }

func mmDouble(f float64) []byte {
	return binary.BigEndian.AppendUint64([]byte{3<<5 | 8}, math.Float64bits(f))
}

func mmUint(typ byte, v uint32) []byte { // typ 5 = uint16, 6 = uint32
	return binary.BigEndian.AppendUint32([]byte{typ<<5 | 4}, v)
}

func mmMap(kv ...any) []byte { // key, value, key, value ... (values: string, float64, []byte = already encoded)
	out := []byte{7<<5 | byte(len(kv)/2)}
	for i := 0; i < len(kv); i += 2 {
		out = append(out, mmStr(kv[i].(string))...)
		switch v := kv[i+1].(type) {
		case string:
			out = append(out, mmStr(v)...)
		case float64:
			out = append(out, mmDouble(v)...)
		case []byte:
			out = append(out, v...)
		}
	}
	return out
}

func buildMMDB(recs map[string][]byte) []byte {
	type node [2]int // -1 = empty, <-1 = data record -(offset+2), else child index
	nodes := []node{{-1, -1}}
	var data []byte
	for cidr, rec := range recs {
		p := netip.MustParsePrefix(cidr)
		a := p.Addr().As4()
		n := 0
		for i := 0; i < p.Bits(); i++ {
			bit := int(a[i/8]>>(7-i%8)) & 1
			if i == p.Bits()-1 {
				nodes[n][bit] = -(len(data) + 2)
				data = append(data, rec...)
				break
			}
			if nodes[n][bit] < 0 {
				nodes = append(nodes, node{-1, -1})
				nodes[n][bit] = len(nodes) - 1
			}
			n = nodes[n][bit]
		}
	}
	var out []byte
	for _, nd := range nodes {
		for _, v := range nd {
			switch {
			case v == -1:
				v = len(nodes)
			case v < -1:
				v = len(nodes) + 16 + (-v - 2)
			}
			out = append(out, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, mmdbMarker...)
	return append(out, mmMap("node_count", mmUint(6, uint32(len(nodes))), "record_size", mmUint(5, 24),
		"ip_version", mmUint(5, 4), "database_type", "test-city", "build_epoch", mmUint(6, 1780000000))...)
}

func TestCityDB(t *testing.T) {
	flat := mmMap("country_code", "AU", "state1", "New South Wales", "city", "Sydney", "latitude", -33.8688, "longitude", 151.2093)
	nested := mmMap("city", mmMap("names", mmMap("en", "London")), "country", mmMap("iso_code", "gb"),
		"location", mmMap("latitude", 51.5074, "longitude", -0.1278),
		"subdivisions", append([]byte{0<<5 | 1, 11 - 7}, mmMap("names", mmMap("en", "England"))...))
	noCity := mmMap("country_code", "US", "city", "", "latitude", 37.0, "longitude", -97.0)
	file := buildMMDB(map[string][]byte{"1.0.0.0/8": flat, "81.2.0.0/16": nested, "8.0.0.0/8": noCity})

	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "geo"), 0o755)
	os.WriteFile(filepath.Join(dir, "geo", "city-ipv4.mmdb"), file, 0o644)
	os.WriteFile(filepath.Join(dir, "geo", "broken.mmdb"), file[:len(file)/2], 0o644) // ignored, must not stop the good one
	c := NewCityDB(dir)
	if !c.Loaded() {
		t.Fatal("database not loaded")
	}
	if l, ok := c.Lookup("1.2.3.4"); !ok || l != (CityLoc{"Sydney", "New South Wales", "AU", -33.869, 151.209}) {
		t.Fatalf("flat record: %+v %v", l, ok)
	}
	if l, ok := c.Lookup("81.2.69.160"); !ok || l != (CityLoc{"London", "England", "GB", 51.507, -0.128}) {
		t.Fatalf("nested record: %+v %v", l, ok)
	}
	for _, ip := range []string{"8.8.8.8", "9.9.9.9", "192.168.1.1", "2001:db8::1", "not an address", ""} {
		if l, ok := c.Lookup(ip); ok {
			t.Fatalf("%q should have no city, got %+v", ip, l)
		}
	}
	if st := c.Status(); st["loaded"] != true || st["built"].(int64) != 1780000000000 {
		t.Fatalf("status: %+v", st)
	}
	var none *CityDB // the pipeline calls this before a database exists
	if _, ok := none.Lookup("1.2.3.4"); ok {
		t.Fatal("nil database answered")
	}

	// A damaged file must give an error or "not found", never a panic: cut
	// it at every length, and flip every byte of a good copy.
	ip := netip.MustParseAddr("1.2.3.4")
	for n := 0; n < len(file); n++ {
		if m, err := newMMDB(file[:n]); err == nil {
			m.Lookup(ip)
		}
	}
	for i := range file {
		b := append([]byte(nil), file...)
		b[i] ^= 0xff
		if m, err := newMMDB(b); err == nil {
			m.Lookup(ip)
			m.Lookup(netip.MustParseAddr("81.2.69.160"))
		}
	}
}

func TestCityOnEvents(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "geo"), 0o755)
	os.WriteFile(filepath.Join(dir, "geo", "city.mmdb"), buildMMDB(map[string][]byte{
		"1.1.1.0/24": mmMap("country_code", "AU", "state1", "Queensland", "city", "Brisbane", "latitude", -27.47, "longitude", 153.03),
		// a city database that disagrees with the country database loses
		"8.8.8.0/24": mmMap("country_code", "FR", "city", "Paris", "latitude", 48.85, "longitude", 2.35),
	}), 0o644)
	st, _ := NewStore(filepath.Join(dir, "data"))
	defer st.Close()
	geo := &GeoDB{}
	geo.Load(dir)
	if geo.Country("1.1.1.1") != "AU" || geo.Country("8.8.8.8") != "US" {
		t.Fatal("the embedded country data changed; pick other test addresses")
	}
	p := NewPipeline(Config{StoreQuery: true}, geo, NewCityDB(dir), st)
	ms := time.Now().UnixMilli()
	for i, ip := range []string{"8.8.8.8", "1.1.1.1", "1.1.1.2", "192.168.1.5"} {
		p.OnLogLine(&Event{T: ms + int64(i), Host: "a.example", IP: ip, Method: "GET", Path: "/", Status: 200, Class: "host"}, "/")
	}
	r := st.Query(context.Background(), ms-hourMs, ms+hourMs, hourMs, 0, nil)
	if c := r.Agg.Dims["city"]; r.Agg.Total != 4 || len(c) != 1 || c["Brisbane, Queensland, AU"] != 2 {
		t.Fatalf("total %d, cities %v", r.Agg.Total, c)
	}
	got := st.Recent(context.Background(), ms-hourMs, ms+hourMs, 10, &Filter{Eq: map[string]string{"city": "Brisbane, Queensland, AU"}})
	if len(got) != 2 || got[0].City != "Brisbane" || got[0].Reg != "Queensland" || got[0].Lat != -27.47 || got[0].Lon != 153.03 {
		t.Fatalf("city filter: %+v", got)
	}
	if l, ok := st.locs.get("Brisbane, Queensland, AU"); !ok || l != [2]float64{-27.47, 153.03} {
		t.Fatalf("city position: %v %v", l, ok)
	}
}

// A small file whose record is an array of pointers to itself must be
// refused quickly instead of being followed 20^12 times.
func TestMMDBHostileRecord(t *testing.T) {
	rec := []byte{0<<5 | 20, 11 - 7}
	for i := 0; i < 20; i++ {
		rec = append(rec, 1<<5, 0) // pointer to data offset 0: this array
	}
	m, err := newMMDB(buildMMDB(map[string][]byte{"1.0.0.0/8": rec}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := m.Lookup(netip.MustParseAddr("1.2.3.4")); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("hostile record was accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lookup did not stop")
	}
}

func cityPackage(files map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, b := range files {
		tw.WriteHeader(&tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		tw.Write(b)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func TestCityUpdate(t *testing.T) {
	db := func(city string) []byte {
		return buildMMDB(map[string][]byte{"1.0.0.0/8": mmMap("country_code", "AU", "city", city, "latitude", -33.0, "longitude", 151.0)})
	}
	good := cityPackage(map[string][]byte{"dbip-city-ipv4.mmdb": db("Sydney"), "dbip-city-ipv6.mmdb": db("Sydney"), "README.md": []byte("x"),
		"../../evil.mmdb": db("Nowhere")})
	var pkg []byte       // what the server hands out
	var integrity string // what its metadata claims
	version := "1.0.1"
	tarURL := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/meta":
			fmt.Fprintf(w, `{"version":%q,"dist":{"tarball":%q,"integrity":%q}}`, version, tarURL, integrity)
		case "/pkg.tgz":
			w.Write(pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldMeta, oldPrefix, oldClient := cityMetaURL, cityTarPrefix, cityHTTP
	defer func() { cityMetaURL, cityTarPrefix, cityHTTP = oldMeta, oldPrefix, oldClient }()
	cityMetaURL, cityTarPrefix, cityHTTP = srv.URL+"/meta", srv.URL+"/", srv.Client()
	tarURL = srv.URL + "/pkg.tgz"
	sum := func(b []byte) string {
		h := sha512.Sum512(b)
		return "sha512-" + base64.StdEncoding.EncodeToString(h[:])
	}

	dir := t.TempDir()
	c := NewCityDB(dir)
	ctx := context.Background()
	geoFiles := func() string {
		names, _ := filepath.Glob(filepath.Join(dir, "geo", "*"))
		for i := range names {
			names[i] = filepath.Base(names[i])
		}
		return strings.Join(names, " ")
	}
	fails := func(label, want string) {
		t.Helper()
		err := c.update(ctx)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %v, want an error with %q", label, err, want)
		}
		if c.Loaded() || geoFiles() != "" {
			t.Fatalf("%s: something was installed: %q", label, geoFiles())
		}
	}

	pkg, integrity = good, sum([]byte("something else"))
	fails("wrong checksum", "checksum")
	pkg, integrity = good[:len(good)/2], sum(good)
	fails("cut-off download", "")
	pkg = cityPackage(map[string][]byte{"dbip-city-ipv4.mmdb": db("Sydney")})
	integrity = sum(pkg)
	fails("one database missing", "missing")
	pkg = cityPackage(map[string][]byte{"dbip-city-ipv4.mmdb": db("Sydney"), "dbip-city-ipv6.mmdb": []byte("not a database")})
	integrity = sum(pkg)
	fails("damaged database", "mmdb")
	pkg, integrity, tarURL = good, sum(good), "https://example.invalid/pkg.tgz"
	fails("download from another host", "unexpected")
	tarURL = srv.URL + "/pkg.tgz"

	if err := c.update(ctx); err != nil {
		t.Fatal(err)
	}
	if l, ok := c.Lookup("1.2.3.4"); !ok || l.City != "Sydney" {
		t.Fatalf("after install: %+v %v", l, ok)
	}
	if got := geoFiles(); got != "city-ipv4.mmdb city-ipv6.mmdb city.json" {
		t.Fatalf("geo folder holds %q", got) // nothing else, and nothing outside it
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.mmdb")); err == nil {
		t.Fatal("a file was written outside the geo folder")
	}

	// same version again: no download (the server would hand out a different city)
	pkg = cityPackage(map[string][]byte{"dbip-city-ipv4.mmdb": db("Perth"), "dbip-city-ipv6.mmdb": db("Perth")})
	integrity = sum(pkg)
	if err := c.update(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := c.Lookup("1.2.3.4"); l.City != "Sydney" {
		t.Fatalf("re-downloaded the same version: %+v", l)
	}
	// a newer version replaces the files while lookups keep working
	version = "1.0.2"
	if err := c.update(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := c.Lookup("1.2.3.4"); l.City != "Perth" {
		t.Fatalf("after update: %+v", l)
	}
	// a restart finds the files and the recorded version
	if c2 := NewCityDB(dir); !c2.Loaded() || c2.Status()["version"] != "1.0.2" {
		t.Fatalf("after restart: %+v", c2.Status())
	}
}

// Whether to download is asked anew each time, since the page can change it.
func TestNoDownloadWhileItIsSwitchedOff(t *testing.T) {
	was := cityHTTP
	defer func() { cityHTTP = was }()
	asked := make(chan string, 9)
	cityHTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		asked <- r.URL.String()
		return nil, errors.New("not in a test")
	})}
	var on atomic.Bool
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go NewCityDB(t.TempDir()).run(ctx, time.Millisecond, on.Load)
	select {
	case u := <-asked:
		t.Fatalf("asked for %s", u)
	case <-time.After(50 * time.Millisecond):
	}
	on.Store(true)
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("not asked after it was switched on")
	}
	if time.Sleep(50 * time.Millisecond); len(asked) > 1 { // the month before was tried as well
		t.Errorf("asked %d times more, without waiting", len(asked))
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDownloadEndsWhenItIsSwitchedOff(t *testing.T) {
	was := cityHTTP
	defer func() { cityHTTP = was }()
	began, ended := make(chan bool, 9), make(chan bool, 9)
	cityHTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		began <- true
		<-r.Context().Done() // a slow server
		ended <- true
		return nil, r.Context().Err()
	})}
	var on atomic.Bool
	on.Store(true)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	c := NewCityDB(t.TempDir())
	go c.run(ctx, time.Millisecond, on.Load)
	wait := func(what string, ch chan bool) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal(what)
		}
	}
	wait("no download", began)
	on.Store(false)
	wait("the download goes on", ended)
	time.Sleep(20 * time.Millisecond)
	if s := c.Status(); s["downloading"] != false || s["error"] != "" {
		t.Errorf("%+v", s)
	}
	on.Store(true)
	wait("no download after it was switched on again", began)
}
