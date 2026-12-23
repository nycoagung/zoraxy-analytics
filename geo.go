package main

// Country lookup from the DB-IP "IP to Country Lite" database (CC BY 4.0,
// https://db-ip.com), in the "start,end,country" CSV layout of the
// ip-location-db project. The files are embedded; newer copies placed in
// ./geo/ in the plugin folder (geoipv4.csv[.gz], geoipv6.csv[.gz]) take priority.

import (
	"bufio"
	"compress/gzip"
	"embed"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

//go:embed geo/geoipv4.csv.gz geo/geoipv6.csv.gz
var geoFS embed.FS

type v6 struct{ hi, lo uint64 }

func (a v6) less(b v6) bool { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo) }

type GeoDB struct {
	mu     sync.RWMutex
	ready  bool
	s4, e4 []uint32
	c4     []uint16
	s6, e6 []v6
	c6     []uint16
	codes  []string
	Source string
}

func (g *GeoDB) open(dir, name string) (io.ReadCloser, string) {
	for _, n := range []string{name, name + ".gz"} {
		if f, err := os.Open(filepath.Join(dir, "geo", n)); err == nil {
			if strings.HasSuffix(n, ".gz") {
				zr, err := gzip.NewReader(f)
				if err == nil {
					return zr, "file"
				}
				logf("geo/%s cannot be read (%v): using the built-in country data", n, err)
				f.Close()
				continue
			}
			return f, "file"
		}
	}
	f, err := geoFS.Open("geo/" + name + ".gz")
	if err != nil {
		return nil, ""
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, ""
	}
	return zr, "embedded"
}

// Load parses both tables. It takes about a second.
func (g *GeoDB) Load(dir string) {
	idx := map[string]uint16{}
	var codes []string
	code := func(s string) uint16 {
		if i, ok := idx[s]; ok {
			return i
		}
		idx[s] = uint16(len(codes))
		codes = append(codes, s)
		return idx[s]
	}
	var s4, e4 []uint32
	var c4, c6 []uint16
	var s6, e6 []v6
	src := ""
	each := func(name string, fn func(a, b netip.Addr, c uint16)) {
		r, from := g.open(dir, name)
		if r == nil {
			return
		}
		defer r.Close()
		src = from
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ",")
			if len(p) < 3 || len(p[2]) != 2 {
				continue
			}
			a, err1 := netip.ParseAddr(p[0])
			b, err2 := netip.ParseAddr(p[1])
			if err1 != nil || err2 != nil {
				continue
			}
			fn(a, b, code(strings.ToUpper(p[2])))
		}
		if err := sc.Err(); err != nil { // a file of your own that is cut short, or not a table at all
			logf("geo: %s was not read to its end (%v): countries may be missing", name, err)
		}
	}
	each("geoipv4.csv", func(a, b netip.Addr, c uint16) {
		if !a.Is4() || !b.Is4() {
			return
		}
		x, y := a.As4(), b.As4()
		s4 = append(s4, binary.BigEndian.Uint32(x[:]))
		e4 = append(e4, binary.BigEndian.Uint32(y[:]))
		c4 = append(c4, c)
	})
	each("geoipv6.csv", func(a, b netip.Addr, c uint16) {
		if !a.Is6() || !b.Is6() {
			return
		}
		s6 = append(s6, to6(a))
		e6 = append(e6, to6(b))
		c6 = append(c6, c)
	})
	// the published files are sorted; verify instead of trusting it
	if !sort.SliceIsSorted(s4, func(i, j int) bool { return s4[i] < s4[j] }) ||
		!sort.SliceIsSorted(s6, func(i, j int) bool { return s6[i].less(s6[j]) }) {
		logf("geo: database is not sorted, country lookup disabled")
		return
	}
	g.mu.Lock()
	g.s4, g.e4, g.c4, g.s6, g.e6, g.c6, g.codes = s4, e4, c4, s6, e6, c6, codes
	g.ready, g.Source = true, src
	g.mu.Unlock()
	logf("geo: %d IPv4 and %d IPv6 ranges loaded (%s)", len(s4), len(s6), src)
}

func to6(a netip.Addr) v6 {
	b := a.As16()
	return v6{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// Country returns an ISO code, "LAN" for private and local addresses, or "".
func (g *GeoDB) Country(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return "LAN"
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.ready {
		return ""
	}
	if a.Is4() {
		b := a.As4()
		v := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(g.s4), func(i int) bool { return g.s4[i] > v }) - 1
		if i >= 0 && v <= g.e4[i] {
			return g.codes[g.c4[i]]
		}
		return ""
	}
	v := to6(a)
	i := sort.Search(len(g.s6), func(i int) bool { return v.less(g.s6[i]) }) - 1
	if i >= 0 && !g.e6[i].less(v) {
		return g.codes[g.c6[i]]
	}
	return ""
}

func (g *GeoDB) Ready() (bool, int, string) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.ready, len(g.s4) + len(g.s6), g.Source
}
