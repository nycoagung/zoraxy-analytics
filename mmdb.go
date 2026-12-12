package main

// A small reader for the MaxMind DB (.mmdb) file format, enough to look up
// one address and decode its record. The file is memory-mapped, so a 130 MB
// database costs page cache, not heap.
//
// The file comes from outside (a download or a copy the user placed), so
// every offset is checked and nesting is limited: a damaged file gives an
// error, never a crash or an endless loop.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"os"
	"syscall"
)

var errMMDB = errors.New("mmdb: damaged or unsupported file")

var mmdbMarker = []byte("\xab\xcd\xefMaxMind.com")

const (
	mmdbBudget = 600  // values decoded per record, at most
	mmdbMaxStr = 4096 // bytes in one string; city and region names are far shorter
)

type mmdb struct {
	data      []byte
	mapped    bool
	nodes     int   // number of search tree nodes
	recSize   int   // bits per record: 24, 28 or 32
	ipVer     int   // 4 or 6
	dataStart int   // file offset of the data section
	built     int64 // unix seconds
}

func openMMDB(path string) (*mmdb, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < 64 || st.Size() > 2<<30 {
		return nil, errMMDB
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	m, err := newMMDB(b)
	if err != nil {
		syscall.Munmap(b)
		return nil, err
	}
	m.mapped = true
	return m, nil
}

func newMMDB(b []byte) (*mmdb, error) {
	tail := b
	if len(tail) > 128<<10 {
		tail = tail[len(tail)-128<<10:]
	}
	i := bytes.LastIndex(tail, mmdbMarker)
	if i < 0 {
		return nil, errMMDB
	}
	metaStart := len(b) - len(tail) + i + len(mmdbMarker)
	m := &mmdb{data: b, dataStart: metaStart} // pointers in the metadata are relative to its own start
	budget := mmdbBudget
	v, _, err := m.decode(metaStart, 0, &budget)
	if err != nil {
		return nil, err
	}
	meta, ok := v.(map[string]any)
	if !ok {
		return nil, errMMDB
	}
	m.nodes = int(toUint(meta["node_count"]))
	m.recSize = int(toUint(meta["record_size"]))
	m.ipVer = int(toUint(meta["ip_version"]))
	m.built = int64(toUint(meta["build_epoch"]))
	if (m.recSize != 24 && m.recSize != 28 && m.recSize != 32) || (m.ipVer != 4 && m.ipVer != 6) || m.nodes <= 0 || m.nodes > 1<<30 {
		return nil, errMMDB
	}
	tree := m.nodes * m.recSize / 4
	m.dataStart = tree + 16
	if m.dataStart > metaStart {
		return nil, errMMDB
	}
	return m, nil
}

func (m *mmdb) Close() {
	if m != nil && m.mapped {
		syscall.Munmap(m.data)
		m.data, m.mapped = nil, false
	}
}

func toUint(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case int64:
		if x > 0 {
			return uint64(x)
		}
	}
	return 0
}

// record returns the left (side 0) or right (side 1) record of a tree node.
func (m *mmdb) record(node, side int) int {
	b := m.data[node*m.recSize/4:]
	switch m.recSize {
	case 24:
		b = b[side*3:]
		return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	case 28:
		if side == 0 {
			return int(b[3]>>4)<<24 | int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		}
		return int(b[3]&0x0f)<<24 | int(b[4])<<16 | int(b[5])<<8 | int(b[6])
	}
	return int(binary.BigEndian.Uint32(b[side*4:]))
}

// Lookup returns the decoded record for ip, or nil when the database has none.
func (m *mmdb) Lookup(ip netip.Addr) (any, error) {
	off, err := m.find(ip)
	if off == 0 || err != nil {
		return nil, err
	}
	return m.recordAt(off)
}

// recordAt decodes the record at a file offset that find returned.
func (m *mmdb) recordAt(off int) (any, error) {
	budget := mmdbBudget
	v, _, err := m.decode(off, 0, &budget)
	return v, err
}

// find returns the file offset of the record for ip, or 0 when the database
// has none. Many addresses share one record, so the offset is a good key to
// remember a decoded record by.
func (m *mmdb) find(ip netip.Addr) (int, error) {
	if m == nil || m.data == nil {
		return 0, nil
	}
	ip = ip.Unmap()
	var bits []byte
	switch {
	case ip.Is4() && m.ipVer == 4:
		a := ip.As4()
		bits = a[:]
	case ip.Is4(): // an IPv4 address in an IPv6 tree lives at ::a.b.c.d
		a := ip.As4()
		bits = append(make([]byte, 12), a[:]...)
	case m.ipVer == 6:
		a := ip.As16()
		bits = a[:]
	default:
		return 0, nil
	}
	node := 0
	for i := 0; i < len(bits)*8 && node < m.nodes; i++ {
		node = m.record(node, int(bits[i/8]>>(7-i%8))&1)
	}
	if node <= m.nodes { // == nodes: no data; < nodes: the tree is deeper than the address
		return 0, nil
	}
	off := node - m.nodes - 16 + m.dataStart
	if off < m.dataStart || off >= len(m.data) {
		return 0, errMMDB
	}
	return off, nil
}

// decode reads one value at file offset off and returns it with the offset
// just past it. Maps become map[string]any, arrays []any, integers uint64 or
// int64, floats float64.
func (m *mmdb) decode(off, depth int, budget *int) (any, int, error) {
	// budget counts every value decoded for one record: without it a small
	// hostile file (arrays of pointers to arrays ...) could keep a lookup busy
	// for ever. Real city records hold a few dozen values.
	if *budget--; *budget < 0 || depth > 12 || off < 0 || off >= len(m.data) {
		return nil, 0, errMMDB
	}
	ctrl := m.data[off]
	off++
	typ := int(ctrl >> 5)
	if typ == 1 { // pointer into the data section
		n := int(ctrl>>3) & 3
		if off+n+1 > len(m.data) {
			return nil, 0, errMMDB
		}
		var p int
		switch n {
		case 0:
			p = int(ctrl&7)<<8 | int(m.data[off])
		case 1:
			p = 2048 + (int(ctrl&7)<<16 | int(m.data[off])<<8 | int(m.data[off+1]))
		case 2:
			p = 526336 + (int(ctrl&7)<<24 | int(m.data[off])<<16 | int(m.data[off+1])<<8 | int(m.data[off+2]))
		default:
			p = int(binary.BigEndian.Uint32(m.data[off:]))
		}
		v, _, err := m.decode(m.dataStart+p, depth+1, budget)
		return v, off + n + 1, err
	}
	if typ == 0 { // extended type
		if off >= len(m.data) {
			return nil, 0, errMMDB
		}
		typ = 7 + int(m.data[off])
		off++
	}
	size := int(ctrl & 0x1f)
	switch {
	case size == 29:
		if off+1 > len(m.data) {
			return nil, 0, errMMDB
		}
		size = 29 + int(m.data[off])
		off++
	case size == 30:
		if off+2 > len(m.data) {
			return nil, 0, errMMDB
		}
		size = 285 + int(binary.BigEndian.Uint16(m.data[off:]))
		off += 2
	case size == 31:
		if off+3 > len(m.data) {
			return nil, 0, errMMDB
		}
		size = 65821 + (int(m.data[off])<<16 | int(m.data[off+1])<<8 | int(m.data[off+2]))
		off += 3
	}
	switch typ {
	case 7: // map
		if size > 4096 {
			return nil, 0, errMMDB
		}
		out := make(map[string]any, size)
		for i := 0; i < size; i++ {
			k, next, err := m.decode(off, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, 0, errMMDB
			}
			v, next2, err := m.decode(next, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			out[ks], off = v, next2
		}
		return out, off, nil
	case 11: // array
		if size > 4096 {
			return nil, 0, errMMDB
		}
		out := make([]any, 0, size)
		for i := 0; i < size; i++ {
			v, next, err := m.decode(off, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			out, off = append(out, v), next
		}
		return out, off, nil
	case 14: // boolean: the size is the value
		return size != 0, off, nil
	}
	if off+size > len(m.data) {
		return nil, 0, errMMDB
	}
	b := m.data[off : off+size]
	off += size
	switch typ {
	case 2: // UTF-8 string
		if size > mmdbMaxStr { // many pointers to one huge string would cost its size each time
			return nil, 0, errMMDB
		}
		return string(b), off, nil
	case 3: // double
		if size != 8 {
			return nil, 0, errMMDB
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), off, nil
	case 15: // float
		if size != 4 {
			return nil, 0, errMMDB
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b))), off, nil
	case 5, 6, 9: // unsigned integers up to 64 bits
		if size > 8 {
			return nil, 0, errMMDB
		}
		var u uint64
		for _, c := range b {
			u = u<<8 | uint64(c)
		}
		return u, off, nil
	case 8: // int32
		if size > 4 {
			return nil, 0, errMMDB
		}
		var u uint32
		for _, c := range b {
			u = u<<8 | uint32(c)
		}
		return int64(int32(u)), off, nil
	case 4, 10: // bytes, uint128: not needed, kept opaque
		return nil, off, nil
	}
	return nil, 0, errMMDB
}
