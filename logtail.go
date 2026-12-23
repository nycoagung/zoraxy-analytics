package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tailer follows Zoraxy's monthly access log files (zr_YYYY-M.log), the way
// `tail -F` does: it keeps the file open, notices replacement and truncation,
// and moves on when a newer month's file appears. Its position is saved so a
// restart neither loses nor repeats lines.

// tailState is the saved position. Head identifies the file by its first
// HeadLen bytes: after a restart, a file of the same name that begins
// differently is a new file and is read from its start.
type tailState struct {
	File    string `json:"file"`
	Offset  int64  `json:"offset"`
	Head    string `json:"head,omitempty"`
	HeadLen int    `json:"head_len,omitempty"`
	// Skip says that Offset is inside a line that was too long to be a
	// request (see maxLogLine): what follows, up to the next line end, is the
	// rest of it and not a line of its own.
	Skip bool `json:"skip,omitempty"`
}

const (
	headBytes = 64   // a line starts with its time in microseconds, so this is enough
	maxHead   = 4096 // a saved position that claims a longer head is damaged
	tailBuf   = 256 << 10
	// The longest line read. A request line holds the host, the user agent and
	// the URI, all of which arrive in request headers, and Go's HTTP server
	// takes about 1 MB of those; anything longer than this is not a request
	// (a damaged file, another program's output) and is passed over, so that
	// it is never held in memory whole.
	maxLogLine = 8 << 20
)

type Tailer struct {
	dir, prefix, statePath string
	backfill               bool
	minT                   func() int64 // lines older than this are skipped
	onLine                 func(e *Event, rawURI string)

	loc   *time.Location // the zone the log's times are written in
	lastT int64          // time of the line before, in the file being read
	live  bool           // the end of the file was reached: what comes now was just written
	clock struct {       // whether the clocks change near an hour of the log (see lineTime)
		hour  int64
		near  bool
		again bool // the lines being read are from the second time round
	}

	st       tailState
	saved    tailState
	saveErr  bool
	lost     bool // the saved position could not be read
	f        *os.File
	rd       *bufio.Reader
	Found    bool   // a log file was found
	Err      string // last problem, for the status page
	Unparsed uint64 // access log lines that could not be read
}

func NewTailer(cfg Config, onLine func(*Event, string)) *Tailer {
	t := &Tailer{dir: cfg.LogDir, prefix: cfg.LogPrefix, backfill: cfg.Backfill, onLine: onLine, loc: time.Local,
		statePath: filepath.Join(cfg.DataDir, "state.json")}
	t.minT = func() int64 { return time.Now().AddDate(0, 0, -cfg.RetentionDays).UnixMilli() }
	if b, err := os.ReadFile(t.statePath); err == nil {
		if err := json.Unmarshal(b, &t.st); err != nil || t.st.File == "" || t.st.Offset < 0 || t.st.HeadLen < 0 || t.st.HeadLen > maxHead {
			// Reading every file again would store each request twice, so only
			// new lines are read from here on.
			logf("%s is damaged: reading continues at the end of the access log", t.statePath)
			t.st, t.lost = tailState{}, true
		} else {
			t.st.File = filepath.Base(t.st.File)
		}
	}
	return t
}

// Status describes the tailer for the status page.
func (t *Tailer) Status() map[string]any {
	return map[string]any{"dir": t.dir, "found": t.Found, "file": t.st.File, "offset": t.st.Offset, "error": t.Err,
		"unparsed": t.Unparsed}
}

var logFileRe = regexp.MustCompile(`_(\d{4})-(\d{1,2})\.log$`)

// files returns the log file names, oldest month first.
func (t *Tailer) files() []string {
	ents, err := os.ReadDir(t.dir)
	if err != nil {
		t.Err = err.Error()
		return nil
	}
	type lf struct {
		name string
		key  int
	}
	var list []lf
	for _, e := range ents {
		// exactly <prefix>_YYYY-M.log
		if key := fileKey(e.Name()); key != 0 && !e.IsDir() && t.prefix+logFileRe.FindString(e.Name()) == e.Name() {
			list = append(list, lf{e.Name(), key})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].key < list[j].key })
	out := make([]string, len(list))
	for i, l := range list {
		out[i] = l.name
	}
	return out
}

// headOf returns a short hash of the first n bytes of f ("" when f is shorter).
func headOf(f *os.File, n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, int64(n)), b); err != nil {
		return ""
	}
	h := fnv.New64a()
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// open starts reading name at offset. When offset continues a saved position,
// was holds that position, and the file must still begin the way it did.
func (t *Tailer) open(name string, offset int64, was *tailState) bool {
	t.close()
	f, err := os.Open(filepath.Join(t.dir, name))
	if err != nil {
		t.Err = err.Error()
		return false
	}
	var size int64
	if fi, err := f.Stat(); err == nil {
		size = fi.Size()
	}
	if offset > size {
		offset = 0 // the file was replaced by a shorter one
	}
	if offset > 0 && was != nil && was.HeadLen > 0 && headOf(f, was.HeadLen) != was.Head {
		offset = 0 // replaced by another file of the same name while the plugin was down
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		t.Err = err.Error()
		return false
	}
	t.f, t.rd = f, bufio.NewReaderSize(f, tailBuf)
	t.lastT, t.live, t.clock.again = 0, false, false
	t.st = tailState{File: name, Offset: offset}
	if was != nil && offset > 0 && offset == was.Offset {
		t.st.Skip = was.Skip // still inside the same long line
	}
	t.noteHead()
	t.Found, t.Err = true, ""
	return true
}

// noteHead records how the open file begins, once it is long enough.
func (t *Tailer) noteHead() {
	if t.st.HeadLen > 0 || t.st.Offset < headBytes {
		return
	}
	if h := headOf(t.f, headBytes); h != "" {
		t.st.Head, t.st.HeadLen = h, headBytes
	}
}

func (t *Tailer) close() {
	if t.f != nil {
		t.f.Close()
		t.f, t.rd = nil, nil
	}
}

// Poll reads everything new. maxLines bounds one call so the caller can flush.
// It reports whether more is waiting.
func (t *Tailer) Poll(maxLines int) bool {
	if t.f == nil {
		files := t.files()
		if len(files) == 0 {
			t.Found = false
			if t.Err == "" {
				t.Err = "no " + t.prefix + "_YYYY-M.log file in " + t.dir
			}
			return false
		}
		name, off := t.st.File, t.st.Offset
		var was *tailState
		known := false
		for _, f := range files {
			known = known || f == name
		}
		switch {
		case known:
			st := t.st
			was = &st
		case name == "" && (!t.backfill || t.lost): // first start: begin at the end of the newest file
			name = files[len(files)-1]
			if fi, err := os.Stat(filepath.Join(t.dir, name)); err == nil {
				off = fi.Size()
			}
		case name == "":
			name, off = files[0], 0
		default: // the saved file is gone (rotated or archived): take the next newer one
			name = ""
			for _, f := range files {
				if fileKey(f) > fileKey(t.st.File) {
					name, off = f, 0
					break
				}
			}
			if name == "" {
				// Zoraxy renames the file before it recreates it. Wait for the
				// new one; never fall back to an older month.
				t.st.Offset, t.st.Skip = 0, false
				return false
			}
		}
		if !t.open(name, off, was) {
			return false
		}
	}
	min := t.minT()
	for n := 0; n < maxLines; n++ {
		line, ok := t.readLine()
		if !ok { // no complete line yet
			t.noteHead()
			t.live = true
			return t.atEOF()
		}
		for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
			line = line[:len(line)-1]
		}
		e := parseLogLine(line, t.loc)
		if e == nil {
			if strings.Contains(line, accessTag) {
				t.Unparsed++
			}
			continue
		}
		e.T = t.lineTime(e.T)
		if e.T >= min {
			uri := e.Path
			if e.Query != "" {
				uri += "?" + e.Query
			}
			t.onLine(e, uri)
		}
	}
	t.noteHead()
	return true
}

// lineTime settles the time of a line in the hour that comes twice when the
// clocks go back. The log gives the time of day without saying which of the
// two it is, and read alone it is an hour wrong for one of them: those
// requests would stand in the wrong hour, and none of them would be joined
// with its headers. ms is one of the two moments; the answer is the one that
// fits: not in the future, not before the line above, and for a line that was
// only just written the one that is now.
func (t *Tailer) lineTime(ms int64) int64 {
	const slack = 5000 // lines are written at the end of a request, not quite in order
	if h := ms - ms%hourMs; h != t.clock.hour {
		at := func(ms int64) int { _, off := time.UnixMilli(ms).In(t.loc).Zone(); return off }
		t.clock.hour, t.clock.near = h, at(h-3*hourMs) != at(h+4*hourMs)
	}
	if !t.clock.near {
		t.clock.again = false
		if ms > t.lastT {
			t.lastT = ms
		}
		return ms
	}
	first, second := ms, ms
	at := time.UnixMilli(ms).In(t.loc)
	_, off := at.Zone()
	for _, d := range []time.Duration{-3 * time.Hour, 3 * time.Hour} {
		// the same time of day under the offset in force on the other side of the change
		if _, o := at.Add(d).Zone(); o != off {
			twin := ms + int64(off-o)*1000
			if _, back := time.UnixMilli(twin).In(t.loc).Zone(); back == o {
				first, second = min(ms, twin), max(ms, twin)
			}
		}
	}
	now := time.Now().UnixMilli()
	switch {
	case first == second:
		ms = first
	case second > now+slack:
		ms = first
	case t.clock.again, t.lastT > 0 && first < t.lastT-slack, t.live && now-second < 60000:
		ms, t.clock.again = second, true
	default:
		ms = first
	}
	if ms > t.lastT {
		t.lastT = ms
	}
	return ms
}

// readLine returns the next complete line, with its line end, and moves the
// position past it. ok is false when the file has no complete line yet; the
// part of a line read so far is then put back for the next call. A line
// longer than maxLogLine is passed over as it is read: the position moves on
// through it, it counts as one line that could not be read, and the line after
// it is returned.
func (t *Tailer) readLine() (line string, ok bool) {
	var acc []byte
	for {
		b, err := t.rd.ReadSlice('\n') // err is nil only when b ends the line
		if t.st.Skip {
			t.st.Offset += int64(len(b))
			if err == nil {
				t.st.Skip = false
			} else if err != bufio.ErrBufferFull {
				return "", false
			}
			continue
		}
		if err == nil && acc == nil {
			t.st.Offset += int64(len(b))
			return string(b), true
		}
		acc = append(acc, b...)
		switch {
		case err == nil:
			t.st.Offset += int64(len(acc))
			return string(acc), true
		case err != bufio.ErrBufferFull:
			if len(acc) > 0 {
				t.f.Seek(t.st.Offset, io.SeekStart)
				t.rd.Reset(t.f)
			}
			return "", false
		case len(acc) > maxLogLine:
			t.st.Offset += int64(len(acc))
			acc, t.st.Skip = nil, true
			t.Unparsed++
		}
	}
}

// atEOF handles rotation and month change. It reports whether to poll again now.
func (t *Tailer) atEOF() bool {
	cur := filepath.Join(t.dir, t.st.File)
	fi, err := os.Stat(cur)
	hi, herr := t.f.Stat()
	if err == nil && herr != nil {
		// The open file can no longer be asked about (a share that went away
		// and came back). That does not make it a new file: reading goes on
		// where it was, unless the file begins differently now.
		st := t.st
		return t.open(st.File, st.Offset, &st)
	}
	if err == nil && hi != nil && os.SameFile(fi, hi) {
		if fi.Size() < t.st.Offset { // truncated in place
			return t.open(t.st.File, 0, nil)
		}
	} else if err == nil { // replaced by a new file of the same name (size rotation)
		return t.open(t.st.File, 0, nil)
	}
	files := t.files()
	for _, f := range files {
		if fileKey(f) > fileKey(t.st.File) {
			return t.open(f, 0, nil)
		}
	}
	if err != nil { // current file vanished and nothing newer exists yet: its successor starts at 0
		t.close()
		t.st.Offset, t.st.Skip = 0, false
	}
	return false
}

// fileKey orders log files by month: 202612 for zr_2026-12.log, 0 for other names.
func fileKey(name string) int {
	m := logFileRe.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	y, _ := strconv.Atoi(m[1])
	mo, _ := strconv.Atoi(m[2])
	return y*100 + mo
}

// SaveState records the position. Call it after the store has been flushed.
func (t *Tailer) SaveState() {
	if t.st.File == "" || t.st == t.saved {
		return
	}
	b, _ := json.Marshal(t.st)
	tmp := t.statePath + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, t.statePath)
	}
	if err == nil {
		t.saved, t.saveErr = t.st, false
	} else if !t.saveErr { // say it once, not every second
		t.saveErr = true
		logf("cannot save the access log position: %v", err)
	}
}
