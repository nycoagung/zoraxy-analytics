package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// Tailer follows Zoraxy's monthly access log files (zr_YYYY-M.log), the way
// `tail -F` does: it keeps the file open, notices replacement and truncation,
// and moves on when a newer month's file appears. Its position is saved so a
// restart neither loses nor repeats lines.

type tailState struct {
	File   string `json:"file"`
	Offset int64  `json:"offset"`
}

type Tailer struct {
	dir, prefix, statePath string
	backfill               bool
	minT                   func() int64 // lines older than this are skipped
	onLine                 func(e *Event, rawURI string)

	st      tailState
	saved   tailState
	saveErr bool
	f       *os.File
	rd      *bufio.Reader
	Found   bool   // a log file was found
	Err     string // last problem, for the status page
}

func NewTailer(cfg Config, onLine func(*Event, string)) *Tailer {
	t := &Tailer{dir: cfg.LogDir, prefix: cfg.LogPrefix, backfill: cfg.Backfill, onLine: onLine,
		statePath: filepath.Join(cfg.DataDir, "state.json")}
	t.minT = func() int64 { return time.Now().AddDate(0, 0, -cfg.RetentionDays).UnixMilli() }
	if b, err := os.ReadFile(t.statePath); err == nil {
		if err := json.Unmarshal(b, &t.st); err != nil {
			logf("%s is damaged (%v): the position in the access log is lost", t.statePath, err)
			t.st = tailState{}
		}
		t.st.File = filepath.Base(t.st.File)
	}
	return t
}

// Status describes the tailer for the status page.
func (t *Tailer) Status() map[string]any {
	return map[string]any{"dir": t.dir, "found": t.Found, "file": t.st.File, "offset": t.st.Offset, "error": t.Err}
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

func (t *Tailer) open(name string, offset int64) bool {
	t.close()
	f, err := os.Open(filepath.Join(t.dir, name))
	if err != nil {
		t.Err = err.Error()
		return false
	}
	if fi, err := f.Stat(); err == nil && offset > fi.Size() {
		offset = 0 // the file was replaced by a shorter one
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		t.Err = err.Error()
		return false
	}
	t.f, t.rd = f, bufio.NewReaderSize(f, 256*1024)
	t.st = tailState{File: name, Offset: offset}
	t.Found, t.Err = true, ""
	return true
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
		known := false
		for _, f := range files {
			known = known || f == name
		}
		switch {
		case known:
		case name == "" && !t.backfill: // first start: begin at the end of the newest file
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
				t.st.Offset = 0
				return false
			}
		}
		if !t.open(name, off) {
			return false
		}
	}
	loc, min := time.Local, t.minT()
	for n := 0; n < maxLines; n++ {
		line, err := t.rd.ReadString('\n')
		if err != nil { // no complete line yet: put the partial line back
			if len(line) > 0 {
				t.f.Seek(t.st.Offset, io.SeekStart)
				t.rd.Reset(t.f)
			}
			return t.atEOF()
		}
		t.st.Offset += int64(len(line))
		for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
			line = line[:len(line)-1]
		}
		if e := parseLogLine(line, loc); e != nil && e.T >= min {
			uri := e.Path
			if e.Query != "" {
				uri += "?" + e.Query
			}
			t.onLine(e, uri)
		}
	}
	return true
}

// atEOF handles rotation and month change. It reports whether to poll again now.
func (t *Tailer) atEOF() bool {
	cur := filepath.Join(t.dir, t.st.File)
	fi, err := os.Stat(cur)
	hi, _ := t.f.Stat()
	if err == nil && hi != nil && os.SameFile(fi, hi) {
		if fi.Size() < t.st.Offset { // truncated in place
			return t.open(t.st.File, 0)
		}
	} else if err == nil { // replaced by a new file of the same name (size rotation)
		return t.open(t.st.File, 0)
	}
	files := t.files()
	for _, f := range files {
		if fileKey(f) > fileKey(t.st.File) {
			return t.open(f, 0)
		}
	}
	if err != nil { // current file vanished and nothing newer exists yet: its successor starts at 0
		t.close()
		t.st.Offset = 0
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
