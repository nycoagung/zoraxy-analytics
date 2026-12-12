package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// An entry of ignore_ips or trusted_proxies that is not an address is a
// config.json that cannot be used: the address it was meant to name would be
// recorded, or believed, against the owner's wish.
func TestConfigBadAddressRecordsNothing(t *testing.T) {
	load := func(content string) Config {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o600)
		return loadConfig(dir)
	}
	for _, good := range []string{
		`{"ignore_ips": ["198.51.100.7", "203.0.113.0/24", " 2001:db8::/32 ", ""]}`,
		`{"trusted_proxies": ["10.0.0.1", "::ffff:10.0.0.2", "fd00::/8"]}`,
		`{"ignore_ips": [], "trusted_proxies": []}`,
	} {
		if c := load(good); c.Err != "" {
			t.Errorf("%s: refused: %s", good, c.Err)
		}
	}
	for setting, bad := range map[string]string{
		"ignore_ips":      `{"ignore_ips": ["198.51.100.7", "198.51.100.300"]}`,
		"trusted_proxies": `{"trusted_proxies": ["10.0.0.0/33"]}`,
	} {
		c := load(bad)
		if !strings.Contains(c.Err, setting) {
			t.Errorf("%s: accepted (error %q)", bad, c.Err)
		}
	}
	if c := load(`{"ignore_ips": ["proxy.example"]}`); !strings.Contains(c.Err, "proxy.example") {
		t.Errorf("the error does not name the entry: %q", c.Err)
	}
}

// A stretch of the log without a line end, longer than any request line, is
// passed over: it is not read into memory whole, and the lines after it are
// still recorded.
func TestTailerLineTooLong(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	os.MkdirAll(logDir, 0o755)
	cfg := Config{LogDir: logDir, LogPrefix: "zr", DataDir: dir, RetentionDays: 90, Backfill: true}
	file := filepath.Join(logDir, "zr_2026-12.log")
	add := func(s string) {
		fh, _ := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		fh.WriteString(s)
		fh.Close()
	}
	var got []string
	run := func() *Tailer {
		tl := NewTailer(cfg, func(e *Event, _ string) { got = append(got, e.Path) })
		for tl.Poll(1000) {
		}
		tl.SaveState()
		return tl
	}
	junk := strings.Repeat("x", maxLogLine+maxLogLine/2)
	add(accessLine("/before") + junk)
	tl := run()
	if strings.Join(got, " ") != "/before" || tl.Unparsed != 1 {
		t.Fatalf("before the end of the long line: %v, unparsed %d", got, tl.Unparsed)
	}
	if tl.st.Offset < int64(maxLogLine) {
		t.Fatalf("the long line is read again at every poll: offset %d", tl.st.Offset)
	}
	// The plugin restarts in the middle of that line. What follows is still
	// part of it, even when it looks like a request.
	add(strings.TrimSuffix(accessLine("/forged"), "\n"))
	run()
	add("\n" + accessLine("/after"))
	tl = run()
	if strings.Join(got, " ") != "/before /after" {
		t.Fatalf("around a long line: %v", got)
	}
	// a line just under the limit is a request like any other
	got = nil
	add(strings.TrimSuffix(accessLine("/big"+strings.Repeat("a", maxLogLine-1024)), "\n") + "\n" + accessLine("/last"))
	run()
	if len(got) != 2 || !strings.HasPrefix(got[0], "/big") || got[1] != "/last" {
		t.Fatalf("a long but possible line: %d events", len(got))
	}
}

func TestAcceptsGzip(t *testing.T) {
	for h, want := range map[string]bool{
		"gzip": true, "gzip, deflate, br": true, "br;q=1.0, GZIP;q=0.8": true, "deflate,gzip ; q=0.001": true,
		"": false, "br": false, "gzip;q=0": false, "deflate, gzip; Q=0.0": false, "x-gzip": false, "identity, gzipped": false,
	} {
		if acceptsGzip(h) != want {
			t.Errorf("%q: want %v", h, want)
		}
	}
}

// The page's script is several files that share their top-level names and
// depend on the order they are loaded in. Every one must be listed in
// index.html, app.js (which starts the page) last, and nothing else may be.
func TestPageLoadsEveryScript(t *testing.T) {
	html, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, m := range regexp.MustCompile(`<script([^>]*)>`).FindAllStringSubmatch(string(html), -1) {
		src := regexp.MustCompile(`^ src="([a-z]+\.js)"$`).FindStringSubmatch(m[1])
		if src == nil {
			t.Fatalf("a script that is not one of the page's own files: %s", m[0])
		}
		listed = append(listed, src[1])
	}
	if len(listed) < 2 || listed[0] != "core.js" || listed[len(listed)-1] != "app.js" {
		t.Fatalf("order: %v", listed)
	}
	files, _ := fs.Glob(uiFS, "ui/*.js")
	var have []string
	for _, f := range files {
		have = append(have, filepath.Base(f))
		if b, _ := uiFS.ReadFile(f); !strings.HasPrefix(string(b), "'use strict';\n") {
			t.Errorf("%s does not start in strict mode", f)
		}
	}
	sorted := append([]string(nil), listed...)
	sort.Strings(sorted)
	if strings.Join(sorted, " ") != strings.Join(have, " ") {
		t.Fatalf("index.html loads %v, the folder holds %v", sorted, have)
	}
}
