package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// at stores requests written as "day HH:MM[:SS] address METHOD host/path?query status [class]".
// Day 0 is savedTestDay, day 1 the one after it.
func at(t *testing.T, st *Store, lines ...string) {
	t.Helper()
	for _, l := range lines {
		st.Add(event(t, l))
	}
}

func event(t *testing.T, line string) *Event {
	t.Helper()
	f := strings.Fields(line)
	if len(f) < 6 {
		t.Fatalf("not a request: %q", line)
	}
	if len(f[1]) == 5 {
		f[1] += ":00"
	}
	clock, err := time.Parse("15:04:05", f[1])
	if err != nil {
		t.Fatal(err)
	}
	var day int64
	fmt.Sscan(f[0], &day)
	host, uri, _ := strings.Cut(f[4], "/")
	e := req(f[3] + " /" + uri + " " + f[5])
	e.T = savedTestDay() + day*dayMs + int64(clock.Hour())*hourMs + int64(clock.Minute())*60000 + int64(clock.Second())*1000
	e.IP, e.Host, e.CC = f[2], host, "NL"
	if len(f) > 6 {
		if e.Class = f[6]; e.Class == "unlogged" {
			e.Src, e.Status = "sniff", 0
		}
	}
	return e
}

// missing are pages of three different programs, ordinary where one is installed.
var missing = []string{"/wp-login.php", "/phpmyadmin/", "/manager/html"}

// look asks for the days from..to (as in "at"), with the usual ban.
func look(st *Store, from, to int64, change ...func(*probeQuery)) *probeResult {
	q := probeQuery{from: savedTestDay() + from*dayMs, to: savedTestDay() + to*dayMs, banRule: banRule{3, 10 * 60000, 24 * hourMs}}
	for _, fn := range change {
		fn(&q)
	}
	return st.Probes(context.Background(), q)
}

func own(list ...string) func(*probeQuery) {
	return func(q *probeQuery) { q.own = list }
}

func TestSuspiciousAddresses(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 10:00 203.0.113.5 GET www.example.com/.env 404",
		"0 10:01 203.0.113.5 GET www.example.com/ 200",
		"0 10:02 203.0.113.5 GET shop.example.com/.git/config 404",
		"0 12:30 203.0.113.5 GET shop.example.com/?q=${jndi:x} 200",
		"0 11:00 203.0.113.6 GET www.example.com/.env 404",
		"0 11:00 198.51.100.1 GET www.example.com/ 200",
		"1 09:00 203.0.113.6 GET www.example.com/.env 404", // the next day: not asked for
	)
	for i := 0; i < 300; i++ { // a sync program with a wrong password
		at(t, st, "0 10:05 198.51.100.2 PROPFIND cloud.example.com/remote.php/dav/files/anna/ 401")
	}
	r := look(st, 0, 1)
	if r.Probes != 4 || r.Addresses != 2 || r.Sites != 2 || r.Capped {
		t.Fatalf("%d probes, %d addresses, %d sites", r.Probes, r.Addresses, r.Sites)
	}
	day := savedTestDay()
	want := probeAddr{IP: "203.0.113.5", CC: "NL", First: day + 10*hourMs, Last: day + 12*hourMs + 30*60000, N: 3, Sites: 2, Answered: 1,
		Kinds: map[string]int{"secret": 2, "inject": 1}}
	if !reflect.DeepEqual(r.Rows[0], want) || r.Rows[1].IP != "203.0.113.6" || r.Rows[1].N != 1 {
		t.Errorf("rows: %+v", r.Rows)
	}
}

// Trap: a single-page app answers 200 to every path.
func TestAnswersOfASiteThatAnswersEverything(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 10:00 203.0.113.5 GET app.example.com/.env 200",
		"0 10:00 203.0.113.5 GET app.example.com/.git/config 200",
		"0 10:00 203.0.113.5 GET app.example.com/actuator/env 200",
		"0 10:00 203.0.113.5 GET app.example.com/phpinfo.php 200",
		"0 10:00 203.0.113.5 GET app.example.com/assets/.env 404", // its folder of real files does say no
		"0 10:00 203.0.113.5 GET www.example.com/.env 404",
		"0 10:00 203.0.113.5 GET www.example.com/.git/config 200",
		"0 10:00 203.0.113.6 GET www.example.com/.git/config 206",
		"0 10:00 203.0.113.5 GET new.example.com/backup.sql 200", // nothing to compare with
	)
	a := look(st, 0, 1).Answers
	if a.NLook != 3 || a.NPage != 4 || a.NUnknown != 0 {
		t.Fatalf("%d to look at, %d probably the normal page, %d not known", a.NLook, a.NPage, a.NUnknown)
	}
	got := map[string]string{}
	for _, r := range a.Look {
		got[r.Host+r.Path] = fmt.Sprintf("%d %d %d %s", r.N, r.IPs, r.Status, r.Why)
	}
	if want := map[string]string{"www.example.com/.git/config": "2 2 206 differs", "new.example.com/backup.sql": "1 1 200 few"}; !reflect.DeepEqual(got, want) {
		t.Errorf("to look at: %v", got)
	}
	if len(a.Page) != 1 || a.Page[0].Host != "app.example.com" || a.Page[0].N != 4 || a.Page[0].Paths != 4 {
		t.Errorf("the normal page: %+v", a.Page)
	}
}

// Several files of one program are no sign that a site answers everything.
func TestOneLeakyServerIsNotASinglePageApp(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 10:00 203.0.113.5 GET old.example.com/wp-config.bak 200", "0 10:00 203.0.113.5 GET old.example.com/wp-config.old 200",
		"0 10:00 203.0.113.5 GET old.example.com/wp-content/debug.log 200", "0 10:00 203.0.113.5 GET old.example.com/.env 200",
		"0 10:00 203.0.113.5 GET old.example.com/.env.bak 200",
	)
	if a := look(st, 0, 1).Answers; a.NLook != 5 || a.NPage != 0 {
		t.Errorf("%d to look at, %d called the normal page", a.NLook, a.NPage)
	}
}

// Trap: batch/v1 answers 207 even on a patched site, and a page may ignore the
// query. Neither can be known from the log, and the page says so.
func TestAnswersThatCannotBeJudged(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 10:00 203.0.113.5 GET www.example.com/.env 404",
		"0 10:00 203.0.113.5 POST www.example.com/wp-json/batch/v1 207",
		"0 10:00 203.0.113.5 POST www.example.com/?rest_route=/batch/v1 207",
		"0 10:00 203.0.113.5 GET www.example.com/?file=../../../../etc/passwd 200",
	)
	a := look(st, 0, 1).Answers
	if a.NLook != 0 || a.NPage != 0 || a.NUnknown != 3 {
		t.Errorf("%d to look at, %d normal page, %d not known: %+v", a.NLook, a.NPage, a.NUnknown, a.Unknown)
	}
}

// How a site answers is judged over a week, also when one minute is shown.
// And a file that is gone since is shown with its last answer.
func TestAnswersAreJudgedOverAWeek(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 10:00 203.0.113.5 GET app.example.com/.env 200", "0 10:00 203.0.113.5 GET app.example.com/.git/config 200", "0 10:00 203.0.113.5 GET app.example.com/actuator/env 200",
		"2 10:00 203.0.113.9 GET app.example.com/.env 200",
		"2 10:00 203.0.113.9 GET www.example.com/.env 200", "2 11:00 203.0.113.8 GET www.example.com/.env 404",
	)
	a := look(st, 2, 3).Answers
	if a.NPage != 1 || a.NLook != 1 || a.Look[0].Status != 200 || a.Look[0].Now != 404 {
		t.Errorf("%d normal page; to look at: %+v", a.NPage, a.Look)
	}
}

func TestBanPreview(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		// the third probe in ten minutes begins a ban, and is stopped itself
		"0 10:00 203.0.113.5 GET www.example.com/.env 404", "0 10:04 203.0.113.5 GET www.example.com/.env.bak 404",
		"0 10:05 203.0.113.5 GET www.example.com/ 200", // before the ban
		"0 10:09 203.0.113.5 GET www.example.com/.git/config 404",
		"0 10:10 203.0.113.5 GET www.example.com/.aws/credentials 404",
		"0 10:11 203.0.113.5 GET www.example.com/about 200", "0 10:12 203.0.113.5 GET www.example.com/x 404",
		"0 10:13 203.0.113.5 GET www.example.com/y 403 blacklist", // Zoraxy refused it already
		// too slow: never three in ten minutes
		"0 10:00 203.0.113.6 GET www.example.com/.env 404", "0 10:06 203.0.113.6 GET www.example.com/.env.bak 404", "0 10:12 203.0.113.6 GET www.example.com/.git/config 404",
		"0 10:13 203.0.113.6 GET www.example.com/ 200",
	)
	b := look(st, 0, 1).Ban
	if b.Addresses != 1 || b.Stopped != 2 || b.Of != 7 || b.Lost != 1 || b.Refused != 1 || b.Blocked != 1 {
		t.Errorf("%+v", b)
	}
	if b := look(st, 0, 1, func(q *probeQuery) { q.limit = 1 }).Ban; b.Addresses != 2 || b.Stopped != 7 || b.Lost != 3 {
		t.Errorf("banned at the first probe: %+v", b)
	}
	if b := look(st, 0, 1, func(q *probeQuery) { q.window = 15 * 60000 }).Ban; b.Addresses != 2 {
		t.Errorf("three in fifteen minutes: %+v", b)
	}
}

// A ban runs on over midnight, over the start of the period on show, and ends.
func TestBanAcrossMidnight(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 23:40 203.0.113.5 GET www.example.com/.env 404", "0 23:41 203.0.113.5 GET www.example.com/.env.bak 404", "0 23:42 203.0.113.5 GET www.example.com/.git/config 404",
		// no probe on this day: it is known by the day before alone
		"1 08:00 203.0.113.5 GET www.example.com/ 200", "1 23:41 203.0.113.5 GET www.example.com/ 200", "1 23:43 203.0.113.5 GET www.example.com/ 200",
	)
	st.Flush()
	for name, st := range map[string]*Store{"kept in memory": st, "from the files": openStore(t, st.dir)} {
		r := look(st, 1, 2)
		if r.Ban.Addresses != 1 || r.Ban.Lost != 2 || r.Probes != 0 || r.Addresses != 0 {
			t.Errorf("%s: %+v, %d probes", name, r.Ban, r.Probes)
		}
		if r := look(st, 1, 2, func(q *probeQuery) { q.ban = hourMs }); r.Ban.Lost != 0 || r.Ban.Addresses != 0 {
			t.Errorf("%s: a ban of an hour: %+v", name, r.Ban)
		}
	}
}

// People and monitors that would lose far more than was gained come first.
func TestBanOfAnOrdinaryVisitorStandsOut(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i, page := range missing {
		at(t, st, "0 10:00 198.51.100.7 GET www.example.com"+page+" 404", fmt.Sprintf("0 10:00 203.0.113.5 GET www.example.com/%d/.env 404", i))
	}
	for i := 0; i < 30; i++ { // in three quarters of an hour
		for _, min := range []string{"00", "15", "44"} {
			at(t, st, "0 11:"+min+" 198.51.100.7 GET www.example.com/news 200")
			if i > 0 { // a scanner that comes back asks for the front page as well, and for names that are not in the list
				at(t, st, "0 11:"+min+" 203.0.113.5 GET www.example.com/ 200")
			}
		}
	}
	b := look(st, 0, 1).Ban
	if b.Addresses != 2 || b.Lost != 90+87 || len(b.Ordinary) != 1 || b.Ordinary[0].IP != "198.51.100.7" || b.Ordinary[0].Lost != 90 || b.Ordinary[0].N != 3 {
		t.Errorf("%+v", b)
	}
	page, err := os.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if say := fmt.Sprintf("at least %d ordinary requests for each probe", ordinaryShare); !strings.Contains(string(page), say) {
		t.Errorf("the page does not say %q", say)
	}
}

// The owner's own addresses are shown apart and counted nowhere else.
func TestOwnAddressesAreApart(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 4; i++ {
		at(t, st, "0 10:00 198.51.100.7 GET www.example.com/.env 200", "0 10:00 2001:db8:1::9 GET www.example.com/.env 404", fmt.Sprintf("0 10:00 203.0.113.5 GET www.example.com/%d/.env 404", i))
	}
	r := look(st, 0, 1, own("198.51.100.0/24", " 2001:db8:1::/48", "192.0.2.1"))
	if r.Probes != 4 || r.Addresses != 1 || r.Rows[0].IP != "203.0.113.5" || r.Ban.Addresses != 1 || r.Ban.Of != 4 || r.Answers.NLook+r.Answers.NPage+r.Answers.NUnknown != 0 {
		t.Errorf("own addresses were counted: %+v", r)
	}
	if len(r.Own) != 3 || r.Own[0].Entry != "198.51.100.0/24" || r.Own[0].N != 4 || r.Own[0].Look != 4 || r.Own[1].N != 4 || r.Own[1].Look != 0 ||
		r.Own[0].Kinds["secret"] != 4 || r.Own[2].Entry != "192.0.2.1" || r.Own[2].N != 0 || r.Own[2].IP != "192.0.2.1" || r.Own[0].IP != "" {
		t.Errorf("own addresses: %+v", r.Own)
	}
	if r := look(st, 0, 1); r.Addresses != 3 || len(r.Own) != 0 { // not listed: a hacked device at home should show up
		t.Errorf("without own_ips: %d addresses", r.Addresses)
	}
}

// With mask_ips a row is a whole network. The owner's own requests in it were
// marked when they were recorded.
func TestMaskedAddresses(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 3; i++ {
		e := event(t, "0 10:00 198.51.100.0/24 GET www.example.com/.env 404")
		e.Own = i == 0
		st.Add(e)
	}
	r := look(st, 0, 1, own("198.51.100.7"))
	if r.Probes != 2 || r.Addresses != 1 || r.Rows[0].IP != "198.51.100.0/24" || r.Rows[0].N != 2 || r.Own[0].N != 1 {
		t.Errorf("%d probes, rows %+v, own %+v", r.Probes, r.Rows, r.Own)
	}
}

// Behind a proxy that does not name the visitor the address is the proxy's.
func TestHiddenVisitorsAreNotListed(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 5; i++ {
		e := event(t, "0 10:00 192.0.2.1 GET www.example.com/.git/config 200")
		e.Via = viaHidden
		st.Add(e)
	}
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 404")
	r := look(st, 0, 1)
	if r.Probes != 6 || r.Hidden != 5 || r.Addresses != 1 || r.Ban.Addresses != 0 || r.Ban.Of != 1 || r.Answers.NLook != 5 || r.Answers.Look[0].IPs != 0 {
		t.Errorf("%+v", r)
	}
}

// Requests of tagged hosts were once stored a second time, without an answer
// (see CHANGELOG, 1.8.1). Those days are still in the files.
func TestOldDoubleEntriesAreLeftOut(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 2; i++ {
		at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 404", "0 10:00 203.0.113.5 GET www.example.com/.env 0 unlogged", "0 10:00 203.0.113.5 GET quiet.example.com/.env 0 unlogged")
	}
	if r := look(st, 0, 1); r.Probes != 4 || r.Sites != 2 {
		t.Errorf("%d probes on %d sites, want 2 on each", r.Probes, r.Sites)
	}
}

func TestSuspiciousWithFilters(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st,
		"0 10:00 203.0.113.5 GET app.example.com/.env 200", "0 10:00 203.0.113.5 GET app.example.com/.git/config 200", "0 10:00 203.0.113.5 GET app.example.com/actuator/env 200",
		"0 10:01 203.0.113.6 GET www.example.com/.env 404", "0 10:02 203.0.113.6 GET www.example.com/.env.bak 404", "0 10:03 203.0.113.6 GET www.example.com/.git/config 404", "0 10:04 203.0.113.6 GET www.example.com/ 200",
	)
	at(t, st, "2 10:00 198.51.100.1 GET www.example.com/ 200", "3 10:00 198.51.100.1 GET www.example.com/ 200")
	file := openStore(t, st.dir)
	st.Flush()
	file.mu.Lock()
	file.floor = time.Now().UnixMilli()
	file.mu.Unlock()
	for name, st := range map[string]*Store{"ring": st, "files": file} {
		with := func(d, v string) func(*probeQuery) {
			return func(q *probeQuery) { q.f = &Filter{Eq: map[string]string{d: v}} }
		}
		if r := look(st, 0, 1, with("host", "www.example.com")); r.Probes != 3 || r.Addresses != 1 || r.Sites != 1 || r.Ban.Lost != 1 {
			t.Errorf("%s, one site: %+v", name, r)
		}
		// one path alone would not show that the site answers everything
		if r := look(st, 0, 1, with("path", "/.env")); r.Probes != 2 || r.Answers.NPage != 1 || r.Answers.NLook != 0 {
			t.Errorf("%s, one path: %+v", name, r.Answers)
		}
		if a, b := look(st, 0, 1, with("cc", "NL")), look(st, 0, 1); !reflect.DeepEqual(a, b) {
			t.Errorf("%s: a filter that fits everything gives\n%+v, no filter\n%+v", name, a, b)
		}
	}
}

// ---------- the summary kept for each day ----------

func probesText(st *Store) string {
	b, _ := json.Marshal(look(st, 0, 2))
	return string(b)
}

func manyProbes(t *testing.T, from, to int) []string {
	var out []string
	paths := []string{".env 404", ".git/config 200", "news 200", "wp-login.php 404", "x 404", "?a=../../../etc/passwd 200"}
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprintf("%d %02d:%02d:%02d 203.0.113.%d GET site%d.example.com/%s", i%2, i/60%24, i%60, i%7, i%40, i%5, paths[i%len(paths)]))
	}
	return out
}

func TestSavedProbesMatchFullCount(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	at(t, st, manyProbes(t, 0, 900)...)
	first := probesText(st)
	at(t, st, manyProbes(t, 900, 1500)...) // these come while the days are in memory
	live := probesText(st)
	st.Close()
	name := dayOf(savedTestDay() + dayMs)
	fresh := func(change func(st *Store)) string {
		t.Helper()
		st := openStore(t, dir)
		defer st.Close()
		if change != nil {
			change(st)
		}
		return probesText(st)
	}
	drop := func(st *Store) {
		for d := int64(-2); d < 4; d++ {
			os.Remove(st.probesPath(dayOf(savedTestDay() + d*dayMs)))
		}
	}
	want := fresh(drop)
	if live != want || first == want {
		t.Fatalf("kept current in memory:\n%s\nwant\n%s", live, want)
	}
	if got := fresh(nil); got != want {
		t.Fatalf("read back:\n%s\nwant\n%s", got, want)
	}
	if fi, err := os.Stat((&Store{dir: dir}).probesPath(name)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the saved file: %v %v", fi, err)
	}
	rewrite := func(change func(*savedProbes)) func(*Store) {
		return func(st *Store) {
			f, err := os.Open(st.probesPath(name))
			if err != nil {
				t.Fatal(err)
			}
			zr, _ := gzip.NewReader(f)
			var sv savedProbes
			if err := json.NewDecoder(zr).Decode(&sv); err != nil {
				t.Fatal(err)
			}
			f.Close()
			change(&sv)
			out, _ := os.Create(st.probesPath(name))
			zw := gzip.NewWriter(out)
			json.NewEncoder(zw).Encode(&sv)
			zw.Close()
			out.Close()
		}
	}
	wrong := func(sv *savedProbes) { sv.IPs[0] = "192.0.2.99" } // so that using it would show
	for what, change := range map[string]func(*Store){
		"rubbish":                      func(st *Store) { os.WriteFile(st.probesPath(name), []byte("x"), 0o600) },
		"counted with another list":    rewrite(func(sv *savedProbes) { sv.Rules = "0"; wrong(sv) }),
		"another version":              rewrite(func(sv *savedProbes) { sv.V++; wrong(sv) }),
		"another day":                  rewrite(func(sv *savedProbes) { sv.Day = "20200101"; wrong(sv) }),
		"the day before has changed":   rewrite(func(sv *savedProbes) { sv.Prev += 100; wrong(sv) }),
		"claims more than there is":    rewrite(func(sv *savedProbes) { sv.Size += 9; wrong(sv) }),
		"ends differently":             rewrite(func(sv *savedProbes) { sv.Tail = "0"; wrong(sv) }),
		"an address that is not there": rewrite(func(sv *savedProbes) { sv.Items[1] = 1 << 30 }),
		"a pattern that is not there":  rewrite(func(sv *savedProbes) { sv.Items[5] = 255 }),
		"a time outside the day":       rewrite(func(sv *savedProbes) { sv.Items[0] = 1 << 31 }),
		"half an entry":                rewrite(func(sv *savedProbes) { sv.Items = sv.Items[:len(sv.Items)-3] }),
	} {
		if got := fresh(change); got != want {
			t.Errorf("%s: the saved file was believed", what)
		}
	}
}

// What a list of patterns does not know today it may know tomorrow, and the
// files of ended days are made ahead of need.
func TestEndedDaysAreSavedAheadWithTheirProbes(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	at(t, st, manyProbes(t, 0, 200)...)
	st.Flush()
	old := time.Now().Add(-time.Hour)
	for d := int64(0); d < 2; d++ {
		os.Chtimes(st.path(dayOf(savedTestDay()+d*dayMs)), old, old)
	}
	n := 0
	for ; n < 10 && st.saveEndedProbes(context.Background(), time.Now()); n++ {
	}
	if n != 2 {
		t.Fatalf("%d days saved, want 2", n)
	}
	day := dayOf(savedTestDay())
	b, _ := os.ReadFile(st.probesPath(day))
	os.WriteFile(st.probesPath(day), b[:20], 0o600) // damaged, or of another list: made again
	if !st.saveEndedProbes(context.Background(), time.Now()) || st.saveEndedProbes(context.Background(), time.Now()) {
		t.Error("a file that cannot be used is not made again, or again and again")
	}
	st.Prune(1, time.Now())
	if _, err := os.Stat(st.probesPath(day)); !os.IsNotExist(err) {
		t.Errorf("the summary outlived its day: %v", err)
	}
}

// Whatever is sent, a day's summary stays small, and says when it is not all.
func TestProbeSummaryIsBounded(t *testing.T) {
	d := newProbeDay(0)
	for i := 0; i < maxProbes+maxRest; i++ {
		e := &Event{T: int64(i % 1000), Host: fmt.Sprintf("h%d.example", i), IP: fmt.Sprintf("2001:db8::%x", i), Path: fmt.Sprintf("/%d/.env", i), Method: "GET", Status: 404}
		d.add(e)
		e.Path = "/"
		d.add(e)
	}
	if !d.capped || len(d.items) > maxProbes+maxRest || len(d.paths) > maxProbePaths+1 || len(d.hosts) > maxProbeHosts+1 || len(d.ips) > maxProbes+1 {
		t.Errorf("%d entries, %d paths, %d hosts, %d addresses", len(d.items), len(d.paths), len(d.hosts), len(d.ips))
	}
	one := newProbeDay(0)
	one.add(&Event{T: 1, IP: "203.0.113.5", Path: "/.env", Method: "GET", Status: 404})
	for i := 0; i < maxRest; i++ {
		one.add(&Event{T: 5, IP: "203.0.113.5", Path: "/", Method: "GET", Status: 200})
	}
	if one.capped || one.restCapped || one.snapshot().restOf[0] != maxRestEach || len(one.items) != maxRestEach+1 {
		t.Errorf("one address takes %d entries", len(one.items))
	}
}

// A summary saved while its day was still going on is topped up from the rest
// of the events file, also for an address that sent its probes the day before.
func TestSavedProbesAreToppedUp(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	at(t, st, "0 23:00 203.0.113.5 GET www.example.com/.env 404", "0 23:01 203.0.113.5 GET www.example.com/.env.bak 404", "0 23:02 203.0.113.5 GET www.example.com/.git/config 404",
		"1 01:00 203.0.113.5 GET www.example.com/a 200")
	if b := look(st, 1, 2).Ban; b.Lost != 1 {
		t.Fatalf("before: %+v", b)
	}
	st.Close()
	st = openStore(t, dir)
	at(t, st, "1 02:00 203.0.113.5 GET www.example.com/b 200", "1 03:00 203.0.113.6 GET www.example.com/.env 404", "1 03:01 203.0.113.6 GET www.example.com/c 200")
	if r := look(st, 1, 2, func(q *probeQuery) { q.limit = 1 }); r.Ban.Lost != 3 || r.Probes != 1 {
		t.Errorf("after: %d probes, %+v", r.Probes, r.Ban)
	}
}

// Old log lines have no client address. Nobody can be listed for them.
func TestProbesWithoutAnAddress(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 4; i++ {
		e := event(t, "0 10:00 - GET www.example.com/.env 404")
		e.IP = ""
		st.Add(e)
		e = event(t, "0 10:01 - GET www.example.com/ 200")
		e.IP = ""
		st.Add(e)
	}
	if r := look(st, 0, 1); r.Probes != 4 || r.Hidden != 4 || r.Addresses != 0 || r.Ban.Addresses != 0 {
		t.Errorf("%+v", r)
	}
}

// ---------- the page and its API ----------

func TestProbesAPI(t *testing.T) {
	a, st := testApp(t)
	cfg := a.pipe.config()
	cfg.OwnIPs, cfg.StoreQuery, cfg.MaskIPs = []string{"198.51.100.0/24"}, true, false
	a.pipe.Set(cfg)
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 404", "0 10:01 203.0.113.5 GET www.example.com/.env.bak 404", "0 10:02 203.0.113.5 GET www.example.com/.git/config 200",
		"0 10:03 203.0.113.5 GET www.example.com/ 200", "0 12:00 203.0.113.5 GET www.example.com/ 200", "0 10:00 198.51.100.7 GET www.example.com/.env 404")
	h := a.routes()
	get := func(method, params, site string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, uiPath+"/api/probes?"+params, nil)
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	period := fmt.Sprintf("from=%d&to=%d", savedTestDay(), savedTestDay()+dayMs)
	type answer struct {
		Range         string
		From, To, Now int64
		Final         bool
		Probes        int
		Rows          []probeAddr
		Ban           banPreview
		Own           []ownEntry
		Rule          struct{ N, Min, H int }
		Patterns      int
		PatternsDate  string `json:"patterns_date"`
		StoreQuery    bool   `json:"store_query"`
		MaskIPs       bool   `json:"mask_ips"`
	}
	ask := func(params string) answer {
		t.Helper()
		w := get("GET", params, "same-origin")
		var out answer
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatalf("%s: %d %s", params, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "null") {
			t.Errorf("%s: an empty list is null: %s", params, w.Body)
		}
		return out
	}
	out := ask(period)
	if out.Range != "custom" || out.From != savedTestDay() || out.To != savedTestDay()+dayMs || !out.Final || out.Now == 0 || out.Probes != 3 || len(out.Rows) != 1 ||
		out.Ban.Addresses != 1 || out.Ban.Lost != 2 || len(out.Own) != 1 || out.Own[0].N != 1 || out.Patterns != len(probeRules) || out.PatternsDate != probeDate || !out.StoreQuery || out.MaskIPs {
		t.Errorf("%+v", out)
	}
	if out.Rule.N != 3 || out.Rule.Min != 10 || out.Rule.H != 24 {
		t.Errorf("the usual ban: %+v", out.Rule)
	}
	if out := ask(period + "&ban_n=2&ban_min=5&ban_h=1"); out.Rule.N != 2 || out.Rule.Min != 5 || out.Rule.H != 1 || out.Ban.Stopped != 2 || out.Ban.Lost != 1 {
		t.Errorf("another ban: %+v %+v", out.Rule, out.Ban)
	}
	for _, bad := range []string{"&ban_n=0&ban_min=0&ban_h=0", "&ban_n=21&ban_min=61&ban_h=169", "&ban_n=x&ban_min=-1&ban_h=1e9"} {
		if out := ask(period + bad); out.Rule.N != 3 || out.Rule.Min != 10 || out.Rule.H != 24 {
			t.Errorf("%s: %+v", bad, out.Rule)
		}
	}
	// ordinary requests are kept for a day after a probe, so it reckons no further
	at(t, st, "2 10:00 203.0.113.5 GET www.example.com/.env.old 404")
	long := fmt.Sprintf("from=%d&to=%d", savedTestDay(), savedTestDay()+3*dayMs)
	if day, week := ask(long), ask(long+"&ban_h=168"); week.Rule.H != 168 || week.Ban.Stopped != 1 || week.Ban.Of != 4 || !reflect.DeepEqual(week.Ban, day.Ban) {
		t.Errorf("a ban of a week: %+v %+v", week.Rule, week.Ban)
	}
	if out := ask(period + "&f.ip=203.0.113.9"); out.Probes != 0 {
		t.Errorf("the filter is not used: %+v", out)
	}
	for name, change := range map[string]func(*Config){"ban_skip_hosts": func(c *Config) { c.BanSkipHosts = []string{"www.example.com"} },
		"trusted_proxies": func(c *Config) { c.TrustedProxies = []string{"203.0.113.5"} }} {
		was := a.pipe
		if a.pipe = banPipe(t, change); ask(period).Ban.Addresses != 0 {
			t.Errorf("the preview does not know %s", name)
		}
		a.pipe = was
	}
	if out := ask("range=30m"); out.Range != "30m" || out.Final || out.Probes != 0 {
		t.Errorf("realtime: %+v", out)
	}
	for _, c := range []struct {
		method, params, site string
		code                 int
	}{{"POST", period, "", 405}, {"GET", "from=5&to=2", "", 400}, {"GET", period, "cross-site", 403}} {
		if w := get(c.method, c.params, c.site); w.Code != c.code {
			t.Errorf("%+v: %d", c, w.Code)
		}
	}
}

// The page has a name for each kind of probe, knows the limits of the ban
// preview, and is one of the files the page loads.
func TestPageKnowsTheProbes(t *testing.T) {
	read := func(name string) string {
		b, err := uiFS.ReadFile("ui/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	js := read("probes.js")
	m := regexp.MustCompile(`(?s)const KINDS = \{(.*?)\};`).FindStringSubmatch(js)
	if m == nil {
		t.Fatal("no KINDS")
	}
	var named []string
	for _, k := range regexp.MustCompile(`(\w+): '`).FindAllStringSubmatch(m[1], -1) {
		named = append(named, k[1])
	}
	if !reflect.DeepEqual(named, probeKinds) {
		t.Errorf("the page names %v, the server has %v", named, probeKinds)
	}
	for _, c := range [][2]string{
		{"settings.js", fmt.Sprintf("const BAN_MAX = [%d, %d, %d];", banN.max, banMin.max, banH.max)},
		{"settings.js", fmt.Sprintf("const KEEP_MAX = %d;", keepDays.max)},
		{"settings.js", fmt.Sprintf("const PREVIEW_HOURS = %d;", probeMemory/hourMs)},
		{"index.html", fmt.Sprintf("reckons with %d hours at most", probeMemory/hourMs)},
		{"core.js", "const BANNED = '" + bannedClass + "';"},
	} {
		if !strings.Contains(read(c[0]), c[1]) {
			t.Errorf("%s does not say %s", c[0], c[1])
		}
	}
	// a field for each setting, of its kind
	for i := range reflect.TypeFor[pageSettings[[]string]]().NumField() {
		f := reflect.TypeFor[pageSettings[[]string]]().Field(i)
		attr := "data-set"
		if f.Type == reflect.TypeFor[*[]string]() {
			attr = "data-list"
		}
		if n := strings.Count(read("index.html"), attr+`="`+f.Tag.Get("json")+`"`); n != 1 {
			t.Errorf("index.html has %d fields for %s", n, f.Tag.Get("json"))
		}
	}
	for _, why := range []string{offConfig, offError, offWrong, offZoraxy} {
		if !regexp.MustCompile(`(?s)const BAN_OFF = \{[^}]*\b` + why + `: '`).MatchString(read("banned.js")) {
			t.Errorf("the page has no words for a ban that is off because of %q", why)
		}
	}
}

// A ban gains nothing where a rule of Zoraxy had refused the probe already, and
// the plugin is not asked about such a request, so it brings no ban either.
func TestBanDoesNotCountWhatZoraxyRefused(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 403 blacklist", "0 10:01 203.0.113.5 GET www.example.com/.env.bak 403 blacklist",
		"0 10:02 203.0.113.5 GET www.example.com/.git/config 403 blacklist", "0 10:03 203.0.113.5 GET shop.example.com/.env 404")
	if r := look(st, 0, 1); r.Probes != 4 || r.Ban.Addresses != 0 || r.Ban.Of != 1 {
		t.Errorf("%d probes, %+v", r.Probes, r.Ban)
	}
	at(t, st, "0 10:04 203.0.113.5 GET shop.example.com/.env.bak 404", "0 10:05 203.0.113.5 GET shop.example.com/.git/config 404",
		"0 10:06 203.0.113.5 GET www.example.com/.env 403 blacklist", "0 10:07 203.0.113.5 GET shop.example.com/.env 404")
	e := event(t, "0 10:08 203.0.113.5 GET www.example.com/about 403 blacklist")
	e.Src = "log" // refused before Zoraxy asks the plugin
	st.Add(e)
	if r := look(st, 0, 1); r.Probes != 8 || r.Ban.Addresses != 1 || r.Ban.Stopped != 2 || r.Ban.Of != 4 || r.Ban.Blocked != 2 {
		t.Errorf("%d probes, %+v", r.Probes, r.Ban)
	}
}

// While a ban is on, its refusals are in the log. The preview goes on as if
// they had got through, or it would show less the better the ban works.
func TestPreviewWhileABanIsOn(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 404", "0 10:01 203.0.113.5 GET www.example.com/.env.bak 404", "0 10:02 203.0.113.5 GET www.example.com/.git/config 403 "+bannedClass,
		"0 10:03 203.0.113.5 GET www.example.com/.aws/credentials 403 "+bannedClass, "0 10:04 203.0.113.5 GET www.example.com/about 403 "+bannedClass,
		"0 10:05 203.0.113.5 GET www.example.com/ 403 blacklist")
	for limit, want := range map[int]banPreview{3: {Addresses: 1, Stopped: 2, Of: 4, Lost: 1, Blocked: 1}, 4: {Addresses: 1, Stopped: 1, Of: 4, Lost: 1, Blocked: 1}, 5: {Of: 4}} {
		want.Ordinary = []banned{}
		if b := look(st, 0, 1, func(q *probeQuery) { q.limit = limit }).Ban; !reflect.DeepEqual(b, want) {
			t.Errorf("at %d probes: %+v", limit, b)
		}
	}
}

// A page that is missing is a probe also when the ban refused the request
// before the site could say so. Otherwise a scanner that asks for nothing else
// would look like a visitor who lost ordinary pages.
func TestRefusedPagesThatAreNotThere(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/wp-login.php 404", "0 10:01 203.0.113.5 GET www.example.com/phpmyadmin/ 404", "0 10:02 203.0.113.5 GET www.example.com/manager/html 404")
	for i := 0; i < 300; i++ {
		at(t, st, fmt.Sprintf("0 %d:%02d 203.0.113.5 GET www.example.com/wp-login.php 403 %s", 11+i/60, i%60, bannedClass))
	}
	if r := look(st, 0, 1); r.Probes != 303 || r.Ban.Stopped != 300 || r.Ban.Lost != 0 || len(r.Ban.Ordinary) != 0 || r.Answers.NLook != 0 {
		t.Errorf("%d probes, %+v", r.Probes, r.Ban)
	}
}

// What the ban does not count brings none in the preview either: requests on
// sites without the tag, and those that store files.
func TestPreviewCountsWhatTheBanCounts(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 5; i++ {
		e := event(t, fmt.Sprintf("0 10:0%d 203.0.113.5 GET untagged.example.com/%d/.env 404", i, i))
		e.Src = "log"
		st.Add(e)
		at(t, st, fmt.Sprintf("0 10:0%d 203.0.113.6 PUT files.example.com/%d/.env 201", i, i), fmt.Sprintf("0 10:0%d 203.0.113.7 GET www.example.com/%d/.env 404", i, i),
			fmt.Sprintf("0 10:0%d 203.0.113.8 GET www.example.com/%d/.env 404", i, i), fmt.Sprintf("0 10:0%d 203.0.113.9 GET www.example.com/%d/wp-login.php 404", i, i))
	}
	safe := func(q *probeQuery) { q.safe = parsePrefixes([]string{"203.0.113.8"}) } // a trusted proxy, say
	if r := look(st, 0, 1, safe); r.Probes != 25 || r.Ban.Addresses != 1 || r.Ban.Stopped != 3 {
		t.Errorf("%d probes, %+v", r.Probes, r.Ban)
	}
}

// The list of WordPress users is also asked for by its own pages: a probe to
// look at, but for the ban an ordinary request.
func TestPreviewTakesWordPressPagesForOrdinary(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 404", "0 10:01 203.0.113.5 GET www.example.com/.env.bak 404", "0 10:02 203.0.113.5 GET www.example.com/.git/config 404",
		"0 10:03 203.0.113.5 GET www.example.com/wp-json/wp/v2/users 200", "0 10:04 203.0.113.5 GET www.example.com/about 200")
	if r := look(st, 0, 1); r.Probes != 4 || r.Ban.Of != 3 || r.Ban.Stopped != 1 || r.Ban.Lost != 2 {
		t.Errorf("%d probes, %+v", r.Probes, r.Ban)
	}
}

// Sites without the ban are left out of its preview as well.
func TestPreviewLeavesOutSitesWithoutTheBan(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET free.example.com/.env 404", "0 10:01 203.0.113.5 GET free.example.com/.env.bak 404", "0 10:02 203.0.113.5 GET free.example.com/.git/config 404",
		"0 10:03 203.0.113.6 GET www.example.com/.env 404", "0 10:04 203.0.113.6 GET www.example.com/.env.bak 404", "0 10:05 203.0.113.6 GET www.example.com/.git/config 404",
		"0 10:06 203.0.113.6 GET free.example.com/about 200", "0 10:07 203.0.113.6 GET free.example.com/.env 404")
	r := look(st, 0, 1, func(q *probeQuery) { q.skip = map[string]bool{"free.example.com": true} })
	if b := r.Ban; r.Probes != 7 || b.Addresses != 1 || b.Stopped != 1 || b.Lost != 0 {
		t.Errorf("%d probes, %+v", r.Probes, b)
	}
}

// ---------- what a visitor may try against this view ----------

// Many made-up names and paths fill the tables of a day. What got an answer
// must still be named, and the figures say that they are not all.
func TestFloodingDoesNotHideAnAnswer(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < maxProbeHosts+5; i++ {
		at(t, st, fmt.Sprintf("0 01:00 203.0.113.5 GET made-up-%d.example.net/.env 404", i))
	}
	for i := 0; i < maxProbePaths+5; i++ {
		at(t, st, fmt.Sprintf("0 02:00 203.0.113.5 GET www.example.com/%d/.env 404", i))
	}
	at(t, st, "0 03:00 203.0.113.5 GET late.example.net/.env 200", "0 03:00 203.0.113.5 GET late.example.net/.git/config 200", "0 03:00 203.0.113.5 GET late.example.net/phpinfo.php 200",
		"0 09:00 203.0.113.5 GET shop.example.com/copy/.env 200")
	r := look(st, 0, 1)
	if !r.Capped {
		t.Error("nothing says that not all is counted one by one")
	}
	found := false
	for _, a := range r.Answers.Look {
		found = found || a.Host == "shop.example.com" && a.Path == "/copy/.env"
	}
	if !found {
		t.Errorf("the answer of shop.example.com is not named: %+v", r.Answers.Look)
	}
	// all that did not fit is no one site, so nothing is known of how "it" answers
	d := newProbeDay(savedTestDay())
	for _, p := range []string{"/.env", "/.git/config", "/phpinfo.php", "/actuator/env"} {
		e := event(t, "0 10:00 203.0.113.5 GET x"+p+" 200")
		e.Host = otherLabel
		d.add(e)
	}
	m := map[string]*hostAnswers{}
	d.judge(0, savedTestDay()+dayMs, m)
	if len(m) != 0 {
		t.Errorf("the rest was judged as one site: %v", m)
	}
}

// One site with many answers does not push the one of another off the list.
func TestLongListOfAnswersIsCutFairly(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 01:00 203.0.113.9 GET shop.example.com/.git/config 200")
	for i := 0; i < answerRows+50; i++ {
		at(t, st, fmt.Sprintf("0 02:00 203.0.113.5 GET www.example.com/x%d/.env 200", i))
	}
	a := look(st, 0, 1).Answers
	if len(a.Look) != answerRows || a.NLook != answerRows+51 || a.LookRows != answerRows+51 {
		t.Fatalf("%d rows of %d, %d answers", len(a.Look), a.LookRows, a.NLook)
	}
	if a.Look[len(a.Look)-1].Host != "shop.example.com" {
		t.Error("the older answer of the other site is not on the list")
	}
}

// Everybody comes from a new address: the answer stays small, and all probes
// are counted.
func TestVisitorsOfOneAnswerAreBounded(t *testing.T) {
	v := newProbeView(probeQuery{to: 100 * dayMs, banRule: banRule{3, 1, hourMs}}, nil)
	n := 0
	for day := int64(0); n <= maxVisitors+maxProbeIPs; day++ {
		d := newProbeDay(day * dayMs)
		for i := 0; i < maxProbeIPs+10; i++ {
			d.add(&Event{T: d.start + 1, Host: "www.example.com", IP: fmt.Sprintf("2001:db8:%x::%x", day, i), Path: "/.env", Method: "GET", Status: 404})
			n++
		}
		if len(d.ips) > maxProbeIPs+1 || !d.capped {
			t.Fatalf("%d addresses in one day", len(d.ips))
		}
		v.addDay(d.snapshot(), 0)
	}
	if r := v.result(); len(v.who) > maxVisitors || !r.Capped || r.Probes != n || r.Hidden != 0 {
		t.Errorf("%d visitors, %d probes of %d, %d hidden", len(v.who), r.Probes, n, r.Hidden)
	}
}

// One address with very many requests makes only the figure uncertain that
// it changes, and none if it is the owner's.
func TestBusyAddressDoesNotBlurTheOthers(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 198.51.100.7 GET www.example.com/.env 404", "0 10:00 203.0.113.5 GET www.example.com/.env 404")
	e := event(t, "0 10:01 198.51.100.7 GET cloud.example.com/remote.php/dav/ 207")
	for i := 0; i <= maxRestEach; i++ {
		st.Add(e)
	}
	if r := look(st, 0, 1, own("198.51.100.7")); r.Capped || r.Ban.Capped || r.Probes != 1 {
		t.Errorf("the owner's requests: %v %v", r.Capped, r.Ban.Capped)
	}
	if r := look(st, 0, 1); r.Capped || !r.Ban.Capped {
		t.Errorf("another's requests: %v %v", r.Capped, r.Ban.Capped)
	}
}

// ---------- midnight ----------

// The day before is read without asking who had probed even before it. That
// must not be saved as if it were all.
func TestDayReadInPassingIsNotSavedAsWhole(t *testing.T) {
	dir := t.TempDir()
	st := openStore(t, dir)
	at(t, st, "0 23:00 203.0.113.5 GET www.example.com/.env 404", "1 01:00 203.0.113.5 GET www.example.com/a 200")
	first := func(q *probeQuery) { q.limit = 1 }
	look(st, 1, 2, first) // saves the start of day 1
	st.Close()
	st = openStore(t, dir)
	for i := 0; i < 40; i++ {
		at(t, st, "1 02:00 203.0.113.5 GET www.example.com/b 200")
	}
	at(t, st, "2 01:00 203.0.113.6 GET www.example.com/ 200")
	look(st, 2, 3, first) // day 1 is now the day before
	if r := look(st, 1, 2, first); r.Ban.Lost != 41 {
		t.Errorf("in memory: %d lost, want 41", r.Ban.Lost)
	}
	st.Close()
	if r := look(openStore(t, dir), 1, 2, first); r.Ban.Lost != 41 {
		t.Errorf("from the file: %d lost, want 41", r.Ban.Lost)
	}
}

// A probe from just before midnight may be recorded after it, when the new
// day is in memory already.
func TestLateProbeOfTheDayBefore(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 12:00 198.51.100.1 GET www.example.com/ 200")
	for i := 0; i < 20; i++ {
		at(t, st, "1 00:10 203.0.113.5 GET www.example.com/ 200")
	}
	first := func(q *probeQuery) { q.limit = 1 }
	if r := look(st, 1, 2, first); r.Ban.Lost != 0 {
		t.Fatalf("%+v", r.Ban)
	}
	at(t, st, "0 23:57 203.0.113.5 GET www.example.com/.env 404")
	st.Flush()
	if r := look(st, 1, 2, first); r.Ban.Lost != 20 {
		t.Errorf("%d lost, want 20", r.Ban.Lost)
	}
}

// Requests that arrive while a day in memory is made anew belong to the new
// summary too.
func TestRequestsDuringARebuild(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/.env 404")
	look(st, 0, 1)
	st.mu.Lock()
	st.probing = dayOf(savedTestDay())
	st.mu.Unlock()
	at(t, st, "0 10:01 203.0.113.5 GET www.example.com/.env 404")
	st.mu.Lock()
	n := len(st.probeBuf)
	st.probing, st.probeBuf = "", nil
	st.mu.Unlock()
	if n != 1 {
		t.Errorf("%d of 1 requests kept for the new summary", n)
	}
}

// A scanner whose probes came before the period on show is still a scanner.
func TestScannerIsNoOrdinaryVisitorInAShortPeriod(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 50; i++ {
		at(t, st, fmt.Sprintf("0 10:00 203.0.113.5 GET www.example.com/%d/.env 404", i))
	}
	at(t, st, "0 10:15 203.0.113.5 GET www.example.com/ 200", "0 10:30 203.0.113.5 GET www.example.com/ 200", "0 10:45 203.0.113.5 GET www.example.com/ 200")
	r := look(st, 0, 1, func(q *probeQuery) { q.from, q.to = q.from+10*hourMs+40*60000, q.from+11*hourMs })
	if r.Ban.Lost != 1 || len(r.Ban.Ordinary) != 0 {
		t.Errorf("%+v", r.Ban)
	}
}

// A web server in front of PHP often says "not found" only to .php paths and
// sends its start page for every other one. The first says nothing about the
// second.
func TestAnswersToPHPPathsAreJudgedApart(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 01:00 203.0.113.5 GET cloud.example.com/.env 200", "0 01:00 203.0.113.5 GET cloud.example.com/.git/config 200", "0 01:00 203.0.113.5 GET cloud.example.com/docker-compose.yml 200",
		"0 01:00 203.0.113.5 GET cloud.example.com/wp-config.php.bak 200")
	for i := 0; i < 9; i++ {
		at(t, st, fmt.Sprintf("0 01:01 203.0.113.5 GET cloud.example.com/%d/phpinfo.php 404", i))
	}
	if a := look(st, 0, 1).Answers; a.NLook != 0 || a.NPage != 4 {
		t.Errorf("the start page is taken for an answer: %+v", a.Look)
	}
	// but a script that is there is none of the start pages
	at(t, st, "0 02:00 203.0.113.5 GET cloud.example.com/alfanew.php 200")
	if a := look(st, 0, 1).Answers; a.NLook != 1 || a.Look[0].Path != "/alfanew.php" || a.Look[0].Why != "differs" {
		t.Errorf("a planted script is not shown: %+v", a.Look)
	}
	// a site that sends its start page for .php paths as well
	for _, p := range []string{".env", "phpinfo.php", "vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"} {
		at(t, st, "0 03:00 203.0.113.5 GET app.example.com/"+p+" 200")
	}
	if a := look(st, 0, 1).Answers; a.NLook != 1 || a.NPage != 7 {
		t.Errorf("%d to look at, %d normal pages: %+v", a.NLook, a.NPage, a.Look)
	}
	// and one of which only a POST to a .php path is known
	for _, line := range []string{"GET one.example.com/.env", "GET one.example.com/.git/config", "GET one.example.com/docker-compose.yml", "POST one.example.com/alfanew.php"} {
		at(t, st, "0 03:00 203.0.113.5 "+line+" 200")
	}
	if a := look(st, 0, 1).Answers; a.NLook != 1 || a.NPage != 11 {
		t.Errorf("a POST: %d to look at, %d normal pages: %+v", a.NLook, a.NPage, a.Look)
	}
	// one that has PHP's settings page under two names, and passwords
	for _, p := range []string{".env", "phpinfo.php", "_profiler/phpinfo"} {
		at(t, st, "0 03:00 203.0.113.5 GET two.example.com/"+p+" 200")
	}
	if a := look(st, 0, 1).Answers; a.NLook != 4 || a.NPage != 11 {
		t.Errorf("two programs: %d to look at, %d normal pages: %+v", a.NLook, a.NPage, a.Look)
	}
	// "not found" to a .php path only: that is little to compare /.env with
	at(t, st, "0 04:00 203.0.113.5 GET new.example.com/.env 200", "0 04:00 203.0.113.5 GET new.example.com/phpinfo.php 404")
	for _, a := range look(st, 0, 1).Answers.Look {
		if a.Host == "new.example.com" && a.Why != "few" {
			t.Errorf("%+v", a)
		}
	}
}

// What a site is taken to do, by its answers to .php paths and to others.
func TestSiteThatAnswersEverything(t *testing.T) {
	three, two := map[string]bool{"env": true, "vcs": true, "compose": true}, map[string]bool{"env": true, "vcs": true}
	php, same := map[string]bool{"php": true}, map[string]bool{"env": true}
	for _, c := range []struct {
		name                                 string
		h                                    hostAnswers
		other, otherPHP, saysNo, saysNoToPHP bool
	}{
		{"says yes to all", hostAnswers{php: answerCount{php, 9, 0}, other: answerCount{two, 9, 0}}, true, true, false, false},
		{"no .php path was asked for", hostAnswers{other: answerCount{three, 9, 0}}, true, true, false, false},
		{"no to .php paths alone", hostAnswers{php: answerCount{nil, 0, 1}, other: answerCount{three, 9, 0}}, true, false, false, true},
		{"yes to some .php paths, no to more", hostAnswers{php: answerCount{php, 3, 4}, other: answerCount{three, 9, 0}}, true, false, false, true},
		{"the same number", hostAnswers{php: answerCount{php, 4, 4}, other: answerCount{three, 9, 0}}, true, false, false, true},
		{"yes to more .php paths", hostAnswers{php: answerCount{php, 5, 4}, other: answerCount{two, 9, 0}}, true, true, false, true},
		{"no to more paths in all", hostAnswers{php: answerCount{php, 5, 4}, other: answerCount{two, 1, 2}}, false, false, true, true},
		{"too few programs", hostAnswers{php: answerCount{same, 9, 0}, other: answerCount{two, 9, 0}}, false, false, false, false},
		{"no to other paths", hostAnswers{other: answerCount{three, 3, 3}}, false, false, true, true},
	} {
		if a, b := c.h.everything(false), c.h.everything(true); a != c.other || b != c.otherPHP {
			t.Errorf("%s: everything %v, for .php %v", c.name, a, b)
		}
		if a, b := c.h.saysNo(false), c.h.saysNo(true); a != c.saysNo || b != c.saysNoToPHP {
			t.Errorf("%s: says no %v, for .php %v", c.name, a, b)
		}
	}
}

// An intruder who uses a planted script must not make the site look like one
// that answers everything: the leaks he came through would no longer be shown.
func TestPlantedScriptHidesNothing(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 01:00 203.0.113.5 GET shop.example.com/.env 200", "0 01:00 203.0.113.5 GET shop.example.com/.git/config 200")
	for _, p := range []string{"alfanew.php", "wso.php", "lock360.php"} {
		at(t, st, "0 02:00 203.0.113.5 GET shop.example.com/"+p+" 404")
	}
	for i := 0; i < 9; i++ {
		at(t, st, "0 03:00 203.0.113.9 GET shop.example.com/wp-conflg.php 200")
	}
	if a := look(st, 0, 1).Answers; a.NLook != 11 || a.NPage != 0 {
		t.Errorf("%d to look at, %d normal pages", a.NLook, a.NPage)
	}
	// nor must WordPress's list of users, which is there on most of its sites
	for i := 0; i < 4; i++ {
		at(t, st, "0 03:00 203.0.113.9 GET blog.example.com/wp-json/wp/v2/users 200")
	}
	at(t, st, "0 03:00 203.0.113.9 GET blog.example.com/.env 200", "0 03:00 203.0.113.9 GET blog.example.com/.git/config 200")
	if a := look(st, 0, 1).Answers; a.NLook != 17 || a.NPage != 0 {
		t.Errorf("a list of users: %d to look at, %d normal pages", a.NLook, a.NPage)
	}
}

// "Not found" is worth as much when it was the answer to a page that is
// ordinary elsewhere.
func TestEveryNotFoundIsHeldAgainstAnAnswer(t *testing.T) {
	st := openStore(t, t.TempDir())
	for _, host := range []string{"dev", "cloud"} { // a folder with these files in it, and a site that sends its start page
		for _, p := range []string{".env", ".git/config", "docker-compose.yml"} {
			at(t, st, "0 01:00 203.0.113.5 GET "+host+".example.com/"+p+" 200", "0 01:01 203.0.113.5 GET "+host+".example.com/"+p+" 200")
		}
	}
	for _, p := range []string{"manager/html", "phpmyadmin/", "server-status", "cgi-bin/luci/", "solr/admin/cores", "owa/auth/logon.aspx"} {
		at(t, st, "0 02:00 203.0.113.5 GET dev.example.com/"+p+" 404")
	}
	at(t, st, "0 02:00 203.0.113.5 GET cloud.example.com/wp-login.php 404", "0 02:00 203.0.113.5 GET cloud.example.com/xmlrpc.php 404", "0 03:00 203.0.113.9 GET cloud.example.com/phpinfo.php 200")
	got := map[string]int{}
	a := look(st, 0, 1).Answers
	for _, r := range a.Look {
		got[r.Host+" "+r.Why] += r.N
	}
	if want := map[string]int{"dev.example.com differs": 6, "cloud.example.com differs": 1}; !reflect.DeepEqual(got, want) || a.NPage != 6 {
		t.Errorf("%v, %d normal pages", got, a.NPage)
	}
}

// The answer to a script counts by itself for the owner's own probes as well.
func TestOwnProbeOfAPlantedScript(t *testing.T) {
	st := openStore(t, t.TempDir())
	for _, p := range []string{".env 200", ".git/config 200", "docker-compose.yml 200", "phpinfo.php 404", "alfanew.php 200"} {
		at(t, st, "0 01:00 198.51.100.7 GET cloud.example.com/"+p)
	}
	if r := look(st, 0, 1, own("198.51.100.7")); r.Own[0].N != 5 || r.Own[0].Look != 1 {
		t.Errorf("%+v", r.Own)
	}
}

// Many scanners read the whole site as well, within a minute or two. A person
// or a monitor keeps coming.
func TestOrdinaryVisitorKeepsComing(t *testing.T) {
	st := openStore(t, t.TempDir())
	for i := 0; i < 3; i++ {
		at(t, st, fmt.Sprintf("0 10:00 203.0.113.5 GET www.example.com/%d/.env 404", i), fmt.Sprintf("0 10:00 198.51.100.7 GET www.example.com/%d/.env 404", i))
	}
	at(t, st, "0 11:20 203.0.113.5 GET www.example.com/old 404", "0 11:40 203.0.113.5 GET www.example.com/old 404", "0 12:00 203.0.113.5 GET www.example.com/old 404")
	for i := 0; i < 90; i++ {
		at(t, st, fmt.Sprintf("0 10:%02d 203.0.113.5 GET www.example.com/page 200", 14+i/45)) // over a quarter past
		for j := 0; j < 9; j++ {
			at(t, st, fmt.Sprintf("0 %02d:%02d 198.51.100.7 GET www.example.com/page 200", 10+(i+1)/60, (i+1)%60))
		}
	}
	r := look(st, 0, 1)
	if r.Ban.Lost != 90+810 {
		t.Errorf("%d lost", r.Ban.Lost)
	}
	if len(r.Ban.Ordinary) != 1 || r.Ban.Ordinary[0].IP != "198.51.100.7" || r.Ban.NOrdinary != 1 {
		t.Errorf("%+v", r.Ban.Ordinary)
	}
	// also when only the last minutes are on show
	r = look(st, 0, 1, func(q *probeQuery) { q.from, q.to = q.from+11*hourMs+20*60000, q.from+11*hourMs+31*60000 })
	if len(r.Ban.Ordinary) != 1 || r.Ban.Ordinary[0].Lost != 810 || r.Ban.Lost != 99 {
		t.Errorf("short period: %+v", r.Ban)
	}
	// but not when it lost nothing in them
	if r = look(st, 0, 1, func(q *probeQuery) { q.from = q.from + 12*hourMs }); len(r.Ban.Ordinary) != 0 {
		t.Errorf("hours later: %+v", r.Ban)
	}
}

// A monitor that asks once a minute stands out for an hour as for a day.
func TestMonitorStandsOutInAnyPeriod(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 02:00 198.51.100.7 GET www.example.com/wp-login.php 404", "0 02:00 198.51.100.7 GET www.example.com/phpmyadmin/ 404", "0 02:00 198.51.100.7 GET www.example.com/manager/html 404")
	for i := 1; i < 6*60; i++ {
		at(t, st, fmt.Sprintf("0 %02d:%02d 198.51.100.7 GET www.example.com/health 200", 2+i/60, i%60))
	}
	for _, hours := range []int64{24, 2, 1} {
		r := look(st, 0, 1, func(q *probeQuery) {
			if hours < 24 {
				q.from, q.to = q.from+(8-hours)*hourMs, q.from+8*hourMs
			}
		})
		if len(r.Ban.Ordinary) != 1 || r.Ban.Ordinary[0].Lost != 6*60-1 || r.Ban.Ordinary[0].N != 3 {
			t.Errorf("%d hours: %+v", hours, r.Ban)
		}
	}
}

// What it lost before the period may be on a day before which it was known by
// a probe of the day before that.
func TestMonitorStandsOutAfterMidnight(t *testing.T) {
	st := openStore(t, t.TempDir())
	probe := func(when string) {
		for _, page := range missing {
			at(t, st, when+" 198.51.100.7 GET www.example.com"+page+" 404")
		}
	}
	probe("0 23:56")
	for i := 0; i < 24*60-3; i++ {
		at(t, st, fmt.Sprintf("1 %02d:%02d 198.51.100.7 GET www.example.com/health 200", i/60, i%60))
	}
	probe("1 23:57")
	for i := 0; i < 60; i++ {
		at(t, st, fmt.Sprintf("2 00:%02d 198.51.100.7 GET www.example.com/health 200", i))
	}
	st.Flush()
	for name, st := range map[string]*Store{"kept in memory": st, "from the files": openStore(t, st.dir)} {
		r := look(st, 2, 3, func(q *probeQuery) { q.from, q.to = q.from+5*60000, q.from+hourMs })
		if len(r.Ban.Ordinary) != 1 || r.Ban.Ordinary[0].N != 6 || r.Ban.Ordinary[0].Lost < 1400 {
			t.Errorf("%s: %+v", name, r.Ban)
		}
	}
}

// A saved day is of use only if it is not refused for what was put into it.
// What 1.9.2 saved lacks what the ban preview asks for now, so it is made anew.
func TestDaySavedByAnOlderVersionIsReadAgain(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 PUT files.example.com/a/.env 201")
	st.Flush()
	day := dayOf(savedTestDay())
	st.saveProbes(day, st.probesOf(context.Background(), day, true))
	path := st.probesPath(day)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	now, _ := io.ReadAll(zr)
	old := bytes.Replace(now, []byte(fmt.Sprintf(`"v":%d`, probesVersion)), []byte(`"v":1`), 1)
	old = bytes.Replace(old, []byte("files.example.com"), []byte("saved.example.com"), 1) // to see which was used
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(old)
	zw.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := openStore(t, st.dir).probesOf(context.Background(), day, true); len(d.hosts) != 1 || d.hosts[0] != "files.example.com" {
		t.Errorf("%v", d.hosts)
	}
}

func TestSavedDayIsRead(t *testing.T) {
	st := openStore(t, t.TempDir())
	at(t, st, "0 10:00 203.0.113.5 GET www.example.com/phpinfo.php 404 blacklist", "0 10:01 203.0.113.5 GET www.example.com/phpinfo.php 0 unlogged")
	st.Flush()
	day := dayOf(savedTestDay())
	d := st.probesOf(context.Background(), day, true)
	st.saveProbes(day, d)
	f, err := os.Open(st.probesPath(day))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sv, err := decodeProbes(f, day)
	if err != nil {
		t.Fatal(err)
	}
	if got := sv.day(d.start).items; !reflect.DeepEqual(got, d.items) {
		t.Errorf("read %+v, was %+v", got, d.items)
	}
}

func TestPathsThatGoToPHP(t *testing.T) {
	for path, want := range map[string]bool{"/a.php": true, "/A.PHP7": true, "/x/b.phtml": true, "/index.php/apps/files": true, "/a%2Ephp": true, "/.php": true, "/gecko.phpa": true,
		"/": false, "/php": false, "/php/a.txt": false, "/wp-config.php~": false, "/wp-config.php.bak": false, "/a.phpx.org": false, "/.env": false} {
		if toPHP(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
}
