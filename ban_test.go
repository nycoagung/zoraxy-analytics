package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// banPipe is a pipeline with the ban as it is without a config.json.
func banPipe(t testing.TB, change ...func(*Config)) *Pipeline {
	t.Helper()
	cfg := loadConfig(t.TempDir())
	for _, fn := range change {
		fn(&cfg)
	}
	st, err := NewStore(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	p := NewPipeline(cfg, &GeoDB{}, nil, st)
	p.bans.Open("3.3.6")
	return p
}

var askPort = 1024

// ask offers a request to the hook as Zoraxy does, each on a connection of its
// own, and reports whether it was refused. hdr are its headers, and "Method"
// when it is not GET.
func ask(t testing.TB, p *Pipeline, at time.Time, ip, url string, hdr ...string) bool {
	t.Helper()
	askPort = 1024 + (askPort+1)%60000
	host, uri, _ := strings.Cut(url, "/")
	h := map[string]string{}
	for i := 0; i+1 < len(hdr); i += 2 {
		h[hdr[i]] = hdr[i+1]
	}
	method := cmp.Or(h["Method"], "GET")
	delete(h, "Method")
	s, err := decodeSniff(sniffJSON(net.JoinHostPort(ip, fmt.Sprint(askPort)), ip, host, "/"+uri, h))
	if err != nil {
		t.Fatal(err)
	}
	s.at, s.method = at, method
	p.OnSniff(s)
	return p.Refuses(s)
}

// answer is a request that Zoraxy let through and wrote to its log.
func answer(t testing.TB, p *Pipeline, at time.Time, ip, url string, status int, hdr ...string) (refused bool) {
	t.Helper()
	refused = ask(t, p, at, ip, url, hdr...)
	host, uri, _ := strings.Cut(url, "/")
	class := "host-http"
	if refused {
		class, status = "plugin-deny:"+pluginID+":banned", 403
	}
	ua, method := "", "GET"
	for i := 0; i+1 < len(hdr); i += 2 {
		switch hdr[i] {
		case "User-Agent":
			ua = hdr[i+1]
		case "Method":
			method = hdr[i+1]
		}
	}
	e := parseLogLine(at.Format("[2006-01-02 15:04:05.000000]")+fmt.Sprintf(" [router:%s] [origin:%s] [client: %s] [useragent: %s] %s /%s %d", class, host, ip, ua, method, uri, status), time.Local)
	if e == nil {
		t.Fatalf("not a log line: %s %d", url, status)
	}
	p.OnLogLine(e, "/"+uri)
	return refused
}

var scan = []string{"www.example.com/.env", "www.example.com/.git/config", "www.example.com/.aws/credentials"}

func banIt(t testing.TB, p *Pipeline, at time.Time, ip string) {
	t.Helper()
	for i, url := range scan {
		if got := ask(t, p, at, ip, url); got != (i == len(scan)-1) {
			t.Fatalf("probe %d of %s refused: %v", i+1, ip, got)
		}
	}
}

func TestBanCount(t *testing.T) {
	rule := banRule{limit: 3, window: 10 * 60000, ban: 24 * hourMs}
	for _, c := range []struct {
		name   string
		probes string // what was asked for, a minute apart
		every  int64
		want   int // the place of the probe that brings the ban, 0: none
	}{
		{"three different ones", "a b c", 60000, 3},
		{"the third a while later", "a a b a b c", 60000, 6},
		{"a page that is loaded again and again", "a a a a a a a a", 60000, 0},
		{"two pages in turn", "a b a b a b a b", 60000, 0},
		{"the same one, very often", strings.Repeat("a ", 200), 1000, 0},
		{"just within the time", "a b c", 5 * 60000, 3},
		{"too far apart", "a b c d e f", 5*60000 + 1, 0},
		{"their lines came late, or the clock was set back", "a b c d e f", -5*60000 - 1, 0},
	} {
		var n banCount
		got := 0
		for i, what := range strings.Fields(c.probes) {
			if n.add(probeMark{t: 1e12 + int64(i)*c.every, what: uint64(what[0])}, rule) && got == 0 {
				got = i + 1
			}
		}
		if got != c.want {
			t.Errorf("%s: banned at %d, want %d", c.name, got, c.want)
		}
	}
}

// The whole way, as Zoraxy sees it.
func TestScannerIsRefused(t *testing.T) {
	a, _ := testApp(t)
	a.pipe = banPipe(t)
	h := a.routes()
	send := func(ip, host, uri string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", sniffPath+"/", strings.NewReader(string(sniffJSON(ip+":999", ip, host, uri, nil))))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Zoraxy-RequestID", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const scanner, visitor = "203.0.113.5", "198.51.100.7"
	for i, c := range []struct {
		ip, host, uri string
		refused       bool
	}{
		{scanner, "www.example.com", "/", false},
		{scanner, "www.example.com", "/.env", false},
		{visitor, "www.example.com", "/", false},
		{scanner, "www.example.com", "/.git/config", false},
		{scanner, "www.example.com", "/.aws/credentials", true}, // the probe that brings the ban is refused itself
		{scanner, "www.example.com", "/", true},
		{scanner, "shop.example.com", "/", true}, // on every site
		{visitor, "www.example.com", "/again", false},
	} {
		w := send(c.ip, c.host, c.uri)
		if c.refused {
			// what Zoraxy 3.3.6 takes as a refusal: src/mod/plugins/dynamic_forwarder.go
			if w.Code != 286 || w.Header().Get("X-Zoraxy-Deny-Status") != "403" || w.Header().Get("X-Zoraxy-Deny-Reason") != "banned" {
				t.Errorf("request %d was not refused: %d %v", i, w.Code, w.Header())
			}
		} else if w.Code != http.StatusNotImplemented || w.Body.String() != "SKIP" || w.Header().Get("X-Zoraxy-Deny-Status") != "" {
			t.Errorf("request %d was refused: %d %v", i, w.Code, w.Header())
		}
	}
}

func TestBanEnds(t *testing.T) {
	p, now := banPipe(t), time.Now()
	banIt(t, p, now, "203.0.113.5")
	if !ask(t, p, now.Add(24*time.Hour-time.Second), "203.0.113.5", "www.example.com/") {
		t.Error("the ban ended early")
	}
	if ask(t, p, now.Add(24*time.Hour+time.Second), "203.0.113.5", "www.example.com/") {
		t.Error("the ban goes on after a day")
	}
	banIt(t, p, now.Add(25*time.Hour), "203.0.113.5") // and begins anew, after as many probes

	// one that began while the clock was ahead does not last until then
	p = banPipe(t)
	banIt(t, p, now, "203.0.113.6")
	if !ask(t, p, now.Add(-time.Second), "203.0.113.6", "www.example.com/") { // two requests at once
		t.Error("the ban ended for a request that was a little earlier")
	}
	banIt(t, p, now.Add(365*24*time.Hour), "203.0.113.5")
	banIt(t, p, now.Add(365*24*time.Hour), "203.0.113.7")
	if ask(t, p, now, "203.0.113.5", "www.example.com/") {
		t.Error("the ban lasts a year")
	}
	if l := p.bans.List(); l.N != 1 {
		t.Errorf("%d bans", l.N)
	}
}

// These would lock out the owner, everybody at once, or somebody who did nothing.
func TestNeverBanned(t *testing.T) {
	cf := func(visitor ...string) []string {
		h := []string{"Cf-Ray", "8f2c1a2b3c4d5e6f-AMS"}
		if len(visitor) > 0 {
			h = append(h, "Cf-Connecting-Ip", visitor[0])
		}
		return h
	}
	set := func(c *Config) {
		c.OwnIPs, c.IgnoreIPs, c.IgnoreHosts = []string{"198.51.100.0/24", "2001:db8:1::/48"}, []string{"203.0.113.9"}, []string{"quiet.example.com"}
		c.BanSkipHosts = []string{" Free.Example.com "}
		c.TrustedProxies = []string{"192.0.2.0/24"}
	}
	for _, c := range []struct {
		name, ip, host string
		hdr            []string
	}{
		{name: "the owner", ip: "198.51.100.7"},
		{name: "the owner, IPv6", ip: "2001:db8:1::7"},
		{name: "the owner behind Cloudflare", ip: "172.68.1.10", hdr: cf("198.51.100.7")},
		{name: "an address in ignore_ips", ip: "203.0.113.9"},
		{name: "a site in ignore_hosts", ip: "203.0.113.5", host: "quiet.example.com"},
		{name: "a site without the ban", ip: "203.0.113.5", host: "free.example.com"},
		{name: "a device at home", ip: "10.0.0.7"}, // or the gateway of a container network, that is: everybody
		{name: "a container network", ip: "172.17.0.1"},
		{name: "a device at home, IPv6", ip: "fd00::7"},
		{name: "the host itself", ip: "127.0.0.1"},
		{name: "link-local", ip: "fe80::1"},
		{name: "a carrier's or a private network", ip: "100.64.0.9"},
		{name: "a trusted proxy that names nobody", ip: "192.0.2.10"},
		{name: "a trusted proxy that names itself", ip: "192.0.2.10", hdr: []string{"X-Forwarded-For", "192.0.2.10"}},
		{name: "Cloudflare without a visitor", ip: "172.68.1.10", hdr: cf()},
		{name: "Cloudflare, not in the list of proxies", ip: "104.16.0.9"},
		{name: "a proxy nobody told the plugin of", ip: "203.0.113.80", hdr: []string{"X-Forwarded-For", "203.0.113.81"}},
		{name: "one behind two of them", ip: "203.0.113.80", hdr: []string{"X-Forwarded-For", "203.0.113.81, 10.0.0.2"}},
		{name: "one that has another in front of it with the same address", ip: "203.0.113.80", hdr: []string{"X-Forwarded-For", "203.0.113.81, 203.0.113.80"}},
		{name: "one in front of a trusted proxy", ip: "192.0.2.10", hdr: []string{"X-Forwarded-For", "203.0.113.81, 203.0.113.80"}},
		{name: "one in front of two of these", ip: "192.0.2.10", hdr: []string{"X-Forwarded-For", "203.0.113.81, 203.0.113.80, 192.0.2.11"}},
		{name: "one that does not say for whom", ip: "203.0.113.80", hdr: []string{"X-Forwarded-For", "unknown"}},
		{name: "one that says it in another way", ip: "203.0.113.80", hdr: []string{"Forwarded", "for=203.0.113.81;proto=https"}},
		{name: "one with yet another header", ip: "203.0.113.80", hdr: []string{"X-Real-Ip", "203.0.113.81"}},
		{name: "one that visitors reach through a tunnel", ip: "203.0.113.80", hdr: []string{"X-Forwarded-For", "127.0.0.1"}},
		{name: "a program that signs in", ip: "203.0.113.5", hdr: []string{"Authorization", "Basic eDp4"}}, // a backup, a network drive
		{name: "whom a Cloudflare Worker names", ip: "172.68.1.10", hdr: append(cf("203.0.113.5"), "Cf-Worker", "example.net")},
		{name: "storing a folder of code", ip: "203.0.113.5", hdr: []string{"Method", "PUT"}},
		{name: "a network drive that looks around", ip: "203.0.113.5", hdr: []string{"Method", "PROPFIND"}},
		{name: "links on the site's own pages", ip: "203.0.113.5", hdr: []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "document"}},
		{name: "links on a sister site's page", ip: "203.0.113.5", hdr: []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Dest", "document"}},
		{name: "links on another site's page", ip: "203.0.113.5", hdr: []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "document"}},
		{name: "pictures in a forum or in web mail", ip: "203.0.113.5", hdr: []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "image"}},
		{name: "frames in a page", ip: "203.0.113.5", hdr: []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "iframe"}},
	} {
		p, now := banPipe(t, set), time.Now()
		if strings.HasPrefix(c.ip, "172.68.") {
			p, now = banPipe(t, set, func(c *Config) { c.TrustedProxies = nil }), time.Now()
		}
		if c.host == "" {
			c.host = "www.example.com"
		}
		for i := 0; i < 40; i++ {
			if answer(t, p, now, c.ip, fmt.Sprintf("%s/%d/.env", c.host, i), 404, c.hdr...) || answer(t, p, now, c.ip, c.host+missing[i%3], 404, c.hdr...) {
				t.Errorf("%s: refused", c.name)
				break
			}
		}
		if n := len(p.bans.List().Bans); n != 0 {
			t.Errorf("%s: %d bans", c.name, n)
		}
	}
}

// A site in ban_skip_hosts lets in whom the others refuse.
func TestSiteWithoutTheBan(t *testing.T) {
	p, now := banPipe(t, func(c *Config) { c.BanSkipHosts = []string{"free.example.com"} }), time.Now()
	banIt(t, p, now, "203.0.113.5")
	if ask(t, p, now, "203.0.113.5", "free.example.com/") || !ask(t, p, now, "203.0.113.5", "www.example.com/") {
		t.Error("the setting is not followed")
	}
}

// A proxy that Zoraxy trusts and the plugin does not: the visitor is not known.
func TestUnknownProxyIsNotBanned(t *testing.T) {
	p := banPipe(t)
	for i := 0; i < 40; i++ {
		s, _ := decodeSniff(sniffJSON(fmt.Sprintf("203.0.113.80:%d", 1024+i), "198.51.100.7", "www.example.com", fmt.Sprintf("/%d/.env", i), nil))
		if p.OnSniff(s); p.Refuses(s) {
			t.Fatal("refused")
		}
		uri := missing[i%3]
		s, _ = decodeSniff(sniffJSON(fmt.Sprintf("203.0.113.80:%d", 2048+i), "198.51.100.7", "www.example.com", uri, nil))
		p.OnSniff(s)
		e := parseLogLine(time.Now().Format("[2006-01-02 15:04:05.000000]")+" [router:host-http] [origin:www.example.com] [client: 198.51.100.7] [useragent: ] GET "+uri+" 404", time.Local)
		p.OnLogLine(e, uri)
	}
	if l := p.bans.List(); l.N != 0 || p.Untrusted == 0 {
		t.Errorf("%+v", l)
	}
}

// Traps: what programs and people do in good faith, whatever the answer.
func TestOrdinaryUseIsNotBanned(t *testing.T) {
	const ip = "203.0.113.5"
	for name, c := range map[string]struct {
		status int
		urls   func(i int) string
		hdr    []string
	}{
		"a sync program with a wrong password": {401, func(i int) string { return fmt.Sprintf("cloud.example.com/remote.php/dav/files/anna/%d.txt", i) }, nil},
		"a sync program with a folder of projects": {207, func(i int) string {
			return fmt.Sprintf("cloud.example.com/remote.php/dav/files/anna/%d/.git/config", i)
		}, nil},
		"the same, for files that are not there": {404, func(i int) string { return fmt.Sprintf("cloud.example.com/remote.php/dav/files/anna/%d/.env", i) }, nil},
		"reading code on a git server": {200, func(i int) string {
			return fmt.Sprintf("git.example.com/anna/%d/src/branch/main/docker-compose.yml", i)
		}, nil},
		"reading code on another one": {200, func(i int) string {
			return fmt.Sprintf("git.example.com/api/v4/projects/%d/repository/files/docker-compose.yml", i)
		}, []string{"Private-Token", "x"}},
		"a camera app whose camera is off":                  {404, func(int) string { return "cam.example.com/cgi-bin/api.cgi?cmd=Snap" }, nil},
		"an app that polls a home server":                   {404, func(i int) string { return fmt.Sprintf("home.example.com/api/states/%d", i) }, nil},
		"broken links":                                      {404, func(i int) string { return fmt.Sprintf("www.example.com/old/%d.html", i) }, nil},
		"a server that is down":                             {502, func(i int) string { return fmt.Sprintf("www.example.com/%d", i) }, nil},
		"logging in to WordPress":                           {200, func(i int) string { return fmt.Sprintf("blog%d.example.com/wp-login.php", i) }, nil},
		"WordPress's own scripts":                           {200, func(i int) string { return fmt.Sprintf("www.example.com/wp-includes/js/dist/vendor/%d.js", i) }, nil},
		"writing in WordPress":                              {207, func(i int) string { return fmt.Sprintf("blog%d.example.com/wp-json/batch/v1", i) }, []string{"Referer", "https://www.example.com/wp-admin/post.php"}},
		"a front end that asks WordPress for its authors":   {200, func(i int) string { return fmt.Sprintf("blog%d.example.com/wp-json/wp/v2/users", i) }, nil},
		"a program that puts addresses together carelessly": {200, func(i int) string { return fmt.Sprintf("www.example.com/../img/%d.png", i) }, nil},
		"a page that is loaded again":                       {404, func(int) string { return "www.example.com/phpmyadmin/" }, nil},
		"typing code into a search box": {200, func(i int) string {
			return "wiki.example.com/search?q=" + "<?php+echo+base64_decode($_GET['page']);+?>"[:i%43+1]
		}, nil},
		"a monitor that checks that a file stays closed": {404, func(int) string { return "www.example.com/.env" }, nil},
		"a search engine that knows the old WordPress": {404, func(i int) string {
			return "www.example.com" + []string{"/wp-login.php", "/xmlrpc.php?rsd", "/wp-includes/wlwmanifest.xml", "/blog/wp-login.php"}[i%4]
		}, nil},
		"a search engine that knows several old ones": {404, func(i int) string { return fmt.Sprintf("blog%d.example.com/xmlrpc.php?rsd", i) }, nil},
		"looking for one's own phpMyAdmin": {404, func(i int) string {
			return []string{"example.com", "www.example.com", "db.example.com"}[i%3] + []string{"/phpmyadmin", "/phpMyAdmin/", "/pma", "/dbadmin/"}[i%4]
		}, nil},
	} {
		p, now := banPipe(t), time.Now()
		for i := 0; i < 120; i++ {
			if answer(t, p, now.Add(time.Duration(i)*time.Second), ip, c.urls(i), c.status, c.hdr...) {
				t.Errorf("%s: refused after %d", name, i)
				break
			}
		}
	}
}

// An attack on WordPress's batch calls (CVE-2026-63030) sends the same call
// again and again. Each one is a try, so each one counts.
func TestWordPressAttackIsRefused(t *testing.T) {
	const ip = "203.0.113.5"
	for _, url := range []string{"www.example.com/?rest_route=/batch/v1", "www.example.com/wp-json/batch/v1", "www.example.com/blog/?rest_route=/batch/v1"} {
		p, now := banPipe(t, func(c *Config) { c.BanProbes = 5 }), time.Now()
		for i := 1; i <= 7; i++ {
			at := now.Add(time.Duration(i) * 2 * time.Second)
			if got := answer(t, p, at, ip, url, 207, "Method", "POST"); got != (i >= 5) {
				t.Errorf("%s: call %d refused: %v", url, i, got)
			}
			answer(t, p, at.Add(time.Second), ip, "www.example.com/?rest_route=/wp/v2/posts&per_page=1", 200)
		}
	}
}

// Trap: whoever writes in WordPress sends batch calls too, many of them. A
// login shows in several ways, and one is enough.
func TestWritingInWordPressIsNotBanned(t *testing.T) {
	for name, hdr := range map[string][]string{
		"signed in":                          {"Cookie", "a=b; wordpress_logged_in_0123=anna%7C1; c=d"},
		"a page of the dashboard":            {"X-Wp-Nonce", "0123456789"},
		"an app with its password":           {"Authorization", "Basic eDp4"},
		"the site's own page":                {"Referer", "https://www.example.com/wp-admin/post.php"},
		"a page, as the browser says":        {"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "empty"},
		"another site's page, unknown to it": {"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "empty"},
	} {
		p, now := banPipe(t), time.Now()
		for i := 0; i < 60; i++ {
			at := now.Add(time.Duration(i) * time.Second)
			if answer(t, p, at, "203.0.113.5", "www.example.com/wp-json/batch/v1", 207, append([]string{"Method", "POST"}, hdr...)...) {
				t.Errorf("%s: refused after %d", name, i)
				break
			}
		}
	}
	// nor is a program that reads through all addresses the site lists
	p, now := banPipe(t), time.Now()
	for i := 0; i < 60; i++ {
		if answer(t, p, now.Add(time.Duration(i)*time.Second), "203.0.113.5", "www.example.com/wp-json/batch/v1", 404) {
			t.Fatalf("reading: refused after %d", i)
		}
	}
}

// Why a probe did not count is stored with it, so that a scanner the ban
// missed can be explained afterwards.
func TestExcuseIsStored(t *testing.T) {
	long := strings.Repeat("a", 40)
	for _, c := range []struct {
		uri  string
		hdr  []string
		want string
	}{
		{"/.env", nil, ""},
		{"/.env", []string{"Sec-Fetch-Site", "none", "Sec-Fetch-Dest", "document", "Sec-Fetch-Mode", "navigate"}, ""},
		{"/.env", []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "empty", "Sec-Fetch-Mode", "cors"}, "page same-origin/empty/cors"},
		{"/.env", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "image", "Sec-Fetch-Mode", "no-cors"}, "page cross-site/image/no-cors"},
		{"/.env", []string{"Sec-Fetch-Dest", "image"}, "page -/image/-"},
		{"/.env", []string{"Sec-Fetch-Site", "<b>x", "Sec-Fetch-Dest", long}, "page ?/?/-"},
		{"/.env", []string{"Authorization", "Basic eDp4"}, "password"},
		{"/.env", []string{"Cf-Worker", "example.net"}, "worker"},
		{"/.env", []string{"X-Forwarded-For", "203.0.113.81"}, "proxy"},
		{"/.env", []string{"Method", "PUT"}, "method"},
		{"/wp-json/batch/v1", []string{"Method", "POST"}, ""},
		{"/wp-json/batch/v1", []string{"Method", "POST", "Cookie", "wordpress_logged_in_0123=anna"}, "wordpress"},
		{"/wp-json/batch/v1", nil, "method"},
		{"/about", []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "document"}, ""}, // no probe
	} {
		p := banPipe(t)
		answer(t, p, time.Now(), "203.0.113.5", "www.example.com"+c.uri, 404, c.hdr...)
		ev := all(p.store)
		if len(ev) != 1 || ev[0].Excuse != c.want {
			t.Errorf("%s with %q: stored %q, want %q", c.uri, c.hdr, ev[0].Excuse, c.want)
		}
		if b, _ := json.Marshal(ev); strings.Contains(string(b), "anna") || strings.Contains(string(b), "eDp4") {
			t.Errorf("%s: a login was stored: %s", c.uri, b)
		}
	}
}

// Some programs send each request without their password first, and with it
// once they are asked for it.
func TestProgramThatIsAskedForItsPassword(t *testing.T) {
	const ip = "203.0.113.5"
	signed := []string{"Authorization", "Basic eDp4"}
	p, now := banPipe(t), time.Now()
	for i := 0; i < 40; i++ {
		url := fmt.Sprintf("files.example.com/%d/.git/HEAD", i)
		if answer(t, p, now, ip, url, 401) || answer(t, p, now, ip, url, 200, signed...) {
			t.Fatalf("refused after %d", i)
		}
	}
	if n := len(p.bans.watched); n != 0 {
		t.Errorf("%d addresses watched", n)
	}
	// the password excuses what it was sent with, and nothing else
	for i, url := range scan {
		answer(t, p, now, ip, "files.example.com/other/.env", 200, signed...)
		if ask(t, p, now, ip, url) != (i == len(scan)-1) {
			t.Errorf("probe %d", i+1)
		}
	}
	if !ask(t, p, now, ip, "files.example.com/", signed...) {
		t.Error("a password lifts the ban")
	}
}

// Pages that are ordinary where the software is installed count only when the
// site says "not found", which the log tells a moment later.
func TestPagesThatAreNotThere(t *testing.T) {
	for status, want := range map[int]bool{404: true, 410: true, 200: false, 302: false, 401: false, 403: false, 500: false} {
		p, now := banPipe(t), time.Now()
		for _, page := range missing {
			if answer(t, p, now, "203.0.113.5", "www.example.com"+page, status) {
				t.Errorf("%d: refused before the answers were known", status)
			}
		}
		if got := ask(t, p, now, "203.0.113.5", "www.example.com/"); got != want {
			t.Errorf("%d: refused %v", status, got)
		}
		if want {
			if b := p.bans.List().Bans[0]; b.Probes != 3 || b.Refused != 1 || len(b.Why) != 3 { // the third was let through
				t.Errorf("%d: %+v", status, b)
			}
		}
	}
	// a line of the log alone gives the address Zoraxy believes, which a visitor may have written
	p, now := banPipe(t), time.Now()
	for i := 0; i < 40; i++ {
		e := parseLogLine(now.Format("[2006-01-02 15:04:05.000000]")+fmt.Sprintf(" [router:host-http] [origin:untagged.example.com] [client: 203.0.113.5] [useragent: x] GET /%d/.env 404", i), time.Local)
		p.OnLogLine(e, e.Path)
	}
	if ask(t, p, now, "203.0.113.5", "www.example.com/") {
		t.Error("banned for lines without a request")
	}
}

// Nobody can get somebody else banned with a header.
func TestForgedAddressBansNobodyElse(t *testing.T) {
	const victim, attacker, cloudflare = "198.51.100.7", "203.0.113.5", "172.68.1.10"
	now := time.Now()
	p := banPipe(t)
	for i := 0; i < 5; i++ {
		ask(t, p, now, attacker, fmt.Sprintf("www.example.com/%d/.env", i), "Cf-Connecting-Ip", victim, "Cf-Ray", "8f2c1a2b3c4d5e6f-AMS")
	}
	if ask(t, p, now, victim, "www.example.com/") || !ask(t, p, now, attacker, "www.example.com/") {
		t.Error("sent directly: the wrong one is banned")
	}
	p = banPipe(t)
	cf := func(ip string) []string { return []string{"Cf-Connecting-Ip", ip, "Cf-Ray", "8f2c1a2b3c4d5e6f-AMS"} }
	for i := 0; i < 5; i++ {
		ask(t, p, now, cloudflare, fmt.Sprintf("www.example.com/%d/.env", i), append(cf(attacker), "X-Forwarded-For", victim+", "+attacker, "X-Real-Ip", victim)...)
	}
	if ask(t, p, now, cloudflare, "www.example.com/", cf(victim)...) || !ask(t, p, now, cloudflare, "www.example.com/", cf(attacker)...) {
		t.Error("through Cloudflare: the wrong one is banned")
	}
	for _, name := range []string{"X-Forwarded-For", "X-Real-Ip"} { // said by an address that is no trusted proxy
		p = banPipe(t)
		for i := 0; i < 5; i++ {
			ask(t, p, now, attacker, fmt.Sprintf("www.example.com/%d/.env", i), name, victim)
		}
		if ask(t, p, now, victim, "www.example.com/") {
			t.Errorf("%s: somebody else is banned", name)
		}
		// naming oneself, as some programs do, is no excuse, nor is typing the address into a browser
		p = banPipe(t)
		for i := 0; i < 3; i++ {
			ask(t, p, now, attacker, fmt.Sprintf("www.example.com/%d/.env", i), name, attacker, "Sec-Fetch-Site", "none", "Sec-Fetch-Dest", "document")
		}
		if !ask(t, p, now, attacker, "www.example.com/") {
			t.Errorf("%s: not banned", name)
		}
	}
	for _, method := range []string{"POST", "HEAD"} {
		p = banPipe(t)
		for i := 0; i < 3; i++ {
			ask(t, p, now, attacker, fmt.Sprintf("www.example.com/%d/.env", i), "Method", method)
		}
		if !ask(t, p, now, attacker, "www.example.com/") {
			t.Errorf("%s: not banned", method)
		}
	}
	for _, xff := range []string{attacker, attacker + ", 192.0.2.11", attacker + ", " + attacker} { // through a trusted proxy
		p = banPipe(t, func(c *Config) { c.TrustedProxies = []string{"192.0.2.0/24"} })
		for i := 0; i < 3; i++ {
			ask(t, p, now, "192.0.2.10", fmt.Sprintf("www.example.com/%d/.env", i), "X-Forwarded-For", xff, "X-Real-Ip", "192.0.2.11")
		}
		if ask(t, p, now, "192.0.2.10", "www.example.com/", "X-Forwarded-For", victim) || !ask(t, p, now, "192.0.2.10", "www.example.com/", "X-Forwarded-For", attacker) {
			t.Errorf("%s: the wrong one is banned", xff)
		}
	}
	// A server that forwards its ports passes on what the visitor wrote. The README has it in own_ips.
	p = banPipe(t, func(c *Config) { c.OwnIPs = []string{"203.0.113.80"} })
	for i := 0; i < 5; i++ {
		ask(t, p, now, "203.0.113.80", fmt.Sprintf("www.example.com/%d/.env", i), "X-Forwarded-For", victim)
	}
	if ask(t, p, now, victim, "www.example.com/") || ask(t, p, now, "203.0.113.80", "www.example.com/") {
		t.Error("through a forwarder: somebody is banned")
	}
	// once banned, no header helps
	for _, hdr := range [][]string{{"X-Forwarded-For", victim}, {"Sec-Fetch-Site", "cross-site"}, {"User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"}} {
		p = banPipe(t)
		if banIt(t, p, now, attacker); !ask(t, p, now, attacker, "www.example.com/", hdr...) {
			t.Errorf("%v lifts the ban", hdr)
		}
	}
}

// Zoraxy offers a request once for each tag with this plugin.
func TestOneProbeOnAHostWithSeveralTags(t *testing.T) {
	p, now := banPipe(t), time.Now()
	for i, uri := range []string{"/.env", "/.git/config", "/.aws/credentials"} {
		body := sniffJSON(fmt.Sprintf("203.0.113.5:%d", 1024+i), "203.0.113.5", "www.example.com", uri, nil)
		for tag := 0; tag < 25; tag++ {
			s, _ := decodeSniff(body)
			s.at = now.Add(time.Duration(tag) * time.Millisecond)
			p.OnSniff(s)
			if refused := p.Refuses(s); refused != (i == 2) {
				t.Fatalf("probe %d, tag %d: refused %v", i+1, tag+1, refused)
			}
		}
	}
	if l := p.bans.List().Bans; len(l) != 1 || len(l[0].Why) != 3 {
		t.Errorf("%+v", l)
	}
}

func TestBanList(t *testing.T) {
	p, now := banPipe(t), time.Now()
	banIt(t, p, now.Add(-time.Hour), "203.0.113.5")
	banIt(t, p, now, "203.0.113.6")
	for i := 0; i < 4; i++ {
		ask(t, p, now.Add(time.Duration(i)*time.Second), "203.0.113.5", "www.example.com/")
	}
	l := p.bans.List()
	if !l.On || l.N != 2 || len(l.Bans) != 2 || l.Bans[0].IP != "203.0.113.6" { // the latest first
		t.Fatalf("%+v", l)
	}
	b := l.Bans[1]
	if b.IP != "203.0.113.5" || b.From != now.Add(-time.Hour).UnixMilli() || b.Until-b.From != 24*hourMs || b.Refused != 5 || b.Ordinary != 4 ||
		b.Last != now.Add(3*time.Second).UnixMilli() || b.Asked != "www.example.com/" || b.Person {
		t.Errorf("%+v", b)
	}
	if want := []banCause{{"www.example.com", "/.env", probeByID["env"].name, probeByID["env"].kind}, {"www.example.com", "/.git/config", probeByID["vcs"].name, probeByID["vcs"].kind},
		{"www.example.com", "/.aws/credentials", probeByID["keys"].name, probeByID["keys"].kind}}; !reflect.DeepEqual(b.Why, want) {
		t.Errorf("why: %+v", b.Why)
	}
}

// All that led to a ban is named, also a probe whose first time was too long ago.
func TestBanNamesEveryProbe(t *testing.T) {
	p, now := banPipe(t), time.Now().Add(-time.Hour)
	for _, c := range []struct {
		min int
		url string
	}{{0, scan[0]}, {9, scan[0]}, {12, scan[1]}, {13, scan[2]}} {
		ask(t, p, now.Add(time.Duration(c.min)*time.Minute), "203.0.113.5", c.url)
	}
	l := p.bans.List().Bans
	if len(l) != 1 || len(l[0].Why) != 3 || l[0].Why[0].Path != "/.env" {
		t.Errorf("%+v", l)
	}
}

// A banned address that keeps asking for ordinary pages is likely a mistake:
// it is marked, and comes first.
func TestBannedPersonStandsOut(t *testing.T) {
	p, now := banPipe(t), time.Now().Add(-5*time.Hour)
	banIt(t, p, now, "198.51.100.7")
	banIt(t, p, now.Add(time.Hour), "203.0.113.5")
	for i := 0; i < 4*60; i++ { // a monitor, and a scanner that goes on
		ask(t, p, now.Add(time.Duration(i+1)*time.Minute), "198.51.100.7", "www.example.com/health")
		ask(t, p, now.Add(time.Duration(i+61)*time.Minute), "203.0.113.5", "www.example.com/")
		ask(t, p, now.Add(time.Duration(i+61)*time.Minute), "203.0.113.5", fmt.Sprintf("www.example.com/%d/.env", i))
	}
	l := p.bans.List().Bans
	if len(l) != 2 || l[0].IP != "198.51.100.7" || !l[0].Person || l[0].Ordinary != 240 || l[1].Person {
		t.Errorf("%+v", l)
	}
	// A person sees one refused page each time they try. That may be their
	// login page, which is no probe where it exists. Somebody writing in
	// WordPress asks for its users too, and a page may have a picture like that.
	banIt(t, p, now, "198.51.100.8")
	banIt(t, p, now, "198.51.100.9")
	for i := 0; i < 20; i++ {
		later := now.Add(time.Duration(i) * 12 * time.Minute)
		ask(t, p, later, "198.51.100.8", "www.example.com/")
		ask(t, p, later, "198.51.100.8", "www.example.com/wp-login.php")
		ask(t, p, later, "198.51.100.9", "www.example.com/wp-json/wp/v2/users")
		ask(t, p, later, "198.51.100.9", "www.example.com/.env", "Sec-Fetch-Dest", "image")
	}
	for _, b := range p.bans.List().Bans {
		if want := map[string]int{"198.51.100.8": 20, "198.51.100.9": 40}[b.IP]; want > 0 && (!b.Person || b.Ordinary != want || b.Probes != 3) {
			t.Errorf("%+v", b)
		}
	}
	// a scanner that reads the whole site within minutes is none
	banIt(t, p, now, "203.0.113.6")
	for i := 0; i < 500; i++ {
		ask(t, p, now.Add(time.Second), "203.0.113.6", fmt.Sprintf("www.example.com/page/%d", i))
	}
	for _, b := range p.bans.List().Bans {
		if b.IP == "203.0.113.6" && b.Person {
			t.Errorf("%+v", b)
		}
	}
}

func TestBansSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	open := func(change ...func(*Config)) *Pipeline {
		return banPipe(t, append([]func(*Config){func(c *Config) { c.DataDir = dir }}, change...)...)
	}
	now := time.Now()
	p := open()
	banIt(t, p, now.Add(-25*time.Hour), "203.0.113.4")
	banIt(t, p, now, "203.0.113.5")
	banIt(t, p, now, "2001:db8::5")
	banIt(t, p, now, "203.0.113.6")
	p.bans.Save(false)
	file := filepath.Join(dir, "bans.json")
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	ask(t, p, now, "203.0.113.5", "www.example.com/")
	p.bans.Save(true) // the end: what was only counted goes along
	want := p.bans.List().Bans

	p = open()
	if got := p.bans.List().Bans; len(got) != 3 || !reflect.DeepEqual(got, want) {
		t.Errorf("read %+v\nwas  %+v", got, want)
	}
	if !ask(t, p, now, "203.0.113.5", "www.example.com/") || !ask(t, p, now, "2001:db8::5", "www.example.com/") || ask(t, p, now, "203.0.113.4", "www.example.com/") {
		t.Error("the bans do not hold")
	}
	// an address that must not be banned any more is let go
	p = open(func(c *Config) { c.OwnIPs = []string{"203.0.113.5"} })
	if ask(t, p, now, "203.0.113.5", "www.example.com/") || !ask(t, p, now, "203.0.113.6", "www.example.com/") {
		t.Error("own_ips has no effect on a ban that is there")
	}
	// switched off, or with addresses that must not be stored: the file goes
	saved, _ := os.ReadFile(file)
	for name, change := range map[string]func(*Config){"auto_ban off": func(c *Config) { c.AutoBan = false }, "mask_ips": func(c *Config) { c.MaskIPs = true }} {
		os.WriteFile(file, saved, 0o600)
		p = open(change)
		if ask(t, p, now, "203.0.113.5", "www.example.com/") {
			t.Errorf("%s: still banned", name)
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Errorf("%s: the file is still there", name)
		}
	}
	// a config.json that cannot be used decides nothing
	os.WriteFile(file, saved, 0o600)
	for name, change := range map[string]func(*Config){"broken config.json": func(c *Config) { c.Err = "broken" }, "wrong number": func(c *Config) { c.BanErr = "wrong" }} {
		p = open(change)
		if _, err := os.Stat(file); err != nil || ask(t, p, now, "203.0.113.5", "www.example.com/") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"", "{", "null", "[]", `{"v":1,"bans":[{"ip":"x","until":9e15}]}`, `{"v":1,"bans":[{"ip":"203.0.113.7","from":1,"until":99999999999999}]}`,
		`{"v":1,"bans":[{"ip":"10.0.0.7","from":1,"until":99999999999999},{}]}`, `{"v":9,"bans":[{"ip":"203.0.113.7"}]}`} {
		os.WriteFile(file, []byte(bad), 0o600)
		if n := len(open().bans.List().Bans); n != 0 {
			t.Errorf("%s: %d bans", bad, n)
		}
	}
}

// While addresses are banned one after the other, the file is written every
// few seconds, not each time.
func TestBansAreNotSavedAllTheTime(t *testing.T) {
	p, now := banPipe(t), time.Now()
	file := filepath.Join(p.config().DataDir, "bans.json")
	saved := func() int {
		b, _ := os.ReadFile(file)
		return strings.Count(string(b), `"ip"`)
	}
	banIt(t, p, now, "203.0.113.5")
	p.bans.Save(false)
	banIt(t, p, now, "203.0.113.6")
	if p.bans.Save(false); saved() != 1 {
		t.Errorf("%d bans saved at once", saved())
	}
	p.bans.savedAt = now.Add(-saveBansEvery - time.Second)
	if p.bans.Save(false); saved() != 2 {
		t.Errorf("%d bans saved later", saved())
	}
	ask(t, p, now, "203.0.113.5", "www.example.com/") // only a figure
	os.Remove(file)
	p.bans.savedAt = now.Add(-saveBansEvery - time.Second)
	if p.bans.Save(false); saved() != 0 {
		t.Error("saved for a figure")
	}
	p.bans.savedAt = now.Add(-2 * time.Minute)
	if p.bans.Save(false); saved() != 2 {
		t.Error("the figures are not saved")
	}
	// a disk that is full for a while
	os.Mkdir(file+".tmp", 0o700)
	banIt(t, p, now, "203.0.113.7")
	p.bans.Save(true)
	os.Remove(file + ".tmp")
	p.bans.savedAt = now.Add(-2 * time.Minute)
	if p.bans.Save(false); saved() != 3 {
		t.Error("not tried again")
	}
	// a flood of bans makes a long file, which is written less often
	for i := 0; i < manyBans; i++ {
		a := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		for _, path := range []string{"/a&b/.env", "/b/.env", "/c/.env"} {
			p.bans.probe(a, now.UnixMilli(), "www.example.com", path, probeByID["env"])
		}
	}
	p.bans.savedAt = now.Add(-30 * time.Second)
	if p.bans.Save(false); saved() != 3 {
		t.Error("a long list is saved every few seconds")
	}
	p.bans.savedAt = now.Add(-2 * time.Minute)
	if p.bans.Save(false); saved() != manyBans+3 {
		t.Errorf("%d bans saved", saved())
	}
	if b, _ := os.ReadFile(file); !strings.Contains(string(b), "/a&b/.env") {
		t.Error("signs are written six bytes long")
	}
}

// With mask_ips nothing longer than the network leaves the memory.
func TestBansWithMaskedAddresses(t *testing.T) {
	dir := t.TempDir()
	left := filepath.Join(dir, "bans.json.tmp") // by a stop in the middle of a save, before mask_ips was set
	os.WriteFile(left, []byte("203.0.113.5"), 0o600)
	p, now := banPipe(t, func(c *Config) { c.MaskIPs, c.DataDir = true, dir }), time.Now()
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Error("full addresses are still stored")
	}
	os.WriteFile(left, []byte("203.0.113.5"), 0o600)
	banPipe(t, func(c *Config) { c.MaskIPs, c.DataDir, c.BanErr = true, dir, "wrong" })
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Error("full addresses are still stored while a setting of the ban is wrong")
	}
	banIt(t, p, now, "203.0.113.5")
	if ask(t, p, now, "203.0.113.6", "www.example.com/") {
		t.Error("the neighbour is banned too")
	}
	p.bans.Save(true)
	if _, err := os.Stat(filepath.Join(p.config().DataDir, "bans.json")); !os.IsNotExist(err) {
		t.Error("full addresses were stored")
	}
	l := p.bans.List()
	if len(l.Bans) != 1 || l.Bans[0].IP != "203.0.113.0/24" {
		t.Fatalf("%+v", l.Bans)
	}
	for _, typed := range []string{"203.0.113.0/24", "203.0.113.5"} {
		if !p.bans.Lift(typed) || ask(t, p, now, "203.0.113.5", "www.example.com/") {
			t.Errorf("%s: the ban cannot be lifted", typed)
		}
		banIt(t, p, now, "203.0.113.5")
	}
}

// The address may be written in another way than the page shows it.
func TestLiftedAsTyped(t *testing.T) {
	p, now := banPipe(t), time.Now()
	for ip, typed := range map[string]string{"2001:db8::5": " 2001:DB8:0::5 ", "203.0.113.5": "::ffff:203.0.113.5"} {
		banIt(t, p, now, ip)
		if !p.bans.Lift(typed) || ask(t, p, now, ip, "www.example.com/") {
			t.Errorf("%q does not lift the ban of %s", typed, ip)
		}
	}
	if p.bans.Lift("") || p.bans.Lift("x") {
		t.Error("lifted nothing")
	}
}

func TestBanCannotAlwaysBe(t *testing.T) {
	for _, c := range []struct {
		name, zoraxy, off string
		change            func(*Config)
	}{
		{"as usual", "3.3.6", "", nil},
		{"a later Zoraxy", "3.10.0", "", nil},
		{"a test version", "4.0.0-beta", "", nil},
		{"a version nobody can read", "nightly", "", nil},
		{"a Zoraxy that cannot refuse", "3.3.5", offZoraxy, nil},
		{"an older one", "3.2.9", offZoraxy, nil},
		{"switched off", "3.3.6", offConfig, func(c *Config) { c.AutoBan = false }},
		{"both: Zoraxy is what the page cannot change", "3.3.5", offZoraxy, func(c *Config) { c.AutoBan = false }},
		{"nothing is recorded", "3.3.6", offError, func(c *Config) { c.Err = "broken" }},
		{"a wrong number", "3.3.6", offWrong, func(c *Config) { c.BanErr = "wrong" }},
	} {
		p := banPipe(t)
		if c.change != nil {
			p = banPipe(t, c.change)
		}
		p.bans.Open(c.zoraxy)
		refused := false
		for i := 0; i < 5; i++ {
			refused = ask(t, p, time.Now(), "203.0.113.5", fmt.Sprintf("www.example.com/%d/.env", i))
		}
		if l := p.bans.List(); l.Off != c.off || l.On != (c.off == "") || refused != l.On {
			t.Errorf("%s: refused %v, %+v", c.name, refused, l)
		}
	}
}

func TestBanSettings(t *testing.T) {
	load := func(s string) Config {
		dir := t.TempDir()
		if s != "" {
			os.WriteFile(filepath.Join(dir, "config.json"), []byte(s), 0o600)
		}
		return loadConfig(dir)
	}
	for _, s := range []string{"", "{}"} { // on without being asked for
		if c := load(s); c.Err != "" || !c.AutoBan || c.banRule() != (banRule{limit: 3, window: 10 * 60000, ban: 24 * hourMs}) {
			t.Errorf("%q: %+v", s, c)
		}
	}
	if c := load(`{"auto_ban": false, "ban_probes": 5, "ban_minutes": 60, "ban_hours": 1}`); c.Err != "" || c.AutoBan || c.banRule() != (banRule{limit: 5, window: hourMs, ban: hourMs}) {
		t.Errorf("%+v", c)
	}
	if c := load(`{"ban_probes": 20, "ban_minutes": 60, "ban_hours": 168}`); c.BanErr != "" || c.banRule() != (banRule{limit: 20, window: hourMs, ban: 7 * dayMs}) {
		t.Errorf("the most: %+v", c)
	}
	// One that is wrong stops the ban alone. The rest of the file counts, and
	// the page starts from the usual number.
	for _, s := range []string{`"ban_probes": 0`, `"ban_probes": 21`, `"ban_minutes": -1`, `"ban_minutes": 61`, `"ban_hours": 0`, `"ban_hours": 169`, `"ban_hours": "48"`, `"ban_probes": 2.5`} {
		c := load(`{"mask_ips": true, ` + s + `, "own_ips": ["192.0.2.1"]}`)
		if c.Err != "" || !strings.Contains(c.BanErr, strings.Split(s, `"`)[1]) || c.Warn != "" || !c.MaskIPs || len(c.OwnIPs) != 1 {
			t.Errorf("%s: %+v", s, c)
		}
		if c.banRule() != (banRule{limit: 3, window: 10 * 60000, ban: 24 * hourMs}) {
			t.Errorf("%s: %+v", s, c.banRule())
		}
	}
	if c := load(`{"ban_probes": 5, "ban_hours": 200}`); c.BanProbes != 5 || c.BanHours != 24 {
		t.Errorf("a number that is right was lost: %+v", c)
	}
	for _, s := range []string{`{"ban_skip_hosts": ["https://free.example.com"]}`, `{"ban_skip_hosts": "free.example.com"}`, `{"auto_ban": "no"}`} {
		if c := load(s); c.Err != "" || !strings.Contains(c.BanErr, strings.Split(s, `"`)[1]) {
			t.Errorf("%s: %q %q", s, c.Err, c.BanErr)
		}
	}
	for s, on := range map[string]bool{`{"auto_ban": "false"}`: false, `{"auto_ban": 0, "ban_hours": 200}`: false, `{"ban_hours": "x", "auto_ban": "yes"}`: false, `{"auto_ban": null, "ban_hours": 200}`: true, `{"ban_hours": 200}`: true} {
		if c := load(s); c.BanErr == "" || c.AutoBan != on { // whoever wrote that may well have wanted it off
			t.Errorf("%s: %+v", s, c)
		}
	}
	if c := load(`{"ban_hour": 48, "ban_hours": 200}`); !strings.Contains(c.Warn, "ban_hour") || c.BanErr == "" {
		t.Errorf("both: %+v", c)
	}
	for i := 0; i < 20; i++ { // of several, always the same one
		if c := load(`{"zeta": 1, "eta": 2, "mask_ips": true, "beta": 3, "theta": 4}`); !strings.Contains(c.Warn, `"beta"`) {
			t.Fatalf("%q", c.Warn)
		}
	}
	if c := load(`{"mask_ips": 1, "ban_hours": 200}`); !strings.Contains(c.Err, "mask_ips") { // of the two, this one matters
		t.Errorf("%+v", c)
	}
	p := banPipe(t, func(c *Config) { c.BanProbes, c.BanHours = 1, 2 })
	if now := time.Now(); !ask(t, p, now, "203.0.113.5", "www.example.com/.env") || ask(t, p, now.Add(3*time.Hour), "203.0.113.5", "www.example.com/") {
		t.Error("the settings are not used")
	}
}

func TestBansAPI(t *testing.T) {
	a, _ := testApp(t)
	a.pipe = banPipe(t)
	h, now := a.routes(), time.Now()
	call := func(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, uiPath+"/api/"+path, strings.NewReader(body))
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	banIt(t, a.pipe, now, "203.0.113.5")
	banIt(t, a.pipe, now, "2001:db8::5")
	var got struct {
		On   bool `json:"on"`
		N    int
		Rule map[string]int
		CSRF string
		Bans []banRow
	}
	w := call("GET", "bans", "", "X-Zoraxy-Csrf", "token")
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.On || got.N != 2 || len(got.Bans) != 2 || got.CSRF != "token" ||
		!reflect.DeepEqual(got.Rule, map[string]int{"n": 3, "min": 10, "h": 24}) {
		t.Fatalf("%v: %s", err, w.Body)
	}
	const lift, js = `{"ip":"203.0.113.5"}`, "application/json"
	for name, w := range map[string]*httptest.ResponseRecorder{
		"GET":                 call("GET", "unban", lift, "Content-Type", js),
		"another site's page": call("POST", "unban", lift, "Content-Type", js, "Sec-Fetch-Site", "cross-site"),
		"a form":              call("POST", "unban", lift, "Content-Type", "application/x-www-form-urlencoded"),
		"no JSON":             call("POST", "unban", "ip=203.0.113.5", "Content-Type", js),
		"far too long":        call("POST", "unban", `{"ip":"`+strings.Repeat(" ", 1<<20)+`203.0.113.5"}`, "Content-Type", js),
		"not banned":          call("POST", "unban", `{"ip":"203.0.113.77"}`, "Content-Type", js),
	} {
		if w.Code < 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	r := httptest.NewRequest("POST", uiPath+"/api/unban", strings.NewReader(lift))
	r.Header.Set("Content-Type", js)
	r.Host = "rebound.example.com:18765" // a name that somebody made point to this machine
	out := httptest.NewRecorder()
	if h.ServeHTTP(out, r); out.Code < 400 {
		t.Errorf("under another name: %d", out.Code)
	}
	if !ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Fatal("one of these lifted the ban")
	}
	if w := call("POST", "unban", lift, "Content-Type", js, "Sec-Fetch-Site", "same-origin"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") || !ask(t, a.pipe, now, "2001:db8::5", "www.example.com/") {
		t.Error("the wrong ban was lifted")
	}
	banIt(t, a.pipe, now, "203.0.113.5") // it takes as many probes as before
}

// What is refused is recorded as any other request, and as a refusal.
func TestRefusedRequestsAreRecorded(t *testing.T) {
	p, now := banPipe(t), time.Now()
	banIt(t, p, now, "203.0.113.5")
	if !answer(t, p, now, "203.0.113.5", "www.example.com/about", 200) {
		t.Fatal("not refused")
	}
	ev, _ := p.store.Since(0, 100, nil)
	e := ev[len(ev)-1]
	if e.Path != "/about" || e.Status != 403 || !e.Blocked() || e.Outcome() != 3 || e.Src != "both" || !strings.HasSuffix(e.Class, ":banned") {
		t.Errorf("%+v", e)
	}
}

func TestBansAreBounded(t *testing.T) {
	p, now := banPipe(t), time.Now()
	ip := func(i int) string { return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String() }
	for i := 0; i < maxBans+50; i++ {
		a := netip.MustParseAddr(ip(i))
		for _, url := range []string{"/a/.env", "/b/.env", "/c/.env"} {
			p.bans.probe(a, now.UnixMilli()+int64(i), "www.example.com", url, probeByID["env"])
		}
	}
	if n := p.bans.List().N; n != maxBans {
		t.Errorf("%d bans", n)
	}
	if ask(t, p, now, ip(0), "www.example.com/") || !ask(t, p, now, ip(maxBans+49), "www.example.com/") {
		t.Error("the one that ends first did not give way")
	}
	for i := 0; i < 500; i++ {
		p.bans.probe(netip.MustParseAddr("203.0.113.5"), now.UnixMilli(), "www.example.com", "/.env", probeByID["env"])
	}
	if n := len(*p.bans.watched[netip.MustParseAddr("203.0.113.5")]); n != 1 {
		t.Errorf("the same probe is kept %d times", n)
	}
	for i := 0; i < maxWatched+50; i++ {
		p.bans.probe(netip.AddrFrom4([4]byte{198, 19, byte(i >> 8), byte(i)}), now.UnixMilli(), "www.example.com", "/.env", probeByID["env"])
	}
	if n := len(p.bans.watched); n > maxWatched {
		t.Errorf("%d addresses watched", n)
	}
	p.bans.sweep(now.Add(time.Hour).UnixMilli())
	if n := len(p.bans.watched); n != 0 {
		t.Errorf("%d addresses watched an hour later", n)
	}
}

// The preview promises what the ban then does: the same requests, once
// recorded and looked at afterwards, once refused as they come.
func TestPreviewIsWhatTheBanDoes(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	long := "/" + strings.Repeat("a", maxKey) // the same as far as it is kept
	paths := []string{"/", "/about", "/.env", "/.git/config", "/a/.env", "/wp-config.php.bak", "/phpinfo.php", "/wp-login.php", "/phpmyadmin/", "/wp-json/wp/v2/users",
		"/?q=${jndi:x}", "/shop?id=-1+union+select+1,2", "/remote.php/dav/files/anna/.env", "/backup.sql", "/xmlrpc.php", "/pma/", long + "/.env", long + "/.git/config"}
	// 203.0.113.6 is a proxy that names nobody
	proxies := func(c *Config) { c.TrustedProxies = []string{"203.0.113.6", "192.0.2.0/24"} }
	off := banPipe(t, proxies, func(c *Config) { c.AutoBan = false })
	on := banPipe(t, proxies)
	start := time.Now().Add(-3 * time.Hour)
	at := start
	probes, stopped := 0, 0
	for i := 0; i < 4000; i++ {
		at = at.Add(time.Duration(rnd.Intn(4500)) * time.Millisecond)
		n := rnd.Intn(60)
		ip := fmt.Sprintf("203.0.113.%d", n)
		if n < 5 {
			ip = fmt.Sprintf("10.0.0.%d", n)
		}
		if n == 59 {
			ip = "104.16.0.9" // Cloudflare's, which is not in the list of proxies here
		}
		path := paths[rnd.Intn(2+n%17)] // some only read pages
		var hdr []string
		counts := n != 6
		switch n {
		case 55:
			hdr, counts = []string{"Method", "PUT"}, false
		case 54:
			hdr, counts = []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "empty"}, false
		case 53:
			path, hdr = "/wp-json/batch/v1", []string{"Method", "POST"}
		case 52:
			path, hdr, counts = "/wp-json/batch/v1", []string{"Method", "POST", "X-Wp-Nonce", "0123456789"}, false
		}
		if n == 56 { // a site without the tag: only the log tells
			for _, p := range []*Pipeline{on, off} {
				p.OnLogLine(parseLogLine(at.Format("[2006-01-02 15:04:05.000000]")+" [router:host-http] [origin:untagged.example.com] [client: "+ip+"] [useragent: ] GET "+path+" 404", time.Local), path)
			}
			continue
		}
		status := 404
		if path == "/" || path == "/about" {
			status = 200
		}
		answer(t, off, at, ip, "www.example.com"+path, status, hdr...)
		refused := answer(t, on, at, ip, "www.example.com"+path, status, hdr...)
		if r, _ := probeOf(req(fmt.Sprintf("GET %s %d", path, status))); r != nil && countsForBan(r) && counts {
			if probes++; refused {
				stopped++
			}
		}
	}
	q := probeQuery{from: start.UnixMilli(), to: at.UnixMilli() + 1, banRule: on.config().banRule(), safe: on.bans.never()}
	r := off.store.Probes(t.Context(), q)
	if n := on.bans.List().N; r.Ban.Addresses != n || n < 20 {
		t.Errorf("the preview bans %d addresses, the ban %d", r.Ban.Addresses, n)
	}
	// and the same is said when the preview looks back at what the ban refused
	if b := on.store.Probes(t.Context(), q).Ban; b.Addresses != r.Ban.Addresses || b.Stopped != r.Ban.Stopped {
		t.Errorf("with the ban on, the preview bans %d addresses and stops %d probes, not %d and %d", b.Addresses, b.Stopped, r.Ban.Addresses, r.Ban.Stopped)
	}
	if r.Ban.Of != probes || r.Ban.Stopped != stopped || stopped < 500 {
		t.Errorf("the preview stops %d of %d probes, the ban %d of %d", r.Ban.Stopped, r.Ban.Of, stopped, probes)
	}
}

// What is told apart is what the page can show, in the preview too.
func TestLongPathsAreToldApartAsFarAsTheyAreKept(t *testing.T) {
	long := "www.example.com/" + strings.Repeat("a", maxKey)
	p, now := banPipe(t), time.Now()
	for _, end := range []string{"/.env", "/.git/config", "/.aws/credentials", "/.npmrc"} {
		answer(t, p, now, "203.0.113.5", long+end, 404)
	}
	r := p.store.Probes(t.Context(), probeQuery{from: now.UnixMilli(), to: now.UnixMilli() + 1, banRule: p.config().banRule()})
	if p.bans.List().N != 0 || r.Probes != 4 || r.Ban.Addresses != 0 {
		t.Errorf("%d bans, %+v", p.bans.List().N, r.Ban)
	}
}

func TestBansInParallel(t *testing.T) {
	p, now := banPipe(t), time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				ip := fmt.Sprintf("203.0.113.%d", i%50)
				s, _ := decodeSniff(sniffJSON(fmt.Sprintf("%s:%d", ip, 1024+g*300+i), ip, "www.example.com", fmt.Sprintf("/%d/.env", i), nil))
				s.at = now
				p.OnSniff(s)
				p.Refuses(s)
				switch i % 50 {
				case 0:
					if g == 0 { // the main loop alone
						p.bans.Save(true)
					}
				case 1:
					p.bans.List()
				case 2:
					p.bans.Lift(ip)
				}
			}
		}()
	}
	wg.Wait()
	if n := p.bans.List().N; n < 40 {
		t.Errorf("%d bans", n)
	}
}

func BenchmarkRefuses(b *testing.B) {
	p := banPipe(b)
	now := time.Now()
	for i := 0; i < 200; i++ {
		banIt(b, p, now, fmt.Sprintf("203.0.113.%d", i))
	}
	calls := make([]*sniffed, 1024)
	for i := range calls {
		e := probeEvent(i, 1)
		s, err := decodeSniff(sniffJSON(e.IP+":999", e.IP, e.Host, e.Path, map[string]string{"User-Agent": e.UA}))
		if err != nil {
			b.Fatal(err)
		}
		calls[i] = s
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.Refuses(calls[i%len(calls)])
	}
}

// What the page says above the list is about all bans, and it has a word for each cause.
func TestBanListSums(t *testing.T) {
	p, now := banPipe(t), time.Now()
	banIt(t, p, now.Add(-time.Hour), "203.0.113.5")
	banIt(t, p, now, "203.0.113.6")
	for i := 0; i < 4; i++ {
		ask(t, p, now, "203.0.113.6", "www.example.com/")
	}
	l := p.bans.List()
	if l.N != 2 || p.bans.count() != 2 || l.Refused != 6 || l.Next != now.Add(23*time.Hour).UnixMilli() {
		t.Errorf("%d bans, %d refused, the next ends %s", l.N, l.Refused, time.UnixMilli(l.Next))
	}
	for _, r := range l.Bans {
		for _, w := range r.Why {
			if !slices.Contains(probeKinds, w.Kind) {
				t.Errorf("%s%s is of the kind %q", w.Host, w.Path, w.Kind)
			}
		}
	}
	for i := 0; i < banRows; i++ {
		banIt(t, p, now, fmt.Sprintf("198.51.100.%d", 1+i))
	}
	l = p.bans.List()
	if l.find(url.Values{}); len(l.Bans) != banRows || l.Fit != banRows+2 || l.N != banRows+2 || l.Refused != banRows+6 || l.Next != now.Add(23*time.Hour).UnixMilli() {
		t.Errorf("%d of %d bans, %d refused", len(l.Bans), l.N, l.Refused)
	}
}

// Any ban can be found, also when there are more than the page shows: a mark on the Suspicious page leads there.
func TestFindABan(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	now := time.Now()
	banIt(t, a.pipe, now.Add(-time.Hour), "2001:db8:1::7")
	banIt(t, a.pipe, now.Add(-time.Hour), "203.0.113.5")
	a.pipe.bans.bans[netip.MustParseAddr("203.0.113.5")].CC = "AU"
	a.pipe.bans.bans[netip.MustParseAddr("203.0.113.5")].Why = []banCause{{Host: "Shop.example.com", Path: "/Backup.sql", Name: "a copy of a database"}} // from an older version
	for i := 0; i < banRows+50; i++ {
		banIt(t, a.pipe, now, fmt.Sprintf("198.51.100.%d", 1+i))
	}
	found := func(query string) string {
		var got struct {
			N, Fit int
			Bans   []struct{ IP string }
		}
		if w := call("GET", "bans?"+query, ""); json.Unmarshal(w.Body.Bytes(), &got) != nil || got.N != banRows+52 {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		if len(got.Bans) > 3 {
			return fmt.Sprint(len(got.Bans), " of ", got.Fit)
		}
		var ips []string
		for _, b := range got.Bans {
			ips = append(ips, b.IP)
		}
		return strings.Join(ips, " ")
	}
	for query, want := range map[string]string{
		"": "200 of 252", "find=": "200 of 252", "find=198.51.100.24": "11 of 11", "find=.ENV": "200 of 251",
		"find=203.0.113.5": "203.0.113.5", "find=+203.0.113+": "203.0.113.5", "find=::ffff:203.0.113.5": "203.0.113.5",
		"find=2001:db8:1::7": "2001:db8:1::7", "find=2001:0DB8:0001::0007": "2001:db8:1::7", "find=2001:db8:1:0:0:0:0:7": "2001:db8:1::7", "find=2001:DB8": "2001:db8:1::7",
		"find=shop.EXAMPLE.com/backup": "203.0.113.5", "find=copy+of": "203.0.113.5", "find=nothing": "", "find=203.0.113.6": "",
		"find=austr&cc=AT,AU": "203.0.113.5", "find=unknown&cc=": "200 of 251", "find=sec&kind=secret": "200 of 251", "find=zzz&cc=AT&kind=wp": "",
	} {
		if got := found(query); got != want {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
	call("POST", "settings", `{"mask_ips":true}`)
	for query, want := range map[string]string{
		"find=2001:db8:1:2::9": "2001:db8:1::/48", "find=203.0.113.77": "203.0.113.0/24", "find=203.0.113.0/24": "203.0.113.0/24", "find=2001:db8:2::9": "", "find=192.0.2.5": "",
	} {
		if got := found(query); got != want {
			t.Errorf("mask_ips, %s: %q, want %q", query, got, want)
		}
	}
}

// The Suspicious view marks who is banned now, also when only networks are shown.
func TestSuspiciousRowsSayWhoIsBanned(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	now := time.Now()
	banIt(t, a.pipe, now, "203.0.113.5")
	marked := func() (out []string) {
		var got struct {
			Rows []struct{ IP, Ban string }
		}
		json.Unmarshal(call("GET", "probes?range=1h", "").Body.Bytes(), &got)
		if len(got.Rows) < 2 {
			t.Fatalf("%+v", got)
		}
		for _, r := range got.Rows {
			if r.Ban != "" {
				out = append(out, r.IP+" as "+r.Ban)
			}
		}
		return out
	}
	for _, ip := range []string{"203.0.113.5", "198.51.100.7"} {
		answer(t, a.pipe, now, ip, "www.example.com/.env.bak", 404)
	}
	banIt(t, a.pipe, now.Add(-25*time.Hour), "198.51.100.7") // over, not yet swept away
	if m := marked(); !reflect.DeepEqual(m, []string{"203.0.113.5 as 203.0.113.5"}) {
		t.Errorf("marked: %v", m)
	}
	a.pipe.bans.sweep(now.UnixMilli())
	if s := call("GET", "status", "").Body.String(); !strings.Contains(s, `"banned":1,`) {
		t.Errorf("the status says %s", s)
	}
	call("POST", "settings", `{"mask_ips":true}`)
	for _, ip := range []string{"203.0.113.5", "198.51.100.7"} {
		answer(t, a.pipe, now, ip, "www.example.com/.env.bak", 404)
	}
	m := marked()
	slices.Sort(m)
	if !reflect.DeepEqual(m, []string{"203.0.113.0/24 as 203.0.113.0/24", "203.0.113.5 as 203.0.113.0/24"}) { // one is from before
		t.Errorf("marked with mask_ips: %v", m)
	}
	a.pipe.bans.Lift("203.0.113.5")
	if m := marked(); len(m) != 0 {
		t.Errorf("marked after the ban: %v", m)
	}
}
