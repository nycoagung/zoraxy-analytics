package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The page changes one setting. All else stays as the owner wrote it.
func TestWithSetting(t *testing.T) {
	for _, c := range []struct{ name, was, key, value, want string }{
		{"a number", "{\n  \"ban_hours\": 24,\n  \"mask_ips\": false\n}\n", "ban_hours", "48", "{\n  \"ban_hours\": 48,\n  \"mask_ips\": false\n}\n"},
		{"a switch", `{"auto_ban":true}`, "auto_ban", "false", `{"auto_ban":false}`},
		{"a wrong kind of value", `{ "ban_hours" : "two days" , "log_dir": "x" }`, "ban_hours", "48", `{ "ban_hours" : 48 , "log_dir": "x" }`},
		{"a list in its place", `{"ban_hours": [1, {"a": "}"}], "log_dir": "x"}`, "ban_hours", "48", `{"ban_hours": 48, "log_dir": "x"}`},
		{"not there yet", "{\n    \"own_ips\": [\"192.0.2.1\"]\n}\n", "ban_hours", "48", "{\n    \"own_ips\": [\"192.0.2.1\"],\n    \"ban_hours\": 48\n}\n"},
		{"written on Windows", "{\r\n\t\"mask_ips\": true\r\n}\r\n", "ban_hours", "48", "{\r\n\t\"mask_ips\": true,\r\n\t\"ban_hours\": 48\r\n}\r\n"},
		{"all in one line", `{"a": 1, "b": 2}`, "ban_hours", "48", `{"a": 1, "b": 2, "ban_hours": 48}`},
		{"an empty file", "{}\n", "ban_hours", "48", "{\n  \"ban_hours\": 48\n}\n"},
		{"empty over two lines", "{\n}", "ban_hours", "48", "{\n  \"ban_hours\": 48\n}"},
		{"given twice: Go takes the last", `{"ban_hours": 1, "ban_hours": 2}`, "ban_hours", "48", `{"ban_hours": 48, "ban_hours": 48}`},
		{"in capitals: Go takes these too", `{"Ban_Hours": 1}`, "ban_hours", "48", `{"Ban_Hours": 48}`},
		{"with an escape in its name", `{"ban\u005fhours": 1}`, "ban_hours", "48", `{"ban\u005fhours": 48}`},
		{"the name as a value", `{"log_dir": "ban_hours", "x": {"ban_hours": 1}}`, "ban_hours", "48", `{"log_dir": "ban_hours", "x": {"ban_hours": 1}, "ban_hours": 48}`},
		{"other letters", `{"log_dir": "ü\"{", "ban_hours": 1}`, "ban_hours", "48", `{"log_dir": "ü\"{", "ban_hours": 48}`},
	} {
		got, err := withSetting([]byte(c.was), c.key, c.value)
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %v\n got %q\nwant %q", c.name, err, got, c.want)
		}
	}
	for _, bad := range []string{"", "null", "[]", "7", `{"a": 1`, `{"a"}`, "{,}"} {
		if got, err := withSetting([]byte(bad), "ban_hours", "48"); err == nil {
			t.Errorf("%q: %q", bad, got)
		}
	}
}

// settingsApp is a plugin that runs with this config.json; "" is none.
func settingsApp(t *testing.T, file string) (*App, func(method, path, body string, hdr ...string) *httptest.ResponseRecorder) {
	t.Helper()
	a, _ := testApp(t)
	a.dir = t.TempDir()
	if file != "" {
		os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(file), 0o640)
	}
	a.cfg = loadConfig(a.dir)
	a.pipe = banPipe(t, func(c *Config) { *c = a.cfg })
	a.store = a.pipe.store
	h := a.routes()
	return a, func(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, uiPath+"/api/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

// saveSure saves, and says yes to what the plugin asks first.
func saveSure(call func(method, path, body string, hdr ...string) *httptest.ResponseRecorder, body string) (w *httptest.ResponseRecorder, asked string) {
	if w = call("POST", "settings", body); w.Code == 428 {
		asked = strings.TrimSpace(w.Body.String())
		q, _ := json.Marshal(asked)
		w = call("POST", "settings", body[:len(body)-1]+`,"sure":`+string(q)+`}`)
	}
	return w, asked
}

func (a *App) configText() string {
	b, _ := os.ReadFile(filepath.Join(a.dir, "config.json"))
	return string(b)
}

func TestSettingsFromThePage(t *testing.T) {
	const was = "{\n  \"own_ips\": [\"192.0.2.1\"],\n  \"ban_hours\": 24,\n  \"typo\": 1\n}\n"
	a, call := settingsApp(t, was)
	now := time.Now()
	if w := call("POST", "settings", `{"ban_probes":2,"ban_minutes":5,"ban_hours":48}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if want := "{\n  \"own_ips\": [\"192.0.2.1\"],\n  \"ban_hours\": 48,\n  \"typo\": 1,\n  \"ban_probes\": 2,\n  \"ban_minutes\": 5\n}\n"; a.configText() != want {
		t.Errorf("the file is now %q", a.configText())
	}
	if fi, _ := os.Stat(filepath.Join(a.dir, "config.json")); fi.Mode().Perm() != 0o640 {
		t.Errorf("others may read it now: %v", fi.Mode())
	}
	if ents, _ := os.ReadDir(a.dir); len(ents) != 2 { // config.json and data
		t.Errorf("something was left behind: %v", ents)
	}
	// at once
	ask(t, a.pipe, now, "203.0.113.5", "www.example.com/.env")
	if !ask(t, a.pipe, now, "203.0.113.5", "www.example.com/.git/config") || !ask(t, a.pipe, now.Add(47*time.Hour), "203.0.113.5", "www.example.com/") ||
		ask(t, a.pipe, now.Add(49*time.Hour), "203.0.113.5", "www.example.com/") {
		t.Error("the new ban is not in force")
	}
	var got struct {
		On   bool
		Rule map[string]int
	}
	json.Unmarshal(call("GET", "bans", "").Body.Bytes(), &got)
	if want := map[string]int{"n": 2, "min": 5, "h": 48}; !got.On || !reflect.DeepEqual(got.Rule, want) {
		t.Errorf("the page shows %+v", got)
	}
	// and after a restart
	if c := loadConfig(a.dir); c.Err != "" || c.BanErr != "" || c.banRule() != (banRule{limit: 2, window: 5 * 60000, ban: 48 * hourMs}) || !reflect.DeepEqual(c.OwnIPs, []string{"192.0.2.1"}) {
		t.Errorf("%+v", c)
	}
	// one alone
	if w := call("POST", "settings", `{"ban_hours":1}`); w.Code != 200 || loadConfig(a.dir).banRule() != (banRule{limit: 2, window: 5 * 60000, ban: hourMs}) {
		t.Errorf("%d %s", w.Code, a.configText())
	}
}

// smallDisk is a file on a disk that is full after so many bytes. It keeps
// every state the file was in: a power cut can leave any of them.
type smallDisk struct {
	text   []byte
	room   int
	states []string
	synced bool
}

func (d *smallDisk) WriteAt(b []byte, at int64) (int, error) {
	n := min(len(b), max(0, d.room-int(at)))
	d.text = append(d.text, make([]byte, max(0, int(at)+n-len(d.text)))...)
	copy(d.text[at:], b[:n])
	d.states, d.synced = append(d.states, string(d.text)), false
	if n < len(b) {
		return n, syscall.ENOSPC
	}
	return n, nil
}

func (d *smallDisk) Truncate(n int64) error {
	d.text = append(d.text[:min(len(d.text), int(n))], make([]byte, max(0, int(n)-len(d.text)))...)
	d.states, d.synced = append(d.states, string(d.text)), false
	return nil
}

func (d *smallDisk) Sync() error { d.synced = true; return nil }

func TestReplaceText(t *testing.T) {
	const long, short = "{\n  \"ban_hours\": 168\n}\n", "{\"ban_hours\": 5}"
	for _, c := range [][2]string{{long, short}, {short, long}, {long, long}, {"", short}} {
		d := &smallDisk{text: []byte(c[0]), room: 100}
		if err := replaceText(d, []byte(c[0]), []byte(c[1])); err != nil || string(d.text) != c[1] || !d.synced {
			t.Errorf("%q for %q: %v, %q, on the disk %v", c[1], c[0], err, d.text, d.synced)
		}
		for _, s := range d.states {
			if !json.Valid([]byte(s)) {
				t.Errorf("a power cut could leave %q", s)
			}
		}
	}
	d := &smallDisk{text: []byte(short), room: len(short) + 3}
	if err := replaceText(d, []byte(short), []byte(long)); !errors.Is(err, syscall.ENOSPC) || string(d.text) != short {
		t.Errorf("on a full disk: %v, %q", err, d.text)
	}
}

// A file that could not be written whole is none.
func TestNewConfigOnAFullDisk(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full here")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	os.Symlink("/dev/full", path)
	if err := overwrite(path, nil, []byte("{}")); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("%v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Error("half a file is left")
	}
}

// Sites edited in the file since the start count from the save on.
func TestSaveTakesTheSitesOfTheFile(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{"ban_skip_hosts": ["free.example.com"]}`), 0o600)
	if w := call("POST", "settings", `{"ban_probes":1}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if now := time.Now(); ask(t, a.pipe, now, "203.0.113.5", "free.example.com/.env") || !ask(t, a.pipe, now, "203.0.113.5", "www.example.com/.env") {
		t.Error("the site is not left out, or all are")
	}
}

func TestSettingsWithoutAFile(t *testing.T) {
	a, call := settingsApp(t, "")
	if w := call("POST", "settings", `{"auto_ban":false}`); w.Code != 200 || a.configText() != "{\n  \"auto_ban\": false\n}\n" {
		t.Errorf("%d %q", w.Code, a.configText())
	}
}

// Switched off, everybody is let in again. Switched on, it begins anew.
func TestBanSwitchedFromThePage(t *testing.T) {
	a, call := settingsApp(t, `{"retention_days": 30}`)
	now, file := time.Now(), filepath.Join(a.cfg.DataDir, "bans.json")
	banIt(t, a.pipe, now, "203.0.113.5")
	ask(t, a.pipe, now, "203.0.113.6", "www.example.com/.env")
	ask(t, a.pipe, now, "203.0.113.6", "www.example.com/.git/config")
	a.pipe.bans.Save(true)
	if w, _ := saveSure(call, `{"auto_ban":false}`); w.Code != 200 || a.configText() != `{"retention_days": 30, "auto_ban": false}` {
		t.Fatalf("%d %q", w.Code, a.configText())
	}
	if l := a.pipe.bans.List(); l.On || l.Off != offConfig || l.N != 0 || ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Errorf("%+v", l)
	}
	a.pipe.bans.Save(true)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the bans are still on the disk")
	}
	if w := call("POST", "settings", `{"auto_ban":true}`); w.Code != 200 || a.configText() != `{"retention_days": 30, "auto_ban": true}` {
		t.Fatalf("%d %q", w.Code, a.configText())
	}
	if l := a.pipe.bans.List(); !l.On || l.N != 0 || ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Errorf("an old ban is back: %+v", l)
	}
	if ask(t, a.pipe, now, "203.0.113.6", "www.example.com/.aws/credentials") {
		t.Error("probes from before were counted")
	}
	banIt(t, a.pipe, now, "203.0.113.5")
	a.pipe.bans.Save(true)
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Error("the bans are not saved any more")
	}
	// A file that could not be removed does not bring them back later.
	saveSure(call, `{"auto_ban":false}`)
	os.WriteFile(file, saved, 0o600)
	call("POST", "settings", `{"auto_ban":true}`)
	a.pipe.bans.Save(true)
	if b, _ := os.ReadFile(file); strings.Contains(string(b), "203.0.113.5") {
		t.Errorf("an old ban is still on the disk: %s", b)
	}
}

// A save that has begun ends before the ban is switched off. Otherwise it would
// write the file again after that was removed.
func TestSwitchingOffWaitsForTheSave(t *testing.T) {
	p := banPipe(t)
	banIt(t, p, time.Now(), "203.0.113.5")
	p.bans.disk.Lock() // as while the ban is switched
	done := make(chan bool)
	go func() { p.bans.Save(true); close(done) }()
	select {
	case <-done:
		t.Error("the save did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	p.bans.disk.Unlock()
	<-done
	off := p.config()
	off.AutoBan = false
	p.Set(off)
	if _, err := os.Stat(filepath.Join(off.DataDir, "bans.json")); !os.IsNotExist(err) {
		t.Error("the bans are still on the disk")
	}
}

// A ban that was lifted stays lifted, though the file still has it for a few seconds.
func TestAnotherRuleBringsNoBanBack(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	now := time.Now()
	banIt(t, a.pipe, now, "203.0.113.5")
	a.pipe.bans.Save(true)
	a.pipe.bans.Lift("203.0.113.5")
	if w := call("POST", "settings", `{"ban_hours":1}`); w.Code != 200 || ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Errorf("%d: banned again", w.Code)
	}
}

// Another rule leaves the bans that are there alone.
func TestAnotherRuleKeepsTheBans(t *testing.T) {
	for _, file := range []string{`{}`, `{"mask_ips": true}`} {
		a, call := settingsApp(t, file)
		now := time.Now()
		banIt(t, a.pipe, now, "203.0.113.5")
		if w := call("POST", "settings", `{"ban_hours":1}`); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if !ask(t, a.pipe, now.Add(23*time.Hour), "203.0.113.5", "www.example.com/") || ask(t, a.pipe, now.Add(25*time.Hour), "203.0.113.5", "www.example.com/") {
			t.Errorf("%s: a ban changed its end", file)
		}
	}
}

func TestSettingsRefused(t *testing.T) {
	const good = `{"ban_hours":48}`
	for _, c := range []struct {
		name, file, body, says string
		code                   int
		hdr                    []string
	}{
		{"too long", `{"ban_hours": 24}`, `{"ban_hours":169}`, "ban_hours: 169 is not between 1 and 168", 400, nil},
		{"no probes", `{"ban_hours": 24}`, `{"ban_probes":0}`, "ban_probes", 400, nil},
		{"one of three is wrong", `{"ban_hours": 24}`, `{"ban_probes":3,"ban_minutes":61,"ban_hours":5}`, "ban_minutes", 400, nil},
		{"nothing", `{"ban_hours": 24}`, `{}`, "", 400, nil},
		{"another setting", `{"ban_hours": 24}`, `{"ban_hours":48,"log_dir":"/etc"}`, "", 400, nil},
		{"text", `{"ban_hours": 24}`, `{"ban_hours":"48"}`, "", 400, nil},
		{"half a number", `{"ban_hours": 24}`, `{"ban_hours":1.5}`, "", 400, nil},
		{"no JSON", `{"ban_hours": 24}`, `ban_hours=48`, "", 400, nil},
		{"a form", `{"ban_hours": 24}`, good, "", 415, []string{"Content-Type", "text/plain"}},
		{"another site's page", `{"ban_hours": 24}`, good, "", 403, []string{"Sec-Fetch-Site", "cross-site"}},
		{"a file that cannot be read", `{"ban_hours": 24,}`, good, "config.json", 409, nil},
		{"a privacy setting is wrong", `{"mask_ips": "yes"}`, good, "mask_ips", 409, nil},
		{"a wrong setting that is not among them", `{"ban_skip_hosts": ["https://free.example.com"]}`, good, "ban_skip_hosts", 409, nil},
		{"no address", `{"own_ips": ["192.0.2.1"]}`, `{"own_ips":{"add":["my phone"]}}`, `own_ips: "my phone" is not an address`, 400, nil},
		{"no address among the ignored", `{}`, `{"ignore_ips":{"add":["192.0.2.0/33"]}}`, "ignore_ips", 400, nil},
		{"no host name", `{}`, `{"ignore_hosts":{"add":["https://www.example.com/"]}}`, "ignore_hosts", 400, nil},
		{"no host name for the ban", `{}`, `{"ban_skip_hosts":{"add":["*.example.com"]}}`, "ban_skip_hosts", 400, nil},
		{"no days", `{}`, `{"retention_days":0}`, "retention_days: 0 is not between 1 and 3650", 400, nil},
		{"too many days", `{}`, `{"retention_days":3651}`, "retention_days", 400, nil},
		{"a proxy", `{}`, `{"trusted_proxies":["192.0.2.1"]}`, "", 400, nil},
		{"a folder", `{}`, `{"data_dir":"/tmp"}`, "", 400, nil},
		{"null", `{"own_ips": ["192.0.2.1"]}`, `{"own_ips":null}`, "nothing", 400, nil},
		{"a list of numbers", `{}`, `{"own_ips":{"add":[1]}}`, "", 400, nil},
		{"a whole list", `{"own_ips": ["192.0.2.1"]}`, `{"own_ips":["192.0.2.2"]}`, "", 400, nil}, // it would undo what others added
	} {
		a, call := settingsApp(t, c.file)
		was := a.pipe.bans.List()
		w := call("POST", "settings", c.body, c.hdr...)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.says) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if a.configText() != c.file {
			t.Errorf("%s: the file is now %q", c.name, a.configText())
		}
		if l := a.pipe.bans.List(); !reflect.DeepEqual(l, was) {
			t.Errorf("%s: %+v", c.name, l)
		}
	}
	a, call := settingsApp(t, `{"ban_hours": 24}`)
	if w := call("PUT", "settings", good); w.Code != 405 {
		t.Errorf("PUT: %d", w.Code)
	}
	r := httptest.NewRequest("POST", uiPath+"/api/settings", strings.NewReader(good))
	r.Header.Set("Content-Type", "application/json")
	r.Host = "rebound.example.com:18765" // a name that somebody made point to this machine
	out := httptest.NewRecorder()
	if a.routes().ServeHTTP(out, r); out.Code != 403 {
		t.Errorf("under another name: %d", out.Code)
	}
	// broken since the start: what the page would save is lost in it
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{"ban_hours": 24,}`), 0o600)
	if w := call("POST", "settings", good); w.Code != 409 || a.configText() != `{"ban_hours": 24,}` {
		t.Errorf("broken since the start: %d %s", w.Code, w.Body)
	}
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{"mask_ips": 1}`), 0o600)
	if w := call("POST", "settings", good); w.Code != 409 || !strings.Contains(w.Body.String(), "mask_ips") || a.configText() != `{"mask_ips": 1}` {
		t.Errorf("a wrong privacy setting since the start: %d %s", w.Code, w.Body)
	}
	// repaired, but the plugin does not know yet: it records nothing
	a, call = settingsApp(t, `{`)
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{}`), 0o600)
	if w := call("POST", "settings", good); w.Code != 409 || !strings.Contains(w.Body.String(), "restart") || a.pipe.bans.List().On {
		t.Errorf("not started anew: %d %s", w.Code, w.Body)
	}
	// a folder that is not there stands for a disk that takes nothing
	a, call = settingsApp(t, "")
	a.dir = filepath.Join(a.dir, "gone")
	if w := call("POST", "settings", good); w.Code != 500 || !strings.Contains(w.Body.String(), "no such file") || a.pipe.config().BanSettings.BanHours != 24 {
		t.Errorf("not saved: %d %s, %+v", w.Code, w.Body, a.pipe.config().BanSettings)
	}
}

// A wrong setting of the ban stops the ban and nothing else, and the page can
// put it right. The bans of the last run then go on.
func TestWrongBanSettingStopsOnlyTheBan(t *testing.T) {
	a, call := settingsApp(t, `{"ban_hours": 200}`)
	now := time.Now()
	saved := `{"v":1,"bans":[{"ip":"203.0.113.5","from":` + ms(now) + `,"until":` + ms(now.Add(time.Hour)) + `}]}`
	os.WriteFile(filepath.Join(a.cfg.DataDir, "bans.json"), []byte(saved), 0o600)
	a.pipe.bans.Open("3.3.6")

	if a.cfg.Err != "" || a.pipe.bans.List().Off != offWrong || ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Fatalf("%q %+v", a.cfg.Err, a.pipe.bans.List())
	}
	var st struct{ Config map[string]any }
	json.Unmarshal(call("GET", "status", "").Body.Bytes(), &st)
	if st.Config["error"] != "" || st.Config["ban_error"] != "ban_hours: 200 is not between 1 and 168" {
		t.Errorf("%+v", st.Config)
	}
	if w := call("GET", "bans", ""); !strings.Contains(w.Body.String(), `"wrong":"ban_hours: 200 is not`) {
		t.Errorf("the page is not told: %s", w.Body)
	}
	a.pipe.bans.Save(true)
	if w := call("POST", "settings", `{"ban_hours":48}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !a.pipe.bans.List().On || !ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Error("the saved ban is gone")
	}
	json.Unmarshal(call("GET", "status", "").Body.Bytes(), &st)
	if st.Config["ban_error"] != "" {
		t.Errorf("%+v", st.Config)
	}
}

// Every setting that the page offers is in force at once, and after a restart.
func TestEverySettingAtOnce(t *testing.T) {
	a, call := settingsApp(t, "{\n  \"log_dir\": \"logs\"\n}\n")
	save := func(body string) {
		t.Helper()
		if w, _ := saveSure(call, body); w.Code != 200 {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	last := func(url string) Event { // records a request and returns what was stored last
		t.Helper()
		answer(t, a.pipe, time.Now(), "203.0.113.9", url, 200)
		ev := all(a.store)
		return ev[len(ev)-1]
	}
	if e := last("www.example.com/one?a=b"); e.Query != "a=b" || e.IP != "203.0.113.9" {
		t.Fatalf("%+v", e)
	}
	save(`{"store_query":false}`)
	if e := last("www.example.com/two?a=b"); e.Path != "/two" || e.Query != "" {
		t.Errorf("the query is still stored: %+v", e)
	}
	save(`{"mask_ips":true}`)
	if e := last("www.example.com/three"); e.IP != "203.0.113.0/24" {
		t.Errorf("the address is still stored: %+v", e)
	}
	save(`{"ignore_hosts":{"add":["Hidden.example.com"]}}`)
	if e := last("hidden.example.com/four"); e.Path != "/three" {
		t.Errorf("the site is still recorded: %+v", e)
	}
	save(`{"ignore_hosts":{"del":["Hidden.example.com"]},"ignore_ips":{"add":["203.0.113.0/28"]}}`)
	if e := last("hidden.example.com/five"); e.Path != "/three" {
		t.Errorf("the address is still recorded: %+v", e)
	}
	save(`{"ignore_ips":{"del":["203.0.113.0/28"]},"cloudflare_country":true,"city_update":false,"retention_days":7,"own_ips":{"add":["192.0.2.1", "2001:db8::/48"]},"ban_skip_hosts":{"add":["free.example.com"]}}`)
	const want = "{\n  \"log_dir\": \"logs\",\n  \"store_query\": false,\n  \"mask_ips\": true,\n  \"ignore_hosts\": [],\n  \"ignore_ips\": [],\n" +
		"  \"ban_skip_hosts\": [\"free.example.com\"],\n  \"own_ips\": [\"192.0.2.1\", \"2001:db8::/48\"],\n  \"retention_days\": 7,\n  \"city_update\": false,\n  \"cloudflare_country\": true\n}\n"
	if a.configText() != want {
		t.Errorf("the file is now %s", a.configText())
	}
	if now, next := a.pipe.config(), loadConfig(a.dir); !reflect.DeepEqual(now, next) || now.RetentionDays != 7 || now.CityUpdate || !now.CloudflareCountry {
		t.Errorf("in force: %+v\nafter a restart: %+v", now, next)
	}
	save(`{"ban_skip_hosts":{"add":[" free.example.com", "", "free.example.com "]}}`) // no blanks, nothing twice
	if a.configText() != want {
		t.Errorf("the list is now %s", a.configText())
	}
	if ask(t, a.pipe, time.Now(), "203.0.113.5", "free.example.com/.env"); len(a.pipe.bans.watched) != 0 {
		t.Error("a site without the ban counts")
	}
	var st struct{ Config map[string]any }
	json.Unmarshal(call("GET", "status", "").Body.Bytes(), &st)
	if c := st.Config; c["retention_days"] != 7.0 || c["mask_ips"] != true || c["store_query"] != false || c["city_update"] != false {
		t.Errorf("the status says %+v", c)
	}
}

// What the page shows: the settings in force, and those it cannot change.
func TestSettingsShown(t *testing.T) {
	a, call := settingsApp(t, `{"own_ips": ["192.0.2.1"], "ban_hours": 200, "trusted_proxies": ["198.51.100.7"], "log_dir": "/var/log/zoraxy"}`)
	var got struct {
		Set   map[string]any
		Fixed map[string]any
		Error string
		Wrong string
	}
	w := call("GET", "settings", "")
	if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || err != nil {
		t.Fatalf("%d %v %s", w.Code, err, w.Body)
	}
	if len(got.Set) != 13 || got.Set["ban_hours"] != 24.0 || got.Set["retention_days"] != 90.0 || got.Set["auto_ban"] != true || !reflect.DeepEqual(got.Set["own_ips"], []any{"192.0.2.1"}) ||
		!reflect.DeepEqual(got.Set["ignore_ips"], []any{}) {
		t.Errorf("%+v", got.Set)
	}
	if got.Fixed["log_dir"] != "/var/log/zoraxy" || got.Fixed["data_dir"] != a.cfg.DataDir || !reflect.DeepEqual(got.Fixed["trusted_proxies"], []any{"198.51.100.7"}) || got.Fixed["log_prefix"] != "zr" || got.Fixed["backfill"] != true {
		t.Errorf("%+v", got.Fixed)
	}
	if got.Error != "" || !strings.HasPrefix(got.Wrong, "ban_hours: 200") {
		t.Errorf("%q %q", got.Error, got.Wrong)
	}
	// All settings of the file are among those that can be changed or are only shown.
	var names []string
	b, _ := json.Marshal(struct {
		Config
		BanSettings
	}{})
	var every map[string]any
	json.Unmarshal(b, &every)
	for name := range every {
		if _, a := got.Set[name]; !a {
			if _, b := got.Fixed[name]; !b {
				names = append(names, name)
			}
		}
	}
	if len(names) > 0 {
		t.Errorf("the page does not know %v", names)
	}
	_, call = settingsApp(t, `{"mask_ips": "yes"}`)
	json.Unmarshal(call("GET", "settings", "").Body.Bytes(), &got)
	if !strings.Contains(got.Error, "mask_ips") {
		t.Errorf("%q", got.Error)
	}
}

// Folders and proxies changed in the file wait for the restart, whatever the page saves meanwhile.
func TestAFolderWaitsForTheRestart(t *testing.T) {
	a, call := settingsApp(t, `{"trusted_proxies": ["198.51.100.7"]}`)
	was := a.pipe.config()
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{"trusted_proxies": ["198.51.100.8"], "data_dir": "elsewhere", "log_dir": "x", "log_prefix": "y", "backfill": false, "retention_days": 30}`), 0o600)
	if w, _ := saveSure(call, `{"ban_hours":48}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	now := a.pipe.config()
	if now.BanHours != 48 || now.RetentionDays != 30 { // as documented, other changes in the file come along
		t.Errorf("%+v", now)
	}
	if now.DataDir != was.DataDir || now.LogDir != was.LogDir || now.LogPrefix != "zr" || !now.Backfill || !reflect.DeepEqual(now.TrustedProxies, was.TrustedProxies) {
		t.Errorf("in force without a restart: %+v", now)
	}
	banIt(t, a.pipe, time.Now(), "203.0.113.5")
	a.pipe.bans.Save(true)
	if _, err := os.Stat(filepath.Join(was.DataDir, "bans.json")); err != nil {
		t.Error(err)
	}
}

// Whoever says that an address is theirs is let in.
func TestOwnAddressIsLetIn(t *testing.T) {
	for _, body := range []string{`{"own_ips":{"add":["203.0.113.0/29"]}}`, `{"ignore_ips":{"add":["203.0.113.5"]}}`} {
		a, call := settingsApp(t, `{}`)
		now := time.Now()
		banIt(t, a.pipe, now, "203.0.113.5")
		banIt(t, a.pipe, now, "203.0.113.50")
		a.pipe.bans.Save(true)
		if w, _ := saveSure(call, body); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		a.pipe.bans.Save(true) // before anybody is refused, which is saved as well
		if b, _ := os.ReadFile(filepath.Join(a.cfg.DataDir, "bans.json")); strings.Contains(string(b), `"203.0.113.5"`) || !strings.Contains(string(b), `"203.0.113.50"`) {
			t.Errorf("%s: saved: %s", body, b)
		}
		for _, url := range append(scan, "www.example.com/") {
			if ask(t, a.pipe, now, "203.0.113.5", url) {
				t.Errorf("%s: refused: %s", body, url)
			}
		}
		if !ask(t, a.pipe, now, "203.0.113.50", "www.example.com/") {
			t.Errorf("%s: the other one is let in too", body)
		}
	}
}

// With mask_ips no full address may be on the disk, from the moment it is on.
func TestMaskSwitchedFromThePage(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	now, file := time.Now(), filepath.Join(a.cfg.DataDir, "bans.json")
	banIt(t, a.pipe, now, "203.0.113.5")
	a.pipe.bans.Save(true)
	call("POST", "settings", `{"mask_ips":true}`)
	a.pipe.bans.Save(true)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the bans are still on the disk")
	}
	if l := a.pipe.bans.List(); !l.Mask || l.N != 1 || l.Bans[0].IP != "203.0.113.0/24" {
		t.Errorf("%+v", l)
	}
	call("POST", "settings", `{"mask_ips":false}`)
	a.pipe.bans.Save(true)
	if b, _ := os.ReadFile(file); !strings.Contains(string(b), "203.0.113.5") || a.pipe.bans.List().Bans[0].IP != "203.0.113.5" {
		t.Errorf("a restart would forget the ban: %s", b)
	}
	if !ask(t, a.pipe, now, "203.0.113.5", "www.example.com/") {
		t.Error("the ban is gone")
	}
}

// Fewer days are kept from the moment they are saved, not at some later hour.
func TestFewerDaysFromThePage(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	now := time.Now().UTC()
	for _, days := range []int{0, 5, 20} { // the file of the oldest is still open
		a.store.Add(&Event{T: now.AddDate(0, 0, -days).UnixMilli(), Host: "www.example.com", IP: "203.0.113.5", Method: "GET", Path: "/", Status: 200})
	}
	for _, c := range []struct{ keep, left int }{{60, 3}, {10, 2}, {5, 2}, {90, 2}} {
		if w, _ := saveSure(call, `{"retention_days":`+strconv.Itoa(c.keep)+`}`); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		n := 0
		if a.store.Scan(t.Context(), 0, now.UnixMilli()+1, &Filter{}, func(*Event) bool { n++; return true }); n != c.left {
			t.Errorf("%d days: %d requests, want %d", c.keep, n, c.left)
		}
		var sum struct{ Total int }
		var list, live struct{ Events []Event }
		json.Unmarshal(call("GET", "summary?range=30d", "").Body.Bytes(), &sum)
		json.Unmarshal(call("GET", "events?range=30d", "").Body.Bytes(), &list)
		json.Unmarshal(call("GET", "live?since=0", "").Body.Bytes(), &live)
		if sum.Total != c.left || len(list.Events) != c.left || len(live.Events) != c.left {
			t.Errorf("%d days: the page still shows %d, %d and %d requests, want %d", c.keep, sum.Total, len(list.Events), len(live.Events), c.left)
		}
	}
	// a day that was deleted while its file was open can be written again, as when old log files are read
	a.store.Add(&Event{T: now.AddDate(0, 0, -20).UnixMilli(), Host: "www.example.com", IP: "203.0.113.5", Method: "GET", Path: "/", Status: 200})
	n := 0
	if a.store.Scan(t.Context(), 0, now.UnixMilli()+1, &Filter{}, func(*Event) bool { n++; return true }); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
}

func ms(t time.Time) string { b, _ := json.Marshal(t.UnixMilli()); return string(b) }

// The list is that of the file: somebody else may have changed it, on another page or by hand.
func TestListsOfTwoPages(t *testing.T) {
	a, call := settingsApp(t, `{"own_ips": ["192.0.2.1",  "192.0.2.2"], "ignore_ips": ["192.0.2.3"]}`)
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{"own_ips": ["192.0.2.1",  "192.0.2.2",  "192.0.2.7"], "ignore_ips": ["192.0.2.3",  "192.0.2.4"]}`), 0o600)
	for _, c := range []struct{ body, want string }{
		{`{"own_ips":{"add":["192.0.2.9"],"del":["192.0.2.1"]}}`, `{"own_ips": ["192.0.2.2", "192.0.2.7", "192.0.2.9"], "ignore_ips": ["192.0.2.3",  "192.0.2.4"]}`},
		{`{"ignore_ips":{"add":["192.0.2.4"]},"ban_hours":24}`, `{"own_ips": ["192.0.2.2", "192.0.2.7", "192.0.2.9"], "ignore_ips": ["192.0.2.3",  "192.0.2.4"], "ban_hours": 24}`}, // nothing new: left as it is written
		{`{"ignore_ips":{"del":["192.0.2.3","192.0.2.8"]}}`, `{"own_ips": ["192.0.2.2", "192.0.2.7", "192.0.2.9"], "ignore_ips": ["192.0.2.4"], "ban_hours": 24}`},
	} {
		if w := call("POST", "settings", c.body); w.Code != 200 || a.configText() != c.want {
			t.Errorf("%s: %d %s, the file is now %s", c.body, w.Code, w.Body, a.configText())
		}
	}
	if c := a.pipe.config(); !reflect.DeepEqual(c.OwnIPs, []string{"192.0.2.2", "192.0.2.7", "192.0.2.9"}) || !reflect.DeepEqual(c.IgnoreIPs, []string{"192.0.2.4"}) {
		t.Errorf("in force: %v %v", c.OwnIPs, c.IgnoreIPs)
	}
}

// Nothing is deleted and no ban is lifted without a question, whatever it is that would do it.
func TestAskedBeforeSomethingIsLost(t *testing.T) {
	const two, three = "Saving lets 2 banned addresses in again.", "Saving lets 3 banned addresses in again."
	const byHand = "config.json was changed by hand. "
	for _, c := range []struct{ name, file, byHand, body, asks string }{
		{"no ban any more", `{}`, "", `{"auto_ban":false}`, three},
		{"no ban any more, by hand", `{}`, `{"auto_ban": false}`, `{"ban_hours":5}`, byHand + three},
		{"a network", `{}`, "", `{"own_ips":{"add":["203.0.113.0/30"]}}`, two},
		{"a network that is ignored", `{}`, "", `{"ignore_ips":{"add":["203.0.113.5/0"]}}`, three},
		{"a network, by hand", `{}`, `{"own_ips": ["203.0.113.0/30"]}`, `{"store_query":false}`, byHand + two},
		{"one address, named", `{}`, "", `{"own_ips":{"add":["203.0.113.1"]}}`, ""},
		{"an address that is not banned", `{}`, "", `{"own_ips":{"add":["198.51.100.0/24"]}}`, ""},
		{"fewer days", `{}`, "", `{"retention_days":1}`, "Saving deletes all requests older than 1 day for good."},
		{"fewer days, by hand", `{"retention_days": 30}`, `{"retention_days": 7}`, `{"store_query":false}`, byHand + "Saving deletes all requests older than 7 days for good."},
		{"both", `{}`, "", `{"retention_days":7,"auto_ban":false}`, "Saving lets 3 banned addresses in again and deletes all requests older than 7 days for good."},
		{"both, one of them by hand", `{}`, `{"auto_ban": false}`, `{"retention_days":7}`, byHand + "Saving lets 3 banned addresses in again and deletes all requests older than 7 days for good."},
		{"more days", `{"retention_days": 30}`, "", `{"retention_days":60}`, ""},
		{"no sites with the ban", `{}`, "", `{"ban_skip_hosts":{"add":["www.example.com"]}}`, ""},
		{"shorter addresses", `{}`, "", `{"mask_ips":true}`, ""},
	} {
		a, call := settingsApp(t, c.file)
		now := time.Now()
		for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.9"} {
			banIt(t, a.pipe, now, ip)
		}
		a.store.Add(&Event{T: now.AddDate(0, 0, -100).UnixMilli(), Host: "www.example.com", IP: "203.0.113.5", Method: "GET", Path: "/", Status: 200})
		if c.byHand != "" {
			os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(c.byHand), 0o600)
		}
		was, inForce := a.configText(), a.pipe.config()
		w := call("POST", "settings", c.body)
		if c.asks == "" {
			if w.Code != 200 {
				t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
			}
			continue
		}
		if w.Code != 428 || strings.TrimSpace(w.Body.String()) != c.asks {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if w := call("POST", "settings", c.body[:len(c.body)-1]+`,"sure":"Something else."}`); w.Code != 428 {
			t.Errorf("%s: the answer to another question: %d", c.name, w.Code)
		}
		if a.configText() != was || !reflect.DeepEqual(a.pipe.config(), inForce) || a.pipe.bans.count() != 3 || len(all(a.store)) != 1 {
			t.Errorf("%s: something was changed before the answer", c.name)
		}
		if w, asked := saveSure(call, c.body); w.Code != 200 || asked != c.asks {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
}

// While visitors are being banned one after the other, the ban can still be switched off: a yes counts for one more ban too.
func TestYesWhileBansComeIn(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	now := time.Now()
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		banIt(t, a.pipe, now, ip)
	}
	a.pipe.bans.bans[netip.MustParseAddr("203.0.113.2")].Until = now.UnixMilli() - 1 // over, but not swept yet
	const off = `{"auto_ban":false,"retention_days":7`
	const asks = "Saving lets 1 banned address in again and deletes all requests older than 7 days for good."
	if w := call("POST", "settings", off+"}"); w.Code != 428 || strings.TrimSpace(w.Body.String()) != asks {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	banIt(t, a.pipe, now, "203.0.113.3")
	for _, sure := range []string{strings.Replace(asks, "7 days", "70 days", 1), "Saving lets 1 banned address in again."} {
		if w := call("POST", "settings", off+`,"sure":"`+sure+`"}`); w.Code != 428 {
			t.Errorf("%s: %d %s", sure, w.Code, w.Body)
		}
	}
	if w := call("POST", "settings", off+`,"sure":"`+asks+`"}`); w.Code != 200 || a.pipe.bans.count() != 0 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Bans of the last run that a wrong setting holds back can be lost as well, though none of them is in force.
func TestBansHeldBack(t *testing.T) {
	saved := func(now time.Time) string {
		one := `{"ip":"203.0.113.%s","from":` + ms(now) + `,"until":` + ms(now.Add(time.Hour)) + `}`
		return `{"v":1,"bans":[` + strings.Replace(one, "%s", "5", 1) + `,` + strings.Replace(one, "%s", "6", 1) + `]}`
	}
	for _, c := range []struct {
		body, asks string
		left       int
	}{
		{`{"ban_hours":48}`, "", 2},
		{`{"ban_hours":48,"mask_ips":true}`, "", 2},
		{`{"auto_ban":false}`, "Saving lets 2 banned addresses in again.", 0},
		{`{"own_ips":{"add":["203.0.113.0/24"]}}`, "Saving lets 2 banned addresses in again.", 0},
	} {
		a, call := settingsApp(t, `{"ban_hours": 200}`)
		file := filepath.Join(a.cfg.DataDir, "bans.json")
		os.WriteFile(file, []byte(saved(time.Now())), 0o600)
		a.pipe.bans.Open("3.3.6")
		w, asked := saveSure(call, c.body)
		if w.Code != 200 || asked != c.asks || a.pipe.bans.count() != c.left {
			t.Errorf("%s: %d %s, asked %q, %d bans", c.body, w.Code, w.Body, asked, a.pipe.bans.count())
		}
		if _, err := os.Stat(file); strings.Contains(c.body, "mask_ips") && !os.IsNotExist(err) {
			t.Error("full addresses are still on the disk")
		}
	}
}

// The page puts a wrong setting of the ban right by saving. When somebody did that in the file meanwhile, their
// settings count, not those the page had put in the place of the wrong one.
func TestBanRepairedByHand(t *testing.T) {
	for _, c := range []struct{ now, body, want string }{
		{`{"ban_hours": 200}`, `{}`, `{"ban_hours": 24}`},
		{`{"ban_hours": 200, "ban_probes": 5}`, `{"ban_minutes":7}`, `{"ban_hours": 24, "ban_probes": 5, "ban_minutes": 7}`},
		{`{"BAN_HOURS": 200, "auto_ban": "no", "ban_minutes": 0, "ban_skip_hosts": "x"}`, `{}`, `{"BAN_HOURS": 24, "auto_ban": false, "ban_minutes": 10, "ban_skip_hosts": []}`},
		{`{"ban_hours": 100, "ban_probes": 5, "auto_ban": false}`, `{}`, `{"ban_hours": 100, "ban_probes": 5, "auto_ban": false}`},
		{`{"ban_hours": 100, "ban_probes": 5}`, `{"store_query":false}`, `{"ban_hours": 100, "ban_probes": 5, "store_query": false}`},
	} {
		a, call := settingsApp(t, `{"ban_hours": 200}`)
		os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(c.now), 0o600)
		if w := call("POST", "settings", c.body); w.Code != 200 || a.configText() != c.want {
			t.Errorf("%s with %s: %d %s, the file is now %s", c.now, c.body, w.Code, w.Body, a.configText())
		}
		if got := a.pipe.config(); !reflect.DeepEqual(got.BanSettings, loadConfig(a.dir).BanSettings) || got.BanErr != "" {
			t.Errorf("in force: %+v", got)
		}
	}
	// a mistake made in the file while the ban was fine is no business of the page
	a, call := settingsApp(t, `{}`)
	os.WriteFile(filepath.Join(a.dir, "config.json"), []byte(`{"ban_hours": 200}`), 0o600)
	if w := call("POST", "settings", `{"store_query":false}`); w.Code != 409 || a.configText() != `{"ban_hours": 200}` {
		t.Errorf("%d %s", w.Code, a.configText())
	}
}

// With a config.json that cannot be read nobody knows how many days are to be kept.
func TestBrokenConfigDeletesNothing(t *testing.T) {
	for text, left := range map[string]bool{`{"retention_days": 365}`: true, `{"retention_days": 365,}`: true, `{"retention_days": "365"}`: true, `{"retention_days": 100}`: false} {
		a, _ := settingsApp(t, text)
		if err := os.MkdirAll(a.store.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		old := a.store.path(dayOf(time.Now().AddDate(0, 0, -200).UnixMilli()))
		os.WriteFile(old, []byte("{}\n"), 0o600)
		a.prune(time.Now())
		if _, err := os.Stat(old); (err == nil) != left {
			t.Errorf("%s: the old requests are left: %v", text, err == nil)
		}
		if a.wantsCity() != (a.cfg.Err == "") { // nor whether the city database may be downloaded
			t.Errorf("%s: wants the city database: %v", text, a.wantsCity())
		}
	}
}

// A long view is being read while the page saves fewer days: what it read of a deleted day must not come back, and
// what it read of another is not lost.
func TestFewerDaysWhileCounting(t *testing.T) {
	a, _ := settingsApp(t, `{}`)
	now, s := time.Now().UTC(), a.store
	day := dayOf(now.AddDate(0, 0, -20).UnixMilli())
	line, _ := json.Marshal(&Event{T: dayStart(day), Host: "www.example.com", IP: "203.0.113.5", Method: "GET", Path: "/.env", Status: 200})
	for _, c := range []struct {
		name  string
		count func()
		keep  int
	}{
		{"totals", func() { s.ensureDay(day) }, 30}, {"probes", func() { s.probesOf(t.Context(), day, false) }, 29},
		{"totals", func() { s.ensureDay(day) }, 8}, {"probes", func() { s.probesOf(t.Context(), day, false) }, 7},
	} {
		var done chan bool
		for busy := false; !busy; { // again, when it was done before anybody looked
			os.WriteFile(s.path(day), bytes.Repeat(append(line, '\n'), 40000), 0o600)
			s.mu.Lock()
			s.forgetDay(day)
			delete(s.probeDays, day)
			s.mu.Unlock()
			os.Remove(s.savedPath(day))
			os.Remove(s.probesPath(day))
			done = make(chan bool)
			go func() { c.count(); close(done) }()
			for ended := false; !busy && !ended; {
				s.mu.Lock()
				busy = s.loading[day] != nil || s.probing == day
				s.mu.Unlock()
				select {
				case <-done:
					ended = true
				default:
				}
			}
		}
		s.Prune(c.keep, now)
		<-done
		s.mu.Lock()
		if there := s.loaded[day] || s.probeDays[day] != nil; there != (c.keep > 20) {
			t.Errorf("%d days, the %s are there: %v", c.keep, c.name, there)
		}
		s.mu.Unlock()
		if left, _ := filepath.Glob(filepath.Join(s.dir, "*"+day+"*")); c.keep < 20 && len(left) > 0 {
			t.Errorf("%s: a deleted day left %v", c.name, left)
		}
	}
}

// What is saved on the page counts at once for what runs in the background: old log files that are still being read,
// and the download of the city database.
func TestSavedForTheBackground(t *testing.T) {
	a, call := settingsApp(t, `{"retention_days": 30}`)
	days := func() int64 { return (time.Now().UnixMilli() - a.oldest()) / dayMs }
	if d := days(); d < 29 || d > 31 || !a.wantsCity() {
		t.Fatalf("%d days, city %v", d, a.wantsCity())
	}
	if w, _ := saveSure(call, `{"retention_days":5,"city_update":false}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if d := days(); d < 4 || d > 6 || a.wantsCity() {
		t.Errorf("%d days, city %v", d, a.wantsCity())
	}
}

// The token that Zoraxy asks for comes with the settings.
func TestSettingsBringTheToken(t *testing.T) {
	_, call := settingsApp(t, `{}`)
	var got struct{ CSRF string }
	if json.Unmarshal(call("GET", "settings", "", "X-Zoraxy-Csrf", "a token").Body.Bytes(), &got); got.CSRF != "a token" {
		t.Errorf("%+v", got)
	}
}

// Two pages save at the same moment: neither loses what the other wrote.
func TestSettingsSavedTogether(t *testing.T) {
	a, call := settingsApp(t, `{}`)
	for i := 1; i <= 20; i++ {
		var wg sync.WaitGroup
		for _, s := range []string{"ban_probes", "ban_minutes", "ban_hours"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				call("POST", "settings", `{"`+s+`":`+strconv.Itoa(i)+`}`)
			}()
		}
		wg.Wait()
		want := BanSettings{AutoBan: true, BanProbes: i, BanMinutes: i, BanHours: i}
		if c := loadConfig(a.dir); c.Err != "" || !reflect.DeepEqual(c.BanSettings, want) || !reflect.DeepEqual(a.pipe.config().BanSettings, want) {
			t.Fatalf("%d: %q, in force %+v", i, a.configText(), a.pipe.config().BanSettings)
		}
	}
}

// The hook asks while the page saves. Run with -race.
func TestSettingsInParallel(t *testing.T) {
	a, call := settingsApp(t, `{"mask_ips": false}`)
	var wg sync.WaitGroup
	for _, body := range []string{`{"auto_ban":false}`, `{"auto_ban":true}`, `{"ban_hours":48}`, `{"ban_probes":4,"ban_minutes":9}`,
		`{"mask_ips":true,"own_ips":{"add":["203.0.113.1"]}}`, `{"mask_ips":false,"own_ips":{"del":["203.0.113.1"]},"ignore_hosts":{"add":["hidden.example.com"]}}`, `{"store_query":false,"retention_days":30}`} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if w, _ := saveSure(call, body); w.Code != 200 {
					t.Errorf("%s: %d %s", body, w.Code, w.Body)
				}
				call("GET", "bans", "")
				call("GET", "status", "")
				call("GET", "probes?range=1h", "")
				call("GET", "settings", "")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			banIt2(t, a.pipe, time.Now(), i)
			answer(t, a.pipe, time.Now(), "203.0.113.7", "www.example.com/a?b=c", 200)
			a.pipe.bans.Save(true)
		}
	}()
	wg.Wait()
	c := loadConfig(a.dir)
	if c.Err != "" || c.BanErr != "" || c.BanHours != 48 || c.BanProbes != 4 || c.BanMinutes != 9 || c.AutoBan != a.pipe.bans.List().On {
		t.Errorf("%q", a.configText())
	}
}

func banIt2(t *testing.T, p *Pipeline, now time.Time, i int) {
	for _, u := range []string{"/.env", "/.git/config", "/.aws/credentials", "/.ssh/id_rsa"} {
		ask(t, p, now, "203.0.113."+string(rune('1'+i%9)), "www.example.com"+u)
	}
}

func FuzzWithSetting(f *testing.F) {
	for _, s := range []string{"{}", "{\n  \"ban_hours\": 24,\n  \"mask_ips\": false\n}\n", `{"a": {"ban_hours": [1]}, "Ban_Hours": "x"}`, `{"ban\u005fhours": 1, "b": "\""}`, "{\r\n}", "[]", ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		out, err := withSetting(src, "ban_hours", "48")
		if !json.Valid(src) {
			return
		}
		var was, now map[string]any
		if json.Unmarshal(src, &was) != nil || was == nil {
			if err == nil {
				t.Fatalf("%q is no object, but became %q", src, out)
			}
			return
		}
		if err != nil || json.Unmarshal(out, &now) != nil {
			t.Fatalf("%q: %v, %q", src, err, out)
		}
		var c BanSettings
		if json.Unmarshal(out, &c); c.BanHours != 48 {
			t.Fatalf("%q became %q", src, out)
		}
		for k, v := range now { // nothing else changed
			if !strings.EqualFold(k, "ban_hours") && !reflect.DeepEqual(v, was[k]) {
				t.Fatalf("%q became %q", src, out)
			}
		}
		for k := range was {
			if _, ok := now[k]; !ok {
				t.Fatalf("%q lost %q: %q", src, k, out)
			}
		}
	})
}

// Zoraxy keeps what a plugin prints, and shows it.
func TestSettingsInTheLog(t *testing.T) {
	_, call := settingsApp(t, `{}`)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stdout
	os.Stdout = w
	call("POST", "settings", `{"ban_hours":48,"own_ips":{"add":["203.0.113.5"]},"ignore_hosts":{"add":["hidden.example.com"]}}`)
	os.Stdout = was
	w.Close()
	if b, _ := io.ReadAll(r); string(b) != "[analytics] settings changed on the page: ban_hours 48, own_ips, ignore_hosts\n" {
		t.Errorf("the log says %s", b)
	}
}

// A list that cannot be used is put right like the numbers of the ban. An entry with a mistake is shown, and stays
// until somebody removes it: it may stand for a site where nobody should be refused.
func TestWrongSitesPutRight(t *testing.T) {
	const wrong = `{"ban_skip_hosts": ["https://free.example.com", "ok.example.com"]}`
	for _, c := range []struct {
		file, sites string
		code        int
		want        string
	}{
		{`{"ban_skip_hosts": "free.example.com"}`, `{"add":[],"del":[]}`, 200, `{"ban_skip_hosts": [], "ban_hours": 48}`},
		{`{"ban_skip_hosts": "free.example.com"}`, `{"add":["new.example.com"]}`, 200, `{"ban_skip_hosts": ["new.example.com"], "ban_hours": 48}`},
		{wrong, `{"add":["new.example.com"]}`, 409, wrong},
		{wrong, `{"del":["https://free.example.com"]}`, 200, `{"ban_skip_hosts": ["ok.example.com"], "ban_hours": 48}`},
	} {
		a, call := settingsApp(t, c.file)
		if a.pipe.config().BanErr == "" {
			t.Fatalf("%s was accepted", c.file)
		}
		if w := call("POST", "settings", `{"ban_hours":48,"ban_skip_hosts":`+c.sites+`}`); w.Code != c.code || a.configText() != c.want {
			t.Errorf("%s with %s: %d %s, the file is now %s", c.file, c.sites, w.Code, w.Body, a.configText())
		}
	}
}
