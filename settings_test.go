package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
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
	if w := call("POST", "settings", `{"auto_ban":false}`); w.Code != 200 || a.configText() != `{"retention_days": 30, "auto_ban": false}` {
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
	call("POST", "settings", `{"auto_ban":false}`)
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
	off := p.bans.settings()
	off.AutoBan = false
	p.bans.Set(off)
	if _, err := os.Stat(filepath.Join(p.cfg.DataDir, "bans.json")); !os.IsNotExist(err) {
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
		{"a site that the page cannot put right", `{"ban_skip_hosts": ["https://free.example.com"]}`, good, "ban_skip_hosts", 409, nil},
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
	if w := call("GET", "settings", good); w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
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
	if w := call("POST", "settings", good); w.Code != 500 || !strings.Contains(w.Body.String(), "no such file") || a.pipe.bans.settings().BanHours != 24 {
		t.Errorf("not saved: %d %s, %+v", w.Code, w.Body, a.pipe.bans.settings())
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

func ms(t time.Time) string { b, _ := json.Marshal(t.UnixMilli()); return string(b) }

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
		if c := loadConfig(a.dir); c.Err != "" || !reflect.DeepEqual(c.BanSettings, want) || !reflect.DeepEqual(a.pipe.bans.settings(), want) {
			t.Fatalf("%d: %q, in force %+v", i, a.configText(), a.pipe.bans.settings())
		}
	}
}

// The hook asks while the page saves. Run with -race.
func TestSettingsInParallel(t *testing.T) {
	a, call := settingsApp(t, `{"mask_ips": false}`)
	var wg sync.WaitGroup
	for _, body := range []string{`{"auto_ban":false}`, `{"auto_ban":true}`, `{"ban_hours":48}`, `{"ban_probes":4,"ban_minutes":9}`} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if w := call("POST", "settings", body); w.Code != 200 {
					t.Errorf("%s: %d %s", body, w.Code, w.Body)
				}
				call("GET", "bans", "")
				call("GET", "status", "")
				call("GET", "probes?range=1h", "")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			banIt2(t, a.pipe, time.Now(), i)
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
