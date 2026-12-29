package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The page can change most settings. It writes them into config.json, so that
// there is one place where they are, and puts them in force without a restart.

// readPost reads what the page sends with a POST, and answers one that cannot
// be used. JSON content cannot come from another site's page (see handleSniff).
func readPost(w http.ResponseWriter, r *http.Request, to any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "JSON only", http.StatusUnsupportedMediaType)
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(to) != nil {
		http.Error(w, "not readable", http.StatusBadRequest)
		return false
	}
	return true
}

// pageSettings are the settings that the page can change; one left out stays
// as it is. The folders and the trusted proxies are not among them: whoever
// can post here could have files deleted elsewhere, or pose as any visitor.
// A list is shown as a whole, and changed with a listEdit.
type pageSettings[list any] struct {
	AutoBan           *bool `json:"auto_ban"`
	BanProbes         *int  `json:"ban_probes"`
	BanMinutes        *int  `json:"ban_minutes"`
	BanHours          *int  `json:"ban_hours"`
	BanSkipHosts      *list `json:"ban_skip_hosts"`
	OwnIPs            *list `json:"own_ips"`
	IgnoreHosts       *list `json:"ignore_hosts"`
	IgnoreIPs         *list `json:"ignore_ips"`
	RetentionDays     *int  `json:"retention_days"`
	StoreQuery        *bool `json:"store_query"`
	MaskIPs           *bool `json:"mask_ips"`
	CityUpdate        *bool `json:"city_update"`
	CloudflareCountry *bool `json:"cloudflare_country"`
}

// listEdit is what the page changes in a list. The list itself is that of the
// file: another page, or the owner, may have changed it since this one read it.
type listEdit struct {
	Add []string `json:"add"`
	Del []string `json:"del"`
}

func (e listEdit) apply(list []string) (out []string) {
	for _, v := range list {
		if !slices.Contains(e.Del, v) {
			out = append(out, v)
		}
	}
	for _, v := range e.Add {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// settingsOf returns what the page shows of c.
func settingsOf(c Config) *pageSettings[[]string] {
	for _, l := range []*[]string{&c.BanSkipHosts, &c.OwnIPs, &c.IgnoreHosts, &c.IgnoreIPs} {
		if *l == nil {
			*l = []string{} // the page expects a list
		}
	}
	return &pageSettings[[]string]{&c.AutoBan, &c.BanProbes, &c.BanMinutes, &c.BanHours, &c.BanSkipHosts, &c.OwnIPs, &c.IgnoreHosts, &c.IgnoreIPs,
		&c.RetentionDays, &c.StoreQuery, &c.MaskIPs, &c.CityUpdate, &c.CloudflareCountry}
}

// setting is one of them, with its value as config.json has it.
type setting struct{ name, text string }

// settingTexts returns the settings of q for a file that holds c.
func settingTexts(q pageSettings[listEdit], c Config) (set []setting) {
	v, was := reflect.ValueOf(q), reflect.ValueOf(*settingsOf(c))
	for i := range v.NumField() {
		if v.Field(i).IsNil() {
			continue
		}
		name, value := v.Type().Field(i).Tag.Get("json"), v.Field(i).Interface()
		b, _ := json.Marshal(value)
		if e, ok := value.(*listEdit); ok {
			old := *was.Field(i).Interface().(*[]string)
			list := e.apply(old)
			if slices.Equal(list, old) && c.BanErr == "" { // or it is that one which is to be put right
				continue
			}
			items := make([]string, len(list))
			for i, v := range list {
				item, _ := json.Marshal(v)
				items[i] = string(item)
			}
			b = []byte("[" + strings.Join(items, ", ") + "]")
		}
		set = append(set, setting{name, string(b)})
	}
	return set
}

// readConfigFile returns the text of config.json; nil when there is none.
func (a *App) readConfigFile() (path string, text []byte, err error) {
	path = filepath.Join(a.dir, "config.json")
	if text, err = os.ReadFile(path); os.IsNotExist(err) {
		return path, nil, nil
	}
	return path, text, err
}

// handleSettings shows the settings in force, or changes some.
func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		c := a.pipe.config()
		writeJSON(w, r, struct {
			Set   *pageSettings[[]string] `json:"set"`
			Fixed map[string]any          `json:"fixed"` // only in config.json
			Error string                  `json:"error"`
			Wrong string                  `json:"wrong"` // which setting of the ban cannot be used
			CSRF  string                  `json:"csrf"`
		}{settingsOf(c), map[string]any{"log_dir": c.LogDir, "log_prefix": c.LogPrefix, "data_dir": c.DataDir, "trusted_proxies": c.TrustedProxies, "backfill": c.Backfill},
			c.Err, c.BanErr, r.Header.Get("X-Zoraxy-Csrf")})
		return
	}
	var post struct {
		pageSettings[listEdit]
		Sure string `json:"sure"` // the question that somebody said yes to
	}
	if !readPost(w, r, &post) {
		return
	}
	q := post.pageSettings
	if q == (pageSettings[listEdit]{}) && a.pipe.config().BanErr == "" { // else the save is the repair
		http.Error(w, "nothing to change", http.StatusBadRequest)
		return
	}
	// What is wrong here is told apart from what is wrong in the file.
	alone, wrong := []byte("{}"), ""
	for _, s := range settingTexts(q, Config{}) {
		alone, _ = withSetting(alone, s.name, s.text)
	}
	if q.RetentionDays != nil {
		wrong = keepDays.bad("retention_days", *q.RetentionDays)
	}
	c := parseConfig(a.dir, alone, nil)
	if wrong = cmp.Or(wrong, c.Err, c.BanErr); wrong != "" {
		http.Error(w, wrong, http.StatusBadRequest)
		return
	}
	if code, err := a.saveSettings(q, post.Sure); err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// howMany is what may change between the question and the answer: when visitors
// are being banned one after the other, the ban can still be switched off.
var howMany = regexp.MustCompile(`\d+ banned address(es)?`)

// losing asks before c, with the changes of q in it, takes away something for
// good. "" is no question.
func (a *App) losing(c Config, q pageSettings[listEdit]) string {
	var lost []string
	byHand := false
	if n := a.pipe.bans.lifts(c); n > 0 {
		lost = append(lost, "lets "+plural(n, "banned address", "banned addresses")+" in again")
		byHand = q.AutoBan == nil && q.OwnIPs == nil && q.IgnoreIPs == nil
	}
	if c.RetentionDays < a.pipe.config().RetentionDays {
		lost = append(lost, "deletes all requests older than "+plural(c.RetentionDays, "day", "days")+" for good")
		byHand = byHand || q.RetentionDays == nil
	}
	if len(lost) == 0 {
		return ""
	}
	ask := "Saving " + strings.Join(lost, " and ") + "."
	if byHand {
		ask = "config.json was changed by hand. " + ask
	}
	return ask
}

func plural(n int, one, many string) string {
	if n != 1 {
		one = many
	}
	return strconv.Itoa(n) + " " + one
}

// repaired returns q with the settings of the ban that the file has, as they are
// used: in the place of a wrong number that is the usual one.
func repaired(q pageSettings[listEdit], c Config, text []byte) pageSettings[listEdit] {
	var file map[string]json.RawMessage
	json.Unmarshal(text, &file)
	has := map[string]bool{}
	for name := range file {
		has[strings.ToLower(name)] = true // as json.Unmarshal reads them
	}
	set, usual := reflect.ValueOf(&q).Elem(), reflect.ValueOf(*settingsOf(c))
	for i := range set.NumField() {
		f, name := set.Field(i), set.Type().Field(i).Tag.Get("json")
		if !has[name] || !strings.Contains(name, "ban") || !f.IsNil() {
			continue
		}
		if f.Type() == usual.Field(i).Type() {
			f.Set(usual.Field(i))
		} else {
			q.BanSkipHosts = &listEdit{} // the list as it is, and none for what was no list
		}
	}
	return q
}

// saveSettings writes settings into config.json and puts them in force, or
// changes nothing and says why. sure is the question already answered with yes.
func (a *App) saveSettings(q pageSettings[listEdit], sure string) (code int, err error) {
	if a.cfg.Err != "" {
		return http.StatusConflict, errors.New("config.json could not be read when the plugin started (" + a.cfg.Err + "). Fix it and restart the plugin first")
	}
	a.saving.Lock()
	defer a.saving.Unlock()
	path, was, err := a.readConfigFile()
	text := was
	if was == nil {
		text = []byte("{}\n")
	}
	c := parseConfig(a.dir, text, err) // the file may have been edited since the start
	if c.Err != "" {
		return http.StatusConflict, errors.New("config.json: " + c.Err)
	}
	put := q
	if c.BanErr != "" && a.pipe.config().BanErr != "" { // the page says that a save puts this right
		put = repaired(q, c, text)
	}
	var names []string
	for _, s := range settingTexts(put, c) {
		if text, err = withSetting(text, s.name, s.text); err != nil {
			return http.StatusConflict, errors.New("config.json cannot be read (" + err.Error() + ")")
		}
		if s.text[0] == '[' { // addresses and sites need not be in Zoraxy's log
			names = append(names, s.name)
		} else {
			names = append(names, s.name+" "+s.text)
		}
	}
	c = parseConfig(a.dir, text, nil)
	if wrong := cmp.Or(c.Err, c.BanErr); wrong != "" {
		return http.StatusConflict, errors.New("config.json: " + wrong)
	}
	if ask := a.losing(c, q); ask != "" && howMany.ReplaceAllString(ask, "") != howMany.ReplaceAllString(sure, "") {
		return http.StatusPreconditionRequired, errors.New(ask)
	}
	if !bytes.Equal(text, was) {
		if err := overwrite(path, was, text); err != nil {
			logf("cannot write config.json: %v", err)
			if e, ok := errors.AsType[*fs.PathError](err); ok {
				err = e.Err // the page need not name the folder
			}
			return http.StatusInternalServerError, errors.New("config.json could not be written (" + err.Error() + ")")
		}
	}
	a.pipe.Set(c)
	a.store.Prune(c.RetentionDays, time.Now()) // not only within the hour
	if len(names) > 0 {
		logf("settings changed on the page: %s", strings.Join(names, ", "))
	}
	return http.StatusOK, nil
}

// overwrite puts a new text into a file that held another; nil: there was no
// file. It stays the same file: a new one in its place would belong to the user
// Zoraxy runs as, and its owner could edit it no more.
func overwrite(path string, was, text []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if err = replaceText(f, was, text); err != nil && was == nil {
		os.Remove(path)
	}
	return cmp.Or(err, f.Close())
}

// replaceText does not cut off the old text first, so a full disk does not
// leave an empty file behind. A shorter text covers the old one with empty
// lines before the file is cut, in case the power goes in between.
func replaceText(f interface {
	io.WriterAt
	Truncate(int64) error
	Sync() error
}, was, text []byte) error {
	cover := bytes.Repeat([]byte("\n"), max(0, len(was)-len(text)))
	_, err := f.WriteAt(slices.Concat(text, cover), 0)
	if err == nil {
		err = f.Truncate(int64(len(text)))
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil { // back to the old text, for which there was room
		_, bad := f.WriteAt(was, 0)
		if bad = cmp.Or(bad, f.Truncate(int64(len(was)))); bad != nil {
			logf("config.json is damaged, check it before the next start: %v", bad)
		}
	}
	return err
}

// withSetting returns the text of config.json with one setting changed or
// added. All else stays as the owner wrote it: order, spaces, line ends.
func withSetting(text []byte, name, value string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(text))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("it is no JSON object")
	}
	var out bytes.Buffer
	copied := 0              // of text, into out
	end := dec.InputOffset() // of the last setting read, or of the "{"
	lead := ""               // what stands between two settings, before the name
	found, first := false, true
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		before := text[end:dec.InputOffset()]
		lead = strings.Replace(string(before[:bytes.IndexByte(before, '"')]), ",", "", 1)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		end, first = dec.InputOffset(), false
		if strings.EqualFold(t.(string), name) { // as encoding/json compares them
			out.Write(text[copied : int(end)-len(v)])
			out.WriteString(value)
			copied, found = int(end), true
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if !found {
		out.Write(text[copied:end])
		copied = int(end)
		if first {
			lead = "\n  "
			copied = int(dec.InputOffset()) - 1 // the "}"
		} else {
			out.WriteByte(',')
			lead = cmp.Or(lead, " ")
		}
		out.WriteString(lead + strconv.Quote(name) + ": " + value)
		if first {
			out.WriteByte('\n')
		}
	}
	out.Write(text[copied:])
	return out.Bytes(), nil
}
