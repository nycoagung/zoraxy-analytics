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
	"slices"
	"strconv"
	"strings"
)

// The page can change the numbers of the ban and switch it on and off. It
// writes them into config.json, so that there is one place where the settings
// are, and puts them in force without a restart.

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
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(to) != nil {
		http.Error(w, "not readable", http.StatusBadRequest)
		return false
	}
	return true
}

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	var q struct {
		AutoBan    *bool `json:"auto_ban"`
		BanProbes  *int  `json:"ban_probes"`
		BanMinutes *int  `json:"ban_minutes"`
		BanHours   *int  `json:"ban_hours"`
	}
	if !readPost(w, r, &q) {
		return
	}
	var set [][2]string // a name and its value
	if q.AutoBan != nil {
		set = append(set, [2]string{"auto_ban", strconv.FormatBool(*q.AutoBan)})
	}
	for _, n := range []struct {
		setting string
		to      *int
		banLimit
	}{{"ban_probes", q.BanProbes, banN}, {"ban_minutes", q.BanMinutes, banMin}, {"ban_hours", q.BanHours, banH}} {
		if n.to == nil {
			continue
		}
		if bad := n.bad(n.setting, *n.to); bad != "" {
			http.Error(w, bad, http.StatusBadRequest)
			return
		}
		set = append(set, [2]string{n.setting, strconv.Itoa(*n.to)})
	}
	if len(set) == 0 {
		http.Error(w, "nothing to change", http.StatusBadRequest)
		return
	}
	if code, err := a.saveSettings(set); err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// saveSettings writes settings of the ban into config.json and puts them in
// force, or changes nothing and says why.
func (a *App) saveSettings(set [][2]string) (code int, err error) {
	if a.cfg.Err != "" {
		return http.StatusConflict, errors.New("config.json could not be read when the plugin started (" + a.cfg.Err + "). Fix it and restart the plugin first")
	}
	a.saving.Lock()
	defer a.saving.Unlock()
	path := filepath.Join(a.dir, "config.json")
	was, err := os.ReadFile(path)
	text := was
	if os.IsNotExist(err) {
		text, err = []byte("{}\n"), nil
	}
	var names []string
	for _, s := range set {
		if err == nil {
			text, err = withSetting(text, s[0], s[1])
		}
		names = append(names, s[0]+" "+s[1])
	}
	if err != nil {
		return http.StatusConflict, errors.New("config.json cannot be read (" + err.Error() + ")")
	}
	c := parseConfig(a.dir, text, nil) // the file may have been edited since the start
	if wrong := cmp.Or(c.Err, c.BanErr); wrong != "" {
		return http.StatusConflict, errors.New("config.json: " + wrong)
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
	a.pipe.bans.Set(c.BanSettings)
	logf("settings changed on the page: %s", strings.Join(names, ", "))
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
