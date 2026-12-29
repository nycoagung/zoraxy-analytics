package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config is read from config.json in the plugin folder, which is where Zoraxy
// starts the plugin. Every field is optional.
type Config struct {
	LogDir            string   `json:"log_dir"`            // Zoraxy log folder; default ../../log
	LogPrefix         string   `json:"log_prefix"`         // default "zr"
	DataDir           string   `json:"data_dir"`           // default ./data
	RetentionDays     int      `json:"retention_days"`     // default 90
	StoreQuery        bool     `json:"store_query"`        // keep query strings (sensitive values masked); default true
	CloudflareCountry bool     `json:"cloudflare_country"` // prefer Cloudflare's country over the database; default false
	MaskIPs           bool     `json:"mask_ips"`           // store /24 and /48 prefixes only; default false
	TrustedProxies    []string `json:"trusted_proxies"`    // CIDRs whose CF-Connecting-IP / X-Forwarded-For is believed; default Cloudflare
	Backfill          bool     `json:"backfill"`           // read existing log files on first start; default true
	IgnoreHosts       []string `json:"ignore_hosts"`       // hostnames never recorded
	IgnoreIPs         []string `json:"ignore_ips"`         // addresses / CIDRs never recorded
	OwnIPs            []string `json:"own_ips"`            // addresses / CIDRs of the owner: never counted as suspicious
	CityUpdate        bool     `json:"city_update"`        // download the city database and check weekly for a newer one; default true

	BanSettings `json:"-"` // read apart: a mistake there stops the ban and nothing else

	// Err is set when config.json is there but cannot be used. Nothing is
	// recorded then: the file may hold privacy settings (mask_ips,
	// store_query, the ignore lists) that the defaults would silently undo.
	Err string `json:"-"`
	// BanErr is set when a setting of the ban cannot be used. Nobody is refused
	// then: a guess might lock out more people than the owner wants.
	BanErr string `json:"-"`
	// Warn names a setting the plugin does not know, which is ignored.
	Warn string `json:"-"`
}

// BanSettings are the settings of the ban.
type BanSettings struct {
	AutoBan      bool     `json:"auto_ban"`       // refuse addresses that send probes; default true
	BanProbes    int      `json:"ban_probes"`     // this many different ones; default 3
	BanMinutes   int      `json:"ban_minutes"`    // within so many minutes; default 10
	BanHours     int      `json:"ban_hours"`      // for so many hours; default 24
	BanSkipHosts []string `json:"ban_skip_hosts"` // sites where nobody is refused
}

// numLimit is what a number usually is, and the most it can be.
type numLimit struct{ usual, max int }

var (
	keepDays           = numLimit{90, 3650} // on the page; config.json may say more
	banN, banMin, banH = numLimit{3, 20}, numLimit{10, 60}, numLimit{24, 7 * 24}
	usualBan           = BanSettings{AutoBan: true, BanProbes: banN.usual, BanMinutes: banMin.usual, BanHours: banH.usual}
)

func (l numLimit) bad(setting string, n int) string {
	if n >= 1 && n <= l.max {
		return ""
	}
	return fmt.Sprintf("%s: %d is not between 1 and %d", setting, n, l.max)
}

// read takes the settings of the ban from config.json, and says what is wrong
// with them. A number that cannot be used stays what it usually is.
func (s *BanSettings) read(b []byte) string {
	wrong := ""
	if err := json.Unmarshal(b, s); err != nil {
		wrong = err.Error()
		if e, ok := err.(*json.UnmarshalTypeError); ok {
			wrong = fmt.Sprintf("%s: wrong kind of value (%s)", e.Field, e.Value)
		}
	}
	// Nobody can tell what was meant by "no" or 0, so the ban stays off when the
	// rest is put right.
	var on struct {
		AutoBan any `json:"auto_ban"`
	}
	json.Unmarshal(b, &on)
	if _, ok := on.AutoBan.(bool); !ok && on.AutoBan != nil {
		s.AutoBan = false
	}
	for _, n := range []struct {
		setting string
		at      *int
		numLimit
	}{{"ban_probes", &s.BanProbes, banN}, {"ban_minutes", &s.BanMinutes, banMin}, {"ban_hours", &s.BanHours, banH}} {
		if bad := n.bad(n.setting, *n.at); bad != "" {
			wrong, *n.at = cmp.Or(wrong, bad), n.usual
		}
	}
	return cmp.Or(wrong, badHost("ban_skip_hosts", s.BanSkipHosts))
}

func (s BanSettings) banRule() banRule {
	return banRule{limit: s.BanProbes, window: int64(s.BanMinutes) * 60000, ban: int64(s.BanHours) * hourMs}
}

func loadConfig(dir string) Config {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	c := parseConfig(dir, b, err)
	if c.Err != "" {
		logf("config.json cannot be used (%s): nothing is recorded until it is fixed", c.Err)
	} else {
		if c.BanErr != "" {
			logf("config.json: %s: nobody is banned until it is fixed", c.BanErr)
		}
		if c.Warn != "" {
			logf("config.json: %s, ignored", c.Warn)
		}
	}
	return c
}

// parseConfig makes the settings out of config.json, given with the error that
// came when it was read.
func parseConfig(dir string, b []byte, err error) Config {
	c := Config{
		LogDir: filepath.Join(dir, "..", "..", "log"), LogPrefix: "zr",
		DataDir: filepath.Join(dir, "data"), RetentionDays: keepDays.usual,
		StoreQuery: true, Backfill: true, CityUpdate: true, BanSettings: usualBan,
	}
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &c); err != nil {
			c.Err = err.Error()
		} else {
			c.Err = badAddress("ignore_ips", c.IgnoreIPs)
			if c.Err == "" {
				c.Err = badAddress("trusted_proxies", c.TrustedProxies)
			}
			if c.Err == "" {
				c.Err = badAddress("own_ips", c.OwnIPs)
			}
			if c.Err == "" {
				c.Err = badHost("ignore_hosts", c.IgnoreHosts)
			}
			c.BanErr = c.BanSettings.read(b)
			c.Warn = unknownSetting(b)
		}
	case !os.IsNotExist(err):
		c.Err = err.Error()
	}
	if c.RetentionDays < 1 {
		c.RetentionDays = keepDays.usual
	}
	if c.LogPrefix == "" {
		c.LogPrefix = "zr"
	}
	if !filepath.IsAbs(c.LogDir) {
		c.LogDir = filepath.Join(dir, c.LogDir)
	}
	if !filepath.IsAbs(c.DataDir) {
		c.DataDir = filepath.Join(dir, c.DataDir)
	}
	return c
}

// unknownSetting names a setting that the plugin does not know, or returns "".
func unknownSetting(b []byte) string {
	var file map[string]any
	json.Unmarshal(b, &file)
	for name := range file {
		file[name] = nil // the values are looked at elsewhere
	}
	names, _ := json.Marshal(file)
	strict := json.NewDecoder(bytes.NewReader(names))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&struct {
		Config
		BanSettings
	}{}); err != nil {
		return strings.TrimPrefix(err.Error(), "json: ")
	}
	return ""
}

// hostSet holds the names of a host list as splitHostPort writes a request's
// host: lower case, an address without its brackets.
func hostSet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, h := range list {
		set[strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")] = true
	}
	return set
}

// badHost names the first entry of a host list that can never be a request's
// host, or returns "". A host is compared as it is recorded: the name alone,
// without scheme, port or path, and no "*" stands for other names. An entry
// written otherwise would be left out of nothing, and say so nowhere.
func badHost(setting string, list []string) string {
	for _, s := range list {
		h := strings.TrimSpace(s)
		if _, isIP := parsePrefix(strings.Trim(h, "[]")); isIP && !strings.Contains(h, "/") {
			continue
		}
		if strings.ContainsAny(h, "/:* \t") {
			return fmt.Sprintf("%s: %q is not a host name (write the name alone: no scheme, port, path or *)", setting, s)
		}
	}
	return ""
}

// badAddress names the first entry of an address list that is neither an
// address nor a CIDR, or returns "". Such a config.json cannot be used: the
// address the entry was meant to name would be recorded, or its headers
// believed or not, against what the owner asked for.
func badAddress(setting string, list []string) string {
	for _, s := range list {
		if _, ok := parsePrefix(s); !ok && strings.TrimSpace(s) != "" {
			return fmt.Sprintf("%s: %q is not an address or CIDR", setting, s)
		}
	}
	return ""
}
